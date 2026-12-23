package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// varPartitionType is the Discoverable Partitions Specification's /var partition.
const varPartitionType = "4d21b016-b534-45c2-a9fb-5c16e091fd2d"

// partitionTable is a disk's GUID Partition Table, as the UEFI specification lays it out, with a second copy
// at the disk's end. Start and Size count sectors.
type partitionTable struct {
	SectorSize int64
	Partitions []tablePartition

	diskSectors int64
	header      []byte
	entries     []byte
}

// tablePartition is one used entry of a partition table. Its number counts the entries from 1, the empty
// ones included.
type tablePartition struct {
	number      int
	label, GUID string
	Start, Size int64
}

// emptyEntry reports whether the entry's type GUID is zero, which marks an unused entry.
func emptyEntry(entry []byte) bool { return bytes.Equal(entry[:16], make([]byte, 16)) }

// swapGUIDFields converts a GUID between its text's byte order and its stored one. UEFI stores the first
// three fields little-endian.
func swapGUIDFields(guid []byte) {
	slices.Reverse(guid[0:4])
	slices.Reverse(guid[4:6])
	slices.Reverse(guid[6:8])
}

func guidBytes(text string) ([]byte, error) {
	stored, err := hex.DecodeString(strings.ReplaceAll(text, "-", ""))
	if err != nil || len(stored) != 16 {
		return nil, fmt.Errorf("%q must be a GUID", text)
	}
	swapGUIDFields(stored)
	return stored, nil
}

// readTableAt reads the header at the sector and its entries, and fails unless both checksums hold.
func readTableAt(disk io.ReaderAt, sectorSize, diskSectors, sector int64) (partitionTable, error) {
	table := partitionTable{SectorSize: sectorSize, diskSectors: diskSectors, header: make([]byte, sectorSize)}
	if _, err := disk.ReadAt(table.header, sector*sectorSize); err != nil {
		return table, err
	}
	order := binary.LittleEndian
	size := order.Uint32(table.header[12:])
	if string(table.header[:8]) != "EFI PART" || size < 92 || int64(size) > sectorSize {
		return table, errors.New("the sector holds no GPT header")
	}
	unsummed := slices.Clone(table.header[:size])
	clear(unsummed[16:20])
	if crc32.ChecksumIEEE(unsummed) != order.Uint32(table.header[16:]) || order.Uint64(table.header[24:]) != uint64(sector) {
		return table, errors.New("the GPT header's checksum or position is wrong")
	}
	count, entrySize := order.Uint32(table.header[80:]), order.Uint32(table.header[84:])
	if entrySize < 128 || entrySize > 1024 || count == 0 || count > 1024 {
		return table, fmt.Errorf("the GPT holds %d entries of %d bytes", count, entrySize)
	}
	table.entries = make([]byte, count*entrySize)
	if _, err := disk.ReadAt(table.entries, int64(order.Uint64(table.header[72:]))*sectorSize); err != nil {
		return table, err
	}
	if crc32.ChecksumIEEE(table.entries) != order.Uint32(table.header[88:]) {
		return table, errors.New("the GPT entries' checksum is wrong")
	}
	for index := range int(count) {
		entry := table.entries[index*int(entrySize):][:entrySize]
		if emptyEntry(entry) {
			continue
		}
		var name []uint16
		for offset := 56; offset < 128; offset += 2 {
			if unit := order.Uint16(entry[offset:]); unit != 0 {
				name = append(name, unit)
			} else {
				break
			}
		}
		first, last := int64(order.Uint64(entry[32:])), int64(order.Uint64(entry[40:]))
		if first <= 0 || last < first || last >= diskSectors {
			return table, fmt.Errorf("the GPT's entry %d lies outside the disk", index+1)
		}
		guid := slices.Clone(entry[16:32])
		swapGUIDFields(guid)
		text := hex.EncodeToString(guid)
		table.Partitions = append(table.Partitions, tablePartition{number: index + 1, label: string(utf16.Decode(name)),
			GUID: text[0:8] + "-" + text[8:12] + "-" + text[12:16] + "-" + text[16:20] + "-" + text[20:], Start: first, Size: last - first + 1})
	}
	return table, nil
}

// readGPT reads the table at the disk's second sector, or else the copy in its last sector, which the kernel
// and the firmware fall back to as well.
func readGPT(disk *os.File) (partitionTable, error) {
	status, err := disk.Stat()
	if err != nil {
		return partitionTable{}, err
	}
	// A file's sectors hold 512 bytes, and a device reports its own.
	size, sectorSize := status.Size(), int64(512)
	if status.Mode()&os.ModeDevice != 0 {
		var sectorBytes int32
		// BLKSSZGET
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, disk.Fd(), 0x1268, uintptr(unsafe.Pointer(&sectorBytes))); errno != 0 {
			return partitionTable{}, fmt.Errorf("the kernel refused the sector size of %s: %w", disk.Name(), errno)
		}
		sectorSize = int64(sectorBytes)
		if size, err = disk.Seek(0, io.SeekEnd); err != nil {
			return partitionTable{}, err
		}
	}
	table, err := readTableAt(disk, sectorSize, size/sectorSize, 1)
	if err == nil {
		return table, nil
	}
	backup, backupError := readTableAt(disk, sectorSize, size/sectorSize, size/sectorSize-1)
	if backupError != nil {
		return backup, fmt.Errorf("%s holds no readable GPT: %w", disk.Name(), errors.Join(err, backupError))
	}
	return backup, nil
}

func readPartitionTable(diskPath string) (partitionTable, error) {
	disk, err := os.Open(diskPath)
	if err != nil {
		return partitionTable{}, err
	}
	defer disk.Close()
	return readGPT(disk)
}

// appendPartition adds a partition over the space after the last one, and moves the table's second copy to the
// disk's end, which a volume larger than the disk image leaves behind. It writes that copy first, so a stop
// between the writes leaves one whole table.
func appendPartition(diskPath, name, partitionType string) error {
	disk, err := os.OpenFile(diskPath, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer disk.Close()
	table, err := readGPT(disk)
	if err != nil {
		return err
	}
	order := binary.LittleEndian
	entrySize := int(order.Uint32(table.header[84:]))
	entrySectors := (int64(len(table.entries)) + table.SectorSize - 1) / table.SectorSize
	lastUsable := table.diskSectors - entrySectors - 2
	// A new partition starts at a whole mebibyte.
	alignment := mebibyte / table.SectorSize
	start := int64(order.Uint64(table.header[40:]))
	for _, listed := range table.Partitions {
		start = max(start, listed.Start+listed.Size)
	}
	start = (start + alignment - 1) / alignment * alignment
	free, found := 0, false
	for index := 0; index*entrySize < len(table.entries); index++ {
		if emptyEntry(table.entries[index*entrySize:]) {
			free, found = index, true
			break
		}
	}
	end := (lastUsable+1)/alignment*alignment - 1
	if !found || end < start {
		return fmt.Errorf("%s lacks room for another partition", diskPath)
	}
	entry := table.entries[free*entrySize:][:entrySize]
	clear(entry)
	partitionTypeBytes, err := guidBytes(partitionType)
	if err != nil {
		return err
	}
	copy(entry, partitionTypeBytes)
	// The partition's own GUID is a random one of version 4.
	rand.Read(entry[16:32])
	entry[23] = entry[23]&0x0f | 0x40
	entry[24] = entry[24]&0x3f | 0x80
	order.PutUint64(entry[32:], uint64(start))
	order.PutUint64(entry[40:], uint64(end))
	for index, unit := range utf16.Encode([]rune(name)) {
		order.PutUint16(entry[56+2*index:], unit)
	}
	header := func(own, other, entries int64) []byte {
		written := slices.Clone(table.header)
		order.PutUint64(written[24:], uint64(own))
		order.PutUint64(written[32:], uint64(other))
		order.PutUint64(written[48:], uint64(lastUsable))
		order.PutUint64(written[72:], uint64(entries))
		order.PutUint32(written[88:], crc32.ChecksumIEEE(table.entries))
		clear(written[16:20])
		order.PutUint32(written[16:], crc32.ChecksumIEEE(written[:order.Uint32(written[12:])]))
		return written
	}
	last := table.diskSectors - 1
	for _, part := range []struct {
		sector  int64
		content []byte
	}{
		{last - entrySectors, table.entries},
		{last, header(last, 1, last-entrySectors)},
		{2, table.entries},
		{1, header(1, last, 2)},
	} {
		if _, err := disk.WriteAt(part.content, part.sector*table.SectorSize); err != nil {
			return err
		}
		if err := disk.Sync(); err != nil {
			return err
		}
	}
	return disk.Close()
}

// blkpgPartition is the kernel's struct blkpg_partition, whose offset and length count bytes.
type blkpgPartition struct {
	start, length int64
	number        int32
	device, label [64]byte
}

// addPartition tells the kernel of one partition that is missing from its list, which leaves the other
// partitions, their labels included, as the kernel lists them. A partition added this way has an empty label.
func addPartition(diskPath string, table partitionTable, added tablePartition) error {
	disk, err := os.Open(diskPath)
	if err != nil {
		return err
	}
	defer disk.Close()
	partition := blkpgPartition{start: added.Start * table.SectorSize, length: added.Size * table.SectorSize, number: int32(added.number)}
	argument := struct {
		operation, flags, length int32
		data                     *blkpgPartition
	}{1, 0, int32(unsafe.Sizeof(partition)), &partition} // BLKPG_ADD_PARTITION
	// BLKPG
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, disk.Fd(), 0x1269, uintptr(unsafe.Pointer(&argument))); errno != 0 {
		return fmt.Errorf("the kernel refused partition %d of %s: %w", added.number, diskPath, errno)
	}
	return nil
}
