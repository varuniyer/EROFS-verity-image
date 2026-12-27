package main

import (
	"compress/gzip"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// varTemplate is an empty ext4 filesystem in the signed image, compressed, which the build makes with mke2fs
// and the first boot copies over the new volume and grows to it.
var varTemplate = "/usr/share/erofs-verity-image/var.ext4.gz"

const superblockOffset = 1024

// writeVarTemplate has mke2fs make the empty filesystem of /var, with metadata_csum_seed and nothing left for
// the kernel to initialize later, and writes it compressed.
func writeVarTemplate(arguments []string) error {
	flags := flag.NewFlagSet("var-template", flag.ContinueOnError)
	output := flags.String("output", "", "The value is the .ext4.gz file to write.")
	if err := parseFlags(flags, arguments); err != nil {
		return err
	}
	directory, err := os.MkdirTemp("", "var-template")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	plain := filepath.Join(directory, "var.ext4")
	if _, err := run(nil, "mke2fs", "-q", "-t", "ext4", "-b", "4096", "-I", "256", "-i", "16384", "-O", "metadata_csum,metadata_csum_seed,quota",
		"-J", "size=128", "-E", "lazy_itable_init=0,lazy_journal_init=0,nodiscard", plain, "512M"); err != nil {
		return err
	}
	source, err := os.Open(plain)
	if err != nil {
		return err
	}
	defer source.Close()
	file, err := os.Create(*output)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed := gzip.NewWriter(file)
	if _, err := io.Copy(compressed, source); err != nil {
		return err
	}
	return errors.Join(compressed.Close(), file.Close())
}

// ownIdentity gives the template's superblock a random UUID and directory hash seed, so each VM gets its own.
// The template takes metadata_csum_seed, which keeps the UUID out of every checksum but the superblock's own.
func ownIdentity(superblock []byte) error {
	order := binary.LittleEndian
	// s_magic, then the features INCOMPAT_CSUM_SEED and RO_COMPAT_METADATA_CSUM
	if order.Uint16(superblock[0x38:]) != 0xEF53 || order.Uint32(superblock[0x60:])&0x2000 == 0 || order.Uint32(superblock[0x64:])&0x400 == 0 {
		return errors.New("the var template must be an ext4 filesystem with metadata_csum_seed")
	}
	uuid := superblock[0x68:0x78]
	rand.Read(uuid)
	uuid[6] = uuid[6]&0x0f | 0x40
	uuid[8] = uuid[8]&0x3f | 0x80
	rand.Read(superblock[0xEC:0xFC]) // s_hash_seed
	// ext4 stores the CRC32C register, seeded with all ones, as it stands after the last byte.
	order.PutUint32(superblock[0x3FC:], ^crc32.Checksum(superblock[:0x3FC], crc32.MakeTable(crc32.Castagnoli)))
	return nil
}

// writeFilesystem writes every block of the template to the device, the zeros included, because the new
// volume's blocks decrypt to noise.
func writeFilesystem(devicePath string) error {
	source, err := os.Open(varTemplate)
	if err != nil {
		return err
	}
	defer source.Close()
	content, err := gzip.NewReader(source)
	if err != nil {
		return err
	}
	device, err := os.OpenFile(devicePath, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer device.Close()
	head := make([]byte, superblockOffset+1024)
	if _, err := io.ReadFull(content, head); err != nil {
		return err
	}
	if err := ownIdentity(head[superblockOffset:]); err != nil {
		return err
	}
	if _, err := device.Write(head); err != nil {
		return err
	}
	if _, err := io.CopyBuffer(struct{ io.Writer }{device}, content, make([]byte, mebibyte)); err != nil {
		return err
	}
	if err := device.Sync(); err != nil {
		return err
	}
	return device.Close()
}

// growFilesystem mounts the device at directory and has ext4 grow to the device's size.
func growFilesystem(devicePath, directory string) (failure error) {
	device, err := os.Open(devicePath)
	if err != nil {
		return err
	}
	defer device.Close()
	var bytes uint64
	// BLKGETSIZE64
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, device.Fd(), 0x80081272, uintptr(unsafe.Pointer(&bytes))); errno != 0 {
		return fmt.Errorf("the kernel refused the size of %s: %w", devicePath, errno)
	}
	if err := mount(devicePath, directory, "ext4", noExecution, ""); err != nil {
		return err
	}
	defer func() { failure = errors.Join(failure, syscall.Unmount(directory, 0)) }()
	var mounted syscall.Statfs_t
	if err := syscall.Statfs(directory, &mounted); err != nil {
		return err
	}
	blocks := bytes / uint64(mounted.Bsize)
	root, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	// EXT4_IOC_RESIZE_FS takes the new count of blocks.
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, root.Fd(), 0x40086610, uintptr(unsafe.Pointer(&blocks))); errno != 0 {
		return fmt.Errorf("ext4 refused to grow to %d blocks: %w", blocks, errno)
	}
	return nil
}
