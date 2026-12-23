package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const mebibyte = 1 << 20

// writeDisk writes the initial disk to a file or a volume: an ESP and two root slots, the first holding the
// image.
func writeDisk(arguments []string) (failure error) {
	flags := flag.NewFlagSet("disk", flag.ContinueOnError)
	image := flags.String("image", "", "The value is the image from make-image.")
	uki := flags.String("uki", "", "The value is the image's Secure Boot signed UKI.")
	release := flags.Uint64("release", 0, "The value is the UKI's release number.")
	systemdBoot := flags.String("systemd-boot", "", "The value is the Secure Boot signed systemd-boot.")
	espMebibytes := flags.Int64("esp-mebibytes", 1024, "The value is the ESP's size.")
	slotMebibytes := flags.Int64("slot-mebibytes", 4096, "The value is each root slot's size.")
	outputFile := flags.String("output", "", "The value is the disk file or volume to write.")
	if err := parseFlags(flags, arguments); err != nil {
		return err
	}
	if err := requireRelease(*release); err != nil {
		return err
	}
	status, err := os.Stat(*image)
	if err != nil {
		return err
	}
	if status.Size() > *slotMebibytes*mebibyte {
		return fmt.Errorf("the image of %d bytes exceeds the slot", status.Size())
	}
	// A new file is sparse and as large as its partitions and the two copies of the partition table.
	if _, err := os.Stat(*outputFile); errors.Is(err, os.ErrNotExist) {
		file, err := os.Create(*outputFile)
		if err != nil {
			return err
		}
		defer file.Close()
		if err := file.Truncate((*espMebibytes + 2**slotMebibytes + 2) * mebibyte); err != nil {
			return err
		}
	}
	table := fmt.Sprintf("label: gpt\nname=esp, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, size=%dMiB\n", *espMebibytes)
	for _, name := range slotNames {
		// The type is the Discoverable Partitions Specification's arm64 root partition.
		table += fmt.Sprintf("name=%s, type=B921B045-1DF0-41C3-AF44-4C6F280D3FAE, size=%dMiB\n", name, *slotMebibytes)
	}
	if _, err := run([]byte(table), "sfdisk", "--quiet", *outputFile); err != nil {
		return err
	}
	listed, err := readPartitionTable(*outputFile)
	if err != nil {
		return err
	}
	offsets := map[string]int64{}
	for _, made := range listed.Partitions {
		offsets[made.Name] = made.Start * listed.SectorSize
	}
	temporary, err := os.MkdirTemp(filepath.Dir(*image), "disk")
	if err != nil {
		return err
	}
	defer func() { failure = errors.Join(failure, os.RemoveAll(temporary)) }()
	esp := filepath.Join(temporary, "esp")
	// systemd-boot starts its first entry at once and refuses edits of it.
	configuration := filepath.Join(temporary, "loader.conf")
	if err := os.WriteFile(configuration, []byte("timeout 0\neditor no\n"), 0o644); err != nil {
		return err
	}
	if _, err := run(nil, "mkfs.fat", "-C", "-F", "32", "-n", "ESP", esp, fmt.Sprint(*espMebibytes*1024)); err != nil {
		return err
	}
	for _, step := range [][]string{
		{"mmd", "-i", esp, "::/EFI", "::/EFI/BOOT", "::/" + entryDirectory, "::/loader"},
		{"mcopy", "-i", esp, *systemdBoot, "::/EFI/BOOT/BOOTAA64.EFI"},
		{"mcopy", "-i", esp, *uki, "::/" + entryDirectory + "/" + trialName(*release)},
		{"mcopy", "-i", esp, configuration, "::/loader/loader.conf"},
	} {
		if _, err := run(nil, step[0], step[1:]...); err != nil {
			return err
		}
	}
	disk, err := os.OpenFile(*outputFile, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer disk.Close()
	for _, part := range []struct{ file, partition string }{{esp, "esp"}, {*image, slotNames[0]}} {
		source, err := os.Open(part.file)
		if err != nil {
			return err
		}
		defer source.Close()
		if _, err := io.Copy(io.NewOffsetWriter(disk, offsets[part.partition]), source); err != nil {
			return err
		}
	}
	if err := disk.Sync(); err != nil {
		return err
	}
	return disk.Close()
}
