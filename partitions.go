package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// partition is one entry of the kernel's list of partitions. Its label is its name in the partition table, and
// deviceNumber is major:minor.
type partition struct {
	label        string
	devicePath   string
	deviceNumber string
	diskName     string
	number       int
}

// deviceNumber returns the major:minor of a device number that stat reports.
func deviceNumber(device uint64) string {
	return fmt.Sprintf("%d:%d", device>>8&0xfff|device>>32&^0xfff, device&0xff|device>>12&0xffffff00)
}

// linkSlotDevices links disk, root-a, and root-b in directory to the disk and its two root slots, which gives
// update's confinement names that stay the same on every machine.
func linkSlotDevices(directory, disk string, partitions []partition) error {
	targets := map[string]string{"disk": "/dev/" + disk}
	for _, name := range slotNames {
		slot, exists, err := onDisk(partitions, disk, name)
		if err != nil || !exists {
			return errors.Join(err, fmt.Errorf("%s lacks a partition named %s", disk, name))
		}
		targets[name] = slot.devicePath
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	for name, target := range targets {
		if err := os.Symlink(target, filepath.Join(directory, name)); err != nil {
			return err
		}
	}
	return nil
}

func listPartitions() ([]partition, error) {
	entries, err := os.ReadDir("/sys/class/block")
	if err != nil {
		return nil, err
	}
	var partitions []partition
	for _, entry := range entries {
		directory, err := filepath.EvalSymlinks("/sys/class/block/" + entry.Name())
		if err != nil {
			continue
		}
		event, err := os.ReadFile(directory + "/uevent")
		if err != nil {
			continue
		}
		values := map[string]string{}
		for _, line := range strings.Split(string(event), "\n") {
			name, value, _ := strings.Cut(line, "=")
			values[name] = value
		}
		if values["DEVTYPE"] != "partition" {
			continue
		}
		number, err := strconv.Atoi(values["PARTN"])
		if err != nil {
			return nil, fmt.Errorf("%s lacks its partition number: %w", entry.Name(), err)
		}
		partitions = append(partitions, partition{label: values["PARTNAME"], devicePath: "/dev/" + values["DEVNAME"],
			deviceNumber: values["MAJOR"] + ":" + values["MINOR"], diskName: filepath.Base(filepath.Dir(directory)), number: number})
	}
	return partitions, nil
}
