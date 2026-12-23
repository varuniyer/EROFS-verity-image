package main

import (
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
