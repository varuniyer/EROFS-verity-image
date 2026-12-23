package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// partition is one entry of the kernel's list of partitions. Its label is its name in the partition table, and
// deviceNumber is major:minor.
type partition struct {
	label        string
	devicePath   string
	deviceNumber string
	diskName     string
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
		partitions = append(partitions, partition{label: values["PARTNAME"], devicePath: "/dev/" + values["DEVNAME"],
			deviceNumber: values["MAJOR"] + ":" + values["MINOR"], diskName: filepath.Base(filepath.Dir(directory))})
	}
	return partitions, nil
}

// partitionTable is what sfdisk reads from a disk's partition table.
type partitionTable struct {
	SectorSize int64
	Partitions []struct {
		Node, Name, UUID string
		Start, Size      int64
	}
}

func readPartitionTable(diskPath string) (partitionTable, error) {
	listing, err := run(nil, "sfdisk", "--json", diskPath)
	if err != nil {
		return partitionTable{}, err
	}
	var listed struct {
		Table partitionTable `json:"partitiontable"`
	}
	err = json.Unmarshal(listing, &listed)
	return listed.Table, err
}
