package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// kernelArguments holds the words of the signed kernel's built-in command line that the image's own programs read.
type kernelArguments struct {
	release uint64
	verity  verity
	init    *string
}

func (a kernelArguments) String() string {
	return fmt.Sprintf("erofs-verity-image.release=%d erofs-verity-image.verity=%d:%s:%s", a.release, a.verity.DataBlocks, a.verity.Salt, a.verity.RootHash)
}

func parseKernelArguments(line string) (kernelArguments, error) {
	var parsed kernelArguments
	seen := map[string]int{}
	for _, word := range strings.Fields(line) {
		name, value, _ := strings.Cut(word, "=")
		var err error
		switch name {
		case "erofs-verity-image.release":
			parsed.release, err = strconv.ParseUint(value, 10, 64)
		case "erofs-verity-image.verity":
			parsed.verity, err = parseVerity(value)
		case "init":
			parsed.init = &value
		default:
			continue
		}
		if err != nil {
			return parsed, fmt.Errorf("the kernel argument %s is invalid: %w", word, err)
		}
		seen[name]++
	}
	if seen["erofs-verity-image.release"] != 1 || seen["erofs-verity-image.verity"] != 1 || parsed.release == 0 {
		return parsed, errors.New("the command line needs one erofs-verity-image.release above 0 and one erofs-verity-image.verity")
	}
	return parsed, nil
}

func readKernelArguments() (kernelArguments, error) {
	line, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return kernelArguments{}, err
	}
	return parseKernelArguments(string(line))
}

func parseVerity(value string) (verity, error) {
	fields := regexp.MustCompile(`^([0-9]+):([0-9a-f]{64}):([0-9a-f]{64})$`).FindStringSubmatch(value)
	if fields == nil {
		return verity{}, errors.New("the value must be blocks:salt:root-hash")
	}
	blocks, err := strconv.ParseUint(fields[1], 10, 64)
	return verity{DataBlocks: blocks, Salt: fields[2], RootHash: fields[3]}, err
}
