package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// kernelArguments holds the words of a signed UKI's command line that the image's own programs read.
type kernelArguments struct {
	release uint64
	verity  verity
	init    *string
}

func (a kernelArguments) String() string {
	return fmt.Sprintf("iu.release=%d iu.verity=%d:%s:%s", a.release, a.verity.DataBlocks, a.verity.Salt, a.verity.RootHash)
}

func parseKernelArguments(line string) (kernelArguments, error) {
	var parsed kernelArguments
	seen := map[string]int{}
	for _, word := range strings.Fields(line) {
		name, value, _ := strings.Cut(word, "=")
		var err error
		switch name {
		case "iu.release":
			parsed.release, err = strconv.ParseUint(value, 10, 64)
		case "iu.verity":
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
	if seen["iu.release"] != 1 || seen["iu.verity"] != 1 || parsed.release == 0 {
		return parsed, errors.New("the command line needs one iu.release above 0 and one iu.verity")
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
