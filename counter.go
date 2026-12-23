package main

import (
	"encoding/binary"
	"fmt"
	"strconv"
)

var counterHandle = fmt.Sprintf("%#x", counterIndex)

// tpm runs the tpm2_ program of tpm2-tools that the command names, which it finds on PATH.
func tpm(stdin []byte, command string, arguments ...string) ([]byte, error) {
	return run(stdin, "tpm2_"+command, arguments...)
}

func readCounter() (uint64, error) {
	value, err := tpm(nil, "nvread", "-C", counterHandle, "-s", strconv.Itoa(counterSize), counterHandle)
	if err != nil {
		return 0, err
	}
	if len(value) != counterSize {
		return 0, fmt.Errorf("the release counter holds %d bytes", len(value))
	}
	return binary.BigEndian.Uint64(value), nil
}

// raiseCounter counts up to the release, after which the TPM refuses /var to every older release.
func raiseCounter(release uint64) error {
	count, err := readCounter()
	if err != nil {
		return err
	}
	for ; count < release; count++ {
		if _, err := tpm(nil, "nvincrement", "-C", counterHandle, counterHandle); err != nil {
			return err
		}
	}
	return nil
}
