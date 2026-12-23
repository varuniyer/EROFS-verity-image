package main

import (
	"encoding/binary"
	"fmt"
	"strconv"
)

var counterHandle = fmt.Sprintf("%#x", counterIndex)

// tpm runs the tpm2_ program of tpm2-tools that the command names, which it finds on PATH.
func tpm(command string, arguments ...string) ([]byte, error) {
	return run(nil, "tpm2_"+command, arguments...)
}

// raiseCounter counts up to the release, after which the TPM refuses /var to every older release.
func raiseCounter(release uint64) error {
	value, err := tpm("nvread", "-C", counterHandle, "-s", strconv.Itoa(counterSize), counterHandle)
	if err != nil {
		return err
	}
	if len(value) != counterSize {
		return fmt.Errorf("the release counter holds %d bytes", len(value))
	}
	for count := binary.BigEndian.Uint64(value); count < release; count++ {
		if _, err := tpm("nvincrement", "-C", counterHandle, counterHandle); err != nil {
			return err
		}
	}
	return nil
}
