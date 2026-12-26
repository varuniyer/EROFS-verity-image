package main

import (
	"bytes"
	"compress/gzip"
	"strconv"
	"strings"
	"testing"

	"github.com/varuniyer/EROFS-verity-image/internal/efi/efitest"
)

// testKernel returns a PE file that records the config, and holds the command line apart from it as a kernel does.
func testKernel(config, line string) []byte {
	var stored bytes.Buffer
	stored.WriteString("IKCFG_ST")
	compressed := gzip.NewWriter(&stored)
	compressed.Write([]byte(config))
	compressed.Close()
	stored.WriteString("IKCFG_ED")
	return append(append(efitest.PE(), stored.Bytes()...), line+"\x00"...)
}

func TestReleasePolicy(t *testing.T) {
	line := "ro erofs-verity-image.release=7 erofs-verity-image.verity=12:" + strings.Repeat("a", 64) + ":" + strings.Repeat("b", 64)
	config := "CONFIG_CMDLINE=" + strconv.Quote(line) + "\nCONFIG_CMDLINE_FORCE=y\nCONFIG_INITRAMFS_FORCE=y\n"
	policy, err := releasePolicy(testKernel(config, line))
	if err != nil {
		t.Fatal(err)
	}
	if policy.Release != 7 || len(policy.Branches) != policyBranches {
		t.Errorf("release %d with %d branches", policy.Release, len(policy.Branches))
	}
	for name, kernel := range map[string][]byte{
		"a command line from outside": testKernel(strings.Replace(config, "CMDLINE_FORCE=y", "CMDLINE_FORCE=n", 1), line),
		"an initramfs from outside":   testKernel(strings.Replace(config, "CONFIG_INITRAMFS_FORCE=y\n", "", 1), line),
		"parameters from outside":     testKernel(config+"CONFIG_BOOT_CONFIG=y\n", line),
		"ACPI tables from outside":    testKernel(config+"CONFIG_ACPI_TABLE_UPGRADE=y\n", line),
		"no config":                   efitest.PE(),
		"another line than recorded":  testKernel(config, line+" init=/other"),
	} {
		if _, err := releasePolicy(kernel); err == nil {
			t.Errorf("accepted a kernel with %s", name)
		}
	}
}
