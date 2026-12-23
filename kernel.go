package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// commandLineSize is the arm64 kernel's COMMAND_LINE_SIZE, past which it cuts the built-in command line off.
const commandLineSize = 2048

// requiredKernelOptions make the kernel ignore the load options' command line and the boot loader's initramfs.
var requiredKernelOptions = []string{"CONFIG_CMDLINE_FORCE", "CONFIG_INITRAMFS_FORCE"}

// refusedKernelOptions read a boot loader's initramfs even so, for more kernel parameters and for ACPI tables.
var refusedKernelOptions = []string{"CONFIG_BOOT_CONFIG", "CONFIG_ACPI_TABLE_UPGRADE"}

// makeKernelConfig's fragment takes effect through make olddefconfig, which drops an option whose dependencies
// are unmet, so the built kernel's .config holds what took effect.
func makeKernelConfig(arguments []string) error {
	flags := flag.NewFlagSet("kernel-config", flag.ContinueOnError)
	cmdlineFile := flags.String("cmdline", "", "The file holds the deployment's own kernel arguments.")
	verityFile := flags.String("verity", "", "The file holds the verity values from make-image.")
	release := flags.Uint64("release", 0, "The value is the build's release number.")
	initramfs := flags.String("initramfs", "", "The value is the .cpio.gz file from the initramfs command.")
	outputFile := flags.String("output", "", "The value is the config fragment to merge over the kernel's .config.")
	if err := parseFlags(flags, arguments); err != nil {
		return err
	}
	line, err := releaseCommandLine(*cmdlineFile, *verityFile, *release)
	if err != nil {
		return err
	}
	if len(line) >= commandLineSize {
		return fmt.Errorf("the command line of %d bytes exceeds the kernel's %d", len(line), commandLineSize-1)
	}
	source, err := filepath.Abs(*initramfs)
	if err != nil {
		return err
	}
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	fragment := fmt.Sprintf("CONFIG_CMDLINE=\"%s\"\nCONFIG_INITRAMFS_SOURCE=\"%s\"\nCONFIG_IKCONFIG=y\n", quote.Replace(line), quote.Replace(source))
	for _, option := range requiredKernelOptions {
		fragment += option + "=y\n"
	}
	for _, option := range refusedKernelOptions {
		fragment += "# " + option + " is not set\n"
	}
	return os.WriteFile(*outputFile, []byte(fragment), 0o644)
}

// releaseCommandLine joins the deployment's own kernel arguments and the release's.
func releaseCommandLine(cmdlineFile, verityFile string, release uint64) (string, error) {
	encoded, err := os.ReadFile(verityFile)
	if err != nil {
		return "", err
	}
	var values verity
	if err := json.Unmarshal(encoded, &values); err != nil {
		return "", err
	}
	own, err := os.ReadFile(cmdlineFile)
	if err != nil {
		return "", err
	}
	line := strings.Join(strings.Fields(string(own)), " ") + " " + kernelArguments{release: release, verity: values}.String()
	// The parser refuses a second erofs-verity-image.release or erofs-verity-image.verity among the deployment's own words.
	if _, err := parseKernelArguments(line); err != nil {
		return "", err
	}
	return line, nil
}
