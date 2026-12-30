// erofs-verity-image maintains the verity-protected OS image of one kind of machine.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"
	"strings"
)

// main dispatches on constant cases, so confined's generator derives the system calls of the one command that a
// service's arguments name.
func main() {
	log.SetFlags(0)
	// The initramfs holds this binary as /init, which the kernel starts as PID 1 under that name. A container's
	// command is PID 1 of its PID namespace under another name.
	if os.Getpid() == 1 && os.Args[0] == "/init" {
		initialize()
	}
	var handler func(arguments []string) error
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "var-template":
			handler = writeVarTemplate
		case "make-image":
			handler = makeImage
		case "initramfs":
			handler = makeInitramfs
		case "kernel-config":
			handler = makeKernelConfig
		case "pcr-policy":
			handler = makePCRPolicy
		case "signed-pcr-policy":
			handler = makeSignedPCRPolicy
		case "disk":
			handler = writeDisk
		case "manifest":
			handler = writeManifest
		case "latest":
			handler = writeLatest
		case "unlock-var":
			handler = unlockVar
		case "serve-releases":
			handler = serveReleases
		case "update":
			handler = update
		}
	}
	if handler == nil {
		log.Fatalf("erofs-verity-image takes a command and then its flags, and it has no command in %q", os.Args[1:])
	}
	if err := handler(os.Args[2:]); err != nil {
		log.Fatalf("erofs-verity-image %s: %v", os.Args[1], err)
	}
}

// optionalFlag defines a string flag whose value stays nil unless the arguments set it.
func optionalFlag(flags *flag.FlagSet, value **string, name, usage string) {
	flags.Func(name, usage, func(given string) error {
		*value = &given
		return nil
	})
}

// parseFlags parses a subcommand's flags and requires every flag but those named optional.
func parseFlags(flags *flag.FlagSet, arguments []string, optional ...string) error {
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("the command takes flags alone, but it got %q", flags.Arg(0))
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var missing []string
	flags.VisitAll(func(f *flag.Flag) {
		if !given[f.Name] && !slices.Contains(optional, f.Name) {
			missing = append(missing, "-"+f.Name)
		}
	})
	if missing != nil {
		return errors.New("these flags are required: " + strings.Join(missing, ", "))
	}
	return nil
}

// run returns the standard output of a program that reads stdin, and a failure carries its standard error. Secrets
// reach a program through stdin or a file descriptor, which keeps them out of its arguments.
func run(stdin []byte, name string, arguments ...string) ([]byte, error) {
	command := exec.Command(name, arguments...)
	command.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("%s failed: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}
