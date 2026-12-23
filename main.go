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

// commands names each subcommand once for the dispatch and the usage message.
var commands = []struct {
	name    string
	handler func(arguments []string) error
}{
	{"make-image", makeImage},
	{"initramfs", makeInitramfs},
	{"uki-policy", makeUKIPolicy},
	{"uki", makeUKI},
	{"kernel-config", makeKernelConfig},
	{"pcr-policy", makePCRPolicy},
	{"signed-pcr-policy", makeSignedPCRPolicy},
	{"disk", writeDisk},
	{"manifest", writeManifest},
	{"latest", writeLatest},
	{"unlock-var", unlockVar},
	{"boot-check", checkBoot},
	{"update", update},
}

func main() {
	log.SetFlags(0)
	// The initramfs holds this binary as /init, which the kernel starts as process 1.
	if os.Getpid() == 1 {
		initialize()
	}
	var names []string
	for _, command := range commands {
		if len(os.Args) > 1 && os.Args[1] == command.name {
			if err := command.handler(os.Args[2:]); err != nil {
				log.Fatalf("erofs-verity-image %s: %v", command.name, err)
			}
			return
		}
		names = append(names, command.name)
	}
	log.Fatalf("erofs-verity-image takes one of the commands %s, followed by its flags", strings.Join(names, "|"))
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
