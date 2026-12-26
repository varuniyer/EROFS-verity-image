// Command check runs every check of this repository, from its root, on an arm64 machine with the newest stable Go on
// PATH.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// run runs a command whose outputs go to standard output, or to the writer when it is given.
func run(standardOutput io.Writer, name string, arguments ...string) error {
	command := exec.Command(name, arguments...)
	command.Stdout, command.Stderr = standardOutput, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(command.Args, " "), err)
	}
	return nil
}

// output runs a command and returns its standard output without the final newlines.
func output(name string, arguments ...string) (string, error) {
	var text strings.Builder
	err := run(&text, name, arguments...)
	return strings.TrimRight(text.String(), "\n"), err
}

func check() error {
	if _, err := exec.LookPath("dnf"); err == nil && os.Getuid() == 0 {
		// The checks of the other repositories on this instance also take this lock, because one dnf runs at a time.
		lock, err := os.OpenFile("/var/tmp/check-dnf.lock", os.O_RDONLY|os.O_CREATE, 0o666)
		if err != nil {
			return err
		}
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX)
		if err == nil {
			err = run(os.Stdout, "dnf", "-y", "-q", "install", "util-linux", "e2fsprogs", "swtpm")
		}
		if err := errors.Join(err, lock.Close()); err != nil {
			return err
		}
	}
	// cmd/gofmt is the gofmt of the go command's own release.
	unformatted, err := output("go", "run", "cmd/gofmt", "-l", ".")
	if err != nil {
		return err
	}
	if unformatted != "" {
		return errors.New("gofmt would change these files: " + unformatted)
	}
	if err := run(os.Stdout, "go", "vet", "./..."); err != nil {
		return err
	}
	outside, err := output("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{$.ImportPath}}{{end}}{{end}}", "./...")
	if err != nil {
		return err
	}
	if outside != "" {
		return errors.New("These packages come from outside the standard library: " + outside)
	}
	// A cached result would repeat the skips of a run that lacked a tool, so -count=1 runs every test.
	var printed strings.Builder
	if err := run(io.MultiWriter(os.Stdout, &printed), "go", "test", "-count=1", "-v", "./..."); err != nil {
		return err
	}
	if strings.Contains(printed.String(), "--- SKIP") {
		return errors.New("a test was skipped")
	}
	return run(os.Stdout, "go", "run", "golang.org/x/vuln/cmd/govulncheck@latest", "./...")
}

func main() {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, "check:", err)
		os.Exit(1)
	}
}
