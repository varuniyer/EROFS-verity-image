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
	if outside != "signed-go-build/sigv4" {
		return errors.New("The one package from outside the standard library must be signed-go-build/sigv4: " + outside)
	}
	// TestSealedKey takes swtpm, which the instances that run this command lack. A cached result would repeat the skips of a run that lacked a tool, so -count=1 runs every test.
	var printed strings.Builder
	if err := run(io.MultiWriter(os.Stdout, &printed), "go", "test", "-count=1", "-v", "-skip", "^TestSealedKey$", "./..."); err != nil {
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
