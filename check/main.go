// Command check runs every check of this repository, from its root, on an arm64 machine with the newest stable Go and
// podman on PATH. The VM test boots images in QEMU as an unprivileged user, without KVM.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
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

func check() (failure error) {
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
	if err := run(os.Stdout, "go", "run", "golang.org/x/vuln/cmd/govulncheck@latest", "./..."); err != nil {
		return err
	}
	// An empty TMPDIR counts as unset. /tmp is memory on Fedora, so the VM test writes elsewhere by default.
	temporary := os.Getenv("TMPDIR")
	if temporary == "" {
		temporary = "/var/tmp"
	}
	work, err := os.MkdirTemp(temporary, "erofs-verity-image.")
	if err != nil {
		return err
	}
	// The test's container writes files as its own user IDs. Without root, podman's user namespace owns them, and
	// podman unshare enters it. Root owns every file, and podman unshare refuses root.
	defer func() {
		if os.Getuid() == 0 {
			failure = errors.Join(failure, os.RemoveAll(work))
		} else {
			failure = errors.Join(failure, run(os.Stdout, "podman", "unshare", "rm", "-rf", work))
		}
	}()
	return run(os.Stdout, "go", "run", "./test/vm", work)
}

func main() {
	// A signal leaves the check running, so the removal of the work directory follows the children that the signal ends.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	err := check()
	if err == nil && len(signals) > 0 {
		err = fmt.Errorf("received %s", <-signals)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "check:", err)
		os.Exit(1)
	}
}
