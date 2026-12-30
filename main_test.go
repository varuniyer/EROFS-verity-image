package main

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestFirstProcess runs the test binary as PID 1 of a PID namespace, where it stands in for the program. Under its
// own name it runs the command, as a container's command does. As /init it runs the init, which fails at its
// first mount, because the new user namespace keeps the init's mounts off the machine.
func TestFirstProcess(t *testing.T) {
	const commandVariable = "EROFS_VERITY_IMAGE_TEST_COMMAND"
	if command, isChild := os.LookupEnv(commandVariable); isChild {
		if os.Getpid() != 1 {
			log.Fatalf("the child runs as PID %d", os.Getpid())
		}
		os.Args = append(os.Args[:1], strings.Split(command, "\n")...)
		main()
		os.Exit(0)
	}
	for _, test := range []struct {
		name, program string
		runsInit      bool
	}{
		{"a container's command", os.Args[0], false},
		{"the initramfs's init", "/init", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			file := func(name string) string { return filepath.Join(directory, name) }
			for _, name := range []string{"image", "kernel", "signed-pcr-policy"} {
				if err := os.WriteFile(file(name), []byte(name), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			child := exec.Command(os.Args[0], "-test.run=^TestFirstProcess$")
			child.Args[0] = test.program
			child.Env = append(os.Environ(), commandVariable+"="+strings.Join([]string{"manifest", "-release", "7", "-image", file("image"), "-kernel", file("kernel"), "-signed-pcr-policy", file("signed-pcr-policy"), "-output", file("manifest")}, "\n"))
			child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWPID,
				UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
				GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
			output, failure := child.CombinedOutput()
			encoded, err := os.ReadFile(file("manifest"))
			if test.runsInit {
				if failure == nil || !strings.Contains(string(output), "erofs-verity-image init: ") || !errors.Is(err, os.ErrNotExist) {
					t.Errorf("PID 1 as /init ended with %v and the manifest's read with %v: %s", failure, err, output)
				}
				return
			}
			if failure != nil || err != nil {
				t.Fatalf("the command as PID 1 ended with %v and the manifest's read with %v: %s", failure, err, output)
			}
			var written manifest
			if err := json.Unmarshal(encoded, &written); err != nil || written.Release != 7 {
				t.Errorf("the manifest holds release %d, %v", written.Release, err)
			}
		})
	}
}
