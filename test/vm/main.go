// Command vm builds releases with erofs-verity-image, boots them in QEMU with UEFI Secure Boot and a software TPM, and
// checks updates and downgrade refusal. It runs from the repository's root, and its argument is a new
// directory for the artifacts and logs.
package main

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const image = "localhost/erofs-verity-image-test"

func run(environment []string, name string, arguments ...string) {
	command := exec.Command(name, arguments...)
	command.Env = append(os.Environ(), environment...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		log.Fatalf("%s: %v", strings.Join(command.Args, " "), err)
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// build compiles the package as a static binary, reproducibly so that podman's cache of the layer that holds it stays.
func build(output, name string) {
	run([]string{"CGO_ENABLED=0"}, "go", "build", "-trimpath", "-buildvcs=false", "-o", output, name)
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("usage: go run ./test/vm DIRECTORY")
	}
	work, err := filepath.Abs(os.Args[1])
	check(err)
	context := filepath.Join(work, "context")
	check(os.MkdirAll(filepath.Join(work, "bin"), 0o755))
	check(os.MkdirAll(context, 0o755))
	build(filepath.Join(work, "bin", "erofs-verity-image"), ".")
	for _, name := range []string{"fakeaws", "guest-init", "scenario"} {
		build(filepath.Join(work, "bin", name), "./test/"+name)
	}
	build(filepath.Join(context, "build-kernel"), "./test/build-kernel")
	run(nil, "cp", "test/linux-signing-key.asc", "test/kernel-common.config", "test/kernel.config", context)
	containerBuild := exec.Command("podman", "build", "-q", "-t", image, "-f", "test/Containerfile", context)
	containerBuild.Stderr = os.Stderr
	if err := containerBuild.Run(); err != nil {
		log.Fatalf("podman build: %v", err)
	}
	run(nil, "podman", "run", "--rm", "--init", "--network=private", "-v", work+":/work:Z", image, "/work/bin/scenario")
}
