// Command build-kernel builds a test's kernel in /kernel from the options of /kernel-common.config and
// /kernel.config. The kernel is kernel.org's release of the version that Fedora packages, under its stable
// maintainer's signature.
package main

import (
	"log"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

func run(name string, arguments ...string) {
	command := exec.Command(name, arguments...)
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

func must[T any](value T, err error) T {
	check(err)
	return value
}

func main() {
	query := exec.Command("dnf", "-q", "repoquery", "--latest-limit=1", "--qf", "%{version}", "kernel-core")
	query.Stderr = os.Stderr
	version := strings.TrimRight(string(must(query.Output())), "\n")
	release := "linux-" + version
	archive, signature := release+".tar", release+".tar.sign"
	url := "https://cdn.kernel.org/pub/linux/kernel/v" + strings.SplitN(version, ".", 2)[0] + ".x/" + release
	check(os.Chdir("/tmp"))
	run("curl", "-sSfO", url+".tar.xz", "-O", url+".tar.sign")
	run("unxz", archive+".xz")
	run("gpg", "-q", "--import", "/linux-signing-key.asc")
	run("gpg", "-q", "--verify", signature, archive)
	check(os.Mkdir("/kernel", 0o755))
	run("tar", "-C", "/kernel", "--strip-components=1", "-xf", archive)
	check(os.Remove(archive))
	check(os.Remove(signature))
	check(os.Chdir("/kernel"))
	check(os.WriteFile("/tmp/allconfig", append(must(os.ReadFile("/kernel-common.config")), must(os.ReadFile("/kernel.config"))...), 0o644))
	run("make", "-s", "KCONFIG_ALLCONFIG=/tmp/allconfig", "allnoconfig")
	run("make", "-s", "-j"+strconv.Itoa(runtime.NumCPU()), "Image", "modules")
	run("make", "-s", "INSTALL_MOD_PATH=/usr", "modules_install")
	// Removing the signed modules' private key leaves the kept tree the certificate alone.
	run("openssl", "x509", "-in", "certs/signing_key.pem", "-out", "/tmp/certificate.pem")
	check(os.WriteFile("certs/signing_key.pem", must(os.ReadFile("/tmp/certificate.pem")), 0o600))
	check(os.WriteFile("base.config", must(os.ReadFile(".config")), 0o644))
}
