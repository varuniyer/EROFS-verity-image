// Command instance-init is the init of the EC2 test's image. It performs the erofs-verity-image steps of one boot, prints
// what happened on the console, and stays up unless the update reboots.
package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

func printGuestLine(format string, arguments ...any) {
	fmt.Println("guest: " + fmt.Sprintf(format, arguments...))
}

// stayUp ends the boot's report and keeps process 1 running.
func stayUp() {
	syscall.Sync()
	printGuestLine("The report of this boot is complete.")
	for {
		time.Sleep(time.Hour)
	}
}

func mount(source, target, filesystem string) bool {
	if err := syscall.Mount(source, target, filesystem, 0, ""); err != nil {
		printGuestLine("Mounting %s failed: %v", target, err)
		return false
	}
	return true
}

func verityImage(arguments ...string) *exec.Cmd {
	command := exec.Command("/usr/bin/erofs-verity-image", arguments...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	return command
}

// update runs the update command beside the server of its releases, on a Unix socket.
func update() error {
	const path = "/tmp/releases.socket"
	listener, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	socket, err := listener.(*net.UnixListener).File()
	if err != nil {
		return err
	}
	server := verityImage("serve-releases")
	server.ExtraFiles = []*os.File{socket}
	if err := server.Start(); err != nil {
		return err
	}
	return verityImage("update", "-socket", path, "-exit-zero-on-failure").Run()
}

func main() {
	mount("tmpfs", "/tmp", "tmpfs")
	mount("efivarfs", "/sys/firmware/efi/efivars", "efivarfs")
	variables, err := filepath.Glob("/sys/firmware/efi/efivars/SecureBoot-*")
	if err != nil || len(variables) != 1 {
		printGuestLine("The SecureBoot variables are %q, and their search returned %v.", variables, err)
		stayUp()
	}
	// The first 4 bytes of the file are the variable's attributes.
	secureBoot, err := os.ReadFile(variables[0])
	if err != nil || len(secureBoot) != 5 {
		printGuestLine("The SecureBoot variable holds %x, and its read returned %v.", secureBoot, err)
		stayUp()
	}
	printGuestLine("Secure Boot reads %d.", secureBoot[4])
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		printGuestLine("Reading the command line failed: %v", err)
	}
	releaseArgument := regexp.MustCompile(`erofs-verity-image\.release=[0-9]*`).FindString(string(cmdline))
	printGuestLine("The command line holds %s.", releaseArgument)
	if err := verityImage("unlock-var").Run(); err != nil {
		printGuestLine("/var stayed locked.")
		stayUp()
	}
	if mount("/dev/mapper/var", "/var", "ext4") {
		printGuestLine("/var is unlocked.")
	}
	history, err := os.ReadFile("/var/history")
	if err != nil && !os.IsNotExist(err) {
		printGuestLine("Reading /var/history failed: %v", err)
	}
	printGuestLine("/var/history holds %s.", strings.ReplaceAll(string(history), "\n", " "))
	if err := os.WriteFile("/var/history", append(history, releaseArgument+"\n"...), 0o644); err != nil {
		printGuestLine("Writing /var/history failed: %v", err)
	}
	syscall.Sync()
	if err := verityImage("unlock-var").Run(); err != nil {
		printGuestLine("The second unlock was refused.")
	} else {
		printGuestLine("The second unlock succeeded.")
	}
	// The disk command puts the ESP first on the instance's one disk.
	for _, mounted := range []struct{ source, target, filesystem string }{
		{"/dev/nvme0n1p1", "/run/erofs-verity-image/esp", "vfat"},
		{"efivarfs", "/run/erofs-verity-image/efivars", "efivarfs"},
	} {
		if err := os.MkdirAll(mounted.target, 0o700); err != nil {
			printGuestLine("Making %s failed: %v", mounted.target, err)
		}
		mount(mounted.source, mounted.target, mounted.filesystem)
	}
	if err := update(); err != nil {
		printGuestLine("The update failed: %v", err)
	}
	stayUp()
}
