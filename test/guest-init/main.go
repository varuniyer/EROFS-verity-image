// Command guest-init is the VM test's init, in place of the deployment's. It performs the erofs-verity-image steps of
// one boot, prints what happened on the console, and powers off unless the update reboots.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	efiVariables = "/sys/firmware/efi/efivars"
	esp          = "/tmp/esp"
	attack       = esp + "/EFI/attack"
)

func say(format string, arguments ...any) { fmt.Println("guest: " + fmt.Sprintf(format, arguments...)) }

// halt stops the machine with the reboot command. Process 1 has to outlive it, since its exit panics the kernel.
func halt(command int) {
	syscall.Sync()
	if err := syscall.Reboot(command); err != nil {
		say("reboot failed: %v", err)
	}
	wait()
}

func wait() {
	for {
		time.Sleep(time.Hour)
	}
}

func finish() { halt(syscall.LINUX_REBOOT_CMD_POWER_OFF) }

func console(name string, arguments ...string) bool {
	command := exec.Command(name, arguments...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	err := command.Run()
	if _, exited := err.(*exec.ExitError); err != nil && !exited {
		fmt.Println(err)
	}
	return err == nil
}

func quiet(name string, arguments ...string) bool {
	return exec.Command(name, arguments...).Run() == nil
}

func rawOutput(name string, arguments ...string) []byte {
	command := exec.Command(name, arguments...)
	command.Stderr = os.Stderr
	content, _ := command.Output()
	return content
}

func output(name string, arguments ...string) string {
	return strings.TrimRight(string(rawOutput(name, arguments...)), "\n")
}

// variable returns the 2-byte words of a boot variable, or "unset".
func variable(name string) string {
	content, err := os.ReadFile(efiVariables + "/" + name + "-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	if err != nil {
		return "unset"
	}
	// The first 4 bytes of the file are the variable's attributes.
	value := content[4:]
	if len(value)%2 != 0 {
		value = append(value, 0)
	}
	var words []string
	for i := 0; i < len(value); i += 2 {
		words = append(words, fmt.Sprintf("%04x", binary.LittleEndian.Uint16(value[i:])))
	}
	return strings.Join(words, " ")
}

// logged prints the error of a call whose value the boot goes on with.
func logged[T any](value T, err error) T {
	if err != nil {
		fmt.Println(err)
	}
	return value
}

// events returns the firmware's and the kernel stub's measured event names that match, one per occurrence.
func events(pattern string) []string {
	return regexp.MustCompile(pattern).FindAllString(string(logged(os.ReadFile("/sys/kernel/security/tpm0/binary_bios_measurements"))), -1)
}

// verityImage runs a command of erofs-verity-image. The commands call no other program, so they run without a search
// path.
func verityImage(stderr io.Writer, arguments ...string) int {
	command := exec.Command("/usr/bin/erofs-verity-image", arguments...)
	command.Env = append(os.Environ(), "PATH=/nonexistent")
	command.Stdout, command.Stderr = os.Stdout, stderr
	if err := command.Run(); command.ProcessState == nil {
		fmt.Println(err)
		return 127
	}
	return command.ProcessState.ExitCode()
}

func serveReleases() (string, error) {
	const path = "/tmp/releases.socket"
	listener, err := net.Listen("unix", path)
	if err != nil {
		return path, err
	}
	socket, err := listener.(*net.UnixListener).File()
	if err != nil {
		return path, err
	}
	command := exec.Command("/usr/bin/erofs-verity-image", "serve-releases")
	command.Stdout, command.Stderr, command.ExtraFiles = os.Stdout, os.Stderr, []*os.File{socket}
	return path, command.Start()
}

func main() {
	if err := os.Setenv("PATH", "/usr/sbin:/usr/bin"); err != nil {
		say("%v", err)
	}
	if _, err := os.Stat("/usr/lib/broken-release.marker"); err == nil {
		say("broken release, rebooting")
		halt(syscall.LINUX_REBOOT_CMD_RESTART)
	}
	console("mount", "-t", "tmpfs", "tmpfs", "/tmp")
	console("modprobe", "-a", "vfat", "nls_cp437", "nls_ascii", "dm_crypt", "dm_mod", "virtio_net", "ext4")
	console("ip", "link", "set", "lo", "up")
	for _, one := range logged(os.ReadDir("/sys/class/net")) {
		if name := one.Name(); !strings.Contains(name, "lo") {
			console("ip", "link", "set", name, "up")
			console("ip", "address", "add", "10.0.2.15/24", "dev", name)
			break
		}
	}
	console("modprobe", "-a", "efivarfs")
	console("mount", "-t", "efivarfs", "efivarfs", efiVariables)
	var secureBoot strings.Builder
	for _, entry := range logged(os.ReadDir(efiVariables)) {
		if !strings.HasPrefix(entry.Name(), "SecureBoot-") {
			continue
		}
		content, err := os.ReadFile(efiVariables + "/" + entry.Name())
		if err == nil && len(content) > 4 {
			for _, one := range content[4:] {
				fmt.Fprint(&secureBoot, one)
			}
		}
	}
	say("secure boot %s", secureBoot.String())
	say("BootCurrent %s", variable("BootCurrent"))
	say("BootNext %s", variable("BootNext"))
	say("BootOrder %s", variable("BootOrder"))
	cmdline := strings.TrimRight(string(logged(os.ReadFile("/proc/cmdline"))), "\n")
	releases := regexp.MustCompile(`erofs-verity-image\.release=[0-9]*`).FindAllString(cmdline, -1)
	say("cmdline %s", cmdline)
	for _, release := range releases {
		say("%s", release)
	}
	words := func(target string, first, last int) string {
		fields := strings.Split(output("dmsetup", "table", target), " ")
		return strings.Join(fields[min(first, len(fields)):min(last, len(fields))], " ")
	}
	say("root is %s on %s", output("findmnt", "-no", "FSTYPE", "/"), words("root", 2, 3))
	console("mount", "-t", "securityfs", "securityfs", "/sys/kernel/security")
	say("failed boot options %d", len(events("Returning from EFI Application")))
	var measured strings.Builder
	for _, name := range events("Linux initrd|LOADED_IMAGE::LoadOptions") {
		measured.WriteString(name + " ")
	}
	say("the kernel stub measured: %s", measured.String())
	if err := os.Mkdir(esp, 0o755); err != nil {
		say("%v", err)
	}
	console("mount", "-o", "ro", "/dev/nvme0n1p1", esp)
	if info, err := os.Stat(attack); err == nil && info.IsDir() {
		// This branch unseals /var's key as a hostile release would, with the signed PCR policy and release number
		// that the ESP's attack directory holds, which are any release's.
		// step runs one TPM command of the unlock and ends the attack where the TPM refuses it.
		step := func(name string, arguments ...string) {
			if !quiet("tpm2_"+name, arguments...) {
				say("attack refused at %s", name)
				finish()
			}
		}
		if err := os.Chdir("/tmp"); err != nil {
			say("%v", err)
		}
		var branches []string
		for branch := range 8 {
			branches = append(branches, fmt.Sprintf("%s/branch-%d", attack, branch))
		}
		step("pcrextend", fmt.Sprintf("4:sha256=%x", sha256.Sum256([]byte("enter-initrd"))))
		step("loadexternal", "-C", "o", "-G", "rsa", "-g", "sha256", "-a", "userwithauth|sign", "-u", "/etc/erofs-verity-image/pcr.pub", "-c", "key.context", "-n", "key.name")
		step("verifysignature", "-c", "key.context", "-g", "sha256", "-m", attack+"/approved", "-s", attack+"/signature", "-f", "rsassa", "-t", "ticket")
		step("startauthsession", "--policy-session", "-S", "session")
		step("policypcr", "-S", "session", "-l", "sha256:4")
		step("policyor", "-S", "session", "sha256:"+strings.Join(branches, ","))
		step("policynv", "-S", "session", "-C", "0x1800000", "-i", attack+"/release", "0x1800000", "ule")
		step("policyauthorize", "-S", "session", "-i", attack+"/approved", "-n", "key.name", "-t", "ticket")
		step("policypcr", "-S", "session", "-l", "sha256:7,12")
		say("attack unsealed %d bytes", len(rawOutput("tpm2_unseal", "-c", "0x81000100", "-p", "session:session")))
		finish()
	}
	console("umount", esp)
	if verityImage(os.Stderr, "unlock-var") != 0 {
		say("VAR LOCKED")
		finish()
	}
	if console("mount", "/dev/mapper/var", "/var") {
		say("VAR UNLOCKED")
	}
	var filesystem syscall.Statfs_t
	mapped, err := os.Open("/dev/mapper/var")
	if err == nil {
		var size int64
		if size, err = mapped.Seek(0, io.SeekEnd); err == nil {
			if err = syscall.Statfs("/var", &filesystem); err == nil && int64(filesystem.Blocks) > size/4096*9/10 {
				say("var blocks match the partition")
			}
		}
		mapped.Close()
	}
	if err != nil {
		say("%v", err)
	}
	say("var table %s", words("var", 3, 5))
	say("history: %s", strings.ReplaceAll(string(logged(os.ReadFile("/var/history"))), "\n", " "))
	record, err := os.OpenFile("/var/history", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err == nil {
		for _, release := range releases {
			fmt.Fprintln(record, release)
		}
		err = record.Close()
	}
	if err != nil {
		say("%v", err)
	}
	syscall.Sync()
	refused := func(succeeded, failed string, name string, arguments ...string) {
		if quiet(name, arguments...) {
			say("%s", succeeded)
		} else {
			say("%s", failed)
		}
	}
	if verityImage(nil, "unlock-var") == 0 {
		say("SECOND UNLOCK ALLOWED")
	} else {
		say("second unlock refused")
	}
	refused("KEY REMOVED", "key removal refused", "tpm2_evictcontrol", "-C", "o", "-c", "0x81000100")
	refused("COUNTER REMOVED", "counter removal refused", "tpm2_nvundefine", "-C", "o", "0x1800000")
	refused("TPM CLEARED", "clear by lockout refused", "tpm2_clear", "-c", "lockout")
	refused("TPM CLEARED BY PLATFORM", "clear by platform refused", "tpm2_clear", "-c", "platform")
	say("counter %x", rawOutput("tpm2_nvread", "-C", "0x1800000", "-s", "8", "0x1800000"))
	socket, err := serveReleases()
	if err != nil {
		say("%v", err)
	}
	say("update exit %d", verityImage(os.Stderr, "update", "-socket", socket, "-exit-zero-on-failure"))
	// ls fails when the update leaves the ESP unmounted, and its discarded errors leave that unreported.
	listing := exec.Command("ls", "/run/erofs-verity-image/esp")
	listing.Stdout = os.Stdout
	_ = listing.Run()
	finish()
}
