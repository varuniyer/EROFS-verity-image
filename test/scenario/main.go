// Command scenario runs inside the test container, as test/vm starts it, in /work. It builds releases with
// erofs-verity-image, boots them in QEMU, and checks updates, fallback, and downgrade refusal.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	owner    = "6e0c3a2a-58c5-4b0b-9d2f-7b7a3c1f4e11"
	firmware = "/usr/share/edk2/aarch64/"
)

var tree string

func fail(format string, arguments ...any) {
	fmt.Printf("FAIL: "+format+"\n", arguments...)
	os.Exit(1)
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

// command returns a command that writes to this program's outputs.
func command(name string, arguments ...string) *exec.Cmd {
	prepared := exec.Command(name, arguments...)
	prepared.Stdout, prepared.Stderr = os.Stdout, os.Stderr
	return prepared
}

func finish(prepared *exec.Cmd) {
	if err := prepared.Run(); err != nil {
		log.Fatalf("%s: %v", strings.Join(prepared.Args, " "), err)
	}
}

// run runs a command and ends the test when it fails.
func run(name string, arguments ...string) { finish(command(name, arguments...)) }

func quiet(name string, arguments ...string) {
	prepared := command(name, arguments...)
	prepared.Stdout, prepared.Stderr = nil, nil
	finish(prepared)
}

func verityImage(arguments ...string) { run("erofs-verity-image", arguments...) }

func read(path string) []byte {
	return must(os.ReadFile(path))
}

func write(path string, content []byte) { check(os.WriteFile(path, content, 0o644)) }

// copyFiles takes cp's arguments, the sources and then the destination.
func copyFiles(paths ...string) { run("cp", paths...) }

func sparseCopy(source, destination string) { run("cp", "--sparse=always", source, destination) }

// sign writes the key's base64 signature over the file. openssl stands in for the KMS keys of the Secure Boot
// certificate, the PCR policy, and the manifest.
func sign(key, file, signature string) {
	prepared := command("openssl", "dgst", "-sha256", "-sign", key, file)
	prepared.Stdout = nil
	write(signature, []byte(base64.StdEncoding.EncodeToString(must(prepared.Output()))))
}

func ecKey(key string) {
	run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
}

func secureBootSign(unsigned, signed string) {
	quiet("sbsign", "--key", "keys/secureboot.key", "--cert", "keys/secureboot.crt", "--output", signed, unsigned)
}

// buildKernel relinks the kernel with the options of the fragment.
func buildKernel(fragment string) {
	// .config is base.config with the fragment's options in place of its own.
	option := regexp.MustCompile(`^(?:# )?(CONFIG_[A-Za-z0-9_]+)(?:=| is not set)`)
	added := read(fragment)
	replaced := map[string]bool{}
	for _, line := range strings.Split(string(added), "\n") {
		if found := option.FindStringSubmatch(line); found != nil {
			replaced[found[1]] = true
		}
	}
	var merged bytes.Buffer
	for _, line := range strings.SplitAfter(string(read("/kernel/base.config")), "\n") {
		if found := option.FindStringSubmatch(line); found == nil || !replaced[found[1]] {
			merged.WriteString(line)
		}
	}
	merged.Write(added)
	write("/kernel/.config", merged.Bytes())
	for _, target := range [][]string{{"olddefconfig"}, {"-j" + strconv.Itoa(runtime.NumCPU()), "Image"}} {
		prepared := command("make", append([]string{"-s"}, target...)...)
		prepared.Dir = "/kernel"
		finish(prepared)
	}
}

// buildRelease makes a release as the build would. The fault "broken" makes its boot fail, "hung" makes its boot
// stop, and "unsigned" leaves its kernel unsigned.
func buildRelease(release int, fault string) {
	number := strconv.Itoa(release)
	directory := "releases/" + number + "/"
	check(os.Mkdir(directory, 0o755))
	for _, marker := range must(filepath.Glob(tree + "/usr/lib/*-release.marker")) {
		check(os.Remove(marker))
	}
	if fault == "broken" || fault == "hung" {
		write(tree+"/usr/lib/"+fault+"-release.marker", nil)
	}
	write(tree+"/usr/lib/release", []byte(number+"\n"))
	verityImage("make-image", "-root", tree, "-output", directory+"image", "-verity", directory+"verity.json")
	verityImage("kernel-config", "-cmdline", "cmdline", "-verity", directory+"verity.json", "-release", number, "-initramfs", "initramfs.cpio.gz",
		"-output", directory+"release.config")
	buildKernel(directory + "release.config")
	if fault == "unsigned" {
		copyFiles("/kernel/arch/arm64/boot/Image", directory+"kernel")
	} else {
		secureBootSign("/kernel/arch/arm64/boot/Image", directory+"kernel")
	}
	verityImage("pcr-policy", "-kernel", directory+"kernel", "-pcr-policy", directory+"policy.json", "-approved-policy", directory+"approved")
	sign("keys/pcr.key", directory+"approved", directory+"pcr.signature")
	verityImage("signed-pcr-policy", "-pcr-policy", directory+"policy.json", "-signature", directory+"pcr.signature", "-public-key", "keys/pcr.pub",
		"-output", directory+"signed-pcr-policy")
	verityImage("manifest", "-release", number, "-image", directory+"image", "-kernel", directory+"kernel", "-signed-pcr-policy", directory+"signed-pcr-policy",
		"-output", directory+"manifest")
	sign("keys/image.key", directory+"manifest", directory+"manifest.signature")
	verityImage("latest", "-manifest", directory+"manifest", "-signature", directory+"manifest.signature", "-public-key", "keys/image.pub",
		"-output", directory+"latest")
}

func publish(release int) {
	directory := fmt.Sprintf("releases/%d/", release)
	published := "bucket/objects/" + directory
	check(os.MkdirAll(published, 0o755))
	copyFiles(directory+"image", directory+"kernel", directory+"signed-pcr-policy", published)
	copyFiles(directory+"latest", "bucket/objects/latest")
}

// partitionRange returns the first sector and the sector count of a partition of a disk file.
func partitionRange(disk, name string) (start, sectors int64) {
	prepared := command("sfdisk", "--dump", disk)
	prepared.Stdout = nil
	found := regexp.MustCompile(`start= *([0-9]+), size= *([0-9]+),.*name="` + name + `"`).FindSubmatch(must(prepared.Output()))
	if found == nil {
		fail("%s holds no partition %s", disk, name)
	}
	return must(strconv.ParseInt(string(found[1]), 10, 64)), must(strconv.ParseInt(string(found[2]), 10, 64))
}

// espImage returns the name by which mtools opens the disk's ESP.
func espImage() string {
	start, _ := partitionRange("disk.raw", "esp")
	return fmt.Sprintf("disk.raw@@%d", start*512)
}

// placeAttack puts on the ESP what the guest's attack needs of a release's PCR policy.
func placeAttack(release int) {
	directory := fmt.Sprintf("releases/%d/", release)
	check(os.RemoveAll("attack"))
	check(os.Mkdir("attack", 0o755))
	var policy struct {
		Branches [][]byte `json:"branches"`
		Release  uint64   `json:"release"`
	}
	check(json.Unmarshal(read(directory+"policy.json"), &policy))
	var files []string
	place := func(name string, content []byte) {
		write("attack/"+name, content)
		files = append(files, "attack/"+name)
	}
	for index, branch := range policy.Branches {
		place(fmt.Sprintf("branch-%d", index), branch)
	}
	place("release", binary.BigEndian.AppendUint64(nil, policy.Release))
	place("approved", read(directory+"approved"))
	place("signature", must(base64.StdEncoding.DecodeString(string(read(directory+"pcr.signature")))))
	image := espImage()
	// mmd fails on the directory that an earlier attack on the same disk left. mcopy below fails for any other fault of
	// the ESP.
	_ = exec.Command("mmd", "-i", image, "::/EFI/attack").Run()
	run("mcopy", append(append([]string{"-o", "-i", image}, files...), "::/EFI/attack")...)
}

// decode reads a JSON file and keeps each number's text.
func decode(path string) map[string]any {
	decoder := json.NewDecoder(bytes.NewReader(read(path)))
	decoder.UseNumber()
	var document map[string]any
	check(decoder.Decode(&document))
	return document
}

func encode(path string, document map[string]any) {
	write(path, must(json.Marshal(document)))
}

// editVariables rewrites the UEFI variables of vars.json between boots.
func editVariables(edit func(variables []any) []any) {
	store := decode("vars.json")
	store["variables"] = edit(store["variables"].([]any))
	encode("vars.json", store)
}

func variable(variables []any, name string) map[string]any {
	var named []map[string]any
	for _, one := range variables {
		if entry := one.(map[string]any); entry["name"] == name {
			named = append(named, entry)
		}
	}
	if len(named) != 1 {
		fail("the store holds %d variables named %s", len(named), name)
	}
	return named[0]
}

// deleteVariables removes UEFI variables between boots, as a firmware that loses or ignores them would.
func deleteVariables(names ...string) {
	arguments := []string{"--input", "vars.json", "--output-json", "vars.json"}
	for _, name := range names {
		arguments = append(arguments, "--delete", name)
	}
	prepared := command("virt-fw-vars", arguments...)
	prepared.Stdout = nil
	finish(prepared)
}

var (
	boots int
	// console holds the last boot's console text.
	console []byte
	// qemuArguments holds what a test adds to the next boots' VM.
	qemuArguments []string
)

// boot runs the VM once, until it powers off or reboots, and keeps the console's text. After the seconds, the VM is
// stopped from outside, as a reboot of a hung VM would.
func boot(seconds int) {
	boots++
	consoleLog := fmt.Sprintf("logs/boot-%d", boots)
	run("swtpm", "socket", "--tpm2", "--tpmstate", "dir=tpm", "--ctrl", "type=unixio,path=tpm.socket", "--terminate", "--daemon")
	file := must(os.Create(consoleLog))
	arguments := []string{strconv.Itoa(seconds), "qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a76", "-accel", "tcg,thread=multi", "-smp", "4",
		"-m", "2048", "-nographic", "-no-reboot", "-monitor", "none", "-bios", firmware + "QEMU_EFI.qemuvars.fd", "-device", "uefi-vars-sysbus,jsonfile=vars.json",
		"-drive", "if=none,id=disk,format=raw,file=disk.raw", "-device", "nvme,drive=disk,serial=erofs-verity-image",
		"-netdev", "user,id=network", "-device", "virtio-net-pci,netdev=network,romfile="}
	arguments = append(append(arguments, qemuArguments...), "-chardev", "socket,id=tpm,path=tpm.socket", "-tpmdev", "emulator,id=tpm0,chardev=tpm",
		"-device", "tpm-tis-device,tpmdev=tpm0")
	machine := exec.Command("timeout", arguments...)
	machine.Stdout, machine.Stderr = file, file
	err := machine.Run()
	check(file.Close())
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		fmt.Printf("boot %d: qemu exited %d\n", boots, exit.ExitCode())
	} else {
		check(err)
	}
	console = read(consoleLog)
	// A boot that left /var locked fails its boot check.
	if bytes.Contains(console, []byte("guest: VAR LOCKED")) {
		refute("passed its boot check")
	}
	fmt.Printf("--- boot %d\n", boots)
	for _, line := range strings.Split(strings.TrimSuffix(string(console), "\n"), "\n") {
		if regexp.MustCompile(`guest:|erofs-verity-image|Kernel panic|Secure Boot|release [0-9]`).MatchString(line) && !strings.Contains(line, "Kernel command line") {
			fmt.Println(strings.Replace(line, "\r", "", 1))
		}
	}
}

func expect(text string) {
	if !bytes.Contains(console, []byte(text)) {
		lines := strings.Split(strings.TrimSuffix(string(console), "\n"), "\n")
		fmt.Printf("FAIL: boot %d lacks: %s\n%s\n", boots, text, strings.Join(lines[max(0, len(lines)-60):], "\n"))
		os.Exit(1)
	}
	fmt.Println("PASS: " + text)
}

func refute(text string) {
	if bytes.Contains(console, []byte(text)) {
		fail("boot %d holds: %s", boots, text)
	}
}

// commandLine returns the command line that is built into a release.
func commandLine(release int) string {
	found := regexp.MustCompile(`(?m)^CONFIG_CMDLINE="(.*)"$`).FindSubmatch(read(fmt.Sprintf("releases/%d/release.config", release)))
	if found == nil {
		fail("release %d has no built-in command line", release)
	}
	return string(found[1])
}

func section(title string) { fmt.Println("=== " + title) }

func main() {
	log.SetFlags(0)
	check(os.Setenv("PATH", "/work/bin:"+os.Getenv("PATH")))
	check(os.Chdir("/work"))
	for _, directory := range []string{"keys", "bucket", "releases", "logs", "tpm"} {
		check(os.Mkdir(directory, 0o755))
	}
	tree = must(os.MkdirTemp("/var/tmp", "tree."))
	check(os.Chmod(tree, 0o700))

	quiet("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=secureboot", "-keyout", "keys/secureboot.key",
		"-out", "keys/secureboot.crt")
	quiet("openssl", "genrsa", "-out", "keys/pcr.key", "2048")
	run("openssl", "pkey", "-in", "keys/pcr.key", "-pubout", "-out", "keys/pcr.pub")
	ecKey("keys/image.key")
	run("openssl", "pkey", "-in", "keys/image.key", "-pubout", "-out", "keys/image.pub")

	// The tree is this container's own, with the guest's init and erofs-verity-image.
	arguments := []string{"-C", "/", "-cf", "-"}
	for _, excluded := range []string{"usr/share/edk2", "usr/include", "usr/libexec/gcc", "usr/lib/gcc", "usr/share/qemu", "usr/bin/qemu-*",
		"usr/share/locale", "usr/share/doc", "usr/share/man", "usr/lib64/python3.*"} {
		arguments = append(arguments, "--exclude="+excluded)
	}
	pack := command("tar", append(arguments, "usr", "etc", "bin", "sbin", "lib", "lib64")...)
	pack.Stdout = nil
	unpack := command("tar", "-C", tree, "-xf", "-")
	unpack.Stdin = must(pack.StdoutPipe())
	check(pack.Start())
	finish(unpack)
	check(pack.Wait())
	for _, directory := range []string{"dev", "proc", "sys", "run", "tmp", "var", "boot", "root", "etc/erofs-verity-image", "usr/share/erofs-verity-image"} {
		check(os.MkdirAll(tree+"/"+directory, 0o755))
	}
	for _, program := range []string{"erofs-verity-image", "guest-init"} {
		run("install", "-m", "0755", "bin/"+program, tree+"/usr/bin/"+program)
	}
	copyFiles("keys/image.pub", "keys/pcr.pub", tree+"/etc/erofs-verity-image/")
	write(tree+"/etc/erofs-verity-image/config.json", []byte(`{"bucket":"releases","endpoint":"http://10.0.2.2:8000/objects","metadata":"http://10.0.2.2:8000"}`+"\n"))
	verityImage("var-template", "-output", tree+"/usr/share/erofs-verity-image/var.ext4.gz")
	write("cmdline", []byte("console=ttyAMA0 lockdown=confidentiality oops=panic panic=10 init=/usr/bin/guest-init\n"))
	verityImage("initramfs", "-modules", strings.Join(must(filepath.Glob("/usr/lib/modules/*")), " "), "-init", "bin/erofs-verity-image", "-output", "initramfs.cpio.gz")
	if bytes.Contains(read("/kernel/certs/signing_key.pem"), []byte("PRIVATE KEY")) {
		fail("the kernel tree keeps the module signing key")
	}

	buildRelease(1, "")
	publish(1)
	verityImage("disk", "-image", "releases/1/image", "-kernel", "releases/1/kernel", "-signed-pcr-policy", "releases/1/signed-pcr-policy",
		"-esp-mebibytes", "256", "-slot-mebibytes", "2048", "-output", "disk.raw")
	// The VM's volume is larger than the image, and the first boot adds /var in the rest.
	check(os.Truncate("disk.raw", 6<<30))

	quiet("virt-fw-vars", "--input", firmware+"vars.secboot.json", "--output-json", "vars.json", "--delete", "PK", "--delete", "KEK", "--delete", "db",
		"--set-pk", owner, "keys/secureboot.crt", "--add-kek", owner, "keys/secureboot.crt", "--add-db", owner, "keys/secureboot.crt", "--secure-boot")

	server := exec.Command("fakeaws", "0.0.0.0:8000", "bucket")
	server.Stderr = must(os.Create("logs/fakeaws"))
	check(server.Start())

	section("First boot creates /var.")
	boot(600)
	expect("guest: secure boot 1")
	expect("guest: failed boot options 0")
	expect("guest: VAR UNLOCKED")
	// The filesystem has grown from the template's 512 MiB to the partition, and the table holds the key's name alone.
	expect("guest: var blocks match the partition")
	expect("guest: var table aes-xts-plain64 :64:logon:erofs-verity-image:var")
	expect("second unlock refused")
	expect("key removal refused")
	expect("counter removal refused")
	expect("clear by lockout refused")
	expect("release 1 passed its boot check")
	expect("guest: counter 0000000000000001")
	sparseCopy("disk.raw", "disk.release-1")

	section("Load options, an initramfs on the ESP, and SMBIOS strings leave the command line, the init, and the unlock.")
	// The initramfs from outside holds another program as /init, which would replace the built-in one.
	check(os.Mkdir("evil", 0o755))
	copyFiles("bin/fakeaws", "evil/init")
	archive := command("cpio", "-o", "-H", "newc", "--quiet")
	archive.Dir, archive.Stdin, archive.Stdout = "evil", strings.NewReader("init\n"), nil
	var compressed bytes.Buffer
	compressor := gzip.NewWriter(&compressed)
	must(compressor.Write(must(archive.Output())))
	check(compressor.Close())
	write("evil.cpio.gz", compressed.Bytes())
	run("mcopy", "-o", "-i", espImage(), "evil.cpio.gz", "::/EFI/evil.cpio.gz")
	copyFiles("vars.json", "vars.saved")
	// Root in the VM could append this text to the boot entry as optional data.
	editVariables(func(variables []any) []any {
		entry := variable(variables, "BootA000")
		var optional []byte
		for _, unit := range utf16.Encode([]rune(`init=/usr/bin/true erofs-verity-image.release=99 lockdown=none initrd=\EFI\evil.cpio.gz` + "\x00")) {
			optional = binary.LittleEndian.AppendUint16(optional, unit)
		}
		entry["data"] = entry["data"].(string) + hex.EncodeToString(optional)
		return variables
	})
	qemuArguments = []string{"-smbios", "type=11,value=io.systemd.stub.kernel-cmdline-extra=erofs-verity-image.release=98"}
	boot(600)
	qemuArguments = nil
	expect("guest: BootCurrent a000")
	expect("guest: the kernel stub measured: LOADED_IMAGE::LoadOptions")
	expect("guest: cmdline " + commandLine(1))
	refute("erofs-verity-image.release=9")
	expect("guest: VAR UNLOCKED")
	copyFiles("vars.saved", "vars.json")

	section("A boot loader's command line and initramfs take over a kernel without the FORCE options.")
	// The control kernel is release 1's with both options off, which shows that these inputs reach a kernel.
	write("control.config", regexp.MustCompile(`(?m)^(CONFIG_[A-Z]+_FORCE)=y$`).ReplaceAll(read("releases/1/release.config"), []byte("# $1 is not set")))
	buildKernel("control.config")
	secureBootSign("/kernel/arch/arm64/boot/Image", "control")
	refusal := command("erofs-verity-image", "pcr-policy", "-kernel", "control", "-pcr-policy", "control.json", "-approved-policy", "control.approved")
	var refused bytes.Buffer
	refusal.Stderr = &refused
	if refusal.Run() == nil {
		fail("pcr-policy signed a kernel that takes outside inputs")
	}
	found := false
	for _, line := range strings.Split(refused.String(), "\n") {
		if strings.Contains(line, "built without CONFIG_CMDLINE_FORCE") {
			fmt.Println(line)
			found = true
		}
	}
	if !found {
		fail("pcr-policy refused the control kernel for another reason: %s", refused.String())
	}
	loader := []string{"-initrd", "evil.cpio.gz", "-append", "console=ttyAMA0 panic=10 erofs-verity-image.release=99"}
	qemuArguments = append([]string{"-kernel", "control"}, loader...)
	boot(600)
	expect("erofs-verity-image.release=99")
	expect("Attempted to kill init")
	copyFiles("vars.saved", "vars.json")

	section("The release's kernel ignores the same command line and initramfs.")
	qemuArguments = append([]string{"-kernel", "releases/1/kernel"}, loader...)
	boot(600)
	qemuArguments = nil
	expect("guest: the kernel stub measured: LOADED_IMAGE::LoadOptions Linux initrd")
	expect("guest: cmdline " + commandLine(1))
	refute("erofs-verity-image.release=99")
	refute("Attempted to kill init")
	expect("guest: VAR LOCKED")
	copyFiles("vars.saved", "vars.json")

	section("Release 1 installs release 2, which keeps /var.")
	buildRelease(2, "")
	publish(2)
	boot(600)
	expect("guest: BootCurrent a000")
	expect("installed release 2")
	boot(600)
	expect("guest: BootCurrent a001")
	expect("guest: BootNext unset")
	expect("guest: BootOrder a000")
	expect("guest: erofs-verity-image.release=2")
	expect("guest: history: erofs-verity-image.release=1 erofs-verity-image.release=1")
	expect("guest: counter 0000000000000002")

	section("Release 1's ESP and slots written back over release 2 cannot unlock /var.")
	sparseCopy("disk.raw", "disk.release-2")
	for _, name := range []string{"esp", "root-a", "root-b"} {
		start, sectors := partitionRange("disk.release-1", name)
		run("dd", "if=disk.release-1", "of=disk.raw", "bs=512", fmt.Sprintf("skip=%d", start), fmt.Sprintf("seek=%d", start),
			fmt.Sprintf("count=%d", sectors), "conv=notrunc", "status=none")
	}
	// BootOrder starts with release 2's entry, whose file is gone, so the firmware moves on to release 1's.
	boot(600)
	expect("guest: BootCurrent a000")
	expect("guest: BootOrder a001 a000")
	expect("guest: erofs-verity-image.release=1")
	expect("guest: VAR LOCKED")
	expect("release 1 failed its boot check: /var is locked")
	refute("guest: VAR UNLOCKED")
	// Release 2's signed PCR policy under release 1's name holds release 2's kernel hash.
	run("mcopy", "-o", "-i", espImage(), "releases/2/signed-pcr-policy", "::/EFI/erofs-verity-image/release-1.signed-pcr-policy.json")
	boot(600)
	expect("guest: erofs-verity-image.release=1")
	expect("guest: VAR LOCKED")
	refute("guest: VAR UNLOCKED")
	// A hostile release 1 takes release 2's number too, so its signature verifies, and PCR 4 alone refuses it.
	placeAttack(2)
	boot(600)
	expect("guest: erofs-verity-image.release=1")
	expect("guest: attack refused at policyor")
	refute("guest: attack unsealed")
	sparseCopy("disk.release-2", "disk.raw")
	// The same attack under release 2 unseals the key, so release 1's refusal is the policy's.
	placeAttack(2)
	boot(600)
	expect("guest: erofs-verity-image.release=2")
	expect("guest: attack unsealed 64 bytes")
	sparseCopy("disk.release-2", "disk.raw")

	section("A PCR policy signed by another key leaves /var locked.")
	quiet("openssl", "genrsa", "-out", "keys/other-pcr.key", "2048")
	sign("keys/other-pcr.key", "releases/2/approved", "other.signature")
	forged := decode("releases/2/policy.json")
	forged["signature"] = string(read("other.signature"))
	encode("forged", forged)
	run("mcopy", "-o", "-i", espImage(), "forged", "::/EFI/erofs-verity-image/release-2.signed-pcr-policy.json")
	boot(600)
	expect("guest: erofs-verity-image.release=2")
	expect("guest: VAR LOCKED")
	sparseCopy("disk.release-2", "disk.raw")

	section("The firmware refuses a kernel whose built-in command line is changed, and the unlock follows two refusals.")
	// The changed file keeps release 2's signature, and release 1's entry names it first and again in BootOrder.
	original := read("releases/1/kernel")
	changed := bytes.ReplaceAll(original, []byte("erofs-verity-image.release=1 "), []byte("erofs-verity-image.release=9 "))
	if bytes.Equal(original, changed) {
		fail("the kernel holds no command line to change")
	}
	write("changed", changed)
	copyFiles("vars.json", "vars.saved")
	run("mcopy", "-o", "-i", espImage(), "changed", "::/EFI/erofs-verity-image/root-a.efi")
	editVariables(func(variables []any) []any {
		// BootNext names release 1's entry, BootOrder names it again, and release 2's entry comes after.
		order := variable(variables, "BootOrder")
		order["data"] = "00a0" + "01a0"
		next := map[string]any{}
		for key, value := range order {
			next[key] = value
		}
		next["name"], next["data"] = "BootNext", "00a0"
		return append(variables, next)
	})
	boot(600)
	refute("erofs-verity-image.release=9")
	expect("guest: failed boot options 2")
	expect("guest: BootCurrent a001")
	expect("guest: erofs-verity-image.release=2")
	expect("guest: VAR UNLOCKED")
	copyFiles("vars.saved", "vars.json")
	sparseCopy("disk.release-2", "disk.raw")

	section("Release 3 fails every boot, and the VM falls back to release 2.")
	buildRelease(3, "broken")
	publish(3)
	boot(600)
	expect("installed release 3")
	// The firmware starts release 2 after each failed try, and release 2's update gives release 3 the next one.
	for range 3 {
		boot(600)
		expect("broken release, rebooting")
		boot(600)
		expect("guest: erofs-verity-image.release=2")
		expect("guest: VAR UNLOCKED")
	}
	expect("release 3 failed every boot")
	expect("guest: counter 0000000000000002")

	section("Release 4 is installed over the failed release 3.")
	buildRelease(4, "")
	publish(4)
	boot(600)
	expect("installed release 4")
	boot(600)
	expect("guest: erofs-verity-image.release=4")
	expect("guest: VAR UNLOCKED")
	expect("guest: counter 0000000000000004")

	section("An older release and a manifest under another key are refused.")
	copyFiles("releases/2/latest", "bucket/objects/latest")
	boot(600)
	expect("the bucket offers release 2, older than the running 4")
	buildRelease(5, "")
	publish(5)
	ecKey("keys/other.key")
	sign("keys/other.key", "releases/5/manifest", "other.signature")
	write("bucket/objects/latest", bytes.Join([][]byte{read("other.signature"), read("releases/5/manifest")}, []byte("\n")))
	boot(600)
	expect("the manifest's signature fails to verify")

	section("Release 6 hangs, and a reboot from outside falls back to release 4.")
	buildRelease(6, "hung")
	publish(6)
	boot(600)
	expect("installed release 6")
	boot(150)
	expect("guest: hung release")
	boot(600)
	expect("guest: erofs-verity-image.release=4")
	expect("guest: BootNext unset")
	expect("guest: VAR UNLOCKED")

	section("A firmware that ignores BootNext keeps release 4, which passes over release 6 after its tries.")
	for range 2 {
		deleteVariables("BootNext")
		boot(600)
		expect("guest: erofs-verity-image.release=4")
	}
	expect("release 6 failed every boot")

	section("The firmware refuses release 7's unsigned kernel and starts release 4 in the same boot.")
	buildRelease(7, "unsigned")
	publish(7)
	boot(600)
	expect("installed release 7")
	boot(600)
	expect("guest: BootCurrent a000")
	expect("guest: BootNext unset")
	expect("guest: failed boot options 1")
	expect("guest: erofs-verity-image.release=4")
	expect("guest: VAR UNLOCKED")

	section("A VM whose boot variables are lost starts the default boot file, the last release that passed.")
	publish(4)
	deleteVariables("BootOrder", "BootNext", "BootA000", "BootA001")
	boot(600)
	// The firmware starts an entry that it made for the disk, outside the slots' entries.
	refute("guest: BootCurrent a00")
	expect("guest: erofs-verity-image.release=4")
	expect("guest: VAR UNLOCKED")
	expect("release 4 passed its boot check")
	boot(600)
	expect("guest: BootCurrent a000")

	section("A changed byte of the running slot fails verity.")
	publish(4)
	sparseCopy("disk.raw", "disk.release-4")
	for _, name := range []string{"root-a", "root-b"} {
		start, _ := partitionRange("disk.raw", name)
		corrupt := command("dd", "of=disk.raw", "bs=1", fmt.Sprintf("seek=%d", start*512+1024), "conv=notrunc", "status=none")
		corrupt.Stdin = strings.NewReader("corrupt!")
		finish(corrupt)
	}
	boot(600)
	expect("every slot fails to verify")
	sparseCopy("disk.release-4", "disk.raw")
	fmt.Printf("ALL PASSED after %d boots\n", boots)
}
