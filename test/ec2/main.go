// Command ec2 boots releases on a real Graviton instance with NitroTPM and Secure Boot, and checks the first boot,
// an update, and the refusal of a downgrade (see docs/tests.md).
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/varuniyer/EROFS-verity-image/authenticode"
	"github.com/varuniyer/EROFS-verity-image/uefivars"
)

func check(err error) {
	if err != nil {
		log.Panic(err)
	}
}

func must[T any](value T, err error) T {
	check(err)
	return value
}

// runIn runs a command in the directory and returns its standard output without the final newline.
func runIn(directory, name string, arguments ...string) string {
	command := exec.Command(name, arguments...)
	command.Dir, command.Stderr = directory, os.Stderr
	command.Env = append(os.Environ(), "CGO_ENABLED=0")
	written, err := command.Output()
	if err != nil {
		log.Panicf("%s: %v\n%s", strings.Join(command.Args, " "), err, written)
	}
	return strings.TrimRight(string(written), "\n")
}

func run(name string, arguments ...string) string { return runIn("", name, arguments...) }

func ec2(arguments ...string) string {
	return run("aws", append(append([]string{"ec2"}, arguments...), "--output", "text")...)
}

func write(path string, content []byte) { check(os.WriteFile(path, content, 0o644)) }

func writePublicKey(path string, key crypto.PublicKey) {
	write(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: must(x509.MarshalPKIXPublicKey(key))}))
}

// sign returns the base64 signature over the file's SHA-256. The key stands in for a KMS key.
func sign(key crypto.Signer, path string) []byte {
	digest := sha256.Sum256(must(os.ReadFile(path)))
	return []byte(base64.StdEncoding.EncodeToString(must(key.Sign(rand.Reader, digest[:], crypto.SHA256))))
}

// consoleBoot returns the last boot's part of the instance's console once it holds every text.
func consoleBoot(instance string, texts ...string) (console string) {
	for deadline := time.Now().Add(15 * time.Minute); time.Now().Before(deadline); time.Sleep(15 * time.Second) {
		console = ec2("get-console-output", "--latest", "--instance-id", instance, "--query", "Output")
		start := strings.LastIndex(console, "guest: Secure Boot reads")
		if start < 0 {
			continue
		}
		missing := false
		for _, text := range texts {
			missing = missing || !strings.Contains(console[start:], text)
		}
		if !missing {
			fmt.Println("A boot passed, and its console holds: " + strings.Join(texts, " | "))
			return console
		}
	}
	log.Panicf("the last boot's console stayed short of %q:\n%s", texts, console)
	return ""
}

func main() {
	log.SetFlags(0)
	bucket := flag.String("bucket", "", "The value is an empty S3 bucket that the instance profile reads.")
	profile := flag.String("instance-profile", "", "The value is the instance's profile.")
	securityGroup := flag.String("security-group", "", "The value is the ID of the instance's security group.")
	volume := flag.String("volume", "", "The value is the ID of the spare EBS volume attached to this instance.")
	work := flag.String("work", "", "The value is a new directory for the artifacts.")
	flag.Parse()
	if *bucket == "" || *profile == "" || *securityGroup == "" || *volume == "" || *work == "" {
		log.Fatal("Run the test as: go run ./test/ec2 -bucket B -instance-profile P -security-group G -volume V -work DIRECTORY")
	}
	check(os.Mkdir(*work, 0o755))
	workPath := func(path ...string) string {
		return filepath.Join(append([]string{must(filepath.Abs(*work))}, path...)...)
	}
	tool := workPath("erofs-verity-image")
	run("go", "build", "-trimpath", "-buildvcs=false", "-o", tool, ".")
	run("go", "build", "-trimpath", "-buildvcs=false", "-o", workPath("instance-init"), "./test/ec2/instance-init")

	response := must(http.Get("https://www.kernel.org/releases.json"))
	defer response.Body.Close()
	var kernel struct {
		LatestStable struct{ Version string } `json:"latest_stable"`
	}
	check(json.NewDecoder(response.Body).Decode(&kernel))
	// The kernel is kernel.org's release, under its stable maintainer's signature.
	archive := workPath("linux-" + kernel.LatestStable.Version + ".tar")
	url := "https://cdn.kernel.org/pub/linux/kernel/v" + strings.SplitN(kernel.LatestStable.Version, ".", 2)[0] + ".x/linux-" + kernel.LatestStable.Version + ".tar"
	run("curl", "-sSf", "-o", archive+".xz", url+".xz", "-o", archive+".sign", url+".sign")
	run("unxz", archive+".xz")
	run("gpg", "-q", "--import", "test/ec2/linux-signing-key.asc")
	run("gpg", "-q", "--verify", archive+".sign", archive)
	linux := workPath("linux")
	check(os.Mkdir(linux, 0o755))
	run("tar", "-C", linux, "--strip-components=1", "-xf", archive)
	runIn(linux, "make", "-s", "KCONFIG_ALLCONFIG="+must(filepath.Abs("test/ec2/kernel.config")), "allnoconfig")
	runIn(linux, "cp", ".config", "base.config")
	runIn(linux, "make", "-s", "-j"+strconv.Itoa(runtime.NumCPU()), "Image", "modules")
	runIn(linux, "make", "-s", "INSTALL_MOD_PATH="+workPath("modules"), "modules_install")

	secureBootKey := must(rsa.GenerateKey(rand.Reader, 2048))
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "secureboot"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 1, 0)}
	certificate := must(x509.CreateCertificate(rand.Reader, template, template, secureBootKey.Public(), secureBootKey))
	pcrKey := must(rsa.GenerateKey(rand.Reader, 2048))
	imageKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	writePublicKey(workPath("pcr.pub"), pcrKey.Public())
	writePublicKey(workPath("image.pub"), imageKey.Public())

	tree := workPath("tree")
	for _, directory := range []string{"dev", "proc", "sys", "run", "tmp", "var", "usr/bin", "etc/erofs-verity-image", "etc/pki/ca-trust/extracted/pem", "usr/share/erofs-verity-image"} {
		check(os.MkdirAll(filepath.Join(tree, directory), 0o755))
	}
	run("cp", tool, workPath("instance-init"), tree+"/usr/bin/")
	run("cp", workPath("pcr.pub"), workPath("image.pub"), tree+"/etc/erofs-verity-image/")
	run("cp", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", tree+"/etc/pki/ca-trust/extracted/pem/")
	write(tree+"/etc/erofs-verity-image/config.json", must(json.Marshal(map[string]string{"bucket": *bucket})))
	// The kernel's DHCP writes its name servers here.
	check(os.Symlink("/proc/net/pnp", tree+"/etc/resolv.conf"))
	run(tool, "var-template", "-output", tree+"/usr/share/erofs-verity-image/var.ext4.gz")
	run(tool, "initramfs", "-modules", workPath("modules", "lib", "modules", runIn(linux, "make", "-s", "kernelrelease")), "-init", tool, "-output", workPath("initramfs.cpio.gz"))
	write(workPath("cmdline"), []byte("console=ttyS0 lockdown=confidentiality oops=panic panic=10 ip=dhcp init=/usr/bin/instance-init\n"))

	upload := func(file, key string) { run("aws", "s3", "cp", "--only-show-errors", file, "s3://"+*bucket+"/"+key) }
	for _, number := range []string{"1", "2"} {
		release := workPath("releases", number)
		check(os.MkdirAll(release, 0o755))
		releasePath := func(name string) string { return filepath.Join(release, name) }
		run(tool, "make-image", "-root", tree, "-output", releasePath("image"), "-verity", releasePath("verity.json"))
		run(tool, "kernel-config", "-cmdline", workPath("cmdline"), "-verity", releasePath("verity.json"), "-release", number, "-initramfs", workPath("initramfs.cpio.gz"),
			"-output", releasePath("release.config"))
		runIn(linux, "cp", "base.config", ".config")
		runIn(linux, "scripts/kconfig/merge_config.sh", "-m", ".config", releasePath("release.config"))
		runIn(linux, "make", "-s", "olddefconfig")
		runIn(linux, "make", "-s", "-j"+strconv.Itoa(runtime.NumCPU()), "Image")
		write(releasePath("kernel"), must(authenticode.Sign(must(os.ReadFile(filepath.Join(linux, "arch/arm64/boot/Image"))), certificate, func(signed []byte) ([]byte, error) {
			digest := sha256.Sum256(signed)
			return rsa.SignPKCS1v15(nil, secureBootKey, crypto.SHA256, digest[:])
		})))
		run(tool, "pcr-policy", "-kernel", releasePath("kernel"), "-pcr-policy", releasePath("policy.json"), "-approved-policy", releasePath("approved"))
		write(releasePath("pcr.signature"), sign(pcrKey, releasePath("approved")))
		run(tool, "signed-pcr-policy", "-pcr-policy", releasePath("policy.json"), "-signature", releasePath("pcr.signature"), "-public-key", workPath("pcr.pub"),
			"-output", releasePath("signed-pcr-policy"))
		run(tool, "manifest", "-release", number, "-image", releasePath("image"), "-kernel", releasePath("kernel"), "-signed-pcr-policy", releasePath("signed-pcr-policy"),
			"-output", releasePath("manifest"))
		write(releasePath("manifest.signature"), sign(imageKey, releasePath("manifest")))
		run(tool, "latest", "-manifest", releasePath("manifest"), "-signature", releasePath("manifest.signature"), "-public-key", workPath("image.pub"), "-output", releasePath("latest"))
		for _, name := range []string{"image", "kernel", "signed-pcr-policy"} {
			upload(releasePath(name), "releases/"+number+"/"+name)
		}
	}
	upload(workPath("releases", "1", "latest"), "latest")

	// Each resource's removal is deferred as soon as it exists, so a failed check leaves none behind.
	defer run("aws", "s3", "rm", "--only-show-errors", "--recursive", "s3://"+*bucket)
	release := workPath("releases", "1")
	run(tool, "disk", "-image", release+"/image", "-kernel", release+"/kernel", "-signed-pcr-policy", release+"/signed-pcr-policy",
		"-esp-mebibytes", "256", "-slot-mebibytes", "1024",
		"-output", "/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_"+strings.ReplaceAll(*volume, "-", ""))
	run("sync")
	snapshot := ec2("create-snapshot", "--volume-id", *volume, "--query", "SnapshotId")
	defer ec2("delete-snapshot", "--snapshot-id", snapshot)
	ec2("wait", "snapshot-completed", "--snapshot-ids", snapshot)
	ami := ec2("register-image", "--name", "erofs-verity-image-test-"+snapshot, "--architecture", "arm64", "--virtualization-type", "hvm",
		"--boot-mode", "uefi", "--tpm-support", "v2.0", "--ena-support", "--imds-support", "v2.0", "--root-device-name", "/dev/xvda",
		"--block-device-mappings", `[{"DeviceName":"/dev/xvda","Ebs":{"SnapshotId":"`+snapshot+`","VolumeType":"gp3","DeleteOnTermination":true}}]`,
		"--uefi-data", uefivars.Encode(certificate, "6e0c3a2a-58c5-4b0b-9d2f-7b7a3c1f4e11", time.Now()), "--query", "ImageId")
	defer ec2("deregister-image", "--image-id", ami)
	ec2("wait", "image-available", "--image-ids", ami)
	instance := ec2("run-instances", "--image-id", ami, "--instance-type", "m9g.medium", "--security-group-ids", *securityGroup,
		"--iam-instance-profile", "Name="+*profile, "--tag-specifications", "ResourceType=instance,Tags=[{Key=Name,Value=erofs-verity-image-test}]",
		"--query", "Instances[0].InstanceId")
	defer ec2("terminate-instances", "--instance-ids", instance)

	consoleBoot(instance, "guest: Secure Boot reads 1.", "guest: The command line holds erofs-verity-image.release=1.", "guest: /var is unlocked.", "guest: The second unlock was refused.",
		"release 1 is the newest", "guest: The report of this boot is complete.")
	// EC2 replaces a root volume only from a snapshot of that instance's root volume, which now holds release 1 and /var.
	rootSnapshot := ec2("create-snapshot", "--volume-id", ec2("describe-instances", "--instance-ids", instance,
		"--query", "Reservations[0].Instances[0].BlockDeviceMappings[0].Ebs.VolumeId"), "--query", "SnapshotId")
	defer ec2("delete-snapshot", "--snapshot-id", rootSnapshot)
	ec2("wait", "snapshot-completed", "--snapshot-ids", rootSnapshot)
	upload(workPath("releases", "2", "latest"), "latest")
	ec2("reboot-instances", "--instance-ids", instance)
	console := consoleBoot(instance, "guest: The command line holds erofs-verity-image.release=2.", "guest: /var is unlocked.", "guest: /var/history holds erofs-verity-image.release=1", "guest: The report of this boot is complete.")
	if !strings.Contains(console, "installed release 2") {
		log.Panicf("the console lacks the installation of release 2:\n%s", console)
	}
	// The replacement keeps the instance's TPM and UEFI variables.
	ec2("create-replace-root-volume-task", "--instance-id", instance, "--snapshot-id", rootSnapshot, "--delete-replaced-root-volume")
	consoleBoot(instance, "guest: The command line holds erofs-verity-image.release=1.", "guest: /var stayed locked.", "guest: The report of this boot is complete.")
	fmt.Println("Every check passed.")
}
