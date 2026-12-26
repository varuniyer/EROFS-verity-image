// Command ec2 builds a release with a kernel for a Graviton instance, signed for Secure Boot (see docs/tests.md).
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

func write(path string, content []byte) { check(os.WriteFile(path, content, 0o644)) }

func writePublicKey(path string, key crypto.PublicKey) {
	write(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: must(x509.MarshalPKIXPublicKey(key))}))
}

// sign returns the base64 signature over the file's SHA-256. The key stands in for a KMS key.
func sign(key crypto.Signer, path string) []byte {
	digest := sha256.Sum256(must(os.ReadFile(path)))
	return []byte(base64.StdEncoding.EncodeToString(must(key.Sign(rand.Reader, digest[:], crypto.SHA256))))
}

func main() {
	log.SetFlags(0)
	bucket := flag.String("bucket", "", "The value is the S3 bucket that the image reads releases from.")
	work := flag.String("work", "", "The value is a new directory for the artifacts.")
	flag.Parse()
	if *bucket == "" || *work == "" {
		log.Fatal("Run the test as: go run ./test/ec2 -bucket B -work DIRECTORY")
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

	number := "1"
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
	write(releasePath("kernel"), must(signImage(must(os.ReadFile(filepath.Join(linux, "arch/arm64/boot/Image"))), must(x509.CreateCertificate(rand.Reader, template, template, secureBootKey.Public(), secureBootKey)), func(signed []byte) ([]byte, error) {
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
}
