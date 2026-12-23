package main

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// commandLineSize is the arm64 kernel's COMMAND_LINE_SIZE, past which it cuts the built-in command line off.
const commandLineSize = 2048

// requiredKernelOptions make the kernel ignore the load options' command line and the boot loader's initramfs.
var requiredKernelOptions = []string{"CONFIG_CMDLINE_FORCE", "CONFIG_INITRAMFS_FORCE"}

// refusedKernelOptions read a boot loader's initramfs even so, for more kernel parameters and for ACPI tables.
var refusedKernelOptions = []string{"CONFIG_BOOT_CONFIG", "CONFIG_ACPI_TABLE_UPGRADE"}

// makeKernelConfig's fragment takes effect through make olddefconfig, which drops an option whose dependencies
// are unmet, so pcr-policy checks the config that the built kernel records.
func makeKernelConfig(arguments []string) error {
	flags := flag.NewFlagSet("kernel-config", flag.ContinueOnError)
	cmdlineFile := flags.String("cmdline", "", "The file holds the deployment's own kernel arguments.")
	verityFile := flags.String("verity", "", "The file holds the verity values from make-image.")
	release := flags.Uint64("release", 0, "The value is the build's release number.")
	initramfs := flags.String("initramfs", "", "The value is the .cpio.gz file from the initramfs command.")
	outputFile := flags.String("output", "", "The value is the config fragment to merge over the kernel's .config.")
	if err := parseFlags(flags, arguments); err != nil {
		return err
	}
	line, err := releaseCommandLine(*cmdlineFile, *verityFile, *release)
	if err != nil {
		return err
	}
	if len(line) >= commandLineSize {
		return fmt.Errorf("the command line of %d bytes exceeds the kernel's %d", len(line), commandLineSize-1)
	}
	source, err := filepath.Abs(*initramfs)
	if err != nil {
		return err
	}
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	fragment := fmt.Sprintf("CONFIG_CMDLINE=\"%s\"\nCONFIG_INITRAMFS_SOURCE=\"%s\"\nCONFIG_IKCONFIG=y\n", quote.Replace(line), quote.Replace(source))
	for _, option := range requiredKernelOptions {
		fragment += option + "=y\n"
	}
	for _, option := range refusedKernelOptions {
		fragment += "# " + option + " is not set\n"
	}
	return os.WriteFile(*outputFile, []byte(fragment), 0o644)
}

// releaseCommandLine joins the deployment's own kernel arguments and the release's.
func releaseCommandLine(cmdlineFile, verityFile string, release uint64) (string, error) {
	encoded, err := os.ReadFile(verityFile)
	if err != nil {
		return "", err
	}
	var values verity
	if err := json.Unmarshal(encoded, &values); err != nil {
		return "", err
	}
	own, err := os.ReadFile(cmdlineFile)
	if err != nil {
		return "", err
	}
	line := strings.Join(strings.Fields(string(own)), " ") + " " + kernelArguments{release: release, verity: values}.String()
	// The parser refuses a second erofs-verity-image.release or erofs-verity-image.verity among the deployment's own words.
	if _, err := parseKernelArguments(line); err != nil {
		return "", err
	}
	return line, nil
}

// pcrPolicy is what the PCR key signs for a release, with the signature once it is made. A UKI carries it in
// .pcrsig with its PCR 11 digest, and a kernel with a built-in command line takes it in a file of its own.
type pcrPolicy struct {
	PCR11     string   `json:"pcr11_policy,omitempty"`
	Release   uint64   `json:"release,omitempty"`
	Branches  [][]byte `json:"branches,omitempty"`
	Signature []byte   `json:"signature,omitempty"`
}

func readPCRPolicy(file string) (pcrPolicy, error) {
	var policy pcrPolicy
	encoded, err := os.ReadFile(file)
	if err != nil {
		return policy, err
	}
	err = json.Unmarshal(encoded, &policy)
	return policy, err
}

func (s pcrPolicy) write(file string) error {
	encoded, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(file, encoded, 0o644)
}

// releasePolicy returns the unsigned PCR policy of a kernel file, and refuses a kernel that would take a command
// line, a parameter, or an initramfs from outside it.
func releasePolicy(kernel []byte) (pcrPolicy, error) {
	// CONFIG_IKCONFIG stores the config as a gzip stream between two markers in the kernel file itself, so the
	// signature over the file covers what these checks read.
	_, after, found := bytes.Cut(kernel, []byte("IKCFG_ST"))
	stored, _, ended := bytes.Cut(after, []byte("IKCFG_ED"))
	if !found || !ended {
		return pcrPolicy{}, errors.New("the kernel lacks its config, which CONFIG_IKCONFIG stores")
	}
	decompressed, err := gzip.NewReader(bytes.NewReader(stored))
	if err != nil {
		return pcrPolicy{}, err
	}
	text, err := io.ReadAll(decompressed)
	if err != nil {
		return pcrPolicy{}, err
	}
	options := map[string]string{}
	for _, line := range strings.Split(string(text), "\n") {
		if name, value, set := strings.Cut(line, "="); set {
			options[name] = value
		}
	}
	for _, option := range requiredKernelOptions {
		if options[option] != "y" {
			return pcrPolicy{}, fmt.Errorf("the kernel was built without %s", option)
		}
	}
	for _, option := range refusedKernelOptions {
		if options[option] == "y" {
			return pcrPolicy{}, fmt.Errorf("the kernel was built with %s", option)
		}
	}
	line, err := strconv.Unquote(options["CONFIG_CMDLINE"])
	if err != nil {
		return pcrPolicy{}, errors.New("the kernel lacks a built-in command line")
	}
	arguments, err := parseKernelArguments(line)
	if err != nil {
		return pcrPolicy{}, err
	}
	// The command line that the kernel uses ends with a zero byte, apart from the compressed config.
	if !bytes.Contains(kernel, append([]byte(line), 0)) {
		return pcrPolicy{}, errors.New("the kernel's command line differs from the one its config records")
	}
	digest, err := authenticodeDigest(kernel)
	if err != nil {
		return pcrPolicy{}, err
	}
	policy := pcrPolicy{Release: arguments.release}
	// Each branch is a TPM2_PolicyPCR of PCR 4 at the unlock for one count of earlier failed boot options, under
	// the events that EDK2 firmware measures. An image that Secure Boot refuses adds no measurement of its own.
	const calling, returning = "Calling EFI Application from Boot Option", "Returning from EFI Application from Boot Option"
	// The separator event measures 4 zero bytes.
	attempt := extendWith(extendWith(make([]byte, sha256.Size), calling), "\x00\x00\x00\x00")
	for range policyBranches {
		branch := binary.BigEndian.AppendUint32(make([]byte, sha256.Size), 0x0000017F) // TPM_CC_PolicyPCR
		// The selection is one bank, SHA-256, with a bitmap of 3 bytes that names PCR 4.
		branch = binary.BigEndian.AppendUint32(branch, 1)
		branch = binary.BigEndian.AppendUint16(branch, tpmAlgorithmSHA256)
		branch = append(branch, 3, 1<<4, 0, 0)
		policy.Branches = append(policy.Branches, sha256Of(branch, sha256Of(extendWith(sha256Of(attempt, digest), unlockPhase))))
		attempt = extendWith(extendWith(attempt, returning), calling)
	}
	return policy, nil
}

// makePCRPolicy writes the PCR policy of a Secure Boot signed kernel and the digest of it that the PCR key signs.
func makePCRPolicy(arguments []string) error {
	flags := flag.NewFlagSet("pcr-policy", flag.ContinueOnError)
	kernelFile := flags.String("kernel", "", "The value is the Secure Boot signed kernel.")
	policyFile := flags.String("pcr-policy", "", "The value is the file that receives the PCR policy.")
	approvedFile := flags.String("approved-policy", "", "The value is the file that receives the approved policy, which the PCR key signs.")
	if err := parseFlags(flags, arguments); err != nil {
		return err
	}
	kernel, err := os.ReadFile(*kernelFile)
	if err != nil {
		return err
	}
	policy, err := releasePolicy(kernel)
	if err != nil {
		return err
	}
	approved, err := approvedPolicy(policy.Branches, policy.Release)
	if err != nil {
		return err
	}
	if err := policy.write(*policyFile); err != nil {
		return err
	}
	return os.WriteFile(*approvedFile, approved, 0o644)
}

func verifyApprovedPolicy(public *rsa.PublicKey, approved, signature []byte) error {
	hashed := sha256.Sum256(approved)
	if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, hashed[:], signature); err != nil {
		return fmt.Errorf("the approved policy's signature fails to verify: %w", err)
	}
	return nil
}

func readBase64(file string) ([]byte, error) {
	text, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
}

// makeSignedPCRPolicy joins the PCR policy and the PCR key's signature over its approved policy.
func makeSignedPCRPolicy(arguments []string) error {
	flags := flag.NewFlagSet("signed-pcr-policy", flag.ContinueOnError)
	policyFile := flags.String("pcr-policy", "", "The value is the PCR policy file from pcr-policy.")
	signatureFile := flags.String("signature", "", "The file holds the base64 RSASSA-PKCS1-v1_5 SHA-256 signature over the approved policy.")
	publicKey := flags.String("public-key", "", "The value is the image's pcr.pub.")
	outputFile := flags.String("output", "", "The value is the signed PCR policy file to write.")
	if err := parseFlags(flags, arguments); err != nil {
		return err
	}
	policy, err := readPCRPolicy(*policyFile)
	if err != nil {
		return err
	}
	if policy.Signature, err = readBase64(*signatureFile); err != nil {
		return err
	}
	approved, err := approvedPolicy(policy.Branches, policy.Release)
	if err != nil {
		return err
	}
	public, err := readPublicKey[*rsa.PublicKey](*publicKey)
	if err != nil {
		return err
	}
	if err := verifyApprovedPolicy(public, approved, policy.Signature); err != nil {
		return err
	}
	return policy.write(*outputFile)
}
