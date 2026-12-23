package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"debug/pe"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ukiInputs are what both passes of the UKI build read, so the two UKIs measure the same into PCR 11.
type ukiInputs struct {
	kernel, initramfs, cmdline, verityFile, pcrPublicKey, osRelease string
	stub                                                            *string
	release                                                         uint64
}

func (u *ukiInputs) flags(flags *flag.FlagSet) {
	flags.StringVar(&u.kernel, "kernel", "", "The value is the kernel, a vmlinuz file.")
	flags.StringVar(&u.initramfs, "initramfs", "", "The value is the initramfs from the initramfs command.")
	flags.StringVar(&u.cmdline, "cmdline", "", "The file holds the deployment's own kernel arguments.")
	flags.StringVar(&u.verityFile, "verity", "", "The file holds the verity values from make-image.")
	flags.StringVar(&u.pcrPublicKey, "pcr-public-key", "", "The file holds the PCR key's public half in PEM.")
	flags.StringVar(&u.osRelease, "os-release", "", "The value is the image's os-release file.")
	optionalFlag(flags, &u.stub, "stub", "The value is a systemd-stub that replaces ukify's default.")
	flags.Uint64Var(&u.release, "release", 0, "The value is the build's release number.")
}

// further holds the flags that leave the measured sections alone.
func (u ukiInputs) build(temporary, outputFile string, further ...string) error {
	encoded, err := os.ReadFile(u.verityFile)
	if err != nil {
		return err
	}
	var values verity
	if err := json.Unmarshal(encoded, &values); err != nil {
		return err
	}
	own, err := os.ReadFile(u.cmdline)
	if err != nil {
		return err
	}
	line := strings.Join(strings.Fields(string(own)), " ") + " " + kernelArguments{release: u.release, verity: values}.String()
	// The parser refuses a second iu.release or iu.verity among the deployment's own words.
	if _, err := parseKernelArguments(line); err != nil {
		return err
	}
	// systemd-boot orders entries by IMAGE_ID and then IMAGE_VERSION, the newest release first.
	osReleaseText, err := os.ReadFile(u.osRelease)
	if err != nil {
		return err
	}
	osRelease := filepath.Join(temporary, "os-release")
	if err := os.WriteFile(osRelease, fmt.Appendf(osReleaseText, "\nIMAGE_ID=image-update\nIMAGE_VERSION=%d\n", u.release), 0o644); err != nil {
		return err
	}
	arguments := []string{"build", "--linux=" + u.kernel, "--initrd=" + u.initramfs, "--cmdline=" + line,
		"--os-release=@" + osRelease, "--output=" + outputFile}
	if u.stub != nil {
		arguments = append(arguments, "--stub="+*u.stub)
	}
	_, err = run(nil, "ukify", append(arguments, further...)...)
	return err
}

// pcrPolicy holds the PCR 11 policy between the two passes, and it is the content of the UKI's .pcrsig section.
type pcrPolicy struct {
	PCR11     string `json:"pcr11_policy"`
	Signature []byte `json:"signature,omitempty"`
}

// makeUKIPolicy writes the approved policy of this release. ukify computes the PCR 11
// part, which it states only beside a signature, so it signs with a key made for this run.
func makeUKIPolicy(arguments []string) error {
	var inputs ukiInputs
	flags := flag.NewFlagSet("uki-policy", flag.ContinueOnError)
	inputs.flags(flags)
	pcr11File := flags.String("pcr11-policy", "", "The value is the file that receives the PCR 11 policy.")
	approvedFile := flags.String("approved-policy", "", "The value is the file that receives the approved policy, which the PCR key signs.")
	if err := parseFlags(flags, arguments, "stub"); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp("", "uki-policy")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temporary)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyFile, uki := filepath.Join(temporary, "key.pem"), filepath.Join(temporary, "uki.efi")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0o600); err != nil {
		return err
	}
	if err := inputs.build(temporary, uki, "--pcr-banks=sha256", "--pcr-private-key="+keyFile,
		"--pcr-public-key="+inputs.pcrPublicKey, "--phases="+unlockPhase); err != nil {
		return err
	}
	file, err := pe.Open(uki)
	if err != nil {
		return err
	}
	defer file.Close()
	section := file.Section(".pcrsig")
	if section == nil {
		return errors.New("ukify's UKI lacks a .pcrsig section")
	}
	data, err := section.Data()
	if err != nil {
		return err
	}
	var pcrsig struct {
		SHA256 []struct {
			PCR11 string `json:"pol"`
		} `json:"sha256"`
	}
	if err := json.Unmarshal([]byte(strings.TrimRight(string(data), "\x00")), &pcrsig); err != nil {
		return err
	}
	if len(pcrsig.SHA256) != 1 {
		return fmt.Errorf("ukify wrote %d PCR policies instead of 1", len(pcrsig.SHA256))
	}
	approved, err := approvedPolicy(pcrsig.SHA256[0].PCR11, inputs.release)
	if err != nil {
		return err
	}
	written, err := json.Marshal(pcrPolicy{PCR11: pcrsig.SHA256[0].PCR11})
	if err != nil {
		return err
	}
	if err := os.WriteFile(*pcr11File, written, 0o644); err != nil {
		return err
	}
	return os.WriteFile(*approvedFile, approved, 0o644)
}

// makeUKI writes the unsigned UKI that carries the PCR key's signature. Secure Boot signing follows.
func makeUKI(arguments []string) error {
	var inputs ukiInputs
	flags := flag.NewFlagSet("uki", flag.ContinueOnError)
	inputs.flags(flags)
	pcr11File := flags.String("pcr11-policy", "", "The value is the PCR 11 policy file from uki-policy.")
	signatureFile := flags.String("signature", "", "The file holds the base64 RSASSA-PKCS1-v1_5 SHA-256 signature over the approved policy.")
	outputFile := flags.String("output", "", "The value is the UKI to write.")
	if err := parseFlags(flags, arguments, "stub"); err != nil {
		return err
	}
	written, err := os.ReadFile(*pcr11File)
	if err != nil {
		return err
	}
	var policy pcrPolicy
	if err := json.Unmarshal(written, &policy); err != nil {
		return err
	}
	text, err := os.ReadFile(*signatureFile)
	if err != nil {
		return err
	}
	if policy.Signature, err = base64.StdEncoding.DecodeString(strings.TrimSpace(string(text))); err != nil {
		return err
	}
	// /var unlocks only under a signature that verifies under the public half the UKI embeds.
	approved, err := approvedPolicy(policy.PCR11, inputs.release)
	if err != nil {
		return err
	}
	public, err := readPublicKey[*rsa.PublicKey](inputs.pcrPublicKey)
	if err != nil {
		return err
	}
	hashed := sha256.Sum256(approved)
	if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, hashed[:], policy.Signature); err != nil {
		return fmt.Errorf("the approved policy's signature fails to verify: %w", err)
	}
	temporary, err := os.MkdirTemp("", "uki")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temporary)
	section, err := os.Create(filepath.Join(temporary, "pcrsig.json"))
	if err != nil {
		return err
	}
	if err := errors.Join(json.NewEncoder(section).Encode(policy), section.Close()); err != nil {
		return err
	}
	return inputs.build(temporary, *outputFile, "--pcrpkey="+inputs.pcrPublicKey, "--section=.pcrsig:@"+section.Name())
}
