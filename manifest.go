package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const (
	// chunkSize is the unit of download, each verified against the signed manifest before it is written.
	chunkSize = 4 << 20
)

// releaseFile is one file of a release.
type releaseFile struct {
	Size   int64    `json:"size"`
	Chunks []string `json:"chunk_sha256"`
}

// manifest describes a release, which boots one of a UKI and a kernel with a built-in command line and
// initramfs.
type manifest struct {
	Release         uint64       `json:"release"`
	Image           releaseFile  `json:"image"`
	UKI             *releaseFile `json:"uki,omitempty"`
	Kernel          *releaseFile `json:"kernel,omitempty"`
	SignedPCRPolicy *releaseFile `json:"signed_pcr_policy,omitempty"`
}

func describe(file string) (releaseFile, error) {
	opened, err := os.Open(file)
	if err != nil {
		return releaseFile{}, err
	}
	defer opened.Close()
	var described releaseFile
	chunk := make([]byte, chunkSize)
	for {
		read, err := io.ReadFull(opened, chunk)
		if read > 0 {
			digest := sha256.Sum256(chunk[:read])
			described.Size += int64(read)
			described.Chunks = append(described.Chunks, hex.EncodeToString(digest[:]))
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return described, nil
		}
		if err != nil {
			return releaseFile{}, err
		}
	}
}

// requireRelease refuses 0, which parseKernelArguments refuses on the command line too.
func requireRelease(release uint64) error {
	if release == 0 {
		return errors.New("the release starts at 1")
	}
	return nil
}

// requireOneBootFile fails unless a release names one of a UKI and a kernel.
func requireOneBootFile(uki, kernel bool) error {
	if uki == kernel {
		return errors.New("a release takes one of a UKI and a kernel")
	}
	return nil
}

// writeManifest writes the manifest of a release, which the image key then signs.
func writeManifest(arguments []string) error {
	flags := flag.NewFlagSet("manifest", flag.ContinueOnError)
	release := flags.Uint64("release", 0, "The value is the build's release number.")
	image := flags.String("image", "", "The value is the image from make-image.")
	var uki, kernel *string
	optionalFlag(flags, &uki, "uki", "The value is the Secure Boot signed UKI.")
	optionalFlag(flags, &kernel, "kernel", "The value is the Secure Boot signed kernel, in place of a UKI.")
	outputFile := flags.String("output", "", "The value is the manifest to write.")
	var signedPolicyFile *string
	optionalFlag(flags, &signedPolicyFile, "signed-pcr-policy", "The value is the file from signed-pcr-policy.")
	if err := parseFlags(flags, arguments, "signed-pcr-policy", "uki", "kernel"); err != nil {
		return err
	}
	if err := requireRelease(*release); err != nil {
		return err
	}
	releaseManifest := manifest{Release: *release}
	var err error
	if releaseManifest.Image, err = describe(*image); err != nil {
		return err
	}
	if err := requireOneBootFile(uki != nil, kernel != nil); err != nil {
		return err
	}
	for _, optional := range []struct {
		file   *string
		target **releaseFile
	}{{uki, &releaseManifest.UKI}, {kernel, &releaseManifest.Kernel}, {signedPolicyFile, &releaseManifest.SignedPCRPolicy}} {
		if optional.file == nil {
			continue
		}
		described, err := describe(*optional.file)
		if err != nil {
			return err
		}
		*optional.target = &described
	}
	encoded, err := json.Marshal(releaseManifest)
	if err != nil {
		return err
	}
	return os.WriteFile(*outputFile, encoded, 0o644)
}

// writeLatest joins a manifest and its signature into the latest object, as the VM will verify it.
func writeLatest(arguments []string) error {
	flags := flag.NewFlagSet("latest", flag.ContinueOnError)
	manifestFile := flags.String("manifest", "", "The value is the manifest from the manifest command.")
	signatureFile := flags.String("signature", "", "The file holds the base64 ECDSA SHA-256 signature over the manifest.")
	publicKey := flags.String("public-key", "", "The value is the image's image.pub.")
	outputFile := flags.String("output", "", "The value is the latest object to write.")
	if err := parseFlags(flags, arguments); err != nil {
		return err
	}
	signed, err := os.ReadFile(*manifestFile)
	if err != nil {
		return err
	}
	signature, err := os.ReadFile(*signatureFile)
	if err != nil {
		return err
	}
	object := append(append(bytes.TrimSpace(signature), '\n'), signed...)
	key, err := readPublicKey[*ecdsa.PublicKey](*publicKey)
	if err != nil {
		return err
	}
	if _, err := verifyLatest(key, object); err != nil {
		return err
	}
	return os.WriteFile(*outputFile, object, 0o644)
}

// verifyLatest parses the manifest of a latest object only after its signature verifies.
func verifyLatest(key *ecdsa.PublicKey, object []byte) (manifest, error) {
	var verified manifest
	encoded, signed, found := bytes.Cut(object, []byte("\n"))
	if !found {
		return verified, errors.New("the latest object lacks a signature line")
	}
	signature, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		return verified, errors.New("the latest object's signature must be base64")
	}
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return verified, errors.New("the manifest's signature fails to verify")
	}
	decoder := json.NewDecoder(bytes.NewReader(signed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&verified); err != nil {
		return verified, err
	}
	if err := requireOneBootFile(verified.UKI != nil, verified.Kernel != nil); err != nil {
		return verified, err
	}
	for _, file := range []*releaseFile{&verified.Image, verified.UKI, verified.Kernel, verified.SignedPCRPolicy} {
		if file == nil {
			continue
		}
		if file.Size <= 0 || int64(len(file.Chunks)) != (file.Size+chunkSize-1)/chunkSize {
			return verified, errors.New("the manifest's chunks must cover its size")
		}
	}
	return verified, nil
}

func readPublicKey[K any](file string) (K, error) {
	var none K
	text, err := os.ReadFile(file)
	if err != nil {
		return none, err
	}
	block, _ := pem.Decode(text)
	if block == nil {
		return none, fmt.Errorf("%s lacks a PEM block", file)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return none, err
	}
	key, ok := parsed.(K)
	if !ok {
		return none, fmt.Errorf("%s holds a %T", file, parsed)
	}
	return key, nil
}
