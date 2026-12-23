package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// swtpmConnection reads one whole response from swtpm's socket, as the kernel's device does in one read.
type swtpmConnection struct{ net.Conn }

func (c swtpmConnection) Read(to []byte) (int, error) {
	if _, err := io.ReadFull(c.Conn, to[:10]); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint32(to[2:]))
	_, err := io.ReadFull(c.Conn, to[10:length])
	return length, err
}

// startTPM runs a software TPM for the test and points tpmDevice at it.
func startTPM(t *testing.T) {
	if _, err := exec.LookPath("swtpm"); err != nil {
		t.Skip("swtpm is absent")
	}
	directory := t.TempDir()
	socket := filepath.Join(directory, "tpm")
	command := exec.Command("swtpm", "socket", "--tpm2", "--tpmstate", "dir="+directory, "--flags", "startup-clear",
		"--server", "type=unixio,path="+socket, "--ctrl", "type=unixio,path="+socket+".control")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { command.Process.Kill(); command.Wait() })
	previous := tpmDevice
	t.Cleanup(func() { tpmDevice = previous })
	tpmDevice = func() (io.ReadWriteCloser, error) {
		for attempt := 0; ; attempt++ {
			connection, err := net.Dial("unix", socket)
			if err == nil {
				return swtpmConnection{connection}, nil
			}
			if attempt > 100 {
				return nil, err
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// TestSealedKey seals a key, unseals it under a signed policy, and checks that the TPM refuses it after the
// boot phase, under a later counter, and under another signature.
func TestSealedKey(t *testing.T) {
	startTPM(t)
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKIXPublicKey(&signer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	previous := configurationDirectory
	t.Cleanup(func() { configurationDirectory = previous })
	configurationDirectory = t.TempDir()
	if err := os.WriteFile(configurationDirectory+"/pcr.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded}), 0o600); err != nil {
		t.Fatal(err)
	}
	connection, err := openTPM()
	if err != nil {
		t.Fatal(err)
	}
	defer connection.close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		must(connection.lockHierarchy(tpmLockout))
	}
	must(connection.defineCounter())
	count, err := connection.readCounter()
	must(err)
	release := count + 1
	key := make([]byte, volumeKeySize)
	rand.Read(key)
	must(sealKey(connection, key))
	must(connection.lockHierarchy(tpmOwner))
	present, err := connection.hasHandle(sealedKeyHandle)
	must(err)
	if !present {
		t.Fatal("the sealed key's handle is absent")
	}

	// The policy names PCR 4 as one extension of zeros with the unlock phase leaves it.
	branch := bootPCRPolicy(extendWith(make([]byte, sha256.Size), unlockPhase))
	policy := pcrPolicy{Release: release}
	for range policyBranches {
		policy.Branches = append(policy.Branches, branch)
	}
	sign := func(by *rsa.PrivateKey) []byte {
		approved, err := approvedPolicy(policy.Branches, release)
		must(err)
		digest := sha256.Sum256(approved)
		signature, err := rsa.SignPKCS1v15(nil, by, crypto.SHA256, digest[:])
		must(err)
		return signature
	}
	policy.Signature = sign(signer)

	must(connection.extendPCR(bootPCR, unlockPhase))
	unsealed, err := unsealKey(connection, release, policy)
	must(err)
	if !bytes.Equal(unsealed, key) {
		t.Fatalf("unsealed %d other bytes", len(unsealed))
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	forged := policy
	forged.Signature = sign(other)
	if _, err := unsealKey(connection, release, forged); err == nil {
		t.Error("unsealed under another key's signature")
	}
	must(connection.raiseCounter(release + 1))
	if _, err := unsealKey(connection, release, policy); err == nil {
		t.Error("unsealed under a counter past the release")
	}
	must(connection.extendPCR(bootPCR, "sysinit"))
	policy.Release, release = release+1, release+1
	policy.Signature = sign(signer)
	if _, err := unsealKey(connection, release, policy); err == nil {
		t.Error("unsealed after the boot phase")
	}
}
