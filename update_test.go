package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// memory is a bucket in memory, whose get fails for a missing object.
type memory map[string][]byte

func (m memory) get(object string, offset, length int64) ([]byte, error) {
	content, found := m[object]
	if !found || offset > int64(len(content)) {
		return nil, fmt.Errorf("missing object %s", object)
	}
	return bytes.Clone(content[offset:min(offset+length, int64(len(content)))]), nil
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// release puts a release into the bucket through the manifest and latest commands.
func release(t *testing.T, bucket memory, key *ecdsa.PrivateKey, number uint64, image, kernel []byte) {
	t.Helper()
	directory := t.TempDir()
	file := func(name string, content []byte) string {
		path := filepath.Join(directory, name)
		if content != nil {
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	policy := []byte("policy of " + string(kernel))
	if err := writeManifest([]string{"-release", fmt.Sprint(number), "-image", file("image", image), "-kernel", file("kernel", kernel), "-signed-pcr-policy", file("signed-pcr-policy", policy), "-output", file("manifest", nil)}); err != nil {
		t.Fatal(err)
	}
	signed, err := os.ReadFile(file("manifest", nil))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeLatest([]string{"-manifest", file("manifest", nil), "-signature", file("signature", []byte(base64.StdEncoding.EncodeToString(signature)+"\n")),
		"-public-key", file("image.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})), "-output", file("latest", nil)}); err != nil {
		t.Fatal(err)
	}
	if bucket[latestObject], err = os.ReadFile(file("latest", nil)); err != nil {
		t.Fatal(err)
	}
	bucket[objectName(number, "image")], bucket[objectName(number, "kernel")] = image, kernel
	bucket[objectName(number, "signed-pcr-policy")] = policy
}

// newInstallation is a VM that runs release 5 from root-b. passed puts root-b's entry first in BootOrder, and
// other describes root-a's entry, which is absent for nil.
func newInstallation(t *testing.T, passed bool, other *slotEntry) installation {
	directory := t.TempDir()
	for _, name := range []string{imageDirectory, "EFI/BOOT", "variables"} {
		if err := os.MkdirAll(filepath.Join(directory, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	slot := filepath.Join(directory, "slot")
	if err := os.WriteFile(slot, bytes.Repeat([]byte{'o'}, 3*chunkSize), 0o600); err != nil {
		t.Fatal(err)
	}
	vm := installation{running: 5, runningSlot: "root-b", unusedSlot: "root-a", unusedSlotDevice: slot, esp: directory,
		espLocation: espLocation{partitionNumber: 1, start: 2048, size: 4096, guid: "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"},
		variables:   efiVariables(filepath.Join(directory, "variables"))}
	files := map[string]string{kernelFile("root-b"): "kernel 5", defaultBootFile: "kernel 4", signedPCRPolicyPath(5): "policy 5"}
	order := []uint16{3}
	if err := vm.writeEntry("root-b", slotEntry{release: 5}); err != nil {
		t.Fatal(err)
	}
	if other != nil {
		if err := vm.writeEntry("root-a", *other); err != nil {
			t.Fatal(err)
		}
		files[kernelFile("root-a")] = "other kernel"
		files[signedPCRPolicyPath(other.release)] = "other policy"
	}
	if passed {
		order = []uint16{0xA001, 0xA000, 3}
	} else if other != nil {
		order = []uint16{0xA000, 3}
	}
	if err := vm.variables.setBootOrder(order); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return vm
}

// state returns what the firmware reads: BootOrder, BootNext, and root-a's entry.
func state(t *testing.T, vm installation) (order []uint16, next []byte, other *slotEntry) {
	t.Helper()
	order, err := vm.variables.bootOrder()
	if err != nil {
		t.Fatal(err)
	}
	if next, _, err = vm.variables.read("BootNext"); err != nil {
		t.Fatal(err)
	}
	entry, exists, err := vm.entry("root-a")
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		other = &entry
	}
	return order, next, other
}

func fileContent(t *testing.T, vm installation, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(vm.esp, name))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestInstall(t *testing.T) {
	key, other := newKey(t), newKey(t)
	image := bytes.Repeat([]byte("image"), chunkSize/4)
	kernel := []byte("kernel")
	trialNext := []byte{0x00, 0xA0}
	// A case's policies are the releases whose signed PCR policy the ESP holds afterward.
	for _, test := range []struct {
		name     string
		running  bool // whether the running release is still on trial
		other    *slotEntry
		release  uint64
		alter    func(memory)
		reboot   bool
		failure  string
		order    []uint16
		next     []byte
		after    *slotEntry
		kernel   string
		written  int
		policies []uint64
	}{
		{name: "newer", other: &slotEntry{release: 4}, release: 6, reboot: true, order: []uint16{0xA001, 3}, next: trialNext, after: &slotEntry{6, 2}, kernel: "kernel", written: len(image), policies: []uint64{5, 6}},
		{name: "older", policies: []uint64{5}, release: 4, order: []uint16{0xA001, 0xA000, 3}},
		{name: "same", policies: []uint64{5}, release: 5, order: []uint16{0xA001, 0xA000, 3}},
		{name: "running on trial", policies: []uint64{4, 5}, running: true, other: &slotEntry{release: 4}, release: 6, order: []uint16{0xA000, 3}, after: &slotEntry{release: 4}, kernel: "other kernel"},
		{name: "failed every boot", policies: []uint64{5, 6}, other: &slotEntry{release: 6}, release: 6, order: []uint16{0xA001, 0xA000, 3}, after: &slotEntry{release: 6}, kernel: "other kernel"},
		{name: "back after a failed try", policies: []uint64{5, 6}, other: &slotEntry{6, 2}, release: 6, reboot: true, order: []uint16{0xA001, 0xA000, 3}, next: trialNext, after: &slotEntry{6, 1}, kernel: "other kernel"},
		{name: "after a failed release", other: &slotEntry{release: 6}, release: 7, reboot: true, order: []uint16{0xA001, 3}, next: trialNext, after: &slotEntry{7, 2}, kernel: "kernel", written: len(image), policies: []uint64{5, 7}},
		{name: "another key", policies: []uint64{4, 5}, other: &slotEntry{release: 4}, release: 6, alter: func(m memory) {
			release(t, m, other, 6, image, kernel)
		}, failure: "fails to verify", order: []uint16{0xA001, 0xA000, 3}, after: &slotEntry{release: 4}, kernel: "other kernel"},
		{name: "changed manifest", policies: []uint64{5}, release: 6, alter: func(m memory) {
			m[latestObject] = bytes.Replace(m[latestObject], []byte(`"release":6`), []byte(`"release":9`), 1)
		}, failure: "fails to verify", order: []uint16{0xA001, 0xA000, 3}},
		{name: "changed second chunk", policies: []uint64{5}, other: &slotEntry{release: 4}, release: 6, alter: func(m memory) {
			m[objectName(6, "image")] = append(bytes.Clone(image[:len(image)-1]), 'X')
		}, failure: "a chunk 1 whose hash differs", order: []uint16{0xA001, 3}, written: chunkSize},
		{name: "changed kernel", policies: []uint64{5, 6}, release: 6, alter: func(m memory) {
			m[objectName(6, "kernel")] = []byte("KERNEL")
		}, failure: "a chunk 0 whose hash differs", order: []uint16{0xA001, 3}, written: len(image)},
	} {
		t.Run(test.name, func(t *testing.T) {
			bucket := memory{}
			release(t, bucket, key, test.release, image, kernel)
			if test.alter != nil {
				test.alter(bucket)
			}
			vm := newInstallation(t, !test.running, test.other)
			reboot, err := vm.install(bucket, &key.PublicKey)
			if test.failure == "" && err != nil || test.failure != "" && (err == nil || !strings.Contains(err.Error(), test.failure)) {
				t.Fatalf("error %v, want %q", err, test.failure)
			}
			if reboot != test.reboot {
				t.Errorf("reboot %v", reboot)
			}
			order, next, after := state(t, vm)
			if !slices.Equal(order, test.order) || !bytes.Equal(next, test.next) {
				t.Errorf("BootOrder %04X and BootNext %x, want %04X and %x", order, next, test.order, test.next)
			}
			if (after == nil) != (test.after == nil) || after != nil && *after != *test.after {
				t.Errorf("root-a's entry %+v, want %+v", after, test.after)
			}
			if got := fileContent(t, vm, kernelFile("root-a")); got != test.kernel {
				t.Errorf("root-a's kernel %q, want %q", got, test.kernel)
			}
			for number := uint64(4); number <= 7; number++ {
				if got := fileContent(t, vm, signedPCRPolicyPath(number)) != ""; got != slices.Contains(test.policies, number) {
					t.Errorf("release %d's signed PCR policy is present: %v", number, got)
				}
			}
			slot, err := os.ReadFile(vm.unusedSlotDevice)
			if err != nil {
				t.Fatal(err)
			}
			want := bytes.Repeat([]byte{'o'}, 3*chunkSize)
			copy(want, image[:test.written])
			if !bytes.Equal(slot, want) {
				t.Errorf("the slot holds other bytes than the first %d of the image over its old content", test.written)
			}
		})
	}
}

func TestMarkPassed(t *testing.T) {
	for _, test := range []struct {
		name  string
		other *slotEntry
		order []uint16
	}{
		{name: "first release", order: []uint16{0xA001, 3}},
		{name: "older release kept", other: &slotEntry{release: 4}, order: []uint16{0xA001, 0xA000, 3}},
		{name: "newer release left out", other: &slotEntry{6, 1}, order: []uint16{0xA001, 3}},
	} {
		t.Run(test.name, func(t *testing.T) {
			vm := newInstallation(t, false, test.other)
			if onTrial, err := vm.onTrial(); err != nil || !onTrial {
				t.Fatalf("on trial %v, %v", onTrial, err)
			}
			if err := vm.markPassed(); err != nil {
				t.Fatal(err)
			}
			if onTrial, err := vm.onTrial(); err != nil || onTrial {
				t.Errorf("on trial %v after markPassed, %v", onTrial, err)
			}
			if order, _, _ := state(t, vm); !slices.Equal(order, test.order) {
				t.Errorf("BootOrder %04X, want %04X", order, test.order)
			}
			if got := fileContent(t, vm, defaultBootFile); got != "kernel 5" {
				t.Errorf("the default boot file holds %q", got)
			}
		})
	}
}

// TestBucket runs the bucket against a stand-in for IMDS and S3.
func TestBucket(t *testing.T) {
	object := []byte("0123456789")
	var authorization, token string
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/latest/api/token":
			fmt.Fprint(response, "imds-token")
		case "/latest/meta-data/placement/region":
			fmt.Fprint(response, "us-east-2")
		case "/latest/meta-data/iam/security-credentials/":
			fmt.Fprint(response, "vm")
		case "/latest/meta-data/iam/security-credentials/vm":
			json.NewEncoder(response).Encode(map[string]string{"AccessKeyId": "AKIA", "SecretAccessKey": "secret/+=", "Token": "session+/="})
		case "/latest":
			authorization, token = request.Header.Get("Authorization"), request.Header.Get("X-Amz-Security-Token")
			http.ServeContent(response, request, "latest", time.Time{}, bytes.NewReader(object))
		case "/redirect":
			http.Redirect(response, request, "/latest", http.StatusTemporaryRedirect)
		case "/whole":
			response.Write(object)
		case "/long":
			response.WriteHeader(http.StatusPartialContent)
			response.Write(object)
		default:
			http.NotFound(response, request)
		}
	}))
	defer server.Close()
	source := newBucket(configuration{Endpoint: &server.URL, Metadata: &server.URL})
	got, err := source.get("latest", 2, 4)
	if err != nil || string(got) != "2345" {
		t.Fatalf("%q, %v", got, err)
	}
	if !strings.HasPrefix(authorization, "AWS4-HMAC-SHA256 Credential=AKIA/") || !strings.Contains(authorization, "/us-east-2/s3/aws4_request") || token != "session+/=" {
		t.Errorf("Authorization %q, token %q", authorization, token)
	}
	if got, err := source.get("latest", 0, 100); err != nil || string(got) != "0123456789" {
		t.Errorf("a range past the end: %q, %v", got, err)
	}
	for name, failure := range map[string]string{"missing": "404", "redirect": "307", "whole": "200 OK", "long": "longer than the 4 bytes"} {
		if _, err := source.get(name, 0, 4); err == nil || !strings.Contains(err.Error(), failure) {
			t.Errorf("%s: error %v, want %q", name, err, failure)
		}
	}
	untrusted := httptest.NewTLSServer(http.NotFoundHandler())
	defer untrusted.Close()
	source = newBucket(configuration{Endpoint: &untrusted.URL, Metadata: &server.URL})
	if _, err := source.get("latest", 0, 4); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("a certificate outside the CA bundle: %v", err)
	}
}
