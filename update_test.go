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
func release(t *testing.T, bucket memory, key *ecdsa.PrivateKey, number uint64, image, uki []byte) {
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
	if err := writeManifest([]string{"-release", fmt.Sprint(number), "-image", file("image", image), "-uki", file("uki", uki), "-output", file("manifest", nil)}); err != nil {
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
	bucket[objectName(number, "image")], bucket[objectName(number, "uki")] = image, uki
}

// newInstallation is a VM that runs release 5 from its other slot, with the named ESP entries.
func newInstallation(t *testing.T, entries ...string) installation {
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, entryDirectory), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range entries {
		if err := os.WriteFile(filepath.Join(directory, entryDirectory, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	slot := filepath.Join(directory, "slot")
	if err := os.WriteFile(slot, bytes.Repeat([]byte{'o'}, 3*chunkSize), 0o600); err != nil {
		t.Fatal(err)
	}
	return installation{running: 5, esp: directory, unusedSlot: slot}
}

func entryFiles(t *testing.T, esp string) []string {
	files, err := os.ReadDir(filepath.Join(esp, entryDirectory))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, file := range files {
		names = append(names, file.Name())
	}
	return names
}

func TestInstall(t *testing.T) {
	key, other := newKey(t), newKey(t)
	image := bytes.Repeat([]byte("image"), chunkSize/4)
	uki := []byte("uki")
	for _, test := range []struct {
		name    string
		entries []string
		release uint64
		alter   func(memory)
		reboot  bool
		failure string
		after   []string
		written int
	}{
		{name: "newer", entries: []string{"image-5.efi", "image-4.efi"}, release: 6, reboot: true, after: []string{"image-5.efi", "image-6+3.efi"}, written: len(image)},
		{name: "older", entries: []string{"image-5.efi"}, release: 4, after: []string{"image-5.efi"}},
		{name: "same", entries: []string{"image-5.efi"}, release: 5, after: []string{"image-5.efi"}},
		{name: "running on trial", entries: []string{"image-5+2-1.efi", "image-4.efi"}, release: 6, after: []string{"image-4.efi", "image-5+2-1.efi"}},
		{name: "failed every boot", entries: []string{"image-5.efi", "image-6+0-3.efi"}, release: 6, after: []string{"image-5.efi", "image-6+0-3.efi"}},
		{name: "installed, not booted", entries: []string{"image-5.efi", "image-6+3.efi"}, release: 6, reboot: true, after: []string{"image-5.efi", "image-6+3.efi"}},
		{name: "after a failed release", entries: []string{"image-5.efi", "image-6+0-3.efi"}, release: 7, reboot: true, after: []string{"image-5.efi", "image-7+3.efi"}, written: len(image)},
		{name: "another key", entries: []string{"image-5.efi", "image-4.efi"}, release: 6, alter: func(m memory) {
			release(t, m, other, 6, image, uki)
		}, failure: "fails to verify", after: []string{"image-4.efi", "image-5.efi"}},
		{name: "changed manifest", entries: []string{"image-5.efi"}, release: 6, alter: func(m memory) {
			m[latestObject] = bytes.Replace(m[latestObject], []byte(`"release":6`), []byte(`"release":9`), 1)
		}, failure: "fails to verify", after: []string{"image-5.efi"}},
		{name: "changed second chunk", entries: []string{"image-5.efi", "image-4.efi"}, release: 6, alter: func(m memory) {
			m[objectName(6, "image")] = append(bytes.Clone(image[:len(image)-1]), 'X')
		}, failure: "a chunk 1 whose hash differs", after: []string{"image-5.efi"}, written: chunkSize},
		{name: "changed UKI", entries: []string{"image-5.efi"}, release: 6, alter: func(m memory) {
			m[objectName(6, "uki")] = []byte("UKI")
		}, failure: "a chunk 0 whose hash differs", after: []string{"image-5.efi"}, written: len(image)},
	} {
		t.Run(test.name, func(t *testing.T) {
			bucket := memory{}
			release(t, bucket, key, test.release, image, uki)
			if test.alter != nil {
				test.alter(bucket)
			}
			vm := newInstallation(t, test.entries...)
			reboot, err := vm.install(bucket, &key.PublicKey)
			if test.failure == "" && err != nil || test.failure != "" && (err == nil || !strings.Contains(err.Error(), test.failure)) {
				t.Fatalf("error %v, want %q", err, test.failure)
			}
			if reboot != test.reboot {
				t.Errorf("reboot %v", reboot)
			}
			if got := entryFiles(t, vm.esp); !slices.Equal(got, test.after) {
				t.Errorf("entries %v, want %v", got, test.after)
			}
			slot, err := os.ReadFile(vm.unusedSlot)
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
