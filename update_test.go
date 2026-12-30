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
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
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

// newInstallation is a VM that runs release 5 from root-b. other is the release in root-a, whose entry follows
// root-b's in BootOrder, and 0 leaves root-a empty.
func newInstallation(t *testing.T, other uint64) installation {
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
		espLocation: espLocation{number: 1, start: 2048, size: 4096, guid: "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"},
		variables:   efiVariables(filepath.Join(directory, "variables"))}
	files := map[string]string{kernelFile("root-b"): "kernel 5", defaultBootFile: "kernel 5", signedPCRPolicyPath(5): "policy 5"}
	order := []uint16{0xA001, 3}
	entries := map[string]uint64{"root-b": 5}
	if other != 0 {
		entries["root-a"] = other
		order = []uint16{0xA001, 0xA000, 3}
		files[kernelFile("root-a")] = "other kernel"
		files[signedPCRPolicyPath(other)] = "other policy"
	}
	for name, number := range entries {
		option, err := loadOption(number, vm.espLocation, kernelFile(name))
		if err != nil {
			t.Fatal(err)
		}
		if err := vm.variables.write(entryVariable(name), option); err != nil {
			t.Fatal(err)
		}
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
	// A case's slots are the slot entries that exist afterward, and its policies are the releases whose signed PCR
	// policy the ESP holds afterward.
	for _, test := range []struct {
		name      string
		other     uint64
		release   uint64
		alter     func(memory)
		installed bool
		failure   string
		order     []uint16
		slots     []string
		kernel    string
		written   int
		policies  []uint64
	}{
		{name: "newer", other: 4, release: 6, installed: true, order: []uint16{0xA000, 3}, slots: []string{"root-a"}, kernel: "kernel", written: len(image), policies: []uint64{5, 6}},
		{name: "first update", release: 6, installed: true, order: []uint16{0xA000, 3}, slots: []string{"root-a"}, kernel: "kernel", written: len(image), policies: []uint64{5, 6}},
		{name: "installed before", other: 6, release: 6, installed: true, order: []uint16{0xA000, 3}, slots: []string{"root-a"}, kernel: "kernel", written: len(image), policies: []uint64{5, 6}},
		{name: "older", release: 4, order: []uint16{0xA001, 3}, slots: []string{"root-b"}, policies: []uint64{5}},
		{name: "same", release: 5, order: []uint16{0xA001, 3}, slots: []string{"root-b"}, policies: []uint64{5}},
		{name: "another key", other: 4, release: 6, alter: func(m memory) {
			release(t, m, other, 6, image, kernel)
		}, failure: "fails to verify", order: []uint16{0xA001, 0xA000, 3}, slots: []string{"root-a", "root-b"}, kernel: "other kernel", policies: []uint64{4, 5}},
		{name: "changed manifest", release: 6, alter: func(m memory) {
			m[latestObject] = bytes.Replace(m[latestObject], []byte(`"release":6`), []byte(`"release":9`), 1)
		}, failure: "fails to verify", order: []uint16{0xA001, 3}, slots: []string{"root-b"}, policies: []uint64{5}},
		{name: "changed build time", release: 6, alter: func(m memory) {
			m[latestObject] = bytes.Replace(m[latestObject], []byte(`"build_time":"2`), []byte(`"build_time":"3`), 1)
		}, failure: "fails to verify", order: []uint16{0xA001, 3}, slots: []string{"root-b"}, policies: []uint64{5}},
		{name: "changed second chunk", other: 4, release: 6, alter: func(m memory) {
			m[objectName(6, "image")] = append(bytes.Clone(image[:len(image)-1]), 'X')
		}, failure: "a chunk 1 whose hash differs", order: []uint16{0xA001, 3}, slots: []string{"root-b"}, written: chunkSize, policies: []uint64{5}},
		{name: "changed kernel", release: 6, alter: func(m memory) {
			m[objectName(6, "kernel")] = []byte("KERNEL")
		}, failure: "a chunk 0 whose hash differs", order: []uint16{0xA001, 3}, slots: []string{"root-b"}, written: len(image), policies: []uint64{5, 6}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bucket := memory{}
			release(t, bucket, key, test.release, image, kernel)
			if test.alter != nil {
				test.alter(bucket)
			}
			vm := newInstallation(t, test.other)
			installed, err := vm.install(bucket, &key.PublicKey, time.Now())
			if test.failure == "" && err != nil || test.failure != "" && (err == nil || !strings.Contains(err.Error(), test.failure)) {
				t.Fatalf("error %v, want %q", err, test.failure)
			}
			if installed != test.installed {
				t.Errorf("installed %v", installed)
			}
			order, err := vm.variables.bootOrder()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(order, test.order) {
				t.Errorf("BootOrder %04X, want %04X", order, test.order)
			}
			var slots []string
			for _, name := range slotNames {
				if _, exists, err := vm.variables.read(entryVariable(name)); err != nil {
					t.Fatal(err)
				} else if exists {
					slots = append(slots, name)
				}
			}
			if !slices.Equal(slots, test.slots) {
				t.Errorf("entries of %v, want %v", slots, test.slots)
			}
			if got := fileContent(t, vm, kernelFile("root-a")); got != test.kernel {
				t.Errorf("root-a's kernel %q, want %q", got, test.kernel)
			}
			booted := "kernel 5"
			if test.installed {
				booted = "kernel"
			}
			if got := fileContent(t, vm, defaultBootFile); got != booted {
				t.Errorf("the default boot file holds %q, want %q", got, booted)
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

// TestBuildTime checks that the manifest command writes the clock's time, and that a signed manifest without a
// build time is refused.
func TestBuildTime(t *testing.T) {
	key := newKey(t)
	bucket := memory{}
	before := time.Now().Truncate(time.Second)
	release(t, bucket, key, 6, []byte("image"), []byte("kernel"))
	after := time.Now()
	written, err := verifyLatest(&key.PublicKey, bucket[latestObject])
	if err != nil {
		t.Fatal(err)
	}
	if written.BuildTime.Before(before) || written.BuildTime.After(after) {
		t.Errorf("the manifest's build time %s lies outside %s to %s", written.BuildTime, before, after)
	}
	_, signed, _ := bytes.Cut(bucket[latestObject], []byte("\n"))
	var members map[string]json.RawMessage
	if err := json.Unmarshal(signed, &members); err != nil {
		t.Fatal(err)
	}
	delete(members, "build_time")
	without, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(without)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	object := append([]byte(base64.StdEncoding.EncodeToString(signature)+"\n"), without...)
	if _, err := verifyLatest(&key.PublicKey, object); err == nil || !strings.Contains(err.Error(), "lacks its build time") {
		t.Errorf("a manifest without a build time: %v", err)
	}
}

// TestLatestAge checks the warning on each side of 3 days, for the running release and for one that update installs.
func TestLatestAge(t *testing.T) {
	key := newKey(t)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, test := range []struct {
		name      string
		release   uint64
		age       time.Duration
		installed bool
		warned    bool
	}{
		{"the running release at 3 days", 5, 72 * time.Hour, false, false},
		{"the running release past 3 days", 5, 72*time.Hour + time.Second, false, true},
		{"a newer release at 3 days", 6, 72 * time.Hour, true, false},
		{"a newer release past 3 days", 6, 72*time.Hour + time.Second, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			bucket := memory{}
			release(t, bucket, key, test.release, []byte("image"), []byte("kernel"))
			newest, err := verifyLatest(&key.PublicKey, bucket[latestObject])
			if err != nil {
				t.Fatal(err)
			}
			logged.Reset()
			installed, err := newInstallation(t, 0).install(bucket, &key.PublicKey, newest.BuildTime.Add(test.age))
			if err != nil || installed != test.installed {
				t.Errorf("installed %v, %v", installed, err)
			}
			if warned := strings.Contains(logged.String(), "warning: release"); warned != test.warned {
				t.Errorf("warned %v in the log %q", warned, logged.String())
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

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

// TestRoleBucket checks which bucket's host a request names.
func TestRoleBucket(t *testing.T) {
	for role, host := range map[string]string{"vm": "releases.s3.us-east-2.amazonaws.com", "test-vm": "test-releases.s3.us-east-2.amazonaws.com"} {
		var requested string
		source := newBucket(configuration{Bucket: "releases", RoleBuckets: map[string]string{"test-vm": "test-releases"}})
		source.client.Transport = roundTrip(func(request *http.Request) (*http.Response, error) {
			status, body := http.StatusOK, ""
			switch request.URL.Path {
			case "/latest/meta-data/placement/region":
				body = "us-east-2"
			case "/latest/meta-data/iam/security-credentials/":
				body = role
			case "/latest/meta-data/iam/security-credentials/" + role:
				body = `{"AccessKeyId":"a","SecretAccessKey":"b","Token":"c"}`
			case "/latest":
				requested, status = request.URL.Host, http.StatusPartialContent
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		if _, err := source.get(latestObject, 0, 4); err != nil || requested != host {
			t.Errorf("role %s reads from %q, %v", role, requested, err)
		}
	}
}

func TestReleaseSocket(t *testing.T) {
	bucket := memory{"releases/6/image": []byte("0123456789")}
	path := filepath.Join(t.TempDir(), "socket")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() { _ = http.Serve(listener, releaseHandler(bucket)) }()
	source := newReleaseSocket(path)
	data, err := source.get("releases/6/image", 2, 5)
	if err != nil || string(data) != "23456" {
		t.Errorf("get = %q, %v", data, err)
	}
	if data, err = source.get("releases/6/image", 0, readLimit); err != nil || string(data) != "0123456789" {
		t.Errorf("get of the longest read = %q, %v", data, err)
	}
	for name, read := range map[string]struct {
		object         string
		offset, length int64
		message        string
	}{
		"missing object":  {"releases/7/image", 0, 1, "missing object releases/7/image"},
		"negative offset": {"releases/6/image", -1, 1, "400 Bad Request"},
		"long read":       {"releases/6/image", 0, readLimit + 1, "400 Bad Request"},
	} {
		if _, err := source.get(read.object, read.offset, read.length); err == nil || !strings.Contains(err.Error(), read.message) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Another device than the temporary directory's fails the ESP's check. The directory's own device passes that check,
// and the plain directory fails the efivarfs check.
func TestCheckMounts(t *testing.T) {
	directory := t.TempDir()
	var status syscall.Stat_t
	if err := syscall.Stat(directory, &status); err != nil {
		t.Fatal(err)
	}
	here := deviceNumber(status.Dev)
	for _, checked := range []struct {
		device, refusal string
	}{{"259:1", "holds no mount of the ESP"}, {here, "holds no mount of efivarfs"}} {
		err := checkMounts(partition{deviceNumber: checked.device}, directory, efiVariables(directory))
		if err == nil || !strings.Contains(err.Error(), checked.refusal) {
			t.Errorf("checkMounts with device %s returned %v", checked.device, err)
		}
	}
}

func TestLinkSlotDevices(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "links")
	partitions := []partition{{label: "root-a", diskName: "nvme0n1", devicePath: "/dev/nvme0n1p2"},
		{label: "root-b", diskName: "nvme0n1", devicePath: "/dev/nvme0n1p3"},
		{label: "root-b", diskName: "nvme1n1", devicePath: "/dev/nvme1n1p3"}}
	if err := linkSlotDevices(directory, "nvme0n1", partitions); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"disk": "/dev/nvme0n1", "root-a": "/dev/nvme0n1p2", "root-b": "/dev/nvme0n1p3"} {
		if linked, err := os.Readlink(filepath.Join(directory, name)); linked != target {
			t.Errorf("%s links to %q, %v", name, linked, err)
		}
	}
	if err := linkSlotDevices(t.TempDir(), "nvme1n1", partitions); err == nil {
		t.Error("a disk without root-a was linked")
	}
}
