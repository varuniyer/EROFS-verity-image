package uefivars

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"testing"
	"time"
)

// testdata holds a throwaway certificate and the serialized variables that virt-fw-vars 26.12 wrote for it with
// --set-pk, --add-kek, --add-db, and --secure-boot at the test's time.
func TestEncodeHoldsVirtFwVarsStore(t *testing.T) {
	certificate, err := os.ReadFile("testdata/certificate.der")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/virt-fw-vars.store")
	if err != nil {
		t.Fatal(err)
	}
	data, err := base64.StdEncoding.DecodeString(Encode(certificate, "6e0c3a2a-58c5-4b0b-9d2f-7b7a3c1f4e11", time.Date(2026, 12, 24, 0, 15, 12, 0, time.UTC)))
	if err != nil {
		t.Fatal(err)
	}
	// The format requires these three header fields of any store, and virt-fw-vars.store holds only the serialized variables.
	if string(data[:8]) != "AMZNUEFI" || binary.LittleEndian.Uint32(data[8:]) != crc32.Checksum(data[12:], crc32.MakeTable(crc32.Castagnoli)) ||
		binary.LittleEndian.Uint32(data[12:]) != 0 {
		t.Fatalf("the header is %x", data[:16])
	}
	reader, err := zlib.NewReader(bytes.NewReader(data[16:]))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("the serialized variables differ from virt-fw-vars' (%v): %d bytes, want %d", err, len(got), len(want))
	}
}
