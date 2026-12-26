package efi_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/varuniyer/EROFS-verity-image/internal/efi"
	"github.com/varuniyer/EROFS-verity-image/internal/efi/efitest"
)

func TestAuthenticodeDigest(t *testing.T) {
	digest := func(file []byte) []byte {
		t.Helper()
		sum, err := efi.AuthenticodeDigest(file)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	signed := digest(efitest.PE())
	const checksum, entry = 0x58 + 64, 0x58 + 144
	for offset := range efitest.PE() {
		changed := efitest.PE()
		changed[offset] ^= 1
		sum, err := efi.AuthenticodeDigest(changed)
		if (offset < checksum || offset >= checksum+4 && offset < entry || offset >= entry+8) && err == nil && bytes.Equal(sum, signed) {
			t.Errorf("a change at %d leaves the digest", offset)
		}
		if offset >= checksum && offset < checksum+4 && !bytes.Equal(sum, signed) {
			t.Errorf("a change of the checksum at %d changes the digest", offset)
		}
	}
	// A certificate table appended and named by its directory entry stays outside the digest.
	certified := append(efitest.PE(), "certificates...."...)
	binary.LittleEndian.PutUint32(certified[entry:], uint32(len(efitest.PE())))
	binary.LittleEndian.PutUint32(certified[entry+4:], 16)
	if !bytes.Equal(digest(certified), signed) {
		t.Error("a certificate table changes the digest")
	}
	gap := efitest.PE()
	binary.LittleEndian.PutUint32(gap[0x58+240+40+20:], 1028)
	if _, err := efi.AuthenticodeDigest(gap); err == nil {
		t.Error("accepted a gap between sections")
	}
}
