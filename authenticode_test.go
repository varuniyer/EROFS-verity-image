package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// testPE returns a PE32+ file of one header page and two sections of 512 bytes, followed by 8 bytes.
func testPE() []byte {
	file := make([]byte, 3*512+8)
	copy(file, "MZ")
	binary.LittleEndian.PutUint32(file[0x3c:], 0x40)
	copy(file[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(file[0x44:], 0xaa64) // the machine, arm64
	binary.LittleEndian.PutUint16(file[0x46:], 2)      // sections
	binary.LittleEndian.PutUint16(file[0x54:], 240)    // the optional header's size
	optional := file[0x58:]
	binary.LittleEndian.PutUint16(optional, 0x20b)
	binary.LittleEndian.PutUint32(optional[60:], 512) // SizeOfHeaders
	binary.LittleEndian.PutUint32(optional[108:], 16) // NumberOfRvaAndSizes
	for index, offset := range []uint32{512, 1024} {
		section := file[0x58+240+40*index:]
		copy(section, ".text")
		binary.LittleEndian.PutUint32(section[16:], 512)
		binary.LittleEndian.PutUint32(section[20:], offset)
	}
	return file
}

func TestAuthenticodeDigest(t *testing.T) {
	digest := func(file []byte) []byte {
		t.Helper()
		sum, err := authenticodeDigest(file)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	signed := digest(testPE())
	const checksum, entry = 0x58 + 64, 0x58 + 144
	for offset := range testPE() {
		changed := testPE()
		changed[offset] ^= 1
		sum, err := authenticodeDigest(changed)
		if (offset < checksum || offset >= checksum+4 && offset < entry || offset >= entry+8) && err == nil && bytes.Equal(sum, signed) {
			t.Errorf("a change at %d leaves the digest", offset)
		}
		if offset >= checksum && offset < checksum+4 && !bytes.Equal(sum, signed) {
			t.Errorf("a change of the checksum at %d changes the digest", offset)
		}
	}
	// A certificate table appended and named by its directory entry stays outside the digest.
	certified := append(testPE(), "certificates...."...)
	binary.LittleEndian.PutUint32(certified[entry:], uint32(len(testPE())))
	binary.LittleEndian.PutUint32(certified[entry+4:], 16)
	if !bytes.Equal(digest(certified), signed) {
		t.Error("a certificate table changes the digest")
	}
	gap := testPE()
	binary.LittleEndian.PutUint32(gap[0x58+240+40+20:], 1028)
	if _, err := authenticodeDigest(gap); err == nil {
		t.Error("accepted a gap between sections")
	}
}
