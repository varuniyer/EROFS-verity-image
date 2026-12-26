// Package efi holds the UEFI and PE formats that the tool and its tests share.
package efi

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// GlobalVariable is the vendor GUID of the boot variables and the platform's keys.
const GlobalVariable = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

// A UEFI variable's attributes are bits: 1 is non-volatile, 2 is boot service access, and 4 is runtime access.
const RuntimeVariable, SetupVariable = 1 | 2 | 4, 1 | 2

// Offsets locates what a signature changes. SignedEnd excludes the certificate table, which ends a signed file.
type Offsets struct{ Checksum, CertificateEntry, HeadersEnd, SignedEnd int }

// Parse requires a PE32+ file with a certificate table entry, and the offsets it returns lie in file order.
func Parse(image []byte) (*pe.File, Offsets, error) {
	parsed, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return nil, Offsets{}, err
	}
	header, ok := parsed.OptionalHeader.(*pe.OptionalHeader64)
	if !ok || header.NumberOfRvaAndSizes <= pe.IMAGE_DIRECTORY_ENTRY_SECURITY {
		return nil, Offsets{}, errors.New("the PE file must be PE32+ with a certificate table entry")
	}
	// The PE signature and the COFF header take 24 bytes from the offset at 0x3c, and the optional header follows.
	optional := int(binary.LittleEndian.Uint32(image[0x3c:])) + 24
	offsets := Offsets{Checksum: optional + 64, CertificateEntry: optional + 112 + 8*pe.IMAGE_DIRECTORY_ENTRY_SECURITY,
		HeadersEnd: int(header.SizeOfHeaders), SignedEnd: len(image) - int(header.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].Size)}
	if offsets.CertificateEntry+8 > offsets.HeadersEnd || offsets.HeadersEnd > offsets.SignedEnd {
		return nil, Offsets{}, errors.New("the PE file's headers exceed it")
	}
	return parsed, offsets, nil
}

// AuthenticodeDigest returns the SHA-256 that Secure Boot signs and the firmware measures, over every byte but the checksum, the
// certificate table, and the table's directory entry. It refuses a file with a gap between its sections.
func AuthenticodeDigest(image []byte) ([]byte, error) {
	parsed, offsets, err := Parse(image)
	if err != nil {
		return nil, err
	}
	digest := sha256.New()
	hashed := 0
	hashTo := func(end int) {
		digest.Write(image[hashed:end])
		hashed = end
	}
	hashTo(offsets.Checksum)
	hashed += 4
	hashTo(offsets.CertificateEntry)
	hashed += 8
	hashTo(offsets.HeadersEnd)
	sections := slices.Clone(parsed.Sections)
	slices.SortFunc(sections, func(a, b *pe.Section) int { return cmp.Compare(a.Offset, b.Offset) })
	for _, section := range sections {
		if section.Size == 0 {
			continue
		}
		if int(section.Offset) != hashed || hashed+int(section.Size) > offsets.SignedEnd {
			return nil, errors.New("the PE file's sections must follow one another")
		}
		hashTo(hashed + int(section.Size))
	}
	hashTo(offsets.SignedEnd)
	return digest.Sum(nil), nil
}

// SwapGUIDFields converts a GUID between its text's byte order and its stored one. UEFI stores the first
// three fields little-endian.
func SwapGUIDFields(guid []byte) {
	slices.Reverse(guid[0:4])
	slices.Reverse(guid[4:6])
	slices.Reverse(guid[6:8])
}

func StoredGUID(text string) ([]byte, error) {
	stored, err := hex.DecodeString(strings.ReplaceAll(text, "-", ""))
	if err != nil || len(stored) != 16 {
		return nil, fmt.Errorf("%q must be a GUID", text)
	}
	SwapGUIDFields(stored)
	return stored, nil
}
