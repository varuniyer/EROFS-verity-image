package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"errors"
	"slices"
)

// authenticodeDigest is the SHA-256 that Secure Boot signs and the firmware measures for a PE file. It covers
// every byte but the checksum, the certificate table, and the table's directory entry, and refuses a file with a gap.
func authenticodeDigest(image []byte) ([]byte, error) {
	parsed, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return nil, err
	}
	header, ok := parsed.OptionalHeader.(*pe.OptionalHeader64)
	if !ok || header.NumberOfRvaAndSizes <= pe.IMAGE_DIRECTORY_ENTRY_SECURITY {
		return nil, errors.New("the PE file must be PE32+ with a certificate table entry")
	}
	// The PE signature and the COFF header take 24 bytes from the offset at 0x3c, and the optional header follows.
	optional := int(binary.LittleEndian.Uint32(image[0x3c:])) + 24
	checksum, entry := optional+64, optional+112+8*pe.IMAGE_DIRECTORY_ENTRY_SECURITY
	end, hashed := len(image)-int(header.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].Size), int(header.SizeOfHeaders)
	if entry+8 > hashed || hashed > end {
		return nil, errors.New("the PE file's headers exceed it")
	}
	digest := sha256.New()
	digest.Write(image[:checksum])
	digest.Write(image[checksum+4 : entry])
	digest.Write(image[entry+8 : hashed])
	sections := slices.Clone(parsed.Sections)
	slices.SortFunc(sections, func(a, b *pe.Section) int { return cmp.Compare(a.Offset, b.Offset) })
	for _, section := range sections {
		if section.Size == 0 {
			continue
		}
		if int(section.Offset) != hashed || hashed+int(section.Size) > end {
			return nil, errors.New("the PE file's sections must follow one another")
		}
		digest.Write(image[hashed : hashed+int(section.Size)])
		hashed += int(section.Size)
	}
	digest.Write(image[hashed:end])
	return digest.Sum(nil), nil
}
