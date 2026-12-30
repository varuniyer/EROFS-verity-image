// Package uefivars encodes the UEFI variable store that EC2's register-image takes as uefi-data.
package uefivars

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"time"

	"github.com/varuniyer/EROFS-verity-image/internal/efi"
)

const (
	// The added bit, 32, makes a variable time-based, which takes only writes that carry a signature.
	authenticated = efi.RuntimeVariable | 32

	imageSecurityDatabase = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
)

// guid returns the bytes of a GUID that this file or Encode's caller states, and panics on other text.
func guid(text string) []byte {
	stored, err := efi.StoredGUID(text)
	if err != nil {
		panic(err)
	}
	return stored
}

// signatureList returns an EFI_SIGNATURE_LIST of one signature.
func signatureList(listType, owner string, signature []byte) []byte {
	list := guid(listType)
	list = binary.LittleEndian.AppendUint32(list, uint32(28+16+len(signature)))
	list = binary.LittleEndian.AppendUint32(list, 0)
	list = binary.LittleEndian.AppendUint32(list, uint32(16+len(signature)))
	return append(append(list, guid(owner)...), signature...)
}

func appendBytes(store, value []byte) []byte {
	return append(binary.LittleEndian.AppendUint64(store, uint64(len(value))), value...)
}

// Encode returns the base64 uefi-data that enrolls the DER certificate as the platform key, the key exchange key,
// and the signature database, each owned by owner, with Secure Boot on.
func Encode(certificate []byte, owner string, now time.Time) string {
	certificateList := signatureList("a5c059a1-94e4-4aa7-87b5-ab155c2bf072", owner, certificate) // EFI_CERT_X509_GUID
	// The forbidden signature database holds one placeholder, the SHA-256 of zero bytes.
	// The variables stand in the order of their names' bytes.
	variables := []struct {
		name, guidText string
		attributes     uint32
		data           []byte
		written        *time.Time
	}{
		{"CustomMode", "c076ec0c-7028-4399-a072-71ee5c448b9f", efi.SetupVariable, []byte{0}, nil},
		{"KEK", efi.GlobalVariable, authenticated, certificateList, &now},
		{"PK", efi.GlobalVariable, authenticated, certificateList, &now},
		{"SecureBootEnable", "f0a30bc7-af08-4556-99c4-001009c93a44", efi.SetupVariable, []byte{1}, nil},
		{"db", imageSecurityDatabase, authenticated, certificateList, &now},
		// The placeholder has EFI_CERT_SHA256_GUID's type and an owner of its own.
		{"dbx", imageSecurityDatabase, authenticated, signatureList("c1c41626-504c-4092-aca9-41f936934328", "a0baa8a3-041d-48a8-bc87-c36d121b5e3d", sha256.New().Sum(nil)),
			new(time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC))},
	}
	serialized := binary.LittleEndian.AppendUint64(nil, uint64(len(variables)))
	for _, v := range variables {
		serialized = appendBytes(appendBytes(serialized, []byte(v.name)), v.data)
		serialized = binary.LittleEndian.AppendUint32(append(serialized, guid(v.guidText)...), v.attributes)
		if v.written != nil {
			// The time of the last write, an EFI_TIME in UTC, and an empty digest of the signer follow.
			written := v.written.UTC()
			serialized = binary.LittleEndian.AppendUint16(serialized, uint16(written.Year()))
			serialized = append(serialized, byte(written.Month()), byte(written.Day()), byte(written.Hour()), byte(written.Minute()), byte(written.Second()))
			serialized = appendBytes(append(serialized, make([]byte, 9)...), nil)
		}
	}

	var compressed bytes.Buffer
	// The store's version is 0, and a zlib stream follows.
	compressed.Write(make([]byte, 4))
	// A constant level and a buffer in memory leave the writer without a way to fail.
	writer, _ := zlib.NewWriterLevel(&compressed, zlib.BestCompression)
	writer.Write(serialized)
	writer.Close()
	// The store starts with the bytes "AMZNUEFI" and the CRC-32C of what follows it.
	store := binary.LittleEndian.AppendUint64(nil, 0x494645554e5a4d41)
	store = binary.LittleEndian.AppendUint32(store, crc32.Checksum(compressed.Bytes(), crc32.MakeTable(crc32.Castagnoli)))
	return base64.StdEncoding.EncodeToString(append(store, compressed.Bytes()...))
}
