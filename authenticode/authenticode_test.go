package authenticode

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"os"
	"testing"

	"github.com/varuniyer/EROFS-verity-image/internal/efi"
)

// pesign -h states tinyDigest of testdata/tiny.efi padded to a multiple of 8, as the signed file is.
const tinyDigest = "0b1f9336b40458e1af5b3c6145325a60195fa0a3e812d9ba6606db62b929ec0c"

func TestDigestMatchesPesign(t *testing.T) {
	image, err := os.ReadFile("testdata/tiny.efi")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := efi.AuthenticodeDigest(append(image, 0, 0, 0))
	if err != nil || hex.EncodeToString(digest) != tinyDigest {
		t.Errorf("the digest is %x (%v)", digest, err)
	}
}

func TestSign(t *testing.T) {
	image, err := os.ReadFile("testdata/tiny.efi")
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(signer *rsa.PrivateKey) func([]byte) ([]byte, error) {
		return func(attributes []byte) ([]byte, error) {
			digest := sha256.Sum256(attributes)
			return rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, digest[:])
		}
	}
	signed, err := Sign(image, certificate, sign(key))
	if err != nil {
		t.Fatal(err)
	}
	// The 1029 bytes take 3 bytes of padding, and the certificate table follows and ends the file.
	offset, size := binary.LittleEndian.Uint32(signed[0x58+144:]), binary.LittleEndian.Uint32(signed[0x58+148:])
	if offset != 1032 || int(offset+size) != len(signed) || size%8 != 0 {
		t.Fatalf("the certificate table lies at %d with %d bytes of %d", offset, size, len(signed))
	}
	digest, err := efi.AuthenticodeDigest(signed)
	if err != nil || hex.EncodeToString(digest) != tinyDigest || !bytes.Contains(signed[offset:], digest) {
		t.Errorf("the signature holds another digest than %x (%v)", digest, err)
	}
	if _, err := Sign(signed, certificate, sign(key)); err == nil {
		t.Error("signed a signed file")
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(image, certificate, sign(other)); err == nil {
		t.Error("accepted a signature of a key that the certificate lacks")
	}
}
