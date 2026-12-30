// Package authenticode attaches a Secure Boot signature to a PE32+ file, with the RSA signature made elsewhere.
package authenticode

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/varuniyer/EROFS-verity-image/internal/efi"
)

var (
	indirectData    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 4}
	sha256Algorithm = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Parameters: asn1.NullRawValue}
)

type attributeTypeAndValue struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

type digestInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Digest    []byte
}

type indirectDataContent struct {
	Data          attributeTypeAndValue
	MessageDigest digestInfo
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type issuerAndSerialNumber struct {
	Issuer asn1.RawValue
	Serial asn1.RawValue
}

type signerInfo struct {
	Version            int
	Signer             issuerAndSerialNumber
	DigestAlgorithm    pkix.AlgorithmIdentifier
	Attributes         asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
}

type encapsulatedContent struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue
}

type signedContent struct {
	Version      int
	Algorithms   []pkix.AlgorithmIdentifier `asn1:"set"`
	Content      encapsulatedContent
	Certificates asn1.RawValue
	Signers      []signerInfo `asn1:"set"`
}

type message struct {
	Type    asn1.ObjectIdentifier
	Content signedContent `asn1:"explicit,tag:0"`
}

// explicitZero wraps the DER value in the context tag 0. encoding/asn1 writes a RawValue without its field's tag.
func explicitZero(value []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value}
}

// Sign returns the unsigned image with one signature of the certificate's RSA key attached. sign returns the PKCS #1 v1.5
// SHA-256 signature over the bytes it takes, which Sign checks under the certificate.
func Sign(image, certificate []byte, sign func([]byte) ([]byte, error)) ([]byte, error) {
	parsedCertificate, err := x509.ParseCertificate(certificate)
	if err != nil {
		return nil, err
	}
	public, ok := parsedCertificate.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("the certificate must hold an RSA key")
	}
	_, offsets, err := efi.Parse(image)
	if err != nil {
		return nil, err
	}
	if offsets.SignedEnd != len(image) {
		return nil, errors.New("the PE file already has a certificate table")
	}
	// The certificate table starts at a multiple of 8, and the digest covers the padding before it.
	padded := append(slices.Clone(image), make([]byte, -len(image)&7)...)
	digest, err := efi.AuthenticodeDigest(padded)
	if err != nil {
		return nil, err
	}
	content, err := asn1.Marshal(indirectDataContent{
		// The data is SPC_PE_IMAGE_DATA as signing tools write it: its flags are zero, and its file link names
		// "<<<Obsolete>>>" in UTF-16.
		Data: attributeTypeAndValue{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 15}, asn1.RawValue{FullBytes: []byte{
			0x30, 0x25, 0x03, 0x01, 0x00, 0xa0, 0x20, 0xa2, 0x1e, 0x80, 0x1c,
			0, '<', 0, '<', 0, '<', 0, 'O', 0, 'b', 0, 's', 0, 'o', 0, 'l', 0, 'e', 0, 't', 0, 'e', 0, '>', 0, '>', 0, '>'}}},
		MessageDigest: digestInfo{sha256Algorithm, digest},
	})
	if err != nil {
		return nil, err
	}
	// The message digest attribute covers the content's value, without its tag and length.
	var value asn1.RawValue
	if _, err := asn1.Unmarshal(content, &value); err != nil {
		return nil, err
	}
	// Object identifiers, digests, and a parsed serial number always marshal.
	marshaled := func(data any) asn1.RawValue {
		der, _ := asn1.Marshal(data)
		return asn1.RawValue{FullBytes: der}
	}
	contentDigest := sha256.Sum256(value.Bytes)
	attributes, err := asn1.MarshalWithParams([]attribute{
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}, []asn1.RawValue{marshaled(indirectData)}},     // contentType
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}, []asn1.RawValue{marshaled(contentDigest[:])}}, // messageDigest
	}, "set")
	if err != nil {
		return nil, err
	}
	signature, err := sign(attributes)
	if err != nil {
		return nil, err
	}
	attributesDigest := sha256.Sum256(attributes)
	if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, attributesDigest[:], signature); err != nil {
		return nil, err
	}
	// The signature covers the attributes as a SET, and the message holds them under the implicit tag 0.
	encoded, err := asn1.Marshal(message{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}, signedContent{ // signedData
		Version:      1,
		Algorithms:   []pkix.AlgorithmIdentifier{sha256Algorithm},
		Content:      encapsulatedContent{indirectData, explicitZero(content)},
		Certificates: explicitZero(certificate),
		Signers: []signerInfo{{1, issuerAndSerialNumber{asn1.RawValue{FullBytes: parsedCertificate.RawIssuer}, marshaled(parsedCertificate.SerialNumber)},
			sha256Algorithm, asn1.RawValue{FullBytes: append([]byte{0xa0}, attributes[1:]...)},
			pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.NullRawValue}, // rsaEncryption
			signature}},
	}})
	if err != nil {
		return nil, err
	}
	// The table is a WIN_CERTIFICATE of revision 2.0 and type PKCS #7 SignedData, padded to a multiple of 8.
	length := 8 + len(encoded)
	table := binary.LittleEndian.AppendUint32(nil, uint32(length))
	table = binary.LittleEndian.AppendUint16(table, 0x0200)
	table = binary.LittleEndian.AppendUint16(table, 0x0002)
	table = append(append(table, encoded...), make([]byte, -length&7)...)
	binary.LittleEndian.PutUint32(padded[offsets.CertificateEntry:], uint32(len(padded)))
	binary.LittleEndian.PutUint32(padded[offsets.CertificateEntry+4:], uint32(len(table)))
	return append(padded, table...), nil
}
