package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// The release counter is a TPM NV counter, which only counts up. Each signed policy holds the counter's name,
// which covers its type, so only a counter at this handle satisfies a policy.
const (
	counterIndex = 0x01800000
	counterSize  = 8

	tpmAlgorithmSHA256 = 0x000B
)

// unlockPhase is the word that unlock-var extends PCR 11 with before it unseals, and the one phase that the
// PCR key's signature covers.
const unlockPhase = "enter-initrd"

// approvedPolicy extends the PCR 11 policy digest, given in hexadecimal, with the TPM's PolicyNV of
// "counter <= release". The result is what the PCR key signs for the release.
func approvedPolicy(pcr11Policy string, release uint64) ([]byte, error) {
	policy, err := hex.DecodeString(pcr11Policy)
	if err != nil || len(policy) != sha256.Size {
		return nil, fmt.Errorf("%q must be a SHA-256 digest", pcr11Policy)
	}
	// The TPM names the counter by the algorithm's ID and the SHA-256 hash of the counter's public area. The
	// area holds the index, the algorithm, the attributes, an empty authPolicy, and the size. The attributes are
	// TPMA_NV_AUTHWRITE, TPM_NT_COUNTER, TPMA_NV_AUTHREAD, TPMA_NV_NO_DA, and TPMA_NV_WRITTEN.
	public := binary.BigEndian.AppendUint32(nil, counterIndex)
	public = binary.BigEndian.AppendUint16(public, tpmAlgorithmSHA256)
	public = binary.BigEndian.AppendUint32(public, 0x00000004|0x00000010|0x00040000|0x02000000|0x20000000)
	public = binary.BigEndian.AppendUint16(public, 0)
	public = binary.BigEndian.AppendUint16(public, counterSize)
	nameHash := sha256.New()
	nameHash.Write(public)
	// The TPM hashes these three into the policy, so each matches the tpm2_policynv that unlock-var runs.
	operand := binary.BigEndian.AppendUint64(nil, release)
	operand = binary.BigEndian.AppendUint16(operand, 0)
	operand = binary.BigEndian.AppendUint16(operand, 0x0009) // TPM_EO_UNSIGNED_LE
	operandHash := sha256.New()
	operandHash.Write(operand)
	policy = binary.BigEndian.AppendUint32(policy, 0x00000149) // TPM_CC_PolicyNV
	policy = binary.BigEndian.AppendUint16(operandHash.Sum(policy), tpmAlgorithmSHA256)
	policy = nameHash.Sum(policy)
	digest := sha256.Sum256(policy)
	return digest[:], nil
}
