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

// bootPCR is the register that the firmware extends with the hash of each image it starts, before the image runs.
const bootPCR = 4

// unlockPhase is the word that unlock-var extends a PCR with before it unseals, and the one phase that the PCR
// key's signature covers.
const unlockPhase = "enter-initrd"

// policyBranches is the most digests that the TPM's PolicyOR takes, one for each count of boot options that the
// firmware tried and failed to start before the signed kernel.
const policyBranches = 8

func sha256Of(parts ...[]byte) []byte {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write(part)
	}
	return hash.Sum(nil)
}

func extendWith(pcr []byte, event string) []byte { return sha256Of(pcr, sha256Of([]byte(event))) }

// approvedPolicy is a PolicyOR of the branches, bounded by the release counter. It is what the PCR key signs
// for a kernel with a built-in command line.
func approvedPolicy(branches [][]byte, release uint64) ([]byte, error) {
	if len(branches) != policyBranches {
		return nil, fmt.Errorf("the policy holds %d branches instead of %d", len(branches), policyBranches)
	}
	policy := binary.BigEndian.AppendUint32(make([]byte, sha256.Size), 0x00000171) // TPM_CC_PolicyOR
	for _, branch := range branches {
		if len(branch) != sha256.Size {
			return nil, fmt.Errorf("a policy branch holds %d bytes", len(branch))
		}
		policy = append(policy, branch...)
	}
	return counterBounded(sha256Of(policy), release), nil
}

// approvedPCR11Policy is the PCR 11 policy digest, given in hexadecimal, bounded by the release counter. It is
// what the PCR key signs for a UKI.
func approvedPCR11Policy(pcr11Policy string, release uint64) ([]byte, error) {
	policy, err := hex.DecodeString(pcr11Policy)
	if err != nil || len(policy) != sha256.Size {
		return nil, fmt.Errorf("%q must be a SHA-256 digest", pcr11Policy)
	}
	return counterBounded(policy, release), nil
}

// counterBounded extends a policy digest with the TPM's PolicyNV of "counter <= release".
func counterBounded(policy []byte, release uint64) []byte {
	// The TPM names the counter by the algorithm's ID and the SHA-256 hash of the counter's public area. The
	// area holds the index, the algorithm, the attributes, an empty authPolicy, and the size. The attributes are
	// TPMA_NV_AUTHWRITE, TPM_NT_COUNTER, TPMA_NV_AUTHREAD, TPMA_NV_NO_DA, and TPMA_NV_WRITTEN.
	public := binary.BigEndian.AppendUint32(nil, counterIndex)
	public = binary.BigEndian.AppendUint16(public, tpmAlgorithmSHA256)
	public = binary.BigEndian.AppendUint32(public, 0x00000004|0x00000010|0x00040000|0x02000000|0x20000000)
	public = binary.BigEndian.AppendUint16(public, 0)
	public = binary.BigEndian.AppendUint16(public, counterSize)
	// The TPM hashes these three into the policy, so each matches the tpm2_policynv that unlock-var runs.
	operand := binary.BigEndian.AppendUint64(nil, release)
	operand = binary.BigEndian.AppendUint16(operand, 0)
	operand = binary.BigEndian.AppendUint16(operand, 0x0009)   // TPM_EO_UNSIGNED_LE
	policy = binary.BigEndian.AppendUint32(policy, 0x00000149) // TPM_CC_PolicyNV
	policy = binary.BigEndian.AppendUint16(append(policy, sha256Of(operand)...), tpmAlgorithmSHA256)
	return sha256Of(policy, sha256Of(public))
}
