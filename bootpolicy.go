package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// The release counter is a TPM NV counter, which only counts up. Each signed policy holds the counter's name,
// which covers its type, so only a counter at this handle satisfies a policy.
const (
	counterIndex = 0x01800000
	counterSize  = 8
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

// bootPCRPolicy is the digest of a TPM2_PolicyPCR that requires the boot PCR to hold the value.
func bootPCRPolicy(value []byte) []byte {
	policy := binary.BigEndian.AppendUint32(make([]byte, sha256.Size), tpmPolicyPCR)
	return sha256Of(append(policy, pcrSelection(bootPCR)...), sha256Of(value))
}

// counterComparison returns the operand of "counter <= release", and then the offset 0 followed by
// TPM_EO_UNSIGNED_LE.
func counterComparison(release uint64) (operand, comparison []byte) {
	return binary.BigEndian.AppendUint64(nil, release), be16(0, 9)
}

// approvedPolicy is a PolicyOR of the branches followed by the TPM's PolicyNV of "counter <= release". The
// result is what the PCR key signs for the release.
func approvedPolicy(branches [][]byte, release uint64) ([]byte, error) {
	if len(branches) != policyBranches {
		return nil, fmt.Errorf("the policy holds %d branches instead of %d", len(branches), policyBranches)
	}
	policy := binary.BigEndian.AppendUint32(make([]byte, sha256.Size), tpmPolicyOR)
	for _, branch := range branches {
		if len(branch) != sha256.Size {
			return nil, fmt.Errorf("a policy branch holds %d bytes", len(branch))
		}
		policy = append(policy, branch...)
	}
	// The TPM names the counter by the algorithm's ID and the SHA-256 hash of the counter's public area.
	// The TPM hashes these three into the policy, so each matches the TPM2_PolicyNV that unlock-var sends.
	operand, comparison := counterComparison(release)
	policy = binary.BigEndian.AppendUint32(sha256Of(policy), tpmPolicyNV)
	policy = binary.BigEndian.AppendUint16(append(policy, sha256Of(operand, comparison)...), tpmAlgorithmSHA256)
	return sha256Of(policy, sha256Of(counterArea(counterAttributes|nvWritten))), nil
}
