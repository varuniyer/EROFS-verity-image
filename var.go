package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// sealedPCRs are the registers that the sealed key holds by value: the Secure Boot state and certificate, and
// PCR 12, where a boot loader measures what it passes to a kernel.
var sealedPCRs = []int{7, 12}

// sealedKeyHandle is the persistent handle of /var's volume key. The TPM holds the key, apart from the disk, and
// releases it only under the sealed object's policy.
const sealedKeyHandle = 0x81000100

// loadPCRKey loads the PCR key's public half from the verity-protected image.
func loadPCRKey(connection tpm) (uint32, []byte, error) {
	public, err := readPublicKey[*rsa.PublicKey](configurationDirectory + "/pcr.pub")
	if err != nil {
		return 0, nil, err
	}
	return connection.loadPublic(public.N.Bytes(), public.E)
}

// sealingPolicy computes, in a trial session, the policy of the sealed key: a policy that the PCR key signed,
// and PCR 7 and 12 as they are now. The digest leaves out the signed policy itself.
func sealingPolicy(connection tpm) ([]byte, error) {
	key, name, err := loadPCRKey(connection)
	if err != nil {
		return nil, err
	}
	connection.flush(key)
	session, err := connection.startSession(tpmTrialSession)
	if err != nil {
		return nil, err
	}
	defer connection.flush(session)
	// The ticket is that of a trial session, which computes the policy and only records the signer's name.
	if err := connection.policyAuthorize(session, make([]byte, sha256.Size), name, slices.Concat(be16(0x8022), be32(tpmNullHandle), sized(nil))); err != nil {
		return nil, err
	}
	if err := connection.policyPCR(session, sealedPCRs...); err != nil {
		return nil, err
	}
	return connection.policyDigest(session)
}

// sealKey seals the volume key and keeps the sealed object in the TPM.
func sealKey(connection tpm, key []byte) error {
	policy, err := sealingPolicy(connection)
	if err != nil {
		return err
	}
	return connection.seal(key, policy, sealedKeyHandle)
}

// unsealKey has the TPM release the volume key. The TPM refuses unless the boot PCR, the counter, and the
// signature agree, and PCR 7 and 12 hold what they held at the first boot.
func unsealKey(connection tpm, release uint64, policy pcrPolicy) ([]byte, error) {
	approved, err := approvedPolicy(policy.Branches, release)
	if err != nil {
		return nil, err
	}
	key, name, err := loadPCRKey(connection)
	if err != nil {
		return nil, err
	}
	defer connection.flush(key)
	digest := sha256.Sum256(approved)
	ticket, err := connection.verifySignature(key, digest[:], policy.Signature)
	if err != nil {
		return nil, err
	}
	session, err := connection.startSession(tpmPolicySession)
	if err != nil {
		return nil, err
	}
	defer connection.flush(session)
	for _, step := range []func() error{
		func() error { return connection.policyPCR(session, bootPCR) },
		func() error { return connection.policyOR(session, policy.Branches) },
		func() error { return connection.policyCounterAtMost(session, release) },
		func() error { return connection.policyAuthorize(session, approved, name, ticket) },
		func() error { return connection.policyPCR(session, sealedPCRs...) },
	} {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return connection.unseal(sealedKeyHandle, session)
}

// varPartition returns the disk's var partition, which the first boot adds in the space that the disk image
// leaves free on the VM's volume. It reads the partition table, because the kernel learns a partition's name
// only when it scans the disk at boot.
func varPartition(disk string) (partition, uint64, error) {
	diskPath := "/dev/" + disk
	for attempt := 0; ; attempt++ {
		table, err := readPartitionTable(diskPath)
		if err != nil {
			return partition{}, 0, err
		}
		var found []tablePartition
		for _, listed := range table.Partitions {
			if listed.label == "var" {
				found = append(found, listed)
			}
		}
		switch {
		case len(found) == 1:
			listed, err := listedPartition(disk, table, found[0])
			return listed, uint64(found[0].Size * table.SectorSize / 512), err
		case len(found) > 1:
			return partition{}, 0, fmt.Errorf("%s holds more than one partition named var", diskPath)
		case attempt > 0:
			return partition{}, 0, fmt.Errorf("%s lacks the var partition that it was given", diskPath)
		}
		if err := appendPartition(diskPath, "var", varPartitionType); err != nil {
			return partition{}, 0, err
		}
	}
}

// listedPartition returns the kernel's entry for the table's partition, after it adds one that is missing.
func listedPartition(disk string, table partitionTable, wanted tablePartition) (partition, error) {
	diskPath := "/dev/" + disk
	for added := false; ; added = true {
		partitions, err := listPartitions()
		if err != nil {
			return partition{}, err
		}
		for _, listed := range partitions {
			if listed.diskName == disk && listed.number == wanted.number {
				return listed, nil
			}
		}
		if added {
			return partition{}, fmt.Errorf("the kernel lacks partition %d of %s", wanted.number, diskPath)
		}
		if err := addPartition(diskPath, table, wanted); err != nil {
			return partition{}, err
		}
	}
}

// createVar makes an empty encrypted /var under a new key and seals the key. Every earlier content of the
// partition is lost, so a boot that stops before the seal starts over.
func createVar(connection tpm, directory, disk string, release uint64) error {
	if err := connection.defineCounter(); err != nil {
		return err
	}
	count, err := connection.readCounter()
	if err != nil {
		return err
	}
	if count > release {
		return fmt.Errorf("the release counter %d is past this release %d", count, release)
	}
	volume, sectors, err := varPartition(disk)
	if err != nil {
		return err
	}
	key := make([]byte, volumeKeySize)
	rand.Read(key)
	if err := mapCrypt(varMapping, volume.deviceNumber, sectors, key); err != nil {
		return err
	}
	const device = "/dev/mapper/" + varMapping
	err = writeFilesystem(device)
	if err == nil {
		err = growFilesystem(device, filepath.Join(directory, "var"))
	}
	if err := errors.Join(err, removeMapping(varMapping)); err != nil {
		return err
	}
	return sealKey(connection, key)
}

// unlockVar maps /var as /dev/mapper/var, which the first boot creates.
func unlockVar(arguments []string) (failure error) {
	if err := parseFlags(flag.NewFlagSet("unlock-var", flag.ContinueOnError), arguments); err != nil {
		return err
	}
	booted, err := readKernelArguments()
	if err != nil {
		return err
	}
	partitions, err := listPartitions()
	if err != nil {
		return err
	}
	slot, err := rootSlot(partitions)
	if err != nil {
		return err
	}
	if err := linkSlotDevices("/dev/erofs-verity-image", slot.diskName, partitions); err != nil {
		return err
	}
	directory, err := os.MkdirTemp(runtimeDirectory, "unlock")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	esp, err := espPartition(partitions, slot.diskName)
	if err != nil {
		return err
	}
	// The policy from the ESP is untrusted until the TPM verifies its signature.
	var policy pcrPolicy
	if err := withESP(esp, func() error {
		policy, err = readPCRPolicy(filepath.Join(espDirectory, signedPCRPolicyPath(booted.release)))
		return err
	}); err != nil {
		return err
	}
	connection, err := openTPM()
	if err != nil {
		return err
	}
	defer connection.close()
	if err := connection.lockHierarchy(tpmLockout); err != nil {
		return err
	}
	sealed, err := connection.hasHandle(sealedKeyHandle)
	if err != nil {
		return err
	}
	if !sealed {
		if err := createVar(connection, directory, slot.diskName, booted.release); err != nil {
			return err
		}
	}
	if err := connection.lockHierarchy(tpmOwner); err != nil {
		return err
	}
	volume, sectors, err := varPartition(slot.diskName)
	if err != nil {
		return err
	}
	if err := connection.extendPCR(bootPCR, unlockPhase); err != nil {
		return err
	}
	// Extending the boot PCR with sysinit ends the signed phase for every later process, whether or not the unlock succeeds.
	defer func() { failure = errors.Join(failure, connection.extendPCR(bootPCR, "sysinit")) }()
	key, err := unsealKey(connection, booted.release, policy)
	if err != nil {
		return err
	}
	if err := connection.raiseCounter(booted.release); err != nil {
		return err
	}
	return mapCrypt(varMapping, volume.deviceNumber, sectors, key)
}
