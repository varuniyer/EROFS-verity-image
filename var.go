package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// sealedPCRs are the registers that the sealed key holds by value: the Secure Boot state and certificate, and
// what a boot loader passes to a kernel from outside it.
const sealedPCRs = "sha256:7,12"

// sealedKeyHandle is the persistent handle of /var's volume key. The TPM holds the key, apart from the disk, and
// releases it only under the sealed object's policy.
const sealedKeyHandle = "0x81000100"

const (
	volumeCipher  = "aes-xts-plain64"
	volumeKeySize = 64
)

// unlockPolicy is what one boot unseals /var's key with. A UKI's systemd-stub measures the UKI into PCR 11 and
// supplies the policy. Another kernel takes PCR 4 and the files of the ESP and the root, with PolicyOR branches.
type unlockPolicy struct {
	pcr       int
	publicKey string
	approved  []byte
	signature []byte
	branches  [][]byte
}

func extendPCR(pcr int, word string) error {
	_, err := tpm(nil, "pcrextend", fmt.Sprintf("%d:sha256=%x", pcr, sha256.Sum256([]byte(word))))
	return err
}

// hasHandle reports whether tpm2_getcap lists the handle in the group.
func hasHandle(group, handle string) (bool, error) {
	listed, err := tpm(nil, "getcap", group)
	for _, line := range strings.Split(string(listed), "\n") {
		if strings.EqualFold(strings.TrimPrefix(line, "- "), handle) {
			return true, nil
		}
	}
	return false, err
}

// lockHierarchy gives a TPM hierarchy a random password and discards it. Clearing the TPM takes the lockout
// password, and removing or replacing the counter or the key takes the owner's, so both then stay.
func lockHierarchy(hierarchy string) error {
	properties, err := tpm(nil, "getcap", "properties-variable")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(properties), "\n") {
		name, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		if name == hierarchy+"AuthSet" {
			if strings.TrimSpace(value) != "0" {
				return nil
			}
			password := make([]byte, sha256.Size)
			rand.Read(password)
			_, err := tpm(password, "changeauth", "-c", hierarchy, "file:-")
			return err
		}
	}
	return fmt.Errorf("the TPM's report lacks %sAuthSet", hierarchy)
}

func defineCounter() error {
	defined, err := hasHandle("handles-nv-index", counterHandle)
	if err != nil {
		return err
	}
	if !defined {
		if _, err := tpm(nil, "nvdefine", "-C", "o", "-s", strconv.Itoa(counterSize), "-a", "authread|authwrite|nt=counter|no_da", counterHandle); err != nil {
			return err
		}
	}
	// A counter holds a value only once it has been incremented.
	if _, err := readCounter(); err != nil {
		if _, err := tpm(nil, "nvincrement", "-C", counterHandle, counterHandle); err != nil {
			return err
		}
	}
	return nil
}

// loadPCRKey loads the PCR key's public half and returns its context and name files. The sealed key's
// policy holds the name, which covers the attributes, so every release states them the same.
func loadPCRKey(directory, publicKey string) (context, name string, err error) {
	context, name = filepath.Join(directory, "key.context"), filepath.Join(directory, "key.name")
	_, err = tpm(nil, "loadexternal", "-C", "o", "-G", "rsa", "-g", "sha256", "-a", "userwithauth|sign", "-u", publicKey, "-c", context, "-n", name)
	return context, name, err
}

func filesIn(directory string) func(name string) string {
	return func(name string) string { return filepath.Join(directory, name) }
}

// sealKey seals the volume key under two conditions: a policy that the PCR key signed, and PCR 7 and 12 as
// they are now, and keeps the sealed object in the TPM.
func sealKey(directory, publicKey string, key []byte) error {
	_, name, err := loadPCRKey(directory, publicKey)
	if err != nil {
		return err
	}
	file := filesIn(directory)
	// A trial session computes the policy. The digest leaves out its approved policy.
	if err := os.WriteFile(file("any.policy"), make([]byte, sha256.Size), 0o600); err != nil {
		return err
	}
	for _, step := range [][]string{
		{"startauthsession", "-S", file("trial")},
		{"policyauthorize", "-S", file("trial"), "-n", name, "-i", file("any.policy")},
		{"policypcr", "-S", file("trial"), "-l", sealedPCRs, "-L", file("seal.policy")},
		{"flushcontext", file("trial")},
		{"createprimary", "-C", "o", "-G", "ecc", "-c", file("primary.context")},
	} {
		if _, err := tpm(nil, step[0], step[1:]...); err != nil {
			return err
		}
	}
	if _, err := tpm(key, "create", "-C", file("primary.context"), "-L", file("seal.policy"), "-a", "fixedtpm|fixedparent|adminwithpolicy|noda",
		"-i", "-", "-u", file("sealed.public"), "-r", file("sealed.private")); err != nil {
		return err
	}
	for _, step := range [][]string{
		{"load", "-C", file("primary.context"), "-u", file("sealed.public"), "-r", file("sealed.private"), "-c", file("sealed.context")},
		{"evictcontrol", "-C", "o", "-c", file("sealed.context"), sealedKeyHandle},
	} {
		if _, err := tpm(nil, step[0], step[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// unsealKey has the TPM release the volume key. The TPM refuses unless the policy's PCR, the counter, and the
// signature agree, and PCR 7 and 12 hold what they held at the first boot.
func unsealKey(directory string, release uint64, policy unlockPolicy) ([]byte, error) {
	file := filesIn(directory)
	for name, content := range map[string][]byte{
		"approved.policy": policy.approved,
		"signature":       policy.signature,
		"release":         binary.BigEndian.AppendUint64(nil, release),
	} {
		if err := os.WriteFile(file(name), content, 0o600); err != nil {
			return nil, err
		}
	}
	context, name, err := loadPCRKey(directory, policy.publicKey)
	if err != nil {
		return nil, err
	}
	session := file("session")
	steps := [][]string{
		{"verifysignature", "-c", context, "-g", "sha256", "-m", file("approved.policy"), "-s", file("signature"), "-f", "rsassa", "-t", file("ticket")},
		{"startauthsession", "--policy-session", "-S", session},
		{"policypcr", "-S", session, "-l", fmt.Sprintf("sha256:%d", policy.pcr)},
	}
	if policy.branches != nil {
		var branches []string
		for index, branch := range policy.branches {
			branches = append(branches, file(fmt.Sprintf("branch-%d", index)))
			if err := os.WriteFile(branches[index], branch, 0o600); err != nil {
				return nil, err
			}
		}
		steps = append(steps, []string{"policyor", "-S", session, "sha256:" + strings.Join(branches, ",")})
	}
	for _, step := range append(steps, [][]string{
		{"policynv", "-S", session, "-C", counterHandle, "-i", file("release"), counterHandle, "ule"},
		{"policyauthorize", "-S", session, "-i", file("approved.policy"), "-n", name, "-t", file("ticket")},
		{"policypcr", "-S", session, "-l", sealedPCRs},
	}...) {
		if _, err := tpm(nil, step[0], step[1:]...); err != nil {
			return nil, err
		}
	}
	defer tpm(nil, "flushcontext", session)
	return tpm(nil, "unseal", "-c", sealedKeyHandle, "-p", "session:"+session)
}

// addPartition tells the kernel of a partition that is missing from its list. It adds that one alone, because a
// partition that the kernel adds or updates this way loses its label, which finds the ESP and the slots.
func addPartition(diskPath, partitionPath string, number int) error {
	partitions, err := listPartitions()
	if err != nil {
		return err
	}
	for _, listed := range partitions {
		if listed.devicePath == partitionPath {
			return nil
		}
	}
	_, err = run(nil, "partx", "--add", "--nr", strconv.Itoa(number), diskPath)
	return err
}

// cryptsetup runs cryptsetup with the volume key on the pipes it reads as /proc/self/fd/3 and 4. luksFormat
// reads the key twice, as the volume key and as the keyslot's passphrase, and a pipe gives its bytes once.
func cryptsetup(key []byte, arguments ...string) error {
	command := exec.Command("cryptsetup", append([]string{"--batch-mode", "--volume-key-file=/proc/self/fd/3"}, arguments...)...)
	for range 2 {
		reader, writer, err := os.Pipe()
		if err != nil {
			return err
		}
		defer reader.Close()
		// The key is smaller than a pipe's buffer, so the write ends before cryptsetup reads.
		_, err = writer.Write(key)
		if err := errors.Join(err, writer.Close()); err != nil {
			return err
		}
		command.ExtraFiles = append(command.ExtraFiles, reader)
	}
	if report, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("cryptsetup failed: %w: %s", err, report)
	}
	return nil
}

// varPartition returns the disk's var partition, which the first boot adds in the space that the disk image
// leaves free on the VM's volume. It reads the partition table, because the kernel learns a partition's name
// only when it scans the disk at boot.
func varPartition(disk string) (string, error) {
	diskPath := "/dev/" + disk
	for attempt := 0; ; attempt++ {
		table, err := readPartitionTable(diskPath)
		if err != nil {
			return "", err
		}
		var found []string
		var number int
		for index, listed := range table.Partitions {
			if listed.Name == "var" {
				found, number = append(found, listed.Node), index+1
			}
		}
		switch {
		case len(found) == 1:
			return found[0], addPartition(diskPath, found[0], number)
		case len(found) > 1:
			return "", fmt.Errorf("%s holds more than one partition named var", diskPath)
		case attempt > 0:
			return "", fmt.Errorf("%s lacks the var partition that sfdisk added", diskPath)
		}
		// The volume is larger than the image, so the partition table's backup moves to its end first.
		if _, err := run(nil, "sfdisk", "--no-reread", "--force", "--relocate", "gpt-bak-std", diskPath); err != nil {
			return "", err
		}
		// The type is the Discoverable Partitions Specification's /var partition.
		if _, err := run([]byte("name=var, type=4d21b016-b534-45c2-a9fb-5c16e091fd2d\n"), "sfdisk", "--no-reread", "--force", "--append", diskPath); err != nil {
			return "", err
		}
	}
}

// createVar makes an empty encrypted /var under a new key and seals the key. Every earlier content of the
// partition is lost, so a boot that stops before the seal starts over.
func createVar(directory, publicKey, disk string, release uint64) error {
	if err := defineCounter(); err != nil {
		return err
	}
	count, err := readCounter()
	if err != nil {
		return err
	}
	if count > release {
		return fmt.Errorf("the release counter %d is past this release %d", count, release)
	}
	volume, err := varPartition(disk)
	if err != nil {
		return err
	}
	key := make([]byte, volumeKeySize)
	rand.Read(key)
	// The volume key is random, so one iteration of the keyslot's key derivation is enough.
	if err := cryptsetup(key, "--type=luks2", "--cipher="+volumeCipher, fmt.Sprintf("--key-size=%d", 8*volumeKeySize),
		"--pbkdf=pbkdf2", "--pbkdf-force-iterations=1000", "--key-file=/proc/self/fd/4", "luksFormat", volume); err != nil {
		return err
	}
	if err := cryptsetup(key, "open", volume, "var"); err != nil {
		return err
	}
	if _, err := run(nil, "mkfs.ext4", "-q", "-E", "nodiscard", "/dev/mapper/var"); err != nil {
		return err
	}
	if _, err := run(nil, "cryptsetup", "close", "var"); err != nil {
		return err
	}
	return sealKey(directory, publicKey, key)
}

// checkCipher fails unless the active mapping is one crypt target with the cipher. The LUKS2 header on the disk
// names the cipher, and its writer could name one that stores plaintext.
func checkCipher(table string) error {
	fields := strings.Fields(table)
	if strings.Count(strings.TrimSpace(table), "\n") != 0 || len(fields) < 4 || fields[2] != "crypt" || fields[3] != volumeCipher {
		return fmt.Errorf("the var mapping must be one %s target: %q", volumeCipher, table)
	}
	return nil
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
	directory, err := os.MkdirTemp(runtimeDirectory, "unlock")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	// Either policy is untrusted until the TPM verifies its signature.
	var policy unlockPolicy
	section, err := os.ReadFile(filepath.Join(runtimeDirectory, pcrSignatureFile))
	switch {
	case err == nil:
		var signed pcrPolicy
		if err := json.Unmarshal([]byte(strings.TrimRight(string(section), "\x00")), &signed); err != nil {
			return err
		}
		policy = unlockPolicy{pcr: 11, publicKey: filepath.Join(runtimeDirectory, pcrPublicKeyFile), signature: signed.Signature}
		if policy.approved, err = approvedPCR11Policy(signed.PCR11, booted.release); err != nil {
			return err
		}
	case errors.Is(err, os.ErrNotExist):
		esp, err := espPartition(partitions, slot.diskName)
		if err != nil {
			return err
		}
		var signed pcrPolicy
		if err := withESP(esp, func() error {
			signed, err = readPCRPolicy(filepath.Join(espDirectory, signedPCRPolicyPath(booted.release)))
			return err
		}); err != nil {
			return err
		}
		policy = unlockPolicy{pcr: bootPCR, publicKey: configurationDirectory + "/pcr.pub", signature: signed.Signature, branches: signed.Branches}
		if policy.approved, err = approvedPolicy(signed.Branches, booted.release); err != nil {
			return err
		}
	default:
		return err
	}
	if err := lockHierarchy("lockout"); err != nil {
		return err
	}
	sealed, err := hasHandle("handles-persistent", sealedKeyHandle)
	if err != nil {
		return err
	}
	if !sealed {
		if err := createVar(directory, policy.publicKey, slot.diskName, booted.release); err != nil {
			return err
		}
	}
	if err := lockHierarchy("owner"); err != nil {
		return err
	}
	volume, err := varPartition(slot.diskName)
	if err != nil {
		return err
	}
	if err := extendPCR(policy.pcr, unlockPhase); err != nil {
		return err
	}
	// Extending the PCR with sysinit ends the signed phase for every later process, whether or not the unlock succeeds.
	defer func() { failure = errors.Join(failure, extendPCR(policy.pcr, "sysinit")) }()
	key, err := unsealKey(directory, booted.release, policy)
	if err != nil {
		return err
	}
	if err := cryptsetup(key, "open", volume, "var"); err != nil {
		return err
	}
	table, err := run(nil, "dmsetup", "table", "var")
	if err == nil {
		err = checkCipher(string(table))
	}
	if err != nil {
		_, closeError := run(nil, "cryptsetup", "close", "var")
		return errors.Join(err, closeError)
	}
	return nil
}
