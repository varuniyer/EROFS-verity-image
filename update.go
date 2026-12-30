package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

const (
	// imageDirectory holds on the ESP each slot's kernel, in a file named after the slot, and each release's signed
	// PCR policy, in a file named after the release.
	imageDirectory = "EFI/erofs-verity-image"
	// defaultBootFile is the file that the firmware starts when no boot entry starts one.
	defaultBootFile = "EFI/BOOT/BOOTAA64.EFI"
)

func kernelFile(slot string) string { return imageDirectory + "/" + slot + ".efi" }

const signedPCRPolicySuffix = ".signed-pcr-policy.json"

func signedPCRPolicyPath(release uint64) string {
	return fmt.Sprintf("%s/release-%d%s", imageDirectory, release, signedPCRPolicySuffix)
}

// partialFile receives a file before its rename, so a stopped write leaves every file whole.
func partialFile(esp string) string { return filepath.Join(esp, imageDirectory, "download") }

// fetcher reads a range of an object of the release bucket.
type fetcher interface {
	get(object string, offset, length int64) ([]byte, error)
}

func fetchLatest(source fetcher, key *ecdsa.PublicKey) (manifest, error) {
	object, err := source.get(latestObject, 0, latestLimit) // the one object read before its signature is checked
	if err != nil {
		return manifest{}, err
	}
	return verifyLatest(key, object)
}

// writeFile writes a release's file over the file or device and syncs it. It writes each chunk only after the
// chunk matches the manifest.
func writeFile(source fetcher, object string, file releaseFile, name string, flags int) error {
	target, err := os.OpenFile(name, os.O_WRONLY|flags, 0o600)
	if err != nil {
		return err
	}
	defer target.Close()
	for index, expected := range file.Chunks {
		offset := int64(index) * chunkSize
		length := min(chunkSize, file.Size-offset)
		chunk, err := source.get(object, offset, length)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(chunk)
		if int64(len(chunk)) != length || hex.EncodeToString(digest[:]) != expected {
			return fmt.Errorf("%s holds a chunk %d whose hash differs from the signed one", object, index)
		}
		if _, err := target.WriteAt(chunk, offset); err != nil {
			return err
		}
	}
	if err := target.Sync(); err != nil {
		return err
	}
	return target.Close()
}

// installation is what update reads and writes on the VM: esp is the mounted ESP, and unusedSlotDevice is the
// partition of the slot that the running release leaves free.
type installation struct {
	running                 uint64
	runningSlot, unusedSlot string
	unusedSlotDevice        string
	esp                     string
	espLocation             espLocation
	variables               efiVariables
}

// install writes a release newer than the running one to the unused slot and the ESP, and reports whether it
// did. A release that the VM installed before and failed to run is installed again. now is the VM's clock.
func (i installation) install(source fetcher, key *ecdsa.PublicKey, now time.Time) (bool, error) {
	newest, err := fetchLatest(source, key)
	if err != nil {
		return false, err
	}
	if age := now.Sub(newest.BuildTime); age > 3*24*time.Hour {
		// The line gives the build time in UTC, as the manifest holds it, so a reader compares the two as written.
		log.Printf("warning: release %d, the newest that the bucket offers, was built at %s, %.1f days before the VM's clock",
			newest.Release, newest.BuildTime.UTC().Format(time.RFC3339), age.Hours()/24)
	}
	if newest.Release < i.running {
		log.Printf("the bucket offers release %d, older than the running %d, which is refused", newest.Release, i.running)
		return false, nil
	}
	if newest.Release == i.running {
		log.Printf("release %d is the newest", i.running)
		return false, nil
	}
	slot, err := os.Open(i.unusedSlotDevice)
	if err != nil {
		return false, err
	}
	defer slot.Close()
	slotBytes, err := slot.Seek(0, io.SeekEnd)
	if err != nil {
		return false, err
	}
	if newest.Image.Size > slotBytes {
		return false, fmt.Errorf("release %d's image of %d bytes exceeds the slot's %d", newest.Release, newest.Image.Size, slotBytes)
	}
	// The entry and the kernel go before the slot changes, so each entry always describes the image in its slot.
	if err := i.variables.removeFromBootOrder(entryNumber(i.unusedSlot)); err != nil {
		return false, err
	}
	if err := i.variables.remove(entryVariable(i.unusedSlot)); err != nil {
		return false, err
	}
	kernel := filepath.Join(i.esp, kernelFile(i.unusedSlot))
	if err := os.Remove(kernel); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	// The running release's signed PCR policy stays, and the unused slot's goes with its kernel.
	signedPolicies, err := filepath.Glob(filepath.Join(i.esp, imageDirectory, "release-*"+signedPCRPolicySuffix))
	if err != nil {
		return false, err
	}
	for _, stored := range signedPolicies {
		if stored != filepath.Join(i.esp, signedPCRPolicyPath(i.running)) {
			if err := os.Remove(stored); err != nil {
				return false, err
			}
		}
	}
	syscall.Sync()
	if err := writeFile(source, objectName(newest.Release, "image"), newest.Image, i.unusedSlotDevice, 0); err != nil {
		return false, err
	}
	for _, download := range []struct {
		object, target string
		file           releaseFile
	}{
		{"signed-pcr-policy", filepath.Join(i.esp, signedPCRPolicyPath(newest.Release)), newest.SignedPCRPolicy},
		{"kernel", kernel, newest.Kernel},
	} {
		partial := partialFile(i.esp)
		if err := writeFile(source, objectName(newest.Release, download.object), download.file, partial, os.O_CREATE|os.O_TRUNC); err != nil {
			return false, errors.Join(err, os.Remove(partial))
		}
		if err := os.Rename(partial, download.target); err != nil {
			return false, err
		}
	}
	// The default boot file takes the new kernel, for a firmware that lacks the variables, and BootOrder names no
	// other slot, so the VM stays on the new release.
	kernelBytes, err := os.ReadFile(kernel)
	if err != nil {
		return false, err
	}
	partial := partialFile(i.esp)
	if err := os.WriteFile(partial, kernelBytes, 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(partial, filepath.Join(i.esp, defaultBootFile)); err != nil {
		return false, err
	}
	syscall.Sync()
	option, err := loadOption(newest.Release, i.espLocation, kernelFile(i.unusedSlot))
	if err != nil {
		return false, err
	}
	if err := i.variables.write(entryVariable(i.unusedSlot), option); err != nil {
		return false, err
	}
	listed, err := i.variables.bootOrder()
	if err != nil {
		return false, err
	}
	err = i.variables.setBootOrder(append([]uint16{entryNumber(i.unusedSlot)}, slices.DeleteFunc(listed, func(number uint16) bool {
		return number == entryNumber(i.runningSlot) || number == entryNumber(i.unusedSlot)
	})...))
	if err != nil {
		return false, err
	}
	if err := i.variables.remove(entryVariable(i.runningSlot)); err != nil {
		return false, err
	}
	log.Printf("the update installed release %d", newest.Release)
	return true, nil
}

// espDirectory is where unlock-var mounts the ESP and where the deployment's init mounts it for update.
const espDirectory = runtimeDirectory + "/esp"

// checkMounts fails unless mountPoint holds the filesystem of the partition esp and variables is efivarfs,
// because update would otherwise write a release's boot files into a plain directory.
func checkMounts(esp partition, mountPoint string, variables efiVariables) error {
	var status syscall.Stat_t
	if err := syscall.Stat(mountPoint, &status); err != nil {
		return err
	}
	if deviceNumber(status.Dev) != esp.deviceNumber {
		return fmt.Errorf("%s holds no mount of the ESP, %s", mountPoint, esp.devicePath)
	}
	var filesystem syscall.Statfs_t
	if err := syscall.Statfs(string(variables), &filesystem); err != nil {
		return err
	}
	// 0xde5e81e4 is EFIVARFS_MAGIC.
	if filesystem.Type != 0xde5e81e4 {
		return fmt.Errorf("%s holds no mount of efivarfs", variables)
	}
	return nil
}

func espPartition(partitions []partition, disk string) (partition, error) {
	esp, exists, err := onDisk(partitions, disk, "esp")
	if err != nil || !exists {
		return partition{}, errors.Join(err, fmt.Errorf("%s lacks a partition named esp", disk))
	}
	return esp, nil
}

func withESP(esp partition, action func() error) error {
	if err := mount(esp.devicePath, espDirectory, "vfat", noExecution, "umask=077"); err != nil {
		return err
	}
	return errors.Join(action(), syscall.Unmount(espDirectory, 0))
}

// update installs a newer release and reboots into it.
func update(arguments []string) (failure error) {
	flags := flag.NewFlagSet("update", flag.ContinueOnError)
	const exitZeroFlag = "exit-zero-on-failure"
	exitZero := flags.Bool(exitZeroFlag, false, "The value is true where a failure is logged and the command still succeeds.")
	socket := flags.String("socket", "", "The path of the Unix socket on which serve-releases listens.")
	if err := parseFlags(flags, arguments, exitZeroFlag); err != nil {
		return err
	}
	defer func() {
		if failure != nil && *exitZero {
			log.Printf("the update failed: %v", failure)
			failure = nil
		}
	}()
	key, err := readPublicKey[*ecdsa.PublicKey](configurationDirectory + "/image.pub")
	if err != nil {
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
	found := installation{running: booted.release, runningSlot: slot.label, esp: espDirectory,
		variables: runtimeDirectory + "/efivars"}
	for _, name := range slotNames {
		if name == slot.label {
			continue
		}
		unused, exists, err := onDisk(partitions, slot.diskName, name)
		if err != nil || !exists {
			return errors.Join(err, fmt.Errorf("%s lacks a partition named %s", slot.diskName, name))
		}
		found.unusedSlot, found.unusedSlotDevice = name, unused.devicePath
	}
	esp, err := espPartition(partitions, slot.diskName)
	if err != nil {
		return err
	}
	table, err := readPartitionTable("/dev/" + slot.diskName)
	if err != nil {
		return err
	}
	for _, listed := range table.Partitions {
		if listed.label == "esp" {
			found.espLocation = espLocation{number: uint32(listed.number), start: uint64(listed.Start), size: uint64(listed.Size), guid: listed.GUID}
		}
	}
	if err := checkMounts(esp, found.esp, found.variables); err != nil {
		return err
	}
	installed, err := found.install(newReleaseSocket(*socket), key, time.Now())
	if err != nil || !installed {
		return err
	}
	// The reboot system call ends every process at once, so the pause lets whatever reads the log copy it out.
	time.Sleep(5 * time.Second)
	return reboot()
}

// rootSlot returns the slot partition that the root mapping reads.
func rootSlot(partitions []partition) (partition, error) {
	mapping, found, err := findMapping(rootMapping)
	if err != nil {
		return partition{}, err
	}
	if found {
		slaves, err := os.ReadDir(filepath.Join(mapping, "../slaves"))
		if err != nil {
			return partition{}, err
		}
		for _, slave := range slaves {
			for _, candidate := range partitions {
				if candidate.devicePath == "/dev/"+slave.Name() {
					return candidate, nil
				}
			}
		}
	}
	return partition{}, errors.New("the root mapping's partition is missing")
}

// onDisk returns the one partition of the disk with the label.
func onDisk(partitions []partition, disk, label string) (partition, bool, error) {
	var found []partition
	for _, candidate := range partitions {
		if candidate.diskName == disk && candidate.label == label {
			found = append(found, candidate)
		}
	}
	switch len(found) {
	case 0:
		return partition{}, false, nil
	case 1:
		return found[0], true, nil
	}
	return partition{}, false, fmt.Errorf("%s holds more than one partition named %s", disk, label)
}
