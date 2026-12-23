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
	"strings"
	"syscall"
)

const (
	// imageDirectory holds on the ESP each slot's boot file, in a file named after the slot, and each release's signed
	// PCR policy, in a file named after the release.
	imageDirectory = "EFI/erofs-verity-image"
	// defaultBootFile is the file that the firmware starts when no boot entry starts one.
	defaultBootFile = "EFI/BOOT/BOOTAA64.EFI"
)

func bootFile(slot string) string { return imageDirectory + "/" + slot + ".efi" }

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
	object, err := source.get(latestObject, 0, 1<<20) // the one object read before its signature is checked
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

// installation is what boot-check and update read and write on the VM: esp is the mounted ESP, and unusedSlotDevice
// is the partition of the slot that the running release leaves free.
type installation struct {
	running                 uint64
	runningSlot, unusedSlot string
	unusedSlotDevice        string
	esp                     string
	espLocation             espLocation
	variables               efiVariables
}

func (i installation) entry(slot string) (slotEntry, bool, error) {
	option, exists, err := i.variables.read(entryVariable(slot))
	if err != nil || !exists {
		return slotEntry{}, false, err
	}
	entry, ours := parseSlotEntry(option)
	return entry, ours, nil
}

func (i installation) writeEntry(slot string, entry slotEntry) error {
	option, err := entry.loadOption(i.espLocation, bootFile(slot))
	if err != nil {
		return err
	}
	return i.variables.write(entryVariable(slot), option)
}

// onTrial reports whether the running release has yet to pass its boot check, which markPassed records by putting
// its slot's entry first in BootOrder.
func (i installation) onTrial() (bool, error) {
	order, err := i.variables.bootOrder()
	if err != nil {
		return false, err
	}
	entry, exists, err := i.entry(i.runningSlot)
	return !(exists && entry.release == i.running && len(order) > 0 && order[0] == entryNumber(i.runningSlot)), err
}

// tryNext spends one of the unused slot's tries and has the firmware start that slot at the next boot alone.
// BootOrder keeps the running release, which the firmware starts at every later boot. The try is recorded
// first, so a stop between the two writes costs a try.
func (i installation) tryNext(entry slotEntry) error {
	entry.triesLeft--
	if err := i.writeEntry(i.unusedSlot, entry); err != nil {
		return err
	}
	return i.variables.write("BootNext", bootNext(entryNumber(i.unusedSlot)))
}

// markPassed makes the running release the one that the firmware starts, with an older release in the other slot
// after it. The default boot file also takes the running boot file, for a firmware that lacks the variables.
func (i installation) markPassed() error {
	content, err := os.ReadFile(filepath.Join(i.esp, bootFile(i.runningSlot)))
	if err != nil {
		return err
	}
	partial := partialFile(i.esp)
	if err := os.WriteFile(partial, content, 0o600); err != nil {
		return err
	}
	if err := os.Rename(partial, filepath.Join(i.esp, defaultBootFile)); err != nil {
		return err
	}
	syscall.Sync()
	if err := i.writeEntry(i.runningSlot, slotEntry{release: i.running}); err != nil {
		return err
	}
	order := []uint16{entryNumber(i.runningSlot)}
	other, exists, err := i.entry(i.unusedSlot)
	if err != nil {
		return err
	}
	// The older release in the other slot is the fallback. A newer one has yet to pass a boot check.
	if exists && other.release < i.running {
		order = append(order, entryNumber(i.unusedSlot))
	}
	listed, err := i.variables.bootOrder()
	if err != nil {
		return err
	}
	for _, number := range listed {
		if number != entryNumber(i.runningSlot) && number != entryNumber(i.unusedSlot) {
			order = append(order, number)
		}
	}
	return i.variables.setBootOrder(order)
}

// install writes the newest release to the unused slot and the ESP, and reports whether a reboot would
// start it.
func (i installation) install(source fetcher, key *ecdsa.PublicKey) (bool, error) {
	// The other slot is the fallback until the running release passes its boot check.
	if onTrial, err := i.onTrial(); err != nil || onTrial {
		if onTrial {
			log.Printf("release %d is on trial, so the other slot stays as it is", i.running)
		}
		return false, err
	}
	newest, err := fetchLatest(source, key)
	if err != nil {
		return false, err
	}
	if newest.Release <= i.running {
		if newest.Release < i.running {
			log.Printf("the bucket offers release %d, older than the running %d, which is refused", newest.Release, i.running)
		}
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
	entry, exists, err := i.entry(i.unusedSlot)
	if err != nil {
		return false, err
	}
	if exists && entry.release == newest.Release {
		if entry.triesLeft == 0 {
			log.Printf("release %d failed every boot, so the VM passes over it", newest.Release)
			return false, nil
		}
		// The release is installed, and the VM runs the earlier one again.
		return true, i.tryNext(entry)
	}
	// The entry and the boot file go before the slot changes, so each entry always describes the image in its slot.
	if err := i.variables.removeFromBootOrder(entryNumber(i.unusedSlot)); err != nil {
		return false, err
	}
	if err := i.variables.remove(entryVariable(i.unusedSlot)); err != nil {
		return false, err
	}
	bootPath := filepath.Join(i.esp, bootFile(i.unusedSlot))
	if err := os.Remove(bootPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	// The running release's signed PCR policy stays, and the unused slot's goes with its boot file.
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
	type download struct {
		object, target string
		file           releaseFile
	}
	var downloads []download
	if newest.UKI != nil {
		downloads = append(downloads, download{"uki", bootPath, *newest.UKI})
	}
	if newest.Kernel != nil {
		downloads = append(downloads, download{"kernel", bootPath, *newest.Kernel})
	}
	if newest.SignedPCRPolicy != nil {
		downloads = append(downloads, download{"signed-pcr-policy", filepath.Join(i.esp, signedPCRPolicyPath(newest.Release)), *newest.SignedPCRPolicy})
	}
	for _, each := range downloads {
		partial := partialFile(i.esp)
		if err := writeFile(source, objectName(newest.Release, each.object), each.file, partial, os.O_CREATE|os.O_TRUNC); err != nil {
			return false, errors.Join(err, os.Remove(partial))
		}
		if err := os.Rename(partial, each.target); err != nil {
			return false, err
		}
	}
	syscall.Sync()
	log.Printf("the update installed release %d", newest.Release)
	return true, i.tryNext(slotEntry{release: newest.Release, triesLeft: 3})
}

// withInstallation runs the action with the mounted ESP and efivarfs, under a lock that keeps boot-check and
// update from running at once.
func withInstallation(action func(installation) error) error {
	booted, err := readKernelArguments()
	if err != nil {
		return err
	}
	lock, err := os.OpenFile(runtimeDirectory+"/lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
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
	for index, listed := range table.Partitions {
		if listed.Node == esp.devicePath {
			found.espLocation = espLocation{partitionNumber: uint32(index + 1), start: uint64(listed.Start), size: uint64(listed.Size), guid: listed.UUID}
		}
	}
	return withESP(esp, func() error {
		if err := mount("efivarfs", string(found.variables), "efivarfs", noExecution, ""); err != nil {
			return err
		}
		return errors.Join(action(found), syscall.Unmount(string(found.variables), 0))
	})
}

// espDirectory is where the commands mount the ESP.
const espDirectory = runtimeDirectory + "/esp"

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

func update(arguments []string) error {
	if err := parseFlags(flag.NewFlagSet("update", flag.ContinueOnError), arguments); err != nil {
		return err
	}
	source, err := openBucket()
	if err != nil {
		return err
	}
	key, err := readPublicKey[*ecdsa.PublicKey](configurationDirectory + "/image.pub")
	if err != nil {
		return err
	}
	installed := false
	err = withInstallation(func(found installation) error {
		installed, err = found.install(source, key)
		return err
	})
	if err != nil || !installed {
		return err
	}
	return reboot()
}

// rootSlot returns the slot partition that the root mapping reads.
func rootSlot(partitions []partition) (partition, error) {
	names, err := filepath.Glob("/sys/block/dm-*/dm/name")
	if err != nil {
		return partition{}, err
	}
	for _, path := range names {
		name, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(name)) != rootMapping {
			continue
		}
		slaves, err := os.ReadDir(filepath.Join(filepath.Dir(path), "../slaves"))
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
