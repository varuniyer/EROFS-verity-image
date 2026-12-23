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
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// entryDirectory is where systemd-boot finds UKIs on the ESP.
const entryDirectory = "EFI/Linux"

type entry struct {
	file      string
	release   uint64
	onTrial   bool
	triesLeft uint64
}

// entryStem begins the name of a release's entry, before the count of tries that a release on trial has left.
func entryStem(release uint64) string { return fmt.Sprintf("image-%d", release) }

// trialName is the name under which a new release enters the ESP. The "+3" gives systemd-boot three tries.
func trialName(release uint64) string { return entryStem(release) + "+3.efi" }

func (e entry) isTrialOf(release uint64) bool { return e.release == release && e.onTrial }

func listEntries(esp string) ([]entry, error) {
	files, err := os.ReadDir(filepath.Join(esp, entryDirectory))
	if err != nil {
		return nil, err
	}
	var entries []entry
	for _, file := range files {
		// An entry is image-<release>.efi, a release that has passed a boot check, or a name that systemd-boot's boot
		// counting gives a release on trial: image-<release>+<tries left>[-<tries done>].efi.
		fields := regexp.MustCompile(`^image-([0-9]+)(?:\+([0-9]+)(?:-[0-9]+)?)?\.efi$`).FindStringSubmatch(file.Name())
		if fields == nil {
			continue
		}
		found := entry{file: filepath.Join(esp, entryDirectory, file.Name()), onTrial: fields[2] != ""}
		if found.release, err = strconv.ParseUint(fields[1], 10, 64); err != nil {
			return nil, err
		}
		if found.onTrial {
			if found.triesLeft, err = strconv.ParseUint(fields[2], 10, 64); err != nil {
				return nil, err
			}
		}
		entries = append(entries, found)
	}
	return entries, nil
}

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

// installation is what an update reads and writes on the VM: esp is the mounted ESP, and unusedSlot is the
// slot partition that the running release leaves free.
type installation struct {
	running    uint64
	esp        string
	unusedSlot string
}

// install writes the newest release to the unused slot and the ESP, and reports whether a reboot would
// start it.
func (i installation) install(source fetcher, key *ecdsa.PublicKey) (bool, error) {
	entries, err := listEntries(i.esp)
	if err != nil {
		return false, err
	}
	for _, found := range entries {
		// The other slot is the fallback until the running release passes its boot check.
		if found.isTrialOf(i.running) {
			log.Printf("release %d is on trial, so the other slot stays as it is", i.running)
			return false, nil
		}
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
	slot, err := os.Open(i.unusedSlot)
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
	for _, found := range entries {
		if found.isTrialOf(newest.Release) {
			if found.triesLeft == 0 {
				log.Printf("release %d failed every boot, so the VM passes over it", newest.Release)
				return false, nil
			}
			// The release is installed and awaits its first boot.
			return true, nil
		}
	}
	// Every other entry goes before the slot changes, so each entry always names the image in its slot.
	for _, found := range entries {
		if found.release != i.running {
			if err := os.Remove(found.file); err != nil {
				return false, err
			}
		}
	}
	syscall.Sync()
	if err := writeFile(source, objectName(newest.Release, "image"), newest.Image, i.unusedSlot, 0); err != nil {
		return false, err
	}
	// systemd-boot reads only .efi files, so a stopped download stays out of its menu.
	partial := filepath.Join(i.esp, entryDirectory, "download")
	if err := writeFile(source, objectName(newest.Release, "uki"), newest.UKI, partial, os.O_CREATE|os.O_TRUNC); err != nil {
		return false, errors.Join(err, os.Remove(partial))
	}
	if err := os.Rename(partial, filepath.Join(i.esp, entryDirectory, trialName(newest.Release))); err != nil {
		return false, err
	}
	syscall.Sync()
	log.Printf("the update installed release %d", newest.Release)
	return true, nil
}

// withESP runs the action with the running release, the partitions, and the mounted ESP, under a lock that
// keeps boot-check and update from running at once.
func withESP(action func(running uint64, partitions []partition, slot partition, esp string) error) error {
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
	found, exists, err := onDisk(partitions, slot.diskName, "esp")
	if err != nil || !exists {
		return errors.Join(err, fmt.Errorf("%s lacks a partition named esp", slot.diskName))
	}
	esp := runtimeDirectory + "/esp"
	if err := mount(found.devicePath, esp, "vfat", noExecution, "umask=077"); err != nil {
		return err
	}
	return errors.Join(action(booted.release, partitions, slot, esp), syscall.Unmount(esp, 0))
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
	err = withESP(func(running uint64, partitions []partition, slot partition, esp string) error {
		for _, name := range slotNames {
			if name == slot.label {
				continue
			}
			unused, exists, err := onDisk(partitions, slot.diskName, name)
			if err != nil || !exists {
				return errors.Join(err, fmt.Errorf("%s lacks a partition named %s", slot.diskName, name))
			}
			installed, err = installation{running: running, esp: esp, unusedSlot: unused.devicePath}.install(source, key)
			return err
		}
		return nil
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
