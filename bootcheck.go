package main

import (
	"crypto/ecdsa"
	"errors"
	"flag"
	"log"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// checkBoot keeps a new release when it can read and verify the bucket's latest manifest, which is what
// receiving a fix takes. It then blesses the release's entry and raises the release counter. A release on
// trial that fails to read the manifest reboots, which spends one of its tries.
func checkBoot(arguments []string) error {
	flags := flag.NewFlagSet("boot-check", flag.ContinueOnError)
	timeout := flags.Duration("timeout", 5*time.Minute, "The value is how long a release on trial tries to read the latest manifest.")
	if err := parseFlags(flags, arguments); err != nil {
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
	var onTrial bool
	var running uint64
	if err := withESP(func(release uint64, _ []partition, _ partition, esp string) error {
		running = release
		entries, err := listEntries(esp)
		onTrial = slices.ContainsFunc(entries, func(found entry) bool { return found.isTrialOf(release) })
		return err
	}); err != nil {
		return err
	}
	if onTrial {
		deadline := time.Now().Add(*timeout)
		for {
			if _, err = fetchLatest(source, key); err == nil {
				break
			}
			if time.Now().After(deadline) {
				log.Printf("release %d failed its boot check: %v", running, err)
				return errors.Join(err, reboot())
			}
			time.Sleep(10 * time.Second)
		}
		// Blessing renames the running release's entry to that of a good entry, whose tries systemd-boot leaves
		// uncounted.
		if err := withESP(func(_ uint64, _ []partition, _ partition, esp string) error {
			entries, err := listEntries(esp)
			if err != nil {
				return err
			}
			for _, found := range entries {
				if found.isTrialOf(running) {
					if err := os.Rename(found.file, filepath.Join(esp, entryDirectory, entryStem(running)+".efi")); err != nil {
						return err
					}
					syscall.Sync()
					log.Printf("release %d passed its boot check", running)
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	// Every boot of a blessed release raises the counter, so a run that stopped after bless ends here.
	return raiseCounter(running)
}
