package main

import (
	"crypto/ecdsa"
	"errors"
	"flag"
	"log"
	"time"
)

// checkBoot keeps a new release that unlocked /var and can read and verify the bucket's latest manifest, which
// is what receiving a fix takes. It then marks the release as passed and raises the release counter. A release
// on trial that fails either condition reboots, after which the firmware starts the release in BootOrder.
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
	if err := withInstallation(func(found installation) error {
		running = found.running
		onTrial, err = found.onTrial()
		return err
	}); err != nil {
		return err
	}
	// The raised counter refuses /var's key to the previous release, so a release that left /var locked stops here.
	if _, unlocked, err := findMapping(varMapping); err != nil {
		return err
	} else if !unlocked {
		locked := errors.New("/var is locked")
		if !onTrial {
			return locked
		}
		log.Printf("release %d failed its boot check: %v", running, locked)
		return errors.Join(locked, reboot())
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
		if err := withInstallation(installation.markPassed); err != nil {
			return err
		}
		log.Printf("release %d passed its boot check", running)
	}
	// Every boot of a release that passed raises the counter, so a run that stopped after markPassed ends here.
	connection, err := openTPM()
	if err != nil {
		return err
	}
	defer connection.close()
	return connection.raiseCounter(running)
}
