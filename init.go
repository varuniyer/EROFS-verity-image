package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// runtimeDirectory holds what the initramfs hands to the real root, the files of the UKI's PCR policy among
// them, which systemd-stub places in /.extra of the initramfs under these names.
const (
	runtimeDirectory = "/run/erofs-verity-image"
	pcrSignatureFile = "tpm2-pcr-signature.json"
	pcrPublicKeyFile = "tpm2-pcr-public-key.pem"
)

// initialize is the initramfs's init. It returns only by executing the real root's init, and a failure
// reboots the machine, which spends one of the boot entry's tries.
func initialize() {
	err := switchRoot()
	log.Printf("erofs-verity-image init: %v", err)
	time.Sleep(10 * time.Second)
	reboot()
	select {}
}

func mount(source, target, filesystem string, flags uintptr, options string) error {
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount(source, target, filesystem, flags, options); err != nil {
		return fmt.Errorf("the init failed to mount %s on %s: %w", source, target, err)
	}
	return nil
}

const noExecution = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC

func switchRoot() error {
	for _, api := range []struct {
		source, target, filesystem string
		flags                      uintptr
		options                    string
	}{
		{"proc", "/proc", "proc", noExecution, ""},
		{"sysfs", "/sys", "sysfs", noExecution, ""},
		{"devtmpfs", "/dev", "devtmpfs", syscall.MS_NOSUID, "mode=755"},
		{"tmpfs", "/run", "tmpfs", syscall.MS_NOSUID | syscall.MS_NODEV, "mode=755"},
	} {
		if err := mount(api.source, api.target, api.filesystem, api.flags, api.options); err != nil {
			return err
		}
	}
	list, err := os.ReadFile("/" + moduleList)
	if err != nil {
		return err
	}
	for _, name := range strings.Fields(string(list)) {
		module, err := os.Open("/" + name)
		if err != nil {
			return err
		}
		// The flag 4, MODULE_INIT_COMPRESSED_FILE, has the kernel decompress the module. 273 is finit_module
		// on arm64, the VM's one architecture.
		flags := 0
		if !strings.HasSuffix(name, ".ko") {
			flags = 4
		}
		options := []byte{0}
		_, _, errno := syscall.Syscall(273, module.Fd(), uintptr(unsafe.Pointer(&options[0])), uintptr(flags))
		module.Close()
		if errno != 0 && errno != syscall.EEXIST {
			return fmt.Errorf("the init failed to load %s: %w", name, errno)
		}
	}
	booted, err := readKernelArguments()
	if err != nil {
		return err
	}
	if booted.init == nil {
		return errors.New("the command line lacks init=")
	}
	if err := openRoot(booted.verity); err != nil {
		return err
	}
	if err := mount("/dev/mapper/"+rootMapping, "/sysroot", "erofs", syscall.MS_RDONLY|syscall.MS_NODEV, ""); err != nil {
		return err
	}
	if err := os.MkdirAll(runtimeDirectory, 0o700); err != nil {
		return err
	}
	for _, name := range []string{pcrSignatureFile, pcrPublicKeyFile} {
		content, err := os.ReadFile("/.extra/" + name)
		// A kernel without systemd-stub leaves /.extra absent, and unlock-var then reads the ESP.
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(runtimeDirectory, name), content, 0o400); err != nil {
			return err
		}
	}
	// Every boot starts /etc from the image's copy, under a tmpfs overlay.
	upper, work := runtimeDirectory+"/etc", runtimeDirectory+"/etc-work"
	for _, directory := range []string{upper, work} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			return err
		}
	}
	if err := mount("overlay", "/sysroot/etc", "overlay", 0, "lowerdir=/sysroot/etc,upperdir="+upper+",workdir="+work); err != nil {
		return err
	}
	// The real root's init and services expect these API filesystems at their mount points.
	for _, moved := range []string{"/proc", "/sys", "/dev", "/run"} {
		if err := syscall.Mount(moved, "/sysroot"+moved, "", syscall.MS_MOVE, ""); err != nil {
			return fmt.Errorf("the init failed to move %s: %w", moved, err)
		}
	}
	if err := os.RemoveAll("/modules"); err != nil {
		return err
	}
	if err := os.Remove("/init"); err != nil {
		return err
	}
	if err := os.Chdir("/sysroot"); err != nil {
		return err
	}
	if err := syscall.Mount(".", "/", "", syscall.MS_MOVE, ""); err != nil {
		return err
	}
	if err := syscall.Chroot("."); err != nil {
		return err
	}
	if err := os.Chdir("/"); err != nil {
		return err
	}
	if err := mount("tmpfs", "/dev/shm", "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=1777"); err != nil {
		return err
	}
	if err := mount("devpts", "/dev/pts", "devpts", syscall.MS_NOSUID|syscall.MS_NOEXEC, "mode=620,ptmxmode=666,gid=5"); err != nil {
		return err
	}
	if err := mount("cgroup2", "/sys/fs/cgroup", "cgroup2", noExecution, ""); err != nil {
		return err
	}
	for name, target := range map[string]string{"/dev/fd": "/proc/self/fd", "/dev/stdin": "/proc/self/fd/0", "/dev/stdout": "/proc/self/fd/1", "/dev/stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(target, name); err != nil {
			return err
		}
	}
	return syscall.Exec(*booted.init, []string{*booted.init}, os.Environ())
}

// update.go finds the running slot as the device under the mapping with this name.
const rootMapping = "root"

// slotNames are the partition table names of the two root slots.
var slotNames = []string{"root-a", "root-b"}

// openRoot maps as /dev/mapper/root the slot partition whose blocks verify under the command line's root
// hash. One signed UKI boots from either slot, so the command line leaves the choice to this probe.
func openRoot(values verity) error {
	deadline := time.Now().Add(60 * time.Second)
	for {
		partitions, err := listPartitions()
		if err != nil {
			return err
		}
		var failures []string
		for _, candidate := range partitions {
			if candidate.label != slotNames[0] && candidate.label != slotNames[1] {
				continue
			}
			// The probe maps the slot with panic_on_corruption off, because the other slot's blocks fail to verify there.
			err := mapVerity(rootMapping, candidate.deviceNumber, values, false)
			if err == nil {
				var mapped *os.File
				if mapped, err = os.Open("/dev/mapper/" + rootMapping); err == nil {
					_, err = io.ReadFull(mapped, make([]byte, blockSize))
					mapped.Close()
				}
				if removeError := removeMapping(rootMapping); removeError != nil {
					return removeError
				}
			}
			if err == nil {
				return mapVerity(rootMapping, candidate.deviceNumber, values, true)
			}
			failures = append(failures, fmt.Sprintf("%s: %v", candidate.devicePath, err))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("every slot fails to verify under root hash %s: %s", values.RootHash, strings.Join(failures, " and "))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func reboot() error {
	syscall.Sync()
	return syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
}
