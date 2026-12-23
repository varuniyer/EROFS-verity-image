# Design

## Disk

The disk has a GPT with four partitions: the ESP, `root-a`, `root-b`, and `var`. A slot holds an EROFS filesystem and, after it, its dm-verity hash tree without a superblock. The build writes the first three partitions, and the first boot adds `var` in the space that the VM's volume has beyond them. The ESP holds each slot's kernel as `EFI/erofs-verity-image/root-a.efi` or `root-b.efi`, the signed PCR policy of each of those releases as `EFI/erofs-verity-image/release-N.signed-pcr-policy.json`, and the firmware's default boot file, `EFI/BOOT/BOOTAA64.EFI`. `var` takes all the space after the slots and at least 512 MiB. It holds an ext4 filesystem under dm-crypt, which the first boot writes from the image's template and grows with the kernel's resize ioctl. The updater writes only slots, files on the ESP, and UEFI variables, and leaves the partition table as it is.

## Boot Entries

Each slot has one UEFI boot entry, `BootA000` for `root-a` and `BootA001` for `root-b`, which starts the slot's kernel. The entry's description records the release in the slot and the tries that the release has left. `BootOrder` lists the entries that the firmware tries at every boot. `BootNext` names one entry for the next boot alone, and the firmware deletes it before it starts that entry. `erofs-verity-image` writes these variables through efivarfs.

## Kernel

A release boots from one PE file, the arm64 kernel's `Image`, which the firmware starts through the kernel's own EFI stub. The initramfs and the command line are built into the kernel, and the command line carries `erofs-verity-image.release=N` and `erofs-verity-image.verity=BLOCKS:SALT:ROOT-HASH` after the deployment's own arguments. Secure Boot signs the whole file. The kernel is built with `CONFIG_CMDLINE_FORCE`, so it ignores the load options of a boot entry or of a boot loader, and with `CONFIG_INITRAMFS_FORCE`, so it ignores every initramfs from outside the file. One signed kernel boots from either slot, so the init finds the slot by probing both.

## Boot

1. The firmware starts a kernel under Secure Boot: the one that `BootNext` names, or else the first in `BootOrder` that it can load. A new VM has neither variable, so its firmware starts the default boot file.
2. The built-in initramfs holds the `erofs-verity-image` binary as `/init` and the modules `nvme`, `dm-verity`, `erofs`, and `overlay` with their dependencies.
3. The init maps each slot partition in turn under the command line's root hash, and keeps the one whose first block verifies. It maps that slot with `panic_on_corruption`.
4. It mounts the root read-only, puts a tmpfs overlay over `/etc`, mounts the API filesystems, and executes the program that `init=` names.
5. A failure in the init reboots the machine.

The init calls the kernel's device-mapper interface itself, so the initramfs holds the one program. It creates the device after it loads the modules, because Fedora's kernel builds the NVMe driver and `dm-verity` as modules, and its `dm-mod.create=` parameter creates devices before the initramfs runs.

## Update

`erofs-verity-image update` reads the one object `latest`, which holds a signature and a manifest, at most 1 MiB. It verifies the ECDSA signature under `/etc/erofs-verity-image/image.pub` before it parses the manifest. It then writes a release only if the release is newer than the running one and has not failed every boot:

1. It removes the other slot's entry from `BootOrder` and `BootNext`, and deletes the entry, its kernel, and every signed PCR policy but the running release's.
2. It downloads the image in 4 MiB ranges into the other slot, and writes each range only after its SHA-256 matches the manifest.
3. It downloads the signed PCR policy and the kernel the same way, and names the kernel after the slot.
4. It writes the slot's entry, sets `BootNext` to it, and reboots.

A new release that fails to pass its boot check leaves the VM in the previous release, whose next `update` sets `BootNext` to the new release again and reboots. After three tries the updater passes over the release.

While the running release is itself on trial, the updater leaves both slots as they are, because the other slot is the fallback.

The releases lie in an S3 bucket. The VM reads them with one signed GET for each object or range.

## Boot Check and Fallback

A release is on trial until its slot's entry is first in `BootOrder`. `erofs-verity-image boot-check` runs once the deployment's services are up. A release on trial passes when `/var` is unlocked and it can read and verify `latest`, which shows that it can still receive a fix. The check then copies the release's kernel to the default boot file, puts its entry first in `BootOrder` with an older release's entry after it, and raises the release counter.

A release on trial that left `/var` locked, or fails to read `latest`, reboots, which spends one of its three tries.

## Failures

- A release that reboots before it passes, after a failed boot check, a failure in the init, or a panic with `panic=` among the kernel arguments, gives way to the previous release.
- A kernel that the firmware refuses, such as one without a Secure Boot signature, leaves the firmware to start `BootOrder` in the same boot. [Downgrade Resistance](downgrade-resistance.md) states what `/var` does after it.
- A hang lasts until something outside the VM reboots it. The UEFI specification gives a boot entry's image a 5-minute watchdog, which ends when the kernel leaves boot services. After the reboot, the firmware starts `BootOrder`, so a hung release on trial gives way to the previous release, and a hung release that had passed starts again.
- A firmware that ignores `BootNext` starts the running release at each try. The updater then passes over the new release after three tries, so the VM keeps its running release through every update and logs `failed every boot` for each.
- A firmware that loses the variables starts the default boot file, which holds the last release that passed its boot check.
