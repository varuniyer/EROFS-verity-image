# Design

## Disk

The disk has a GPT with four partitions: the ESP, `root-a`, `root-b`, and `var`. A slot holds an EROFS filesystem and, after it, its dm-verity hash tree without a superblock. The build writes the first three partitions, and the first boot adds `var` in the space that the VM's volume has beyond them. The ESP holds each slot's kernel as `EFI/erofs-verity-image/root-a.efi` or `root-b.efi`, the signed PCR policy of each of those releases as `EFI/erofs-verity-image/release-N.signed-pcr-policy.json`, and the firmware's default boot file, `EFI/BOOT/BOOTAA64.EFI`. `var` takes all the space after the slots and at least 512 MiB. It holds an ext4 filesystem under dm-crypt, which the first boot writes from the image's template and grows with the kernel's resize ioctl. The updater writes only slots, files on the ESP, and UEFI variables, and leaves the partition table as it is.

## Boot Entries

Each slot has a UEFI boot entry, `BootA000` for `root-a` and `BootA001` for `root-b`, which starts the slot's kernel. `BootOrder` lists the entries that the firmware tries at every boot, and it names the entry of one slot: the newest installed release's. The firmware finds only the newest installed release to start. `erofs-verity-image` writes these variables through efivarfs.

## Kernel

A release boots from one PE file, the arm64 kernel's `Image`, which the firmware starts through the kernel's own EFI stub. The initramfs and the command line are built into the kernel, and the command line carries `erofs-verity-image.release=N` and `erofs-verity-image.verity=BLOCKS:SALT:ROOT-HASH` after the deployment's own arguments. Secure Boot signs the whole file. The kernel is built with `CONFIG_CMDLINE_FORCE`, so it ignores the load options of a boot entry or of a boot loader, and with `CONFIG_INITRAMFS_FORCE`, so it ignores every initramfs from outside the file. One signed kernel boots from either slot, so the init finds the slot by probing both.

## Boot

1. The firmware starts a kernel under Secure Boot, the first in `BootOrder` that it can load. A new VM lacks the slot entries, so its firmware starts the default boot file.
2. The built-in initramfs holds the `erofs-verity-image` binary as `/init`. It also holds each of `nvme`, `dm-verity`, `erofs`, and `overlay` that the kernel builds as a module, with its dependencies, and none of them where the kernel builds all four in.
3. The init maps each slot partition in turn under the command line's root hash, and keeps the one whose first block verifies. It maps that slot with `panic_on_corruption`.
4. It mounts the root read-only, puts a tmpfs overlay over `/etc`, mounts the API filesystems, and executes the program that `init=` names.
5. A failure in the init reboots the machine.

The init calls the kernel's device-mapper interface itself, so the initramfs holds the one program. It first loads the modules that the initramfs holds, each after its dependencies, and then creates the device. The kernel's `dm-mod.create=` parameter creates devices before the initramfs's init runs, which is before a driver from the initramfs loads and before the probe of the slots.

## Update

`erofs-verity-image update` reads the bucket through `erofs-verity-image serve-releases`, which runs without privileges and passes each read on over a Unix socket (see [On the VM](vm.md)). `update` first reads the one object `latest`, which holds a signature and a manifest, at most 1 MiB. It verifies the ECDSA signature under `/etc/erofs-verity-image/image.pub` before it parses the manifest. The manifest holds the release's number, its build time, and the size and chunk hashes of each of its three files. The build time is the member `build_time`, an RFC 3339 time such as `"2026-12-29T18:00:00Z"`, which `erofs-verity-image manifest` reads from the build machine's clock. `update` logs a warning when the release was built more than 3 days before the VM's clock, because a bucket that withholds newer releases still answers with a `latest` whose signature verifies. It then writes a release only if the release is newer than the running one:

1. It removes the other slot's entry from `BootOrder`, and deletes the entry, its kernel, and every signed PCR policy but the running release's.
2. It downloads the image in 4 MiB ranges into the other slot, and writes each range only after its SHA-256 matches the manifest.
3. It downloads the signed PCR policy and the kernel the same way, and names the kernel after the slot.
4. It copies the kernel to the default boot file, writes the slot's entry, puts it first in `BootOrder` without the running slot's entry, deletes that entry, and reboots 5 seconds later, so whatever reads its log can copy it out.

The VM keeps the new release whether or not it works. A later release replaces it through the same steps, which the new release itself has to run, so test that a release boots and updates before you publish it. With `-exit-zero-on-failure`, `update` logs a failure and succeeds, for a deployment whose init restarts the machine when a command fails at boot. A deployment that runs `update` before its own services installs a fix even where one of them fails at every boot.

The releases lie in an S3 bucket. The VM reads them with one signed GET for each object or range.

## Failures

- A release that fails in the init, or panics with `panic=` among the kernel arguments, reboots into itself.
- A kernel that the firmware refuses, such as one without a Secure Boot signature, leaves the VM without a release to boot.
- A hang lasts until something outside the VM reboots it, and the hung release starts again.
- A firmware that loses the variables starts the default boot file, which holds the newest installed release.

A release that fails before its `update` installs a newer one stays on the VM until someone writes another release to the volume from another machine: the image to the failed release's slot, the kernel to that slot's file and the default boot file, and the signed PCR policy under its release's name. Once the failed release has unlocked `/var`, only a newer release unlocks it (see [Downgrade Resistance](downgrade-resistance.md)).
