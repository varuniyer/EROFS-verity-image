# Design

## Disk

The disk has a GPT with four partitions: the ESP, `root-a`, `root-b`, and `var`. A slot holds an EROFS filesystem and, after it, its dm-verity hash tree without a superblock. The build writes the first three partitions, and the first boot adds `var` in the space that the VM's volume has beyond them. The updater writes only slots and files on the ESP, and leaves the partition table as it is.

## Command Line

The UKI's command line carries `iu.release=N` and `iu.verity=BLOCKS:SALT:ROOT-HASH` after the deployment's own arguments. Secure Boot covers the command line, so every value that opens the root comes from the signed UKI. One signed UKI boots from either slot, so the init finds the slot by probing both.

## Boot

1. The firmware starts systemd-boot under Secure Boot, and systemd-boot starts the UKI of the highest release that has tries left.
2. The UKI's initramfs holds the `image-update` binary as `/init` and the modules `nvme`, `dm-verity`, `erofs`, and `overlay` with their dependencies.
3. The init maps each slot partition in turn under the command line's root hash, and keeps the one whose first block verifies. It maps that slot with `panic_on_corruption`.
4. It mounts the root read-only, puts a tmpfs overlay over `/etc`, copies the UKI's PCR signature and public key to `/run/image-update`, mounts the API filesystems, and executes the program that `init=` names.
5. A failure in the init reboots the machine.

The init calls the kernel's device-mapper interface itself, so the initramfs holds the one program. It creates the device after it loads the modules, because Fedora's kernel builds the NVMe driver and `dm-verity` as modules, and its `dm-mod.create=` parameter creates devices before the initramfs runs.

## Update

`image-update update` reads the one object `latest`, which holds a signature and a manifest, at most 1 MiB. It verifies the ECDSA signature under `/etc/image-update/image.pub` before it parses the manifest. It then writes a release only if the release is newer than the running one and has not failed every boot:

1. It removes every UKI from the ESP except the running release's.
2. It downloads the image in 4 MiB ranges into the other slot, and writes each range only after its SHA-256 matches the manifest.
3. It downloads the UKI the same way and names it `image-N+3.efi`, which is systemd-boot's form for an entry with three tries.
4. It reboots.

While the running release is itself on trial, the updater leaves both slots as they are, because the other slot is the fallback.

The releases lie in an S3 bucket. The VM reads them with one signed GET for each object or range.

## Boot Check and Fallback

systemd-boot takes one try from an entry's name at each start. `image-update boot-check` runs once the deployment's services are up. A release on trial passes when it can read and verify `latest`, which shows that it can still receive a fix. The check then renames the entry to `image-N.efi` and raises the release counter. A release on trial that fails to read it reboots, and after three tries systemd-boot starts the previous release.
