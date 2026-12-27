# On the VM

## Commands

The deployment's init runs these:

- `erofs-verity-image unlock-var` runs as root once in each boot, before `/var` is mounted, and maps it as `/dev/mapper/var`. The first boot creates the partition, the key, and the counter, and every boot raises the counter to the running release. It links `/dev/erofs-verity-image/disk`, `root-a`, and `root-b` to the root's disk and its slot partitions.
- `erofs-verity-image serve-releases` serves the release bucket to `update` on a listening Unix socket that it gets as file descriptor 3. It runs without privilege, so the deployment's init runs it as a user of its own.
- `erofs-verity-image update -socket SOCKET` runs as root at each boot and then periodically, and works without network access. It takes `CAP_SYS_BOOT` to reboot into a release, and it uses the mounts of the ESP and efivarfs that the init provides (see [What the VM Needs](#what-the-vm-needs)). It reads the releases from `serve-releases` and checks them against the image key, so the worst that `serve-releases` can do is delay an update.

## Configuration

`/etc/erofs-verity-image/config.json` names the bucket:

```json
{"bucket": "example-releases"}
```

The key `role_buckets`, such as `{"example-test-vm": "example-test-releases"}`, names the bucket that a VM with that instance role reads in place of `bucket`, so a test VM can boot the image that the deployment runs. The keys `endpoint` and `metadata` replace the bucket's and IMDS's addresses. The instance role takes `s3:GetObject` on `latest` and `releases/*`.

## What the VM Needs

- The kernel takes `dm_mod`, `dm_crypt`, `vfat`, `nls_cp437`, `nls_ascii`, `efivarfs`, and `ext4` from the deployment's own module loading, and `nvme`, `dm-verity`, `erofs`, and `overlay` from the initramfs.
- The commands do their own work through `/dev/tpmrm0` and the kernel's device-mapper, partition, and ext4 interfaces.
- The tree's `/usr/share/erofs-verity-image/var.ext4.gz` holds the empty filesystem that the first boot copies to `/var` (see [Building a Release](building.md)).
- The tree's `/etc/erofs-verity-image/pcr.pub` holds the PCR key's public half, and `unlock-var` reads the release's signed PCR policy from the ESP.
- The firmware is EDK2's, or measures the same events into PCR 4 (see [Downgrade Resistance](downgrade-resistance.md)).
- The firmware keeps non-volatile UEFI variables across reboots.
- The deployment's init mounts the ESP of the root's disk at `/run/erofs-verity-image/esp` and efivarfs at `/run/erofs-verity-image/efivars` after `unlock-var`, and `update` fails unless both are there. `update` reads `/proc/cmdline`, `/sys`, the image's `/etc/erofs-verity-image`, the socket, and the disk that `/dev/erofs-verity-image/disk` links to. It writes the partitions that `root-a` and `root-b` there link to, and it writes the two mounts. The init can restrict the files of `update` to these.

`serve-releases` calls IMDS and S3 itself and signs each S3 request with SigV4, so the session credentials stay in its memory. It connects directly, returns a redirect as the answer, and verifies S3's TLS certificate against the CA bundle under the image's `/etc/pki`. It resolves S3's name through `/etc/hosts` and the servers in `/etc/resolv.conf`.

The volume key reaches dm-crypt as a `logon` key in the thread's keyring, which no process can read back, and it reaches the TPM inside the commands that seal and unseal it. The key therefore leaves the command's memory only for the kernel's keyring and the TPM.
