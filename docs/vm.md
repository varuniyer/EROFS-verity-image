# On the VM

## Commands

The deployment's init runs these as root:

- `erofs-verity-image unlock-var` runs once in each boot, before `/var` is mounted, and maps it as `/dev/mapper/var`. The first boot creates the partition, the key, and the counter.
- `erofs-verity-image boot-check` runs once in each boot, after the services start. `-timeout` bounds how long a release on trial tries to read `latest`, 5 minutes by default.
- `erofs-verity-image update` runs periodically.

## Configuration

`/etc/erofs-verity-image/config.json` names the bucket:

```json
{"bucket": "example-releases"}
```

The keys `endpoint` and `metadata` replace the bucket's and IMDS's addresses, which the VM test uses. The instance role takes `s3:GetObject` on `latest` and `releases/*`.

## What the VM Needs

- The kernel takes `dm_mod`, `dm_crypt`, `vfat`, `nls_cp437`, `nls_ascii`, `efivarfs`, and the filesystem of `/var` from the deployment's own module loading, and `nvme`, `dm-verity`, `erofs`, and `overlay` from the initramfs.
- The commands run `tpm2-tools`, `cryptsetup`, `dmsetup`, `mkfs.ext4`, `sfdisk`, and `partx`.
- The tree's `/etc/erofs-verity-image/pcr.pub` holds the PCR key's public half, and `unlock-var` reads the release's signed PCR policy from the ESP.
- The firmware is EDK2's, or measures the same events into PCR 4 (see [Downgrade Resistance](downgrade-resistance.md)).
- The firmware keeps non-volatile UEFI variables across reboots and honors `BootNext`. `boot-check` and `update` mount the ESP and efivarfs under `/run/erofs-verity-image`.

`erofs-verity-image` calls IMDS and S3 itself and signs each S3 request with SigV4, so the session credentials stay in its memory. It connects directly, returns a redirect as the answer, and verifies S3's TLS certificate against the CA bundle under the image's `/etc/pki`. It resolves S3's name through `/etc/hosts` and the servers in `/etc/resolv.conf`.

The volume key reaches `cryptsetup` on pipes and `tpm2_create` on standard input, and the hierarchy passwords reach `tpm2_changeauth` on standard input, which keeps every secret out of the commands' arguments. The approved policy and its signature pass through files under `/run`.
