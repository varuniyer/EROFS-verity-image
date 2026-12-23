# On the VM

## Commands

The deployment's init runs these as root:

- `image-update unlock-var` runs once in each boot, before `/var` is mounted, and maps it as `/dev/mapper/var`. The first boot creates the partition, the key, and the counter.
- `image-update boot-check` runs once in each boot, after the services start. `-timeout` bounds how long a release on trial tries to read `latest`, 5 minutes by default.
- `image-update update` runs periodically.

## Configuration

`/etc/image-update/config.json` names the bucket:

```json
{"bucket": "example-releases"}
```

The keys `endpoint` and `metadata` replace the bucket's and IMDS's addresses, which the VM test uses. The instance role takes `s3:GetObject` on `latest` and `releases/*`.

## What the VM Needs

- The kernel takes `dm_mod`, `dm_crypt`, `vfat`, `nls_cp437`, `nls_ascii`, and the filesystem of `/var` from the deployment's own module loading, and `nvme`, `dm-verity`, `erofs`, and `overlay` from the initramfs.
- The commands run `tpm2-tools`, `cryptsetup`, `dmsetup`, `mkfs.ext4`, `sfdisk`, `partx`, and `curl`.
- The UKI's systemd-stub supplies the PCR signature and public key, and systemd-boot counts the boot tries.

The credentials reach curl on its standard input, the volume key reaches `cryptsetup` on pipes and `tpm2_create` on standard input, and the hierarchy passwords reach `tpm2_changeauth` on standard input, which keeps every secret out of the commands' arguments. The approved policy, its signature, and the PCR public key pass through files under `/run`.
