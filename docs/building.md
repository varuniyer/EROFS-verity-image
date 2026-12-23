# Building a Release

The build supplies a tree, a kernel with its module directory, a release number, and three keys: the Secure Boot key, an RSA PCR key, and an ECDSA P-256 image key. Each signature is made outside `image-update`, so the keys can stay in KMS.

The tree holds `/etc/image-update/image.pub`, `/etc/image-update/config.json` (see [On the VM](vm.md)), the `image-update` binary, and the empty directories `/dev`, `/proc`, `/sys`, `/run`, `/tmp`, and `/var`.

```
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o image-update .
image-update initramfs -modules "tree/usr/lib/modules/$kernel" -init image-update -output initramfs
image-update make-image -root tree -file-contexts file_contexts -output image -verity verity.json
```

The UKI takes two runs of ukify around the PCR key's signature. `cmdline` holds the deployment's own kernel arguments, `init=` among them. The signature over `approved` is RSASSA-PKCS1-v1_5 with SHA-256, and the signature file holds it in base64.

```
inputs=(-kernel vmlinuz -initramfs initramfs -cmdline cmdline -verity verity.json -pcr-public-key pcr.pub -os-release tree/etc/os-release -release "$release")
image-update uki-policy "${inputs[@]}" -pcr11-policy policy.json -approved-policy approved
image-update uki "${inputs[@]}" -pcr11-policy policy.json -signature pcr.signature -output uki.unsigned
```

The build signs `uki.unsigned` and systemd-boot for Secure Boot. The image key then signs the manifest with ECDSA and SHA-256, and the upload puts the release's files before `latest`:

```
image-update manifest -release "$release" -image image -uki uki -output manifest
image-update latest -manifest manifest -signature manifest.signature -public-key image.pub -output latest
aws s3 cp image "s3://$bucket/releases/$release/image"
aws s3 cp uki "s3://$bucket/releases/$release/uki"
aws s3 cp latest "s3://$bucket/latest"
```

The first disk is a file or a volume:

```
image-update disk -image image -uki uki -release "$release" -systemd-boot systemd-boot.efi -output /dev/disk/by-id/...
```

`-esp-mebibytes` and `-slot-mebibytes` size the ESP and each slot, 1024 and 4096 by default. A later image must fit the slot that the first disk made. The build runs `mkfs.erofs`, `veritysetup`, `ukify`, `sfdisk`, `mkfs.fat`, `mmd`, and `mcopy`.
