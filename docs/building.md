# Building a Release

The build supplies a tree, a kernel with its module directory, a release number, and three keys: the Secure Boot key, an RSA PCR key, and an ECDSA P-256 image key. Each signature is made outside `erofs-verity-image`, so the keys can stay in KMS.

The tree holds `/etc/erofs-verity-image/image.pub` and `pcr.pub`, the PCR key's public half, `/etc/erofs-verity-image/config.json` (see [On the VM](vm.md)), the `erofs-verity-image` binary, and the empty directories `/dev`, `/proc`, `/sys`, `/run`, `/tmp`, and `/var`.

```
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o erofs-verity-image .
erofs-verity-image initramfs -modules "tree/usr/lib/modules/$kernel" -init erofs-verity-image -output initramfs
erofs-verity-image make-image -root tree -file-contexts file_contexts -output image -verity verity.json
```

The UKI takes two runs of ukify around the PCR key's signature. `cmdline` holds the deployment's own kernel arguments, `init=` among them. The signature over `approved` is RSASSA-PKCS1-v1_5 with SHA-256, and the signature file holds it in base64.

```
inputs=(-kernel vmlinuz -initramfs initramfs -cmdline cmdline -verity verity.json -pcr-public-key pcr.pub -os-release tree/etc/os-release -release "$release")
erofs-verity-image uki-policy "${inputs[@]}" -pcr11-policy policy.json -approved-policy approved
erofs-verity-image uki "${inputs[@]}" -pcr11-policy policy.json -signature pcr.signature -output uki.unsigned
```

`kernel-config` writes the options that build a release's command line and initramfs into a Linux kernel, and that make that kernel ignore a boot entry's load options and a boot loader's initramfs. The release's UKI takes its command line and initramfs from ukify, apart from this fragment.

```
erofs-verity-image kernel-config -cmdline cmdline -verity verity.json -release "$release" -initramfs initramfs.cpio.gz -output kernel.config
```

`pcr-policy` takes such a kernel after its Secure Boot signing. It reads the kernel's config from the signed file and refuses a kernel that takes a command line, parameter, initramfs, or ACPI table from outside it. The policy that the PCR key signs holds PCR 4, which the firmware extends with the kernel's Authenticode hash before the kernel runs, after 0 to 7 failed boot options, and bounds the release counter. A release boots such a kernel when `manifest` and `disk` take it as `-kernel`, in place of `-uki`, and take the result as `-signed-pcr-policy`, which a UKI release omits. The bucket holds them as `releases/$release/kernel` and `releases/$release/signed-pcr-policy`. `unlock-var` uses it for a kernel without systemd-stub, and then reads `pcr.pub` from the tree's `/etc/erofs-verity-image`. That boot takes firmware that measures EDK2's events into PCR 4.

```
erofs-verity-image pcr-policy -kernel kernel -pcr-policy kernel-policy.json -approved-policy kernel-approved
erofs-verity-image signed-pcr-policy -pcr-policy kernel-policy.json -signature kernel.signature -public-key pcr.pub -output signed-pcr-policy
```

The build signs `uki.unsigned` for Secure Boot. The image key then signs the manifest with ECDSA and SHA-256, and the upload puts the release's files before `latest`:

```
erofs-verity-image manifest -release "$release" -image image -uki uki -output manifest
erofs-verity-image latest -manifest manifest -signature manifest.signature -public-key image.pub -output latest
aws s3 cp image "s3://$bucket/releases/$release/image"
aws s3 cp uki "s3://$bucket/releases/$release/uki"
aws s3 cp latest "s3://$bucket/latest"
```

The first disk is a file or a volume:

```
erofs-verity-image disk -image image -uki uki -output /dev/disk/by-id/...
```

`-esp-mebibytes` and `-slot-mebibytes` size the ESP and each slot, 1024 and 4096 by default. A later image must fit the slot that the first disk made. The build runs `mkfs.erofs`, `veritysetup`, `ukify`, `sfdisk`, `mkfs.fat`, `mmd`, and `mcopy`.
