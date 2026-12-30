# Building a Release

The build supplies a tree, a kernel source tree with its built modules, a release number, and three keys: the Secure Boot key, an RSA PCR key, and an ECDSA P-256 image key. Each signature is made outside `erofs-verity-image`, so the keys can stay in KMS.

The tree holds `/etc/erofs-verity-image/image.pub` and `pcr.pub`, `/etc/erofs-verity-image/config.json` (see [On the VM](vm.md)), the `erofs-verity-image` binary, the kernel's modules, and the empty directories `/dev`, `/proc`, `/sys`, `/run`, `/tmp`, and `/var`.

## Kernel

The kernel's `.config` enables the EFI stub and leaves `CONFIG_EFI_ZBOOT` off, so `arch/arm64/boot/Image` is the file that the firmware starts. It also enables `CONFIG_QUOTA` and `CONFIG_QFMT_V2`, without which the kernel refuses to mount `/var`, whose filesystem has the quota feature. Every release relinks that one tree, so the tree stays after the modules are built and signed. A writer of the tree decides what later releases boot, so the tree takes the protection that the kernel file takes. Its module signing key is then spent, and the build deletes the private half:

```
make Image modules && make modules_install INSTALL_MOD_PATH=tree/usr
openssl x509 -in certs/signing_key.pem -out certificate.pem && cat certificate.pem > certs/signing_key.pem
cp .config base.config
```

## Release

```
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o erofs-verity-image .
erofs-verity-image initramfs -modules "tree/usr/lib/modules/$kernel" -init erofs-verity-image -output initramfs.cpio.gz
erofs-verity-image make-image -root tree -file-contexts file_contexts -output image -verity verity.json
erofs-verity-image kernel-config -cmdline cmdline -verity verity.json -release "$release" -initramfs initramfs.cpio.gz -output kernel.config
(cd linux && cp base.config .config && scripts/kconfig/merge_config.sh -m .config ../kernel.config && make olddefconfig && make Image)
```

`cmdline` holds the deployment's own kernel arguments, `init=` among them. The build signs `linux/arch/arm64/boot/Image` for Secure Boot, which gives `kernel`. A Go build can attach that signature with `Sign` of this module's [`authenticode`](../authenticode/authenticode.go) package, which takes the certificate and a function that returns the key's RSA signature. The PCR key then signs the policy of the signed file:

```
erofs-verity-image pcr-policy -kernel kernel -pcr-policy policy.json -approved-policy approved
erofs-verity-image signed-pcr-policy -pcr-policy policy.json -signature pcr.signature -public-key pcr.pub -output signed-pcr-policy
```

The signature over `approved` is RSASSA-PKCS1-v1_5 with SHA-256, and `pcr.signature` holds it in base64. The image key then signs the manifest with ECDSA and SHA-256, and the upload puts the release's files before `latest`:

```
erofs-verity-image manifest -release "$release" -image image -kernel kernel -signed-pcr-policy signed-pcr-policy -output manifest
erofs-verity-image latest -manifest manifest -signature manifest.signature -public-key image.pub -output latest
for file in image kernel signed-pcr-policy; do aws s3 cp "$file" "s3://$bucket/releases/$release/$file"; done
aws s3 cp latest "s3://$bucket/latest"
```

## First Disk

The first disk is a file or a volume:

```
erofs-verity-image disk -image image -kernel kernel -signed-pcr-policy signed-pcr-policy -output /dev/disk/by-id/...
```

The root tree holds `/usr/share/erofs-verity-image/var.ext4.gz`, the empty filesystem of `/var`, which the build makes before `make-image`:

```
erofs-verity-image var-template -output var.ext4.gz
```

On EC2, the AMI of the first disk takes the Secure Boot certificate in its UEFI variable store. `Encode` of this module's [`uefivars`](../uefivars/uefivars.go) package returns that store as the `--uefi-data` of `register-image`.

`-esp-mebibytes` and `-slot-mebibytes` size the ESP and each slot, 1024 and 4096 by default. A later image must fit the slot that the first disk made. The build runs `make` with the kernel's toolchain, `mke2fs`, `mkfs.erofs`, `sfdisk`, `mkfs.fat`, `mmd`, and `mcopy`.
