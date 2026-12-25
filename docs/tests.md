# Tests

## Go Tests

`go test ./...` installs releases from a bucket in memory into a directory and a file, checks every refusal of the updater, and reads from a stand-in for IMDS and S3, which includes a redirect, an answer longer than its range, and an untrusted TLS certificate. A further test signs the request of AWS's SigV4 example. It also covers the command line's parser and the module order. A further test seals a key with `swtpm` and is refused it. Another checks an added partition with `sfdisk`. A third checks the filesystem that the first boot writes, with `mke2fs`, `e2fsck`, and `dumpe2fs`. Each of these skips where its tool is absent.

## VM Test

`go run ./test/vm DIRECTORY`, from the repository's root, builds a container with Fedora's tools and a small kernel from kernel.org's signed source, relinks that kernel for each release, makes releases with the build commands of [Building a Release](building.md), and boots them in QEMU without KVM, with UEFI Secure Boot, an NVMe disk, and swtpm. QEMU supplies the firmware and swtpm the TPM, openssl and sbsign stand in for KMS, and `test/fakeaws` stands in for IMDS and S3. `test/build-kernel` builds the kernel in the container, `test/scenario` makes the releases and boots them there, and the guest's init is `test/guest-init`. The test checks that:

- the first boot creates `/var`, and a second unseal in the same boot is refused,
- the sealed key, the counter, and a clear of the TPM are refused to root,
- a release installs the next one, which keeps `/var` and raises the counter,
- the first release's ESP and slots, written back to the disk, boot and leave `/var` locked,
- a release that fails every boot stays on the VM,
- a release whose kernel the firmware refuses leaves the VM without a release to boot,
- an older release and a manifest under another key are refused,
- a VM without its boot variables starts the newest installed release,
- a changed byte in both slots stops the boot.

It attacks the boot itself:

- A kernel built without `CONFIG_CMDLINE_FORCE` and `CONFIG_INITRAMFS_FORCE` runs a boot loader's initramfs, and `pcr-policy` refuses to sign it. The release's kernel ignores the same command line and initramfs.
- Load options on a boot entry, an initramfs on the ESP, and a SMBIOS string leave the command line and the init as built.
- A kernel whose built-in command line is changed is refused by the firmware, and `/var` unlocks in the release that starts after two refusals.
- The guest runs the unlock by hand with another release's signed PCR policy and release number, as a hostile release would. The TPM refuses it at the PCR policy, and the same steps unseal the key under the release that the policy names.
- A newer release's signed PCR policy under the older release's name, and a policy signed by another key, leave `/var` locked.
- The kernel tree keeps only the module signing certificate.

`go run ./check` runs both and fails on a skipped test. When root runs it on a machine with `dnf`, it first installs the packages that hold the tools of the Go tests.
