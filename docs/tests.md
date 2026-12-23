# Tests

## Go Tests

`go test ./...` installs releases from a bucket in memory into a directory and a file, checks every refusal of the updater, and reads from a stand-in for IMDS and S3, which includes a redirect, an answer longer than its range, and an untrusted TLS certificate. A further test signs the request of AWS's SigV4 example. It also covers the command line's parser, the module order, and the check of `/var`'s cipher.

## VM Test

`test/vm.sh DIRECTORY` builds a container with Fedora's kernel and tools, makes releases with the build commands of [Building a Release](building.md), and boots them in QEMU without KVM, with UEFI Secure Boot, an NVMe disk, and swtpm. QEMU supplies the firmware and swtpm the TPM, openssl and sbsign stand in for KMS, and `test/fakeaws` stands in for IMDS and S3. The guest's init is `test/guest-init.sh`. The test checks that:

- the first boot creates `/var`, and a second unseal in the same boot is refused,
- the sealed key, the counter, and a clear of the TPM are refused to root,
- a release installs the next one, which keeps `/var` and raises the counter,
- the first release's ESP and slots, written back to the disk, boot and leave `/var` locked,
- a release that fails every boot gives way to the previous one and stays uninstalled,
- an older release and a manifest under another key are refused,
- a changed byte in both slots stops the boot.

The test also hangs a release and stops the VM from outside, after which the previous release starts. The firmware refuses an unsigned UKI and starts the previous release in the same boot. The test stands in for a firmware that ignores `BootNext` by deleting the variable, and the VM then passes over the new release after its tries. A VM whose boot variables are lost starts the default boot file and unlocks `/var`.

`check.sh` runs both.
