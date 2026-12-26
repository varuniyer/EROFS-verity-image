# EROFS-verity-image

<p><img src="docs/logo.svg" alt="The logo shows a locked image inside two update arrows." height="200"></p>

EROFS-verity-image builds, boots, and updates an immutable OS image for one kind of machine, an AWS Graviton VM. The whole operating system is one read-only filesystem in the EROFS format. The kernel checks each block it reads against a tree of hashes, a mechanism called dm-verity. The hash at the top of the tree stands in the command line that is built into the Linux kernel, beside a built-in initramfs, and Secure Boot signs that one file. The VM keeps two copies of the OS, updates the unused one, and boots the new one from then on. Each VM has a virtual security chip called NitroTPM, which refuses the key of the data partition, `/var`, to a release older than the newest one that has unlocked it.

## Quickstart

You need an arm64 machine with Go, podman, and a checkout of this repository.

1. Run the Go tests:
   ```
   go test ./...
   ```
2. Build releases, boot them in QEMU with Secure Boot and a software TPM, and watch them update and refuse a downgrade (see [Tests](docs/tests.md)):
   ```
   go run ./test/vm "$(mktemp -d)"
   ```

## Documentation

- [Design](docs/design.md) covers the disk, the boot, and the update.
- [Downgrade Resistance](docs/downgrade-resistance.md) states how the TPM refuses `/var` to an older release.
- [Building a Release](docs/building.md) lists the commands of a build and the first disk.
- [On the VM](docs/vm.md) lists the commands the VM runs, their configuration, and the programs they call.
- [Tests](docs/tests.md) covers the Go tests and the VM test.
