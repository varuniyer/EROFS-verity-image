# EROFS-verity-image

<p><img src="docs/logo.svg" alt="The logo shows a locked image inside two update arrows." height="200"></p>

EROFS-verity-image builds, boots, and updates an immutable OS image for one kind of machine, an AWS Graviton VM. The whole operating system is one read-only filesystem in the EROFS format. The kernel checks each block it reads against a tree of hashes, a mechanism called dm-verity. The hash at the top of the tree stands in the command line that is built into the Linux kernel, beside a built-in initramfs, and Secure Boot signs that one file. The VM keeps two copies of the OS, updates the unused one, and boots the new one from then on. Each VM has a virtual security chip called NitroTPM, which refuses the key of the data partition, `/var`, to a release older than the newest one that has unlocked it.

## Quickstart

You need an arm64 machine with Go and a checkout of this repository. go.mod replaces the signed-go-build module with the directory `../signed-go-build`, so each compile also takes a checkout of [signed-go-build](https://github.com/varuniyer/signed-go-build) beside this one.

Run the Go tests (see [Tests](docs/tests.md)):

```
go test ./...
```

## Documentation

- [Design](docs/design.md) covers the disk, the boot, and the update.
- [Downgrade Resistance](docs/downgrade-resistance.md) states how the TPM refuses `/var` to an older release.
- [Building a Release](docs/building.md) lists the commands of a build and the first disk.
- [On the VM](docs/vm.md) lists the commands the VM runs, their configuration, and the programs they call.
- [Tests](docs/tests.md) covers the Go tests and the EC2 test.
