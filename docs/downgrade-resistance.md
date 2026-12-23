# Downgrade Resistance

## Release Counter

Each build takes a release number higher than every earlier one. The VM's TPM holds an NV counter at `0x1800000`, which only counts up. For each release, the PCR key signs a TPM policy of two conditions:

- PCR 4 holds what the firmware measured when it started the release's kernel, followed by the word `enter-initrd`.
- The counter is at most the release number.

`/var`'s volume key is a sealed object that the TPM keeps at the persistent handle `0x81000100`. Its policy accepts any policy that the PCR key signed, and requires PCR 7 and PCR 12 to hold what they held at the first boot. `erofs-verity-image unlock-var` satisfies the signed policy, which it reads from the release's signed PCR policy on the ESP, and unseals the key. After a boot check passes, `boot-check` raises the counter to the running release. The TPM then refuses the key to every older release, whatever code that release runs: its own signature bounds the counter below the present count, and another release's policy names another kernel's hash.

The signed policy holds the counter's TPM name, which covers its type, so an ordinary NV index at the same handle satisfies the policies of other TPM objects alone.

## Measured Boot

The firmware extends PCR 4 with the Authenticode hash of a kernel before any of the kernel's code runs, and a PCR only ever extends, so a release's code reaches only the values that follow from its own kernel's measurement. EDK2 firmware first measures the event `Calling EFI Application from Boot Option` and a separator. For each boot option that it fails to start, such as a kernel that Secure Boot refuses, it adds a `Returning` event and a `Calling` event, and it leaves the refused file unmeasured. The signed policy is a PolicyOR of the values after 0 to 7 such options. An image that ran and returned stays in PCR 4, and `/var` then stays locked until the next reset. The events are those that EDK2 measures under QEMU.

The build computes the policy from the kernel file alone. It refuses a kernel whose own record of its config, which `CONFIG_IKCONFIG` stores in the signed file, lacks the options that keep the command line and initramfs built in (see [Design](design.md)), or enables `CONFIG_BOOT_CONFIG` or `CONFIG_ACPI_TABLE_UPGRADE`, which read a boot loader's initramfs despite them.

## Outside Inputs

The kernel takes its command line and initramfs as [Design](design.md) states, so an addon, a credential, or a SMBIOS string on the ESP or in the firmware leaves both the booted system and the unlock unchanged. The kernel's EFI stub measures load options into PCR 9, which the policies leave out. PCR 12 stays in the sealed key's policy, so another program that measures into it locks `/var`.

## Locked Hierarchies

The first boot gives the lockout and owner hierarchies random passwords and discards them. After that, the TPM refuses software in the VM a clear, a removal or replacement of the sealed key, and a removal of the counter. A newer release therefore unseals only the key that the first boot sealed.

## /var

`/var` is a dm-crypt volume under a random 512-bit key. The cipher, `aes-xts-plain64` with 4096-byte sectors, stands in the signed code alone, because the disk holds only ciphertext. A volume under any other key decrypts to unreadable bytes, so its mount fails. The first boot writes the empty filesystem with a random UUID and directory hash seed, and seals the key last, so a boot that stops earlier makes the volume again.

## Scope

The policy governs the release of `/var`'s key, and Secure Boot governs which code boots:

- Secure Boot admits every kernel that the Secure Boot key signed, and the bucket's access control decides which signed release the VM reads as the newest.
- Root in the VM and a writer of the disk choose among those kernels, through the boot variables and the ESP.
- The TPM releases `/var`'s key to every release whose number is at least the counter, which includes a release on trial and the release it replaces.
- The EBS volume's access control guards the contents of `/var`, which keeps one volume key for its whole life.
- The PCR key signs these policies alone, so a deployment takes a new PCR key.
- The NitroTPM holds the counter and the sealed key, so `/var` lives as long as that TPM's state.
