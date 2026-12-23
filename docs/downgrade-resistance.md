# Downgrade Resistance

## Release Counter

Each build takes a release number higher than every earlier one. The VM's TPM holds an NV counter at `0x1800000`, which only counts up. For each release, the PCR key signs a TPM policy of two conditions:

- PCR 11 holds the value that the release's UKI measures, followed by the word `enter-initrd`.
- The counter is at most the release number.

`/var`'s volume key is a sealed object that the TPM keeps at the persistent handle `0x81000100`. Its policy accepts any policy that the PCR key signed, and requires PCR 7 and PCR 12 to hold what they held at the first boot. `erofs-verity-image unlock-var` satisfies the signed policy and unseals the key. After a boot check passes, `boot-check` raises the counter to the running release. The TPM then refuses the key to every older release, whatever code that release runs: its own signature bounds the counter below the present count, and another release's signature names another PCR 11.

A kernel without systemd-stub takes another first condition (see [Building a Release](building.md)).

The signed policy holds the counter's TPM name, which covers its type, so an ordinary NV index at the same handle satisfies the policies of other TPM objects alone.

## Locked Hierarchies

The first boot gives the lockout and owner hierarchies random passwords and discards them. After that, the TPM refuses software in the VM a clear, a removal or replacement of the sealed key, and a removal of the counter. A newer release therefore unseals only the key that the first boot sealed.

## /var

`/var` is LUKS2 under a random 512-bit volume key. `unlock-var` opens it with that key alone, so a volume under any other key fails to open, and it accepts only a mapping whose cipher is `aes-xts-plain64`, because the cipher's name comes from the disk. The first boot seals the key last, so a boot that stops earlier formats the partition again.

## Scope

The policy governs the release of `/var`'s key, and Secure Boot governs which code boots:

- Secure Boot admits every UKI that the Secure Boot key signed, and the bucket's access control decides which signed release the VM reads as the newest.
- Root in the VM and a writer of the disk choose among those UKIs, through the boot variables and the ESP.
- The TPM releases `/var`'s key to every release whose number is at least the counter, which includes a release on trial and the release it replaces.
- The EBS volume's access control guards the contents of `/var`, which keeps one volume key for its whole life.
- The PCR key signs these policies alone, so a deployment takes a new PCR key.
- The NitroTPM holds the counter and the sealed key, so `/var` lives as long as that TPM's state.
