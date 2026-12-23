#!/usr/bin/bash
# The VM test's init, in place of the deployment's. It performs the erofs-verity-image steps of one boot, prints
# what happened on the console, and powers off unless the update reboots.
set -uo pipefail
export PATH=/usr/sbin:/usr/bin
say() { echo "guest: $*"; }
finish() { sync; poweroff -f; }
[ -e /usr/lib/broken-release.marker ] && { say "broken release, rebooting"; reboot -f; }
[ -e /usr/lib/hung-release.marker ] && { say "hung release"; exec sleep infinity; }
mount -t tmpfs tmpfs /tmp
modprobe -a vfat nls_cp437 nls_ascii dm_crypt dm_mod virtio_net ext4
ip link set lo up
interface=$(ls /sys/class/net | grep -v lo | head -n 1)
ip link set "$interface" up
ip address add 10.0.2.15/24 dev "$interface"
modprobe -a efivarfs; mount -t efivarfs efivarfs /sys/firmware/efi/efivars
say "secure boot $(od -An -t u1 -j 4 /sys/firmware/efi/efivars/SecureBoot-* | tr -d ' ')"
# variable prints the 2-byte words of a boot variable, or "unset".
variable() {
    local file=/sys/firmware/efi/efivars/$1-8be4df61-93ca-11d2-aa0d-00e098032b8c
    if [ -e "$file" ]; then echo $(od -An -t x2 -j 4 "$file"); else echo unset; fi
}
say "BootCurrent $(variable BootCurrent)"
say "BootNext $(variable BootNext)"
say "BootOrder $(variable BootOrder)"
say "cmdline $(cat /proc/cmdline)"
grep -o 'erofs-verity-image.release=[0-9]*' /proc/cmdline | sed 's/^/guest: /'
say "root is $(findmnt -no FSTYPE /) on $(dmsetup table root | cut -d' ' -f3)"
mount -t securityfs securityfs /sys/kernel/security
# events prints the firmware's and the kernel stub's measured event names that match, one per occurrence.
events() { grep -aoE "$1" /sys/kernel/security/tpm0/binary_bios_measurements; }
say "failed boot options $(events 'Returning from EFI Application' | wc -l)"
say "the kernel stub measured: $(events 'Linux initrd|LOADED_IMAGE::LoadOptions' | tr '\n' ' ')"
mkdir /tmp/esp
mount -o ro /dev/nvme0n1p1 /tmp/esp
if [ -d /tmp/esp/EFI/attack ]; then
    # This branch unseals /var's key as a hostile release would, with the signed PCR policy and release number that the
    # directory holds, which are any release's.
    # step runs one TPM command of the unlock and ends the attack where the TPM refuses it.
    step() { "tpm2_$@" > /dev/null 2>&1 || { say "attack refused at $1"; finish; exit; }; }
    cd /tmp
    step pcrextend "4:sha256=$(echo -n enter-initrd | sha256sum | cut -d' ' -f1)"
    step loadexternal -C o -G rsa -g sha256 -a 'userwithauth|sign' -u /etc/erofs-verity-image/pcr.pub -c key.context -n key.name
    step verifysignature -c key.context -g sha256 -m /tmp/esp/EFI/attack/approved -s /tmp/esp/EFI/attack/signature -f rsassa -t ticket
    step startauthsession --policy-session -S session
    step policypcr -S session -l sha256:4
    step policyor -S session "sha256:$(printf ',%s' /tmp/esp/EFI/attack/branch-{0..7} | cut -c2-)"
    step policynv -S session -C 0x1800000 -i /tmp/esp/EFI/attack/release 0x1800000 ule
    step policyauthorize -S session -i /tmp/esp/EFI/attack/approved -n key.name -t ticket
    step policypcr -S session -l sha256:7,12
    say "attack unsealed $(tpm2_unseal -c 0x81000100 -p session:session | wc -c) bytes"
    finish
    exit
fi
umount /tmp/esp
# The commands call no other program, so they run without a search path.
erofs_verity_image() { PATH=/nonexistent /usr/bin/erofs-verity-image "$@"; }
if ! erofs_verity_image unlock-var; then
    say "VAR LOCKED"
    erofs_verity_image boot-check -timeout 40s
    say "boot-check exit $?"
    finish
fi
mount /dev/mapper/var /var && say "VAR UNLOCKED"
[ "$(stat -f -c %b /var)" -gt $(($(blockdev --getsize64 /dev/mapper/var) / 4096 * 9 / 10)) ] && say "var blocks match the partition"
say "var table $(dmsetup table var | cut -d' ' -f4,5)"
say "history: $(cat /var/history 2>/dev/null | tr '\n' ' ')"
grep -o 'erofs-verity-image.release=[0-9]*' /proc/cmdline >> /var/history
sync
erofs_verity_image unlock-var 2>/dev/null && say "SECOND UNLOCK ALLOWED" || say "second unlock refused"
tpm2_evictcontrol -C o -c 0x81000100 >/dev/null 2>&1 && say "KEY REMOVED" || say "key removal refused"
tpm2_nvundefine -C o 0x1800000 >/dev/null 2>&1 && say "COUNTER REMOVED" || say "counter removal refused"
tpm2_clear -c lockout >/dev/null 2>&1 && say "TPM CLEARED" || say "clear by lockout refused"
tpm2_clear -c platform >/dev/null 2>&1 && say "TPM CLEARED BY PLATFORM" || say "clear by platform refused"
erofs_verity_image boot-check -timeout 40s
say "boot-check exit $?"
say "counter $(tpm2_nvread -C 0x1800000 -s 8 0x1800000 | od -An -t x1 | tr -d ' ')"
erofs_verity_image update
say "update exit $?"
ls /run/erofs-verity-image/esp 2>/dev/null
finish
