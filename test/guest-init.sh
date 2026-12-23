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
grep -o 'erofs-verity-image.release=[0-9]*' /proc/cmdline | sed 's/^/guest: /'
say "root is $(findmnt -no FSTYPE /) on $(dmsetup table root | cut -d' ' -f3)"
if ! erofs-verity-image unlock-var; then
    say "VAR LOCKED"
    finish
fi
mount /dev/mapper/var /var && say "VAR UNLOCKED"
say "history: $(cat /var/history 2>/dev/null | tr '\n' ' ')"
grep -o 'erofs-verity-image.release=[0-9]*' /proc/cmdline >> /var/history
sync
erofs-verity-image unlock-var 2>/dev/null && say "SECOND UNLOCK ALLOWED" || say "second unlock refused"
tpm2_evictcontrol -C o -c 0x81000100 >/dev/null 2>&1 && say "KEY REMOVED" || say "key removal refused"
tpm2_nvundefine -C o 0x1800000 >/dev/null 2>&1 && say "COUNTER REMOVED" || say "counter removal refused"
tpm2_clear -c lockout >/dev/null 2>&1 && say "TPM CLEARED" || say "clear by lockout refused"
tpm2_clear -c platform >/dev/null 2>&1 && say "TPM CLEARED BY PLATFORM" || say "clear by platform refused"
erofs-verity-image boot-check -timeout 40s
say "boot-check exit $?"
say "counter $(tpm2_nvread -C 0x1800000 -s 8 0x1800000 | od -An -t x1 | tr -d ' ')"
erofs-verity-image update
say "update exit $?"
ls /run/erofs-verity-image/esp 2>/dev/null
finish
