#!/usr/bin/env bash
# Runs inside the test container, as test/vm.sh starts it.
set -euo pipefail
export PATH=/work/bin:$PATH
cd /work
mkdir keys bucket releases logs tpm
tree=$(mktemp -d /var/tmp/tree.XXXXXX)
modules=/usr/lib/modules/$(basename /usr/lib/modules/*)

# openssl stands in for the KMS keys of the Secure Boot certificate, the PCR policy, and the manifest.
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=secureboot -keyout keys/secureboot.key -out keys/secureboot.crt 2>/dev/null
openssl genrsa -out keys/pcr.key 2048 2>/dev/null
openssl pkey -in keys/pcr.key -pubout -out keys/pcr.pub
openssl ecparam -name prime256v1 -genkey -noout -out keys/image.key
openssl pkey -in keys/image.key -pubout -out keys/image.pub
secureboot_sign() { sbsign --key keys/secureboot.key --cert keys/secureboot.crt --output "$2" "$1" 2>/dev/null; }

# The tree is this container's own, with the guest's init and erofs-verity-image.
tar -C / -cf - --exclude=usr/share/edk2 --exclude=usr/share/qemu --exclude='usr/bin/qemu-*' --exclude=usr/share/locale \
    --exclude=usr/share/doc --exclude=usr/share/man --exclude=usr/lib64/python3.* usr etc bin sbin lib lib64 | tar -C "$tree" -xf -
mkdir "$tree"/{dev,proc,sys,run,tmp,var,boot,root}
install -m 0755 bin/erofs-verity-image "$tree"/usr/bin/erofs-verity-image
install -m 0755 bin/guest-init.sh "$tree"/usr/bin/guest-init
mkdir "$tree"/etc/erofs-verity-image
cp keys/image.pub "$tree"/etc/erofs-verity-image/image.pub
echo '{"bucket":"releases","endpoint":"http://10.0.2.2:8000/objects","metadata":"http://10.0.2.2:8000"}' > "$tree"/etc/erofs-verity-image/config.json
echo 'console=ttyAMA0 lockdown=confidentiality oops=panic panic=10 init=/usr/bin/guest-init' > cmdline
erofs-verity-image initramfs -modules "$modules" -init bin/erofs-verity-image -output initramfs

# build_release makes release $1 as the build would. A second argument of "broken" makes its boot fail, "hung"
# makes its boot stop, and "unsigned" leaves its UKI unsigned.
build_release() {
    local release=$1 directory=releases/$1
    mkdir "$directory"
    rm -f "$tree"/usr/lib/*-release.marker
    case ${2-} in broken | hung) touch "$tree/usr/lib/$2-release.marker" ;; esac
    echo "$release" > "$tree"/usr/lib/release
    erofs-verity-image make-image -root "$tree" -output "$directory/image" -verity "$directory/verity.json"
    local inputs=(-kernel "$modules/vmlinuz" -initramfs initramfs -cmdline cmdline -verity "$directory/verity.json"
        -pcr-public-key keys/pcr.pub -os-release "$tree"/etc/os-release -release "$release")
    erofs-verity-image uki-policy "${inputs[@]}" -pcr11-policy "$directory/policy.json" -approved-policy "$directory/approved"
    openssl dgst -sha256 -sign keys/pcr.key "$directory/approved" | base64 -w0 > "$directory/pcr.signature"
    erofs-verity-image uki "${inputs[@]}" -pcr11-policy "$directory/policy.json" -signature "$directory/pcr.signature" -output "$directory/uki.unsigned"
    if [ "${2-}" = unsigned ]; then cp "$directory/uki.unsigned" "$directory/uki"; else secureboot_sign "$directory/uki.unsigned" "$directory/uki"; fi
    erofs-verity-image manifest -release "$release" -image "$directory/image" -uki "$directory/uki" -output "$directory/manifest"
    openssl dgst -sha256 -sign keys/image.key "$directory/manifest" | base64 -w0 > "$directory/manifest.signature"
    erofs-verity-image latest -manifest "$directory/manifest" -signature "$directory/manifest.signature" -public-key keys/image.pub -output "$directory/latest"
}
publish() {
    mkdir -p "bucket/objects/releases/$1"
    cp "releases/$1/image" "releases/$1/uki" "bucket/objects/releases/$1/"
    cp "releases/$1/latest" bucket/objects/latest
}

build_release 1
publish 1
erofs-verity-image disk -image releases/1/image -uki releases/1/uki -esp-mebibytes 256 -slot-mebibytes 2048 -output disk.raw
# The VM's volume is larger than the image, and the first boot adds /var in the rest.
truncate -s 6G disk.raw

owner=6e0c3a2a-58c5-4b0b-9d2f-7b7a3c1f4e11
virt-fw-vars --input /usr/share/edk2/aarch64/vars.secboot.json --output-json vars.json --delete PK --delete KEK --delete db --set-pk $owner keys/secureboot.crt \
    --add-kek $owner keys/secureboot.crt --add-db $owner keys/secureboot.crt --secure-boot >/dev/null

fakeaws 0.0.0.0:8000 bucket 2> logs/fakeaws &
boots=0
# boot runs the VM once, until it powers off or reboots, and keeps the console's text. $1 is the number of
# seconds after which the VM is stopped from outside, as a reboot of a hung VM would.
boot() {
    boots=$((boots + 1))
    log=logs/boot-$boots
    swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=tpm.socket --terminate --daemon
    timeout "${1:-600}" qemu-system-aarch64 -machine virt -cpu cortex-a76 -accel tcg,thread=multi -smp 4 -m 2048 -nographic -no-reboot -monitor none \
        -bios /usr/share/edk2/aarch64/QEMU_EFI.qemuvars.fd -device uefi-vars-sysbus,jsonfile=vars.json \
        -drive if=none,id=disk,format=raw,file=disk.raw -device nvme,drive=disk,serial=erofs-verity-image \
        -netdev user,id=network -device virtio-net-pci,netdev=network,romfile= \
        -chardev socket,id=tpm,path=tpm.socket -tpmdev emulator,id=tpm0,chardev=tpm -device tpm-tis-device,tpmdev=tpm0 \
        < /dev/null > "$log" 2>&1 || echo "boot $boots: qemu exited $?"
    echo "--- boot $boots"
    grep -aE 'guest:|erofs-verity-image|Kernel panic|Secure Boot|release [0-9]' "$log" | grep -av 'Kernel command line' | sed 's/\r//' || true
}
expect() { grep -aqF -- "$1" "$log" || { echo "FAIL: boot $boots lacks: $1"; tail -60 "$log"; exit 1; }; echo "PASS: $1"; }
refute() { ! grep -aqF -- "$1" "$log" || { echo "FAIL: boot $boots holds: $1"; exit 1; }; }

# partition_range prints the first sector and the sector count of partition $2 of the disk file $1.
partition_range() { sfdisk --dump "$1" | sed -nE "s/.*start= *([0-9]+), size= *([0-9]+),.*name=\"$2\".*/\1 \2/p"; }

# delete_variables removes UEFI variables between boots, as a firmware that loses or ignores them would.
delete_variables() {
    local arguments=()
    for name in "$@"; do arguments+=(--delete "$name"); done
    virt-fw-vars --input vars.json --output-json vars.json "${arguments[@]}" >/dev/null
}

echo "=== First boot creates /var."
boot
expect 'guest: secure boot 1'
expect 'guest: VAR UNLOCKED'
expect 'second unlock refused'
expect 'key removal refused'
expect 'counter removal refused'
expect 'clear by lockout refused'
expect 'release 1 passed its boot check'
expect 'guest: counter 0000000000000001'
cp --sparse=always disk.raw disk.release-1

echo "=== Release 1 installs release 2, which keeps /var."
build_release 2
publish 2
boot
expect 'guest: BootCurrent a000'
expect 'installed release 2'
boot
expect 'guest: BootCurrent a001'
expect 'guest: BootNext unset'
expect 'guest: BootOrder a000'
expect 'guest: erofs-verity-image.release=2'
expect 'guest: history: erofs-verity-image.release=1 erofs-verity-image.release=1'
expect 'guest: counter 0000000000000002'

echo "=== Release 1's ESP and slots written back over release 2 cannot unlock /var."
cp --sparse=always disk.raw disk.release-2
for name in esp root-a root-b; do
    read -r start sectors <<< "$(partition_range disk.release-1 $name)"
    dd if=disk.release-1 of=disk.raw bs=512 skip="$start" seek="$start" count="$sectors" conv=notrunc status=none
done
# BootOrder starts with release 2's entry, whose file is gone, so the firmware moves on to release 1's.
boot
expect 'guest: BootCurrent a000'
expect 'guest: BootOrder a001 a000'
expect 'guest: erofs-verity-image.release=1'
expect 'guest: VAR LOCKED'
refute 'guest: VAR UNLOCKED'
cp --sparse=always disk.release-2 disk.raw

echo "=== Release 3 fails every boot, and the VM falls back to release 2."
build_release 3 broken
publish 3
boot
expect 'installed release 3'
# The firmware starts release 2 after each failed try, and release 2's update gives release 3 the next one.
for _ in 1 2 3; do
    boot
    expect 'broken release, rebooting'
    boot
    expect 'guest: erofs-verity-image.release=2'
    expect 'guest: VAR UNLOCKED'
done
expect 'release 3 failed every boot'
expect 'guest: counter 0000000000000002'

echo "=== Release 4 is installed over the failed release 3."
build_release 4
publish 4
boot
expect 'installed release 4'
boot
expect 'guest: erofs-verity-image.release=4'
expect 'guest: VAR UNLOCKED'
expect 'guest: counter 0000000000000004'

echo "=== An older release and a manifest under another key are refused."
cp releases/2/latest bucket/objects/latest
boot
expect 'the bucket offers release 2, older than the running 4'
build_release 5
publish 5
openssl ecparam -name prime256v1 -genkey -noout -out keys/other.key
{ openssl dgst -sha256 -sign keys/other.key releases/5/manifest | base64 -w0; echo; cat releases/5/manifest; } > bucket/objects/latest
boot
expect "the manifest's signature fails to verify"

echo "=== Release 6 hangs, and a reboot from outside falls back to release 4."
build_release 6 hung
publish 6
boot
expect 'installed release 6'
boot 150
expect 'guest: hung release'
boot
expect 'guest: erofs-verity-image.release=4'
expect 'guest: BootNext unset'
expect 'guest: VAR UNLOCKED'

echo "=== A firmware that ignores BootNext keeps release 4, which passes over release 6 after its tries."
for _ in 1 2; do
    delete_variables BootNext
    boot
    expect 'guest: erofs-verity-image.release=4'
done
expect 'release 6 failed every boot'

echo "=== The firmware refuses release 7's unsigned UKI and starts release 4 in the same boot."
build_release 7 unsigned
publish 7
boot
expect 'installed release 7'
boot
expect 'guest: BootCurrent a000'
expect 'guest: BootNext unset'
expect 'guest: erofs-verity-image.release=4'
expect 'guest: VAR UNLOCKED'

echo "=== A VM whose boot variables are lost starts the default boot file, the last release that passed."
publish 4
delete_variables BootOrder BootNext BootA000 BootA001
boot
# The firmware starts an entry that it made for the disk, outside the slots' entries.
refute 'guest: BootCurrent a00'
expect 'guest: erofs-verity-image.release=4'
expect 'guest: VAR UNLOCKED'
expect 'release 4 passed its boot check'
boot
expect 'guest: BootCurrent a000'

echo "=== A changed byte of the running slot fails verity."
publish 4
cp --sparse=always disk.raw disk.release-4
for name in root-a root-b; do
    read -r start sectors <<< "$(partition_range disk.raw $name)"
    printf 'corrupt!' | dd of=disk.raw bs=1 seek=$((start * 512 + 1024)) conv=notrunc status=none
done
boot
expect 'every slot fails to verify'
cp --sparse=always disk.release-4 disk.raw
echo "ALL PASSED after $boots boots"
