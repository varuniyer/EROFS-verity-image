#!/usr/bin/env bash
# Runs inside the test container, as test/vm.sh starts it.
set -euo pipefail
export PATH=/work/bin:$PATH
cd /work
mkdir keys bucket releases logs tpm
tree=$(mktemp -d /var/tmp/tree.XXXXXX)
modules=$(echo /usr/lib/modules/*)

# openssl stands in for the KMS keys of the Secure Boot certificate, the PCR policy, and the manifest.
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=secureboot -keyout keys/secureboot.key -out keys/secureboot.crt 2>/dev/null
openssl genrsa -out keys/pcr.key 2048 2>/dev/null
openssl pkey -in keys/pcr.key -pubout -out keys/pcr.pub
openssl ecparam -name prime256v1 -genkey -noout -out keys/image.key
openssl pkey -in keys/image.key -pubout -out keys/image.pub
secureboot_sign() { sbsign --key keys/secureboot.key --cert keys/secureboot.crt --output "$2" "$1" 2>/dev/null; }

# The tree is this container's own, with the guest's init and erofs-verity-image.
tar -C / -cf - --exclude=usr/share/edk2 --exclude=usr/include --exclude=usr/libexec/gcc --exclude=usr/lib/gcc --exclude=usr/share/qemu --exclude='usr/bin/qemu-*' --exclude=usr/share/locale \
    --exclude=usr/share/doc --exclude=usr/share/man --exclude=usr/lib64/python3.* usr etc bin sbin lib lib64 | tar -C "$tree" -xf -
mkdir "$tree"/{dev,proc,sys,run,tmp,var,boot,root}
install -m 0755 bin/erofs-verity-image "$tree"/usr/bin/erofs-verity-image
install -m 0755 bin/guest-init.sh "$tree"/usr/bin/guest-init
mkdir "$tree"/etc/erofs-verity-image
cp keys/image.pub keys/pcr.pub "$tree"/etc/erofs-verity-image/
echo '{"bucket":"releases","endpoint":"http://10.0.2.2:8000/objects","metadata":"http://10.0.2.2:8000"}' > "$tree"/etc/erofs-verity-image/config.json
mkdir -p "$tree"/usr/share/erofs-verity-image
erofs-verity-image var-template -output "$tree"/usr/share/erofs-verity-image/var.ext4.gz
echo 'console=ttyAMA0 lockdown=confidentiality oops=panic panic=10 init=/usr/bin/guest-init' > cmdline
erofs-verity-image initramfs -modules "$modules" -init bin/erofs-verity-image -output initramfs.cpio.gz
grep -q "PRIVATE KEY" /kernel/certs/signing_key.pem && { echo "FAIL: the kernel tree keeps the module signing key"; exit 1; }

# build_kernel relinks the kernel with the options of the fragment $1.
build_kernel() {
    (cd /kernel && cp base.config .config && scripts/kconfig/merge_config.sh -m .config "$OLDPWD/$1" > /dev/null &&
        make -s olddefconfig && make -s -j"$(nproc)" Image)
}

# build_release makes release $1 as the build would. A second argument of "broken" makes its boot fail, "hung"
# makes its boot stop, and "unsigned" leaves its kernel unsigned.
build_release() {
    local release=$1 directory=releases/$1
    mkdir "$directory"
    rm -f "$tree"/usr/lib/*-release.marker
    case ${2-} in broken | hung) touch "$tree/usr/lib/$2-release.marker" ;; esac
    echo "$release" > "$tree"/usr/lib/release
    erofs-verity-image make-image -root "$tree" -output "$directory/image" -verity "$directory/verity.json"
    erofs-verity-image kernel-config -cmdline cmdline -verity "$directory/verity.json" -release "$release" -initramfs initramfs.cpio.gz -output "$directory/release.config"
    build_kernel "$directory/release.config"
    if [ "${2-}" = unsigned ]; then cp /kernel/arch/arm64/boot/Image "$directory/kernel"; else secureboot_sign /kernel/arch/arm64/boot/Image "$directory/kernel"; fi
    erofs-verity-image pcr-policy -kernel "$directory/kernel" -pcr-policy "$directory/policy.json" -approved-policy "$directory/approved"
    openssl dgst -sha256 -sign keys/pcr.key "$directory/approved" | base64 -w0 > "$directory/pcr.signature"
    erofs-verity-image signed-pcr-policy -pcr-policy "$directory/policy.json" -signature "$directory/pcr.signature" -public-key keys/pcr.pub -output "$directory/signed-pcr-policy"
    erofs-verity-image manifest -release "$release" -image "$directory/image" -kernel "$directory/kernel" -signed-pcr-policy "$directory/signed-pcr-policy" -output "$directory/manifest"
    openssl dgst -sha256 -sign keys/image.key "$directory/manifest" | base64 -w0 > "$directory/manifest.signature"
    erofs-verity-image latest -manifest "$directory/manifest" -signature "$directory/manifest.signature" -public-key keys/image.pub -output "$directory/latest"
}
publish() {
    mkdir -p "bucket/objects/releases/$1"
    cp "releases/$1/image" "releases/$1/kernel" "releases/$1/signed-pcr-policy" "bucket/objects/releases/$1/"
    cp "releases/$1/latest" bucket/objects/latest
}

build_release 1
publish 1
erofs-verity-image disk -image releases/1/image -kernel releases/1/kernel -signed-pcr-policy releases/1/signed-pcr-policy -esp-mebibytes 256 -slot-mebibytes 2048 -output disk.raw
# The VM's volume is larger than the image, and the first boot adds /var in the rest.
truncate -s 6G disk.raw

owner=6e0c3a2a-58c5-4b0b-9d2f-7b7a3c1f4e11
virt-fw-vars --input /usr/share/edk2/aarch64/vars.secboot.json --output-json vars.json --delete PK --delete KEK --delete db --set-pk $owner keys/secureboot.crt \
    --add-kek $owner keys/secureboot.crt --add-db $owner keys/secureboot.crt --secure-boot >/dev/null

# esp_image prints the name by which mtools opens the disk's ESP.
esp_image() {
    local start sectors
    read -r start sectors <<< "$(partition_range disk.raw esp)"
    echo "disk.raw@@$((start * 512))"
}

# place_attack puts on the ESP what the guest's attack needs of release $1's PCR policy.
place_attack() {
    rm -rf attack && mkdir attack
    python3 -I - "releases/$1" <<'PYTHON'
import base64, json, struct, sys
with open(sys.argv[1] + "/policy.json") as file:
    policy = json.load(file)
for index, branch in enumerate(policy["branches"]):
    with open(f"attack/branch-{index}", "wb") as file:
        file.write(base64.b64decode(branch))
with open("attack/release", "wb") as file:
    file.write(struct.pack(">Q", policy["release"]))
PYTHON
    cp "releases/$1/approved" attack/approved
    base64 -d "releases/$1/pcr.signature" > attack/signature
    mmd -i "$(esp_image)" ::/EFI/attack 2>/dev/null || true
    mcopy -o -i "$(esp_image)" attack/* ::/EFI/attack
}

fakeaws 0.0.0.0:8000 bucket 2> logs/fakeaws &
boots=0
# qemu_arguments holds what a test adds to the next boots' VM.
qemu_arguments=()
# boot runs the VM once, until it powers off or reboots, and keeps the console's text. $1 is the number of
# seconds after which the VM is stopped from outside, as a reboot of a hung VM would.
boot() {
    boots=$((boots + 1))
    log=logs/boot-$boots
    swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=tpm.socket --terminate --daemon
    timeout "${1:-600}" qemu-system-aarch64 -machine virt -cpu cortex-a76 -accel tcg,thread=multi -smp 4 -m 2048 -nographic -no-reboot -monitor none \
        -bios /usr/share/edk2/aarch64/QEMU_EFI.qemuvars.fd -device uefi-vars-sysbus,jsonfile=vars.json \
        -drive if=none,id=disk,format=raw,file=disk.raw -device nvme,drive=disk,serial=erofs-verity-image \
        -netdev user,id=network -device virtio-net-pci,netdev=network,romfile= "${qemu_arguments[@]}" \
        -chardev socket,id=tpm,path=tpm.socket -tpmdev emulator,id=tpm0,chardev=tpm -device tpm-tis-device,tpmdev=tpm0 \
        < /dev/null > "$log" 2>&1 || echo "boot $boots: qemu exited $?"
    # A boot that left /var locked fails its boot check.
    ! grep -aqF 'guest: VAR LOCKED' "$log" || refute 'passed its boot check'
    echo "--- boot $boots"
    grep -aE 'guest:|erofs-verity-image|Kernel panic|Secure Boot|release [0-9]' "$log" | grep -av 'Kernel command line' | sed 's/\r//' || true
}
expect() { grep -aqF -- "$1" "$log" || { echo "FAIL: boot $boots lacks: $1"; tail -60 "$log"; exit 1; }; echo "PASS: $1"; }
refute() { ! grep -aqF -- "$1" "$log" || { echo "FAIL: boot $boots holds: $1"; exit 1; }; }

# command_line prints the command line that is built into release $1.
command_line() { sed -nE 's/^CONFIG_CMDLINE="(.*)"$/\1/p' "releases/$1/release.config"; }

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
expect 'guest: failed boot options 0'
expect 'guest: VAR UNLOCKED'
# The filesystem has grown from the template's 512 MiB to the partition, and the table holds the key's name alone.
expect 'guest: var blocks match the partition'
expect 'guest: var table aes-xts-plain64 :64:logon:erofs-verity-image:var'
expect 'second unlock refused'
expect 'key removal refused'
expect 'counter removal refused'
expect 'clear by lockout refused'
expect 'release 1 passed its boot check'
expect 'guest: counter 0000000000000001'
cp --sparse=always disk.raw disk.release-1

echo "=== Load options, an initramfs on the ESP, and SMBIOS strings leave the command line, the init, and the unlock."
# The initramfs from outside holds another program as /init, which would replace the built-in one.
mkdir evil && cp bin/fakeaws evil/init && (cd evil && echo init | cpio -o -H newc --quiet | gzip) > evil.cpio.gz
mcopy -o -i "$(esp_image)" evil.cpio.gz ::/EFI/evil.cpio.gz
cp vars.json vars.saved
# Root in the VM could append this text to the boot entry as optional data.
python3 -I - BootA000 'init=/usr/bin/true erofs-verity-image.release=99 lockdown=none initrd=\EFI\evil.cpio.gz' <<'PYTHON'
import json, sys
with open("vars.json") as file:
    store = json.load(file)
entry, = [variable for variable in store["variables"] if variable["name"] == sys.argv[1]]
entry["data"] += (sys.argv[2] + "\0").encode("utf-16-le").hex()
with open("vars.json", "w") as file:
    json.dump(store, file)
PYTHON
qemu_arguments=(-smbios 'type=11,value=io.systemd.stub.kernel-cmdline-extra=erofs-verity-image.release=98')
boot
qemu_arguments=()
expect 'guest: BootCurrent a000'
expect 'guest: the kernel stub measured: LOADED_IMAGE::LoadOptions'
expect "guest: cmdline $(command_line 1)"
refute 'erofs-verity-image.release=9'
expect 'guest: VAR UNLOCKED'
cp vars.saved vars.json

echo "=== A boot loader's command line and initramfs take over a kernel without the FORCE options."
# The control kernel is release 1's with both options off, which shows that these inputs reach a kernel.
sed -E 's/^(CONFIG_[A-Z]+_FORCE)=y$/# \1 is not set/' releases/1/release.config > control.config
build_kernel control.config
secureboot_sign /kernel/arch/arm64/boot/Image control
erofs-verity-image pcr-policy -kernel control -pcr-policy control.json -approved-policy control.approved 2> control.refusal &&
    { echo "FAIL: pcr-policy signed a kernel that takes outside inputs"; exit 1; }
grep -F 'built without CONFIG_CMDLINE_FORCE' control.refusal
loader=(-initrd evil.cpio.gz -append 'console=ttyAMA0 panic=10 erofs-verity-image.release=99')
qemu_arguments=(-kernel control "${loader[@]}")
boot
expect 'erofs-verity-image.release=99'
expect 'Attempted to kill init'
cp vars.saved vars.json

echo "=== The release's kernel ignores the same command line and initramfs."
qemu_arguments=(-kernel releases/1/kernel "${loader[@]}")
boot
qemu_arguments=()
expect 'guest: the kernel stub measured: LOADED_IMAGE::LoadOptions Linux initrd'
expect "guest: cmdline $(command_line 1)"
refute 'erofs-verity-image.release=99'
refute 'Attempted to kill init'
expect 'guest: VAR LOCKED'
cp vars.saved vars.json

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
expect 'release 1 failed its boot check: /var is locked'
refute 'guest: VAR UNLOCKED'
# Release 2's signed PCR policy under release 1's name holds release 2's kernel hash.
mcopy -o -i "$(esp_image)" releases/2/signed-pcr-policy ::/EFI/erofs-verity-image/release-1.signed-pcr-policy.json
boot
expect 'guest: erofs-verity-image.release=1'
expect 'guest: VAR LOCKED'
refute 'guest: VAR UNLOCKED'
# A hostile release 1 takes release 2's number too, so its signature verifies, and PCR 4 alone refuses it.
place_attack 2
boot
expect 'guest: erofs-verity-image.release=1'
expect 'guest: attack refused at policyor'
refute 'guest: attack unsealed'
cp --sparse=always disk.release-2 disk.raw
# The same attack under release 2 unseals the key, so release 1's refusal is the policy's.
place_attack 2
boot
expect 'guest: erofs-verity-image.release=2'
expect 'guest: attack unsealed 64 bytes'
cp --sparse=always disk.release-2 disk.raw

echo "=== A PCR policy signed by another key leaves /var locked."
openssl genrsa -out keys/other-pcr.key 2048 2>/dev/null
openssl dgst -sha256 -sign keys/other-pcr.key releases/2/approved | base64 -w0 > other.signature
python3 -I -c 'import base64, json; policy = json.load(open("releases/2/policy.json")); policy["signature"] = open("other.signature").read(); json.dump(policy, open("forged", "w"))'
mcopy -o -i "$(esp_image)" forged ::/EFI/erofs-verity-image/release-2.signed-pcr-policy.json
boot
expect 'guest: erofs-verity-image.release=2'
expect 'guest: VAR LOCKED'
cp --sparse=always disk.release-2 disk.raw

echo "=== The firmware refuses a kernel whose built-in command line is changed, and the unlock follows two refusals."
# The changed file keeps release 2's signature, and release 1's entry names it first and again in BootOrder.
LC_ALL=C sed 's/erofs-verity-image\.release=1 /erofs-verity-image.release=9 /g' releases/1/kernel > changed
cmp -s releases/1/kernel changed && { echo "FAIL: the kernel holds no command line to change"; exit 1; }
cp vars.json vars.saved
mcopy -o -i "$(esp_image)" changed ::/EFI/erofs-verity-image/root-a.efi
python3 -I - <<'PYTHON'
import json
with open("vars.json") as file:
    store = json.load(file)
variables = {variable["name"]: variable for variable in store["variables"]}
# BootNext names release 1's entry, BootOrder names it again, and release 2's entry comes after.
variables["BootOrder"]["data"] = "00a0" + "01a0"
store["variables"].append(dict(variables["BootOrder"], name="BootNext", data="00a0"))
with open("vars.json", "w") as file:
    json.dump(store, file)
PYTHON
boot
refute 'erofs-verity-image.release=9'
expect 'guest: failed boot options 2'
expect 'guest: BootCurrent a001'
expect 'guest: erofs-verity-image.release=2'
expect 'guest: VAR UNLOCKED'
cp vars.saved vars.json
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

echo "=== The firmware refuses release 7's unsigned kernel and starts release 4 in the same boot."
build_release 7 unsigned
publish 7
boot
expect 'installed release 7'
boot
expect 'guest: BootCurrent a000'
expect 'guest: BootNext unset'
expect 'guest: failed boot options 1'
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
