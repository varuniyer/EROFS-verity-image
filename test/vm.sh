#!/usr/bin/env bash
# Builds releases with erofs-verity-image, boots them in QEMU with UEFI Secure Boot and a software TPM, and checks
# updates, fallback, and downgrade refusal. $1 is a new directory for the artifacts and logs.
set -euo pipefail
repository=$(dirname "$(dirname "$(realpath "$0")")")
work=$(realpath "$1")
mkdir -p "$work/bin"
(cd "$repository" && CGO_ENABLED=0 go build -o "$work/bin/erofs-verity-image" . && CGO_ENABLED=0 go build -o "$work/bin/" ./test/fakeaws)
cp "$repository/test/guest-init.sh" "$repository/test/scenario.sh" "$work/bin/"
podman build -q -t localhost/erofs-verity-image-test -f "$repository/test/Containerfile" "$repository/test" >/dev/null
podman run --rm --init --network=private -v "$work:/work:Z" localhost/erofs-verity-image-test bash /work/bin/scenario.sh
