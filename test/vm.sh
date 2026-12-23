#!/usr/bin/env bash
# Builds releases with erofs-verity-image, boots them in QEMU with UEFI Secure Boot and a software TPM, and checks
# updates, fallback, and downgrade refusal. $1 is a new directory for the artifacts and logs.
set -euo pipefail
repository=$(dirname "$(dirname "$(realpath "$0")")")
work=$(realpath "$1")
mkdir -p "$work/bin" "$work/context"
(cd "$repository" && CGO_ENABLED=0 go build -o "$work/bin/erofs-verity-image" . && CGO_ENABLED=0 go build -o "$work/bin/" ./test/fakeaws ./test/guest-init)
cp "$repository/test/scenario.sh" "$work/bin/"
(cd "$repository" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$work/context/build-kernel" ./test/build-kernel)
cp "$repository/test/linux-signing-key.asc" "$repository/test/kernel.config" "$work/context/"
podman build -q -t localhost/erofs-verity-image-test -f "$repository/test/Containerfile" "$work/context" >/dev/null
podman run --rm --init --network=private -v "$work:/work:Z" localhost/erofs-verity-image-test bash /work/bin/scenario.sh
