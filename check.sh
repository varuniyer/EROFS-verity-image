#!/usr/bin/env bash
# Runs every check of this repository on an arm64 machine with the newest stable Go and podman on PATH.
# The VM test boots images in QEMU as an unprivileged user, without KVM.
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
unformatted=$("$(go env GOROOT)/bin/gofmt" -l .)
[ -z "$unformatted" ] || { echo "gofmt would change these files: $unformatted"; exit 1; }
go vet ./...
outside=$(go list -deps -f '{{with .Module}}{{if not .Main}}{{$.ImportPath}}{{end}}{{end}}' ./...)
[ -z "$outside" ] || { echo "These packages come from outside the standard library: $outside"; exit 1; }
go test ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
work=$(mktemp -d "${TMPDIR:-/var/tmp}/erofs-verity-image.XXXXXX")
# The test's container writes files as its own user IDs. Without root, podman's user namespace owns them,
# and podman unshare enters it. Root owns every file, and podman unshare refuses root.
trap 'if [ "$(id -u)" = 0 ]; then rm -rf "$work"; else podman unshare rm -rf "$work"; fi' EXIT
go run ./test/vm "$work"
