#!/usr/bin/env bash
# Runs every check of this repository on an arm64 machine with the newest stable Go, curl, and podman on PATH.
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
work=$(mktemp -d "${TMPDIR:-/var/tmp}/image-update.XXXXXX")
# The test's container writes files as its own user IDs, which podman's user namespace owns.
trap 'podman unshare rm -rf "$work"' EXIT
test/vm.sh "$work"
