#!/bin/bash
# Run at repository root with a fresh output path, outside the working tree.
set -euo pipefail
umask 077
[[ $# -eq 1 && ! -e "$1" ]]
go test -mod=readonly -race -tags integration ./...
work=$(mktemp -d)
assets=(install.sh hibernation.yaml pilot-exchange.py pilot-exchange.service team-exchange.py team-exchange.service)
cleanup() {
    local file
    for file in miso-controller "${assets[@]}"; do
        if test -f "$work/$file"; then unlink "$work/$file"; fi
    done
    rmdir "$work"
}
trap cleanup EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$work/miso-controller" ./cmd/miso-controller
for file in "${assets[@]}"; do
    cp "packaging/controller/$file" "$work/"
done
bash -n "$work/install.sh"
COPYFILE_DISABLE=1 tar -C "$work" -czf "$1" miso-controller "${assets[@]}"
shasum -a 256 "$1"
