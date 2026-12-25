#!/usr/bin/env bash
# Root via Run Command on disposable benchmarks only. Seed before shutting
# down the source. Verify after first boot of a fresh host with its data clone.
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin
[[ $EUID == 0 && -f /opt/miso/build.sha256 && ! -e /etc/miso-guest/config.json ]]
mountpoint -q /data
[[ -f /data/.miso-owner && ! -L /data/.miso-owner && $(stat -c %u /data/.miso-owner) == 0 ]]
[[ $(cat /data/.miso-owner) == benchmark/validation-only ]]
for pair in work:work cache:.cache; do
    dir=/data/${pair%:*}
    [[ -d $dir && ! -L $dir && $(stat -c %U:%G "$dir") == dev:dev ]]
    [[ $(readlink "/home/dev/${pair#*:}") == "$dir" ]]
done
[[ $(docker info --format '{{.DockerRootDir}}') == /data/docker ]]
case ${1:-} in
    seed) [[ $# == 1 && ! -e /data/.restore-container ]] ;;
    verify)
        [[ $# == 2 && $2 =~ ^[a-z0-9][a-z0-9-]{0,23}$ ]]
        ;;
    *) exit 2 ;;
esac

cd /data/work
runuser -u dev -- env -i HOME=/home/dev PATH="$PATH" GIT_CONFIG_GLOBAL=/dev/null \
    GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GOENV=off GOWORK=off GOPROXY=off \
    GOTOOLCHAIN=local GOSUMDB=off CGO_ENABLED=0 bash -seu -- "$1" <<'WORK'
set -euo pipefail
umask 077
if [[ $1 == seed ]]; then
    echo fixture >"$HOME/.cache/restore-marker"
    mkdir restore-test
    cd restore-test
    git init -q -b main source
    printf 'module example.invalid/restore\n\ngo 1.23\n' > source/go.mod
    printf 'package main\nfunc main() { print("base") }\n' > source/main.go
    git -C source add go.mod main.go
    git -C source -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm base
    git -C source worktree add -q -b feature ../feature
    printf 'package main\nfunc main() { print("edit") }\n' > source/main.go
    printf 'package main\nfunc main() { print("staged") }\n' > feature/main.go
    git -C feature add main.go
    printf 'local draft\n' > feature/draft
    sha256sum source/main.go feature/main.go feature/draft > checksums
else
    cd restore-test
    [[ $(<"$HOME/.cache/restore-marker") == fixture ]]
    sha256sum --check --status checksums
fi
[[ -z $(find . ! -user dev -print -quit) ]]
git -C source fsck --full --no-progress >/dev/null
[[ $(git -C source branch --show-current) == main ]]
[[ $(git -C feature branch --show-current) == feature ]]
[[ $(git -C source rev-parse HEAD) == "$(git -C feature rev-parse HEAD)" ]]
[[ $(git -C source status --porcelain) == ' M main.go' ]]
[[ $(git -C feature status --porcelain) == $'M  main.go\n?? draft' ]]
# A separate cache forces the new host to compile from the restored sources.
export GOCACHE="$PWD/cache-$1"
for tree in source feature; do
    go -C "$tree" build -trimpath -buildvcs=false -o "../$tree-$1" .
    expected=edit
    if [[ $tree == feature ]]; then expected=staged; fi
    [[ $("./$tree-$1" 2>&1) == "$expected" ]]
    if [[ $1 == verify ]]; then cmp "$tree-seed" "$tree-verify"; fi
done
WORK

if [[ $1 == seed ]]; then
    id=$(docker run -d --pull=never --network=none --restart=always --name restore-sleeper \
        --entrypoint sleep redis:7-alpine 86400)
    [[ $(docker inspect --format '{{.State.Running}} {{.HostConfig.RestartPolicy.Name}} {{.HostConfig.NetworkMode}}' "$id") == 'true always none' ]]
    printf '%s\n' "$id" >/data/.restore-container
    sync
    echo MISO_RESTORE_SEEDED
else
    id=$(</data/.restore-container)
    [[ $id =~ ^[0-9a-f]{64}$ ]]
    # first-boot.sh names the quarantine for the incoming generation.
    old="/data/docker.old-$2/containers/$id"
    jq -e '.RestartPolicy.Name == "always" and .NetworkMode == "none"' "$old/hostconfig.json" >/dev/null
    jq -e '.Name == "/restore-sleeper" and .Path == "sleep"' "$old/config.v2.json" >/dev/null
    [[ ! -e /data/docker/containers/$id ]]
    docker run --pull=never --rm --network=none redis:7-alpine redis-server --version >/dev/null
    containers=$(docker ps -aq)
    [[ -z $containers ]]
    echo MISO_RESTORE_VERIFIED
fi
