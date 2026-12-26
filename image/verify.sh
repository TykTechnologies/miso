#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin
case ${1:-} in
    tools)
        for name in git git-lfs jq gh curl rg make task gcc g++ go dlv protoc \
            python3.11 node npm kind kubectl helm tmux docker aws ssh sshd \
            codex visor probe herdr miso-guest; do
            command -v "$name" >/dev/null || { echo "Missing $name" >&2; exit 1; }
        done
        test -x /usr/libexec/openssh/sftp-server
        test -x /usr/bin/hibinit-agent
        test -f /usr/lib64/security/pam_exec.so
        test -s /opt/miso/claude-code/claude
        test "$(go env GOVERSION)" = go1.27.4
        test "$(node --version)" = v24.24.0
        venv=$(mktemp -d)
        trap 'rm -rf "$venv"' EXIT
        python3.11 -m venv "$venv"
        git lfs version
        gh version
        dlv version
        protoc --version
        aws --version
        tmux -V
        docker compose version
        docker buildx version
        helm version --short
        kubectl version --client
        kind version
        task --version
        HERDR_TELEMETRY=0 herdr --version
        codex --version
        probe --version
        visor --version
        ;;
    images|containers)
        names=()
        while read -r ref; do names+=("${ref%@*}"); done </opt/miso/images.lock
        [[ ${#names[@]} -gt 0 && -s /opt/miso/image-ids ]]
        docker image inspect --format '{{.Id}} {{.Architecture}}' "${names[@]}" | cmp /opt/miso/image-ids -
        if [[ $1 == images ]]; then
            [[ $(docker info --format '{{.Driver}} {{.DockerRootDir}}') == 'overlay2 /data/docker' ]]
            containers=$(docker ps -aq)
            volumes=$(docker volume ls -q)
            [[ -z $containers && -z $volumes ]]
            exit 0
        fi
        docker run --rm --pull=never --network=none redis:7-alpine redis-server --version
        docker run --rm --pull=never --network=none postgres:15-alpine postgres --version
        docker run --rm --pull=never --network=none mongo:6.0 mongod --version
        # No external browser navigation. Test only a synthetic page.
        docker run --rm --pull=never --network=none --init --shm-size=512m \
            --mount type=bind,src=/opt/miso/browser,dst=/checks,readonly \
            mcr.microsoft.com/playwright:v1.66.1-noble node /checks/browser.cjs
        ;;
    assigned)
        mountpoint -q /data
        [[ $(docker info --format '{{.DockerRootDir}}') == /data/docker ]]
        systemctl is-active --quiet miso-guest.service
        systemctl is-active --quiet sshd.service
        if systemctl is-active --quiet amazon-ssm-agent.service; then exit 1; fi
        [[ $(systemctl is-enabled amazon-ssm-agent.service || :) == masked ]]
        sshd -T | grep '^listenaddress '
        swapon --show
        test -f /swap
        ;;
    *) echo "Usage: miso-verify tools|images|containers|assigned" >&2; exit 2 ;;
esac
