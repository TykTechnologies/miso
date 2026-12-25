#!/usr/bin/env bash
# Install the vendor artifacts from a clean directory. Root on a disposable
# AL2023 builder; the same code runs inside a local x86 AL2023 test container.
set -euo pipefail
[[ $(uname -sm) == 'Linux x86_64' && $(id -u) == 0 ]]
cd "$(dirname "$0")"
base=$PWD
export PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin
mkdir -p /opt/miso /usr/local/{bin,include,lib/docker/cli-plugins} /etc/default
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
while read -r digest url; do
    [[ -n $digest && $digest != \#* ]] || continue
    [[ $digest =~ ^[0-9a-f]{64}$ && $url == https://* ]]
    file=${url##*/}
    if [[ -n ${ASSET_DIR:-} ]]; then
        cp "$ASSET_DIR/$file" .
    else
        curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 30 \
            --max-time 420 --retry 3 "$url" -o "$file"
    fi
    printf '%s  %s\n' "$digest" "$file" | sha256sum -c -
done <"$base/assets.sha256"

tar -xzf go1.*.linux-amd64.tar.gz --no-same-owner -C /usr/local
ln -sf /usr/local/go/bin/{go,gofmt} /usr/local/bin/
tar -xJf node-v*-linux-x64.tar.xz --no-same-owner --strip-components=1 -C /usr/local
tar -xzf gh_*_linux_amd64.tar.gz --no-same-owner --strip-components=2 -C /usr/local/bin --wildcards '*/bin/gh'
tar -xzf helm-*-linux-amd64.tar.gz linux-amd64/helm
tar -xzf git-lfs-linux-amd64-*.tar.gz
tar -xzf ripgrep-*-x86_64-unknown-linux-musl.tar.gz
tar -xzf dlv_*_linux_amd64.tar.gz dlv
tar -xzf task_linux_amd64.tar.gz task
tar -xzf probe-*-x86_64-unknown-linux-musl.tar.gz
install -m755 linux-amd64/helm git-lfs-*/git-lfs ripgrep-*/rg dlv task probe-*/probe kubectl /usr/local/bin/
install -m755 herdr-linux-x86_64 /usr/local/bin/herdr
install -m755 kind-linux-amd64 /usr/local/bin/kind
unzip -oq 'protoc-*.zip' 'bin/*' 'include/*' -d /usr/local
chmod 755 /usr/local/bin/protoc
install -m755 docker-compose-linux-x86_64 /usr/local/lib/docker/cli-plugins/docker-compose
install -m755 buildx-*.linux-amd64 /usr/local/lib/docker/cli-plugins/docker-buildx


# Prebuilt vendor bundles only. No package lifecycle scripts, tokens, prompts
# or interactive sign-in during the bake. The Claude binary remains staged
# until the managed model policy and owner account have been verified.
for tool in visor codex claude-code; do
    mkdir -p "/opt/miso/$tool"
    tar -xzf "$tool"-*.tgz --no-same-owner --strip-components=1 -C "/opt/miso/$tool"
done
test -s /opt/miso/claude-code/claude
chmod 755 /opt/miso/{visor/dist/index.js,codex/vendor/x86_64-unknown-linux-musl/bin/codex}
ln -sf /opt/miso/visor/dist/index.js /usr/local/bin/visor
ln -sf /opt/miso/codex/vendor/x86_64-unknown-linux-musl/bin/codex /usr/local/bin/codex
install -m644 "$base"/{assets.sha256,images.lock} /opt/miso/
for tool in playwright playwright-core; do
    mkdir -p "/opt/miso/browser/node_modules/$tool"
    tar -xzf "$tool"-[0-9]*.tgz --no-same-owner --strip-components=1 -C "/opt/miso/browser/node_modules/$tool"
done

# npm archives may ship mode 0600 files. Limit read access changes to the
# verified public runtime bundles. Leave all owner and write bits intact.
find /opt/miso/visor /opt/miso/browser/node_modules -type f -user root -exec chmod a+r {} +
