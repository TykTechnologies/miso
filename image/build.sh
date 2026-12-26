#!/usr/bin/env bash
# Execute only on a fresh, tagged builder via pipeline.py. No identity material.
set -euo pipefail
cd "$(dirname "$0")"
export PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin
[[ $(uname -sm) == 'Linux x86_64' && $(id -u) == 0 ]]
[[ -e /etc/amazon-linux-release && ! -e /etc/miso-guest/config.json && ! -e /data ]]
[[ ${1:-} =~ ^[0-9a-f]{64}$ ]]
test -x /usr/bin/amazon-ssm-agent
# No --releasever=latest. The immutable base AMI determines the AL2023
# repository snapshot, recorded alongside the manifest and exact RPM NEVRAs.
dnf -qy --setopt=install_weak_deps=False install \
    ca-certificates git jq openssh-server openssh-clients awscli-2 tmux tar gzip \
    unzip xz python3.11 python3.11-pip python3 procps-ng shadow-utils bzip2 \
    openssl docker ec2-hibinit-agent nvme-cli make gcc gcc-c++ file e2fsprogs \
    xfsprogs iproute systemd findutils diffutils hostname patch which util-linux-user passwd
dnf clean all
test -x /usr/bin/aws && test -x /usr/bin/docker
bash toolchain.sh
printf '%s\n' "$1" >/opt/miso/build.sha256
rpm -qa --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n' | LC_ALL=C sort >/opt/miso/rpms.lock
cp /etc/os-release /opt/miso/base-release
install -m755 miso-guest /usr/local/bin/
install -m755 first-boot.sh /usr/local/sbin/miso-first-boot
install -m755 enroll.py /usr/local/sbin/miso-enroll
if [[ -f site/install.sh ]]; then (cd site && bash install.sh); fi
install -m755 verify.sh /usr/local/bin/miso-verify
install -m644 browser.cjs /opt/miso/browser/
install -m644 miso-admit.service /etc/systemd/system/
# Fixed UID for same-owner recovery. The first-boot script establishes
# persistent working directories only after verifying the volume owner.
if ! id dev >/dev/null 2>&1; then
    groupadd -g 23001 dev
    useradd -m -u 23001 -g dev -G docker -s /bin/bash dev
fi
[[ $(id -u dev) == 23001 && $(id -g dev) == 23001 ]]
# The guest service and PAM must resolve through root-owned directories.
for path in /usr/local /usr/local/bin /usr/local/bin/{miso-guest,node,gh}; do
    [[ $(stat -c '%u:%g' "$path") == 0:0 && ! -L $path ]]
    [[ -z $(find "$path" -maxdepth 0 -perm /022 -print) ]]
done
bash guest/install.sh
cat >/etc/profile.d/miso-workstation.sh <<'EOF'
export DO_NOT_TRACK=1 ORCA_TELEMETRY_DISABLED=1 HERDR_TELEMETRY=0
export DISABLE_AUTOUPDATER=1
EOF
systemctl daemon-reload
systemctl mask --now sshd.service
systemctl enable hibinit-agent.service acpid.service
# Bake the image cache on a clean builder. A containerd image store needs
# a different layout, so refuse to produce a partial seed on a driver change.
systemctl start docker.service
[[ $(docker info --format '{{.Driver}} {{.DockerRootDir}}') == 'overlay2 /var/lib/docker' ]]
containers=$(docker ps -aq)
existing=$(docker image ls -aq)
[[ -z $containers && -z $existing ]]
images=()
while read -r ref; do
    [[ $ref =~ ^[a-z0-9./:-]+@sha256:[0-9a-f]{64}$ ]]
    docker pull -q "$ref"
    docker tag "$ref" "${ref%@*}"
    images+=("${ref%@*}")
done <images.lock
docker image inspect --format '{{.Id}} {{.Architecture}}' "${images[@]}" >/opt/miso/image-ids
# Only copy the stopped, classic overlay2 image store. Never snapshot the
# builder daemon identity, networking database, containers or named volumes.
# Do this before any container runs to exclude writable layers.
systemctl stop docker.socket docker.service containerd.service
[[ ! -e /var/lib/workstation && ! -L /var/lib/workstation ]]
install -d -m0700 /var/lib/workstation
install -d -m0755 /var/lib/workstation/data
install -d -m0700 /var/lib/workstation/data/docker/image
cp -a /var/lib/docker/image/overlay2 /var/lib/workstation/data/docker/image/
cp -a /var/lib/docker/overlay2 /var/lib/workstation/data/docker/
install -m0600 /opt/miso/build.sha256 /var/lib/workstation/seed.sha256
systemctl start docker.service
/usr/local/bin/miso-verify tools
# Running as root hides unreadable package manifests in vendor archives.
(
    # Node searches for package metadata from the current directory.
    # The build staging directory is root-only.
    cd /home/dev
    runuser -u dev -- /usr/local/bin/visor --version
    runuser -u dev -- /usr/local/bin/node -e "require('/opt/miso/browser/node_modules/playwright')"
)
/usr/local/bin/miso-verify containers
systemctl disable --now docker.socket docker.service containerd.service
# The builder never carries developer repos, auth, licences, SSH or TLS keys.
echo "MISO_IMAGE_BUILT $1"
