#!/usr/bin/env bash
# Launched by systemd on a disposable builder only after build checks pass.
# The final serial console marker is required by the deployment pipeline.
set -euo pipefail
[[ $(id -u) == 0 && ${1:-} =~ ^[0-9a-f]{64}$ ]]
[[ $(cat /opt/miso/build.sha256) == "$1" && ! -e /data && ! -e /etc/miso-guest/config.json ]]
# Do not seal an unqualified cache or any daemon/user state alongside it.
cmp /opt/miso/build.sha256 /var/lib/workstation/seed.sha256
[[ $(find /var/lib/workstation/data -mindepth 1 -maxdepth 1 -printf '%f\n') == docker ]]
[[ $(find /var/lib/workstation/data/docker -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort) == $'image\noverlay2' ]]
[[ -s /opt/miso/image-ids && -d /var/lib/workstation/data/docker/image/overlay2 ]]
trap 'echo "MISO_SEAL_FAILED line=$LINENO" >/dev/console' ERR
# AL2023 AWS CLI creates a cache even for metadata-based instance roles.
# Never seal static credentials. Remove transient session databases and logs.
[[ ! -e /root/.aws/credentials && ! -e /root/.aws/config ]]
systemctl disable --now amazon-ssm-agent.service
systemctl mask amazon-ssm-agent.service
# cloud-init can start a disabled service via Wants= on every boot.
systemctl mask --now sshd.service sshd.socket
[[ $(systemctl is-enabled sshd.socket || :) == masked ]]
[[ $(systemctl is-enabled sshd.service || :) == masked ]]
[[ $(systemctl is-active sshd.service || :) == inactive ]]
listeners=$(ss -Hltn 'sport = :22')
[[ -z $listeners ]]
rm -rf /var/lib/{amazon/ssm,containerd,docker,tailscale} /var/log/amazon/ssm \
    /etc/systemd/system/amazon-ssm-agent.service.d /root/.ssh /root/.aws /home/ec2-user/.ssh \
    /var/lib/systemd/random-seed /var/lib/cloud/seed /var/tmp/miso-bake
rm -f /etc/ssh/ssh_host_* /root/.bash_history /var/lib/dbus/machine-id
for path in /swap /var/lib/hibinit-agent/hibernation-enabled /root/.aws /root/.config/gh /root/.docker/config.json /home/dev/.ssh \
    /home/dev/.aws /home/dev/.config/gh /etc/miso-guest/server.key /home/dev/.claude; do
    [[ ! -e $path ]]
done
# The AL2023 cloud-init 22.2 build has no --machine-id switch.
cloud-init clean --logs --seed
: >/etc/machine-id
sync
printf 'MISO_IMAGE_SEALED %s\n' "$1" >/dev/console
# A final serial write immediately before poweroff can be missing from
# EC2 console output. Leave a collection interval after the sealed marker.
# SSH and SSM are already masked. No credentials or agent state are present.
printf 'MISO_IMAGE_SEALED %s\n' "$1" >/dev/ttyS0
sleep 85
sync
systemctl poweroff
