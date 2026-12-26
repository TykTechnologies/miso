#!/usr/bin/env bash
# Cloud-init entry for both isolated synthetic cases and human assignments.
set -euo pipefail
umask 022
export PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin
[[ $(id -u) == 0 && ${MISO_REGION:-} == us-east-2 ]]
[[ ${MISO_OWNER:-} =~ ^[A-Za-z0-9_-]{4,64}$ && ${MISO_SLOT:-} =~ ^[a-z0-9][a-z0-9-]{0,23}$ ]]
[[ ${MISO_GENERATION:-} =~ ^[a-z0-9][a-z0-9-]{0,23}$ ]]
[[ -e /opt/miso/build.sha256 && ! -e /etc/miso-guest/config.json ]]
systemctl mask --now sshd.service sshd.socket
if [[ ${MISO_SYNTHETIC:-false} == true ]]; then
    [[ $MISO_SLOT == benchmark && $MISO_OWNER == validation-only && -z ${MISO_ENROLLMENT_ARN:-} ]]
else
    [[ $(systemctl is-enabled amazon-ssm-agent.service || :) == masked ]]
    [[ $MISO_PROXY_URL == "http://${MISO_CONTROLLER_IP%.*}.52:3128" && $MISO_CONTROLLER_IP =~ ^10\.[0-9]+\.[0-9]+\.36$ ]]
    export HTTPS_PROXY=$MISO_PROXY_URL
    export NO_PROXY="127.0.0.1,localhost,::1,169.254.169.254,$MISO_PRIVATE_IP,$MISO_CONTROLLER_IP"
    # Non-secret egress policy. No public route for human VMs.
    printf 'HTTPS_PROXY=%s\nhttps_proxy=%s\nNO_PROXY=%s\nno_proxy=%s\n' \
        "$HTTPS_PROXY" "$HTTPS_PROXY" "$NO_PROXY" "$NO_PROXY" >/etc/miso-guest/proxy.env
    cat /etc/miso-guest/proxy.env >>/etc/environment
    for service in docker miso-guest; do
        mkdir -p "/etc/systemd/system/$service.service.d"
        printf '%s\n' '[Service]' 'EnvironmentFile=/etc/miso-guest/proxy.env' >"/etc/systemd/system/$service.service.d/15-proxy.conf"
    done
fi

# The AMI carries only verified Docker layers and image records. Keep the
# source parent private so /data is the only developer-visible path.
cmp /opt/miso/build.sha256 /var/lib/workstation/seed.sha256
[[ ! -e /data && ! -L /data ]]
mkdir /data
printf '%s\n' '/var/lib/workstation/data /data none bind,nodev,nosuid 0 0' >>/etc/fstab
mount /data
[[ ! -e /data/.miso-owner && ! -L /data/.miso-owner ]]
printf '%s/%s\n' "$MISO_SLOT" "$MISO_OWNER" >/data/.miso-owner
mountpoint -q /data
for opt in nodev nosuid; do
    findmnt -n -o OPTIONS /data | tr ',' '\n' | grep -Fxq "$opt"
done
[[ -d /data/docker && ! -L /data/docker ]]
rm /var/lib/workstation/seed.sha256
for dir in work cache; do
    [[ ! -L /data/$dir ]]
    install -d -o dev -g dev -m 0700 "/data/$dir"
done
ln -sT /data/work /home/dev/work
ln -sT /data/cache /home/dev/.cache
mkdir -p /etc/docker /etc/systemd/system/{docker,sshd}.service.d
printf '%s\n' '[Unit]' 'RequiresMountsFor=/data' 'Wants=network-online.target' 'After=network-online.target miso-guest.service' 'ConditionPathExists=/etc/miso-guest/config.json' >/etc/systemd/system/sshd.service.d/10-miso.conf
# Docker's ip applies to the default bridge only. Compose creates its own bridges.
printf '%s\n' '{"data-root":"/data/docker","log-driver":"local","ip":"127.0.0.1","default-network-opts":{"bridge":{"com.docker.network.bridge.host_binding_ipv4":"127.0.0.1"}}}' >/etc/docker/daemon.json
dockerd --validate --config-file /etc/docker/daemon.json
printf '%s\n' '[Unit]' 'RequiresMountsFor=/data' >/etc/systemd/system/docker.service.d/10-data.conf
systemctl daemon-reload
systemctl enable --now docker.service
loginctl enable-linger dev
# Full application tests run on the builder and independent trial boot.
miso-verify images

if [[ ${MISO_SYNTHETIC:-false} == true ]]; then
    echo "MISO_BENCHMARK_READY" >/dev/console
    exit 0
fi
/usr/local/sbin/miso-enroll
if command -v restorecon >/dev/null; then
    restorecon -R /etc/miso-guest /etc/ssh
fi
systemctl enable --now miso-guest.service
echo "MISO_ENROLLED: revoke the one-time secret grant to admit SSH" >/dev/console
systemctl enable --now --no-block miso-admit.service
