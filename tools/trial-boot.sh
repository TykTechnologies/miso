#!/bin/bash
# Only for an unassigned synthetic host. No developer sessions or credentials.
set -euo pipefail
trap 'echo "trial failed at line $LINENO" >&2' ERR
cloud-init status --wait
test "$(cat /data/.miso-owner)" = benchmark/validation-only
test -d /data/work
test -d /data/cache
mountpoint -q /data
test "$(stat -c %d /data/work)" = "$(stat -c %d /)"
test "$(stat -c %d /data/docker)" = "$(stat -c %d /)"
# A larger EBS mapping alone does not prove cloud-init expanded the filesystem.
test "$(df -B1 --output=size / | tail -1)" -ge $((490 * 1024 * 1024 * 1024))
# SSM can start before the host remounts the bind with nodev,nosuid.
# Check PID 1's mount table, shared by the guest and Docker.
test "$(findmnt -N 1 -n -o FSTYPE /data)" = xfs
for opt in nodev nosuid; do
    findmnt -N 1 -n -o OPTIONS /data | tr ',' '\n' | grep -Fx "$opt"
done
systemctl is-active docker amazon-ssm-agent | grep -xc active | grep -x 2
for unit in sshd.service sshd.socket; do
    test "$(systemctl is-enabled "$unit" || :)" = masked
    test "$(systemctl is-active "$unit" || :)" = inactive
done
listeners=$(ss -Hltn 'sport = :22')
test -z "$listeners"
for path in /etc/miso-guest/{config.json,server.key,authorized_keys} /home/dev/{.ssh,.aws,.config/gh}; do
    test ! -e "$path" && test ! -L "$path" || exit 1
done
test -s /swap
grep -qw disk /sys/power/state
test "$(docker info --format '{{.DockerRootDir}}')" = /data/docker
miso-verify tools
miso-verify containers
id dev
test "$(systemctl show -p Result --value hibinit-agent.service)" = success
test -e /var/lib/hibinit-agent/hibernation-enabled
systemctl is-active --quiet acpid
df -h /data /


# Exercise the installed parser without starting an SSH server. Use a throwaway key.
scratch=$(mktemp -d)
cd "$scratch"
project="miso-trial-$$"
cleanup() {
    local ret=$?
    if [[ -f compose.yaml ]]; then docker compose -p "$project" down || ret=1; fi
    rm -rf -- "$scratch"
    exit "$ret"
}
trap cleanup EXIT
ssh-keygen -q -t ed25519 -N '' -f host
/usr/sbin/sshd -T -h "$scratch/host" >effective
grep -Ex 'unusedconnectiontimeout (300|5m)' effective
grep -Fx 'authenticationmethods publickey' effective
grep -Fx 'permitrootlogin no' effective

# An ephemeral Docker port on a Compose-created bridge must stay loopback-only.
# The process deliberately never listens, even on a misconfigured image.
cat >compose.yaml <<'EOF'
services:
  dummy:
    image: redis:7-alpine
    entrypoint: ["sleep", "120"]
    ports: ["6379"]
EOF
docker compose -p "$project" up -d --pull never
binding=$(docker compose -p "$project" port dummy 6379)
[[ $binding =~ ^127\.0\.0\.1:[0-9]+$ ]]
docker inspect "$(docker compose -p "$project" ps -q dummy)" | jq -e '
  .[0].NetworkSettings.Ports["6379/tcp"] | length == 1 and .[0].HostIp == "127.0.0.1"
'
echo MISO_TRIAL_VERIFIED
