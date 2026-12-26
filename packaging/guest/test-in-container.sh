#!/bin/bash
# Run on a development machine. No host mounts, cloud credentials or published ports.
set -euo pipefail
cd -- "$(dirname -- "$0")/../.."
tmp=$(mktemp -d)
cid=''
cleanup() {
    if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
base='public.ecr.aws/amazonlinux/amazonlinux:2023@sha256:9e9af0f7601231ecd771b27e649d6a6e857f3b527d269950c648cc5eaf4cfa1f'
arch="$(docker version --format '{{.Server.Arch}}')"
[[ "$arch" = arm64 || "$arch" = amd64 ]]
export GOOS=linux GOARCH="$arch" CGO_ENABLED=0
go build -trimpath -o "$tmp/miso-guest" ./cmd/miso
go test -c -o "$tmp/check" ./internal/guest
cid=$(docker run -d "$base" sleep 900)
docker exec "$cid" /bin/bash -ec 'dnf -q install -y openssh-server openssh-clients systemd shadow-utils procps-ng iproute'
docker network disconnect bridge "$cid"
# Match the installed image even if the operator uses a restrictive umask.
chmod 0755 "$tmp/miso-guest"
docker cp "$tmp/miso-guest" "$cid:/usr/local/bin/miso-guest"
docker cp "$tmp/check" "$cid:/tmp/check"
docker cp packaging/guest "$cid:/tmp/guest"
docker exec -i "$cid" /bin/bash -e <<'SMOKE'
umask 022
useradd -m dev
mkdir -p /run/sshd /run/miso-guest
chown root:dev /run/miso-guest
chmod 0750 /run/miso-guest
/tmp/guest/install.sh
/tmp/guest/install.sh
test /usr/local/bin/miso -ef /usr/local/bin/miso-guest
miso help --json | grep -qF 'controller serve'
miso controller serve --help
miso guest run --help
miso guard serve --help
if miso controller serve 2>/tmp/first-start; then exit 1; fi
grep -Fx configuration /tmp/first-start
test "$(grep -Fc '/usr/local/bin/miso-guest pam' /etc/pam.d/sshd)" = 1
echo 'ListenAddress 127.0.0.1' >/etc/ssh/sshd_config.d/01-miso-listen.conf
ssh-keygen -A >/dev/null
ssh-keygen -q -t ed25519 -N "" -f /root/dummy
echo "127.0.0.1 $(cat /etc/ssh/ssh_host_ed25519_key.pub)" > /root/hosts
echo "from=\"127.0.0.1\" $(cat /root/dummy.pub)" > /etc/miso-guest/authorized_keys
chmod 0644 /etc/miso-guest/authorized_keys
/usr/sbin/sshd -t
/usr/sbin/sshd -T | grep -Ex 'unusedconnectiontimeout (300|5m)'
systemd-analyze verify /etc/systemd/system/miso-guest.service
MISO_GUEST_SMOKE=1 /tmp/check -test.timeout=45s -test.v
SMOKE
