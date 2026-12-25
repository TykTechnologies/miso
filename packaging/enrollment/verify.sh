#!/bin/bash
# Parse both unit sets under a disposable filesystem root. No installation,
# daemon reload, network, privilege escalation or real service execution.
set -euo pipefail
cd -- "$(dirname -- "$0")"
root="$(mktemp -d)"
trap 'rm -rf -- "$root"' EXIT
units="$root/etc/systemd/system"
mkdir -p "$units" "$root/opt/miso-provisioner/venv/bin" "$root/opt/miso-controller"
cp miso-provisioner.{timer,service} "$units"
cp -r miso-controller.service.d "$units"
sed -n '/^cat >.*miso-controller.service <</,/^UNIT$/{ /^cat >/d; /^UNIT$/d; p; }' \
    ../controller/install.sh >"$units/miso-controller.service"
grep -Fxq 'ProtectSystem=strict' "$units/miso-controller.service"
for binary in miso-controller/miso-controller miso-provisioner/venv/bin/python; do
    install -m 0755 /bin/false "$root/opt/$binary"
done
for target in sysinit basic shutdown network-online timers multi-user; do
    printf '[Unit]\nDefaultDependencies=no\n' >"$units/$target.target"
done
systemd-analyze --root="$root" verify miso-controller.service miso-provisioner.service miso-provisioner.timer
