#!/bin/bash
set -euo pipefail
umask 077
[[ "$TEAM_BUCKET" =~ ^miso-workstations-team-network-exchange-[a-z0-9-]+$ ]]
[[ ! -e /var/lib/miso-worker ]]
useradd --system --user-group --shell /sbin/nologin --no-create-home misoworker
install -d -m 0700 -o misoworker -g misoworker /var/lib/miso-worker{,/state,/ready,/requests}
for f in controller-pins.json provisioner.json config_json templates.json; do
  install -o misoworker -g misoworker -m 0600 "config/$f" /var/lib/miso-worker/state/
done
chmod 0755 /opt/miso-worker
chmod -R u=rwX,go=rX vendor tools infra
printf 'TEAM_BUCKET=%s\n' "$TEAM_BUCKET" >/etc/miso-worker.env
install -m0644 miso-worker.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now miso-worker
sleep 6
systemctl is-active miso-worker
echo 'MISO_WORKER_ACTIVE' >/dev/console
