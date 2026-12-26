#!/bin/bash
set -euo pipefail
umask 077
[[ $MISO_REGION == us-east-2 ]]
pilot=false
team=false
if [[ $MISO_PRIVATE_IP == 10.90.41.36 && $MISO_GENERATION == misoc1 ]]; then
  pilot=true
elif [[ $MISO_PRIVATE_IP == 10.90.41.37 && $MISO_GENERATION == teamc1 ]]; then
  [[ $TEAM_BUCKET =~ ^[a-z0-9-]{3,63}$ ]]
  team=true
else
  [[ $MISO_PRIVATE_IP == 10.90.40.36 ]]
fi
id -u misocontrol >/dev/null 2>&1 || useradd --system --shell /sbin/nologin --no-create-home misocontrol
install -d -o root -g misocontrol -m 0750 /etc/miso-controller
[[ ! -e /etc/miso-controller/config_json ]]
install -o root -g misocontrol -m 0640 hibernation.yaml /etc/miso-controller/hibernation.yaml
if $pilot || $team; then
  groupadd --system misopublic
  useradd --system --user-group --shell /sbin/nologin --no-create-home misoexchange
  # Permit directory traversal only. Credentials are owned by separate groups.
  chgrp misopublic /etc/miso-controller
  chmod 0710 /etc/miso-controller
  install -d -m 0710 -g misopublic /var/lib/miso-enrollment
  install -d -m 2750 -o misocontrol -g misopublic /var/lib/miso-enrollment/requests
  install -d -m 2750 -o misoexchange -g misopublic /var/lib/miso-enrollment/ready
  install -d -m 0755 /etc/systemd/system/miso-controller.service.d
  printf '%s\n' '[Service]' 'SupplementaryGroups=misopublic' 'Environment=MISO_OTLP_CONFIG_FILE=/etc/miso-controller/otlp.json' 'ReadWritePaths=/var/lib/miso-enrollment/requests' 'ReadOnlyPaths=/var/lib/miso-enrollment/ready' > /etc/systemd/system/miso-controller.service.d/first.conf
  if $team; then
    printf 'TEAM_BUCKET=%s\n' "$TEAM_BUCKET" >/etc/miso-controller/team.env
    chmod 0644 /opt/miso-controller/team-exchange.py
    install -m 0644 team-exchange.service /etc/systemd/system/
  else
    chmod 0644 /opt/miso-controller/pilot-exchange.py
    install -m 0644 pilot-exchange.service /etc/systemd/system/
  fi
fi
fetched=0
for _ in {1..30}; do
  if aws --region us-east-2 secretsmanager get-secret-value --secret-id "$MISO_ENROLLMENT_ARN" --query SecretString --output text | python3 -c '
import base64, json, os, sys
cfg=json.load(sys.stdin)
if os.environ["MISO_PRIVATE_IP"] in ("10.90.41.36","10.90.41.37"):
    if "otlp_json" in cfg:
        with open("/etc/miso-controller/otlp.json","wb") as target:
            target.write(base64.b64decode(cfg["otlp_json"],validate=True))
if os.environ["MISO_PRIVATE_IP"]=="10.90.41.36":
    with open("/etc/miso-controller/pilot-exchange.json","wb") as target:
        target.write(base64.b64decode(cfg["pilot_exchange_json"],validate=True))
for field in ("config_json","server_cert_pem","server_key_pem","client_cert_pem","client_key_pem","guest_ca_pem"):
    data=base64.b64decode(cfg[field], validate=True)
    if field=="config_json" and json.loads(data)["ControllerIP"]!=os.environ["MISO_PRIVATE_IP"]:
        sys.exit(1)
    with open("/etc/miso-controller/"+field,"wb") as target:
        target.write(data)
' 2>/dev/null; then fetched=1; break; fi
  sleep 5
done
[[ $fetched == 1 ]]
for f in config_json server_cert_pem server_key_pem client_cert_pem client_key_pem guest_ca_pem; do
  if ! $pilot && ! $team || [[ $f != guest_ca_pem ]]; then test -s "/etc/miso-controller/$f"; fi
  chown root:misocontrol "/etc/miso-controller/$f"
  chmod 0640 "/etc/miso-controller/$f"
done
ln /opt/miso-controller/miso-controller /opt/miso-controller/miso
cat >/etc/systemd/system/miso-controller.service <<'UNIT'
[Unit]
After=network-online.target
Wants=network-online.target
[Service]
User=misocontrol
Group=misocontrol
StateDirectory=miso-controller
StateDirectoryMode=0700
Environment=TS_NO_LOGS_NO_SUPPORT=true AWS_REGION=us-east-2 AWS_EC2_METADATA_V1_DISABLED=true
ExecStart=/opt/miso-controller/miso controller serve
Restart=on-failure
RestartSec=8
UMask=0077
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
PrivateTmp=true
NoNewPrivileges=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
MemoryMax=1250M
LimitNOFILE=8192
[Install]
WantedBy=multi-user.target
UNIT
chmod 644 /etc/systemd/system/miso-controller.service
systemctl daemon-reload
if $pilot || $team; then
  if [[ -f /etc/miso-controller/otlp.json ]]; then
    chown root:misocontrol /etc/miso-controller/otlp.json
    chmod 0640 /etc/miso-controller/otlp.json
  fi
fi
if $team && [[ ${BRONTO_EU:-0} == 1 ]]; then
  cat >/opt/miso-controller/team-telemetry <<'ROTATE'
#!/bin/bash
set -euo pipefail
umask 077
cd /etc/miso-controller
aws --region us-east-2 ssm get-parameter --name /miso-workstations/controller/teamc1/otlp-ingest --with-decryption --output json | python3 -I -c '
import json, sys, os, grp, tempfile
p=json.load(sys.stdin)["Parameter"]
key=p["Value"]
if p["Type"]!="SecureString" or not 24<=len(key)<=2048 or not key.isascii() or not key.isprintable() or " " in key: sys.exit(1)
cfg=dict(endpoint="https://ingestion.eu.bronto.io/v1/logs",headers={"x-bronto-api-key":key,"x-bronto-dataset":"miso-dev-workstations","x-bronto-collection":"pilot"},storage_gib={f"miso{i:02}":500 for i in range(2,22)},root_throughput_mib_s={f"miso{i:02}":125 for i in range(2,22)})
with tempfile.NamedTemporaryFile(dir=".",delete=False,mode="w") as f:
    json.dump(cfg,f)
    f.flush()
    os.fchown(f.fileno(),0,grp.getgrnam("misocontrol").gr_gid)
    os.fchmod(f.fileno(),0o640)
    os.fsync(f.fileno())
os.replace(f.name,"otlp.json")
'
ROTATE
  chmod 0700 /opt/miso-controller/team-telemetry
  cat >/etc/systemd/system/miso-telemetry.service <<'UNIT'
[Service]
Type=oneshot
Environment=AWS_EC2_METADATA_V1_DISABLED=true
ExecStart=/opt/miso-controller/team-telemetry
TimeoutStartSec=60
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/etc/miso-controller
ProtectHome=true
PrivateTmp=true
LimitCORE=0
UNIT
  cat >/etc/systemd/system/miso-telemetry.timer <<'UNIT'
[Timer]
OnBootSec=30s
OnUnitActiveSec=15m
[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now miso-telemetry.timer
fi
if $team; then
  systemctl enable --now team-exchange.service
elif $pilot; then
  chown root:misoexchange /etc/miso-controller/pilot-exchange.json
  chmod 0640 /etc/miso-controller/pilot-exchange.json
  systemctl enable --now pilot-exchange.service
fi
systemctl enable --now miso-controller
sleep 4
systemctl is-active miso-controller
