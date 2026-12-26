#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
test "$(id -u)" = 0
test -x /usr/local/bin/miso-guest
if ! [[ /usr/local/bin/miso -ef /usr/local/bin/miso-guest ]]; then
    ln -T /usr/local/bin/miso-guest /usr/local/bin/miso
fi
test -f /etc/pam.d/sshd
test -f /usr/lib64/security/pam_exec.so || test -f /usr/lib/security/pam_exec.so
install -d -m 0755 /etc/miso-guest /etc/ssh/sshd_config.d /usr/lib/systemd/system-sleep
install -m 0644 miso-guest.service /etc/systemd/system/miso-guest.service
install -m 0755 miso-guest-sleep /usr/lib/systemd/system-sleep/miso-guest
install -m 0644 00-miso-guest.conf /etc/ssh/sshd_config.d/00-miso-guest.conf
gate='account requisite pam_exec.so quiet seteuid /usr/local/bin/miso-guest pam'
if ! grep -Fqx "$gate" /etc/pam.d/sshd; then
    sed -i "1i $gate" /etc/pam.d/sshd
fi
if command -v restorecon >/dev/null; then
    restorecon /etc/pam.d/sshd /usr/local/bin/miso-guest /usr/lib/systemd/system-sleep/miso-guest /etc/systemd/system/miso-guest.service /etc/ssh/sshd_config.d/00-miso-guest.conf
fi
# No machine credentials, enablement or restart while building the image.
