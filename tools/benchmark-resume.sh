#!/bin/sh
# Disposable benchmark hosts only. On real developer VMs SSM is masked.
if [ "$1" = post ]; then
    echo "MISO_RESUME_CHECK $(date -u +%FT%TZ)" >/dev/console
    systemctl --no-block restart amazon-ssm-agent.service
fi
