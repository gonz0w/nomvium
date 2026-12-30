#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Persistent offline lab service. Run once per boot, independently of observers.
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
umask 077
set +e
(
    set -e
    sha256 -C /var/db/kernel.SHA256 /bsd
    sha256 -q /bsd > /root/handoff.kernel
    echo "NV_KERNEL $(cat /root/handoff.kernel)"
    sha256 -c /root/handoff.sha256
    sha256 /root/handoff.sha256
) </dev/null >/root/handoff.log 2>&1
measured=$?
if [ "$measured" -eq 0 ]; then
    NV_SERVICE_RUN=$(mktemp -d /root/service.XXXXXXXXXX) || exit 1
    export NV_SERVICE_RUN
    (
        trap '' HUP
        /bin/sh /root/handoff-boot.sh persistent
        status=$?
        echo "$status" > "$NV_SERVICE_RUN/status"
        touch "$NV_SERVICE_RUN/finished"
    ) </dev/null >>/root/handoff.log 2>&1 &
fi
