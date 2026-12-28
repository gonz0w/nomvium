#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Disposable automatic profile only. Measure before rc starts kernel relinking.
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
(
    trap '' HUP
    if [ "$measured" -eq 0 ]; then
        /bin/sh /root/handoff-boot.sh automatic >>/root/handoff.log 2>&1
        status=$?
    else
        status=1
    fi
    {
        echo
        echo NV_AUTOMATIC_BEGIN
        cat /root/handoff.log
        echo "NV_AUTOMATIC_END $status"
    } >/dev/tty00
    sync
    halt
) </dev/null >/dev/null 2>&1 &
