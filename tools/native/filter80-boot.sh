#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Clone only. Measure the boot kernel before rc starts background relinking.
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
umask 077
set +e
(
    set -e
    sha256 -C /var/db/kernel.SHA256 /bsd
    sha256 -q /bsd > /root/boot.kernel
    echo RUNTIME_BEGIN
    syspatch -l
    echo RUNTIME_FILES
    sysctl -n kern.osversion
    cat /root/boot.kernel
    sha256 -q /usr/sbin/unbound /usr/sbin/unbound-checkconf /usr/sbin/unbound-control /usr/sbin/nsd
    echo NV_RUNTIME_END
    sha256 -c /root/fixture.sha256
    sha256 -c /root/interrupted.sha256
    sha256 -c /root/clean.sha256
) </dev/null > /root/automatic.log 2>&1
measured=$?

# Let rc return. Require a login prompt independently on the host serial log.
(
    trap '' HUP
    (
        set -e
        i=0
        until pgrep -x getty >/dev/null; do
            i=$((i+1))
            [ "$i" -lt 120 ]
            sleep 1
        done
        sleep 3
        [ "$measured" -eq 0 ]
        echo NV_MULTIUSER
        /bin/sh -e /root/filter80.sh cold
        sha256 -c /root/interrupted.sha256
        sha256 -c /root/clean.sha256
        i=0
        while [ "$(sha256 -q /bsd)" = "$(cat /root/boot.kernel)" ]; do
            i=$((i+1))
            [ "$i" -lt 180 ]
            sleep 2
        done
        sleep 2
        sha256 -C /var/db/kernel.SHA256 /bsd
        echo "NV_RELINK $(sha256 -q /bsd)"
    ) >> /root/automatic.log 2>&1
    status=$?
    # getty can revoke a console descriptor inherited from rc. Open
    # the observed serial terminal only after the worker has finished.
    {
        echo
        echo NV_AUTOMATIC_BEGIN
        cat /root/automatic.log
        echo "NV_AUTOMATIC_END $status"
    } >/dev/tty00
    sync
    halt
) </dev/null >/dev/null 2>&1 &
