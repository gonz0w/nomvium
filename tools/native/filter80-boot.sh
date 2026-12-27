#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Installed only as the isolated clone's rc.local. Halt even on test failure.
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
umask 077
echo NV_AUTOMATIC_BEGIN
(
    set -e
    sha256 -C /var/db/kernel.SHA256 /bsd
    echo RUNTIME_BEGIN
    syspatch -l
    echo RUNTIME_FILES
    sysctl -n kern.osversion
    sha256 -q /bsd /usr/sbin/unbound /usr/sbin/unbound-checkconf /usr/sbin/unbound-control /usr/sbin/nsd
    echo NV_RUNTIME_END
    sha256 -c /root/fixture.sha256
    sha256 -c /root/interrupted.sha256
    /bin/sh -e /root/filter80.sh cold
    sha256 -c /root/interrupted.sha256
) </dev/null > /root/automatic.log 2>&1
status=$?
cat /root/automatic.log
echo "NV_AUTOMATIC_END $status"
sync
halt
