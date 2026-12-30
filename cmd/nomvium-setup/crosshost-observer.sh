# SPDX-License-Identifier: BSD-3-Clause
# Bounded observer only. The second serial port has no login or command shell.
(
    trap '' HUP
    (
        set -eu
        [ "$measured" -eq 0 ]
        cd "$NV_SERVICE_RUN"
        exec 3<>/dev/cua01
        stty raw -echo <&3
        await_file() {
            n=0
            until [ -f "$1" ]; do
                [ ! -f finished ] || [ "$1" = finished ]
                n=$((n+1))
                [ "$n" -le "$2" ]
                sleep 1
            done
        }
        await_file ready.1 150
        n=0
        until pgrep -x getty >/dev/null; do
            n=$((n+1))
            [ "$n" -lt 150 ]
            sleep 1
        done
        echo NV_MULTIUSER
        [ "$(sha256 -q /bsd)" = "$(cat /root/handoff.kernel)" ]
        echo NV_ORIGINAL_KERNEL
        echo NV_ONLINE >&3
        n=0
        while [ "$(sha256 -q /bsd)" = "$(cat /root/handoff.kernel)" ]; do
            n=$((n+1))
            [ "$n" -lt 240 ]
            sleep 2
        done
        sleep 3
        sha256 -C /var/db/kernel.SHA256 /bsd
        echo "NV_RELINK $(sha256 -q /bsd)"
        echo NV_RELINKED >&3
        read -r request <&3
        [ "$request" = crash ]
        echo NV_CRASH_REQUEST
        touch crash.1
        await_file ready.2 60
        echo NV_RECOVERED >&3
        read -r request <&3
        [ "$request" = stop ]
        sha256 -c /root/handoff.sha256
        touch stop
        unbound-control -c /root/guard.conf stop
        await_file finished 30
        [ "$(cat status)" = 0 ]
        sha256 /root/nomvium-filter-lab/var/db/nomvium-filter/filter.state
        echo NV_OBSERVER_DONE
    ) >/root/observer.log 2>&1
    outcome=$?
    {
        echo
        echo NV_AUTOMATIC_BEGIN
        cat /root/handoff.log /root/observer.log
        echo "NV_AUTOMATIC_END $outcome"
    } >/dev/tty00
    sync
    halt
) </dev/null >/dev/null 2>&1 &
