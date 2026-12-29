# SPDX-License-Identifier: BSD-3-Clause
# Only appended by the observed build. Never part of the service supervisor.
(
    trap '' HUP
    (
        set -eu
        [ "$measured" -eq 0 ]
        cd "$NV_SERVICE_RUN"
        await_file() {
            n=0
            until [ -f "$1" ]; do
                [ "$n" -lt "$2" ]
                [ ! -f finished ] || [ "$1" = finished ]
                sleep 1
                n=$((n+1))
            done
        }
        probe() {
            if [ "${NV_FAILOVER-}" = 1 ]; then
                dig +noadflag +noedns +time=2 +tries=1 +noall +comments +answer @127.0.0.1 -p 15355 "$1.lab.example." A > reply
            else
                dig +time=2 +tries=1 +noall +comments +answer @127.0.0.1 -p 15353 "$1.lab.example." A > reply
            fi
            awk -v name="$1.lab.example." -v code="$2" -v ip="$3" '
                /status:/ { if (!index($0,"status: " code ",")) bad=1; statuses++ }
                !/^;/ && NF {
                    if (NF!=5 || $1!=name || $2!~/^[0-9]+$/ || $3!="IN" || $4!="A" || $5!=ip) bad=1
                    answers++
                }
                END {exit (bad || statuses!=1 || answers!=(ip!=""))}' reply
        }
        sample() {
            probe ads NXDOMAIN ""
            probe except NOERROR 192.0.2.11
            probe private NOERROR 192.0.2.12
            now=$(date +%s)
            event=${2-NV_SAMPLE}
            if [ "$event" = NV_COVER ] && [ ! -f "offline.$1" ]; then
                event=NV_BRIDGE
            fi
            echo "$event $1 $now NXDOMAIN 192.0.2.11 192.0.2.12"
        }
        window() {
            sample "$1"
            start=$now
            if [ "$1" -eq 1 ]; then
                [ "$(sha256 -q /bsd)" = "$(cat /root/handoff.kernel)" ]
                echo NV_ORIGINAL_KERNEL
            fi
            while [ "$((now-start))" -lt "$2" ]; do
                sleep 2
                sample "$1"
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
        window 1 120
        while [ "$(sha256 -q /bsd)" = "$(cat /root/handoff.kernel)" ]; do
            [ "$((now-start))" -lt 480 ]
            sleep 2
            sample 1
        done
        sha256 -C /var/db/kernel.SHA256 /bsd
        echo "NV_RELINK $(sha256 -q /bsd)"
        sample 1
        generation=1
        while [ "$generation" -le "${NV_CRASH_LAB-1}" ]; do
            next=$((generation+1))
            [ ! -e "ready.$next" ]
            if [ "${NV_CRASH_LAB-0}" -gt 0 ]; then
                echo "NV_CRASH_REQUEST $(date +%s)"
                touch "crash.$generation"
            else
                echo "NV_INTERRUPT $(date +%s)"
                unbound-control -c /root/guard.conf stop
            fi
            if [ "${NV_FAILOVER-}" = 1 ]; then
                since=$now
                until [ -f "ready.$next" ]; do
                    [ ! -f finished ]
                    [ "$((now-since))" -lt 60 ]
                    kind=NV_BRIDGE
                    if [ -f "offline.$generation" ]; then
                        kind=NV_COVER
                    fi
                    sample "$generation" "$kind"
                done
            else
                await_file "ready.$next" 60
            fi
            window "$next" 60
            generation=$next
        done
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
