#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Lab only, after a confirmed installation with media removed.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
umask 022
[ "$(uname -srm)" = "OpenBSD 8.0 amd64" ]
[ "$(id -u)" = 0 ]
[ "$(mount | awk '$3=="/"{print $1}')" = /dev/wd0a ]
ifconfig -a > /root/handoff.interfaces
crosshost=${NV_CROSSHOST-0}
if [ "$crosshost" = 1 ]; then
    [ "${1-}:$NV_CRASH_LAB" = persistent:1 ]
    awk '/^[^[:space:]]/ { if ($1=="lo0:") lo++; else if ($1=="vio0:") link++; else if ($1 !~ /^(enc0|pflog0|pfsync0):$/) bad=1 } END {exit (lo!=1 || link!=1 || bad)}' /root/handoff.interfaces
    ifconfig vio0 | grep -q 'lladdr 52:54:00:39:60:53'
    ifconfig vio0 inet 192.0.2.53/24 up
    arp -s 192.0.2.1 52:54:00:39:60:01
else
    awk '/^[^[:space:]]/ { if ($1=="lo0:") lo=1; else if ($1 !~ /^(enc0|pflog0|pfsync0):$/) bad=1 } END {exit (!lo || bad)}' /root/handoff.interfaces
fi
case "$#:${1-}" in
0:) ifconfig lo0 inet 127.0.0.1/8 ;;
1:automatic|1:persistent) ifconfig lo0 | grep -q 'inet 127[.]0[.]0[.]1 ' ;;
*) exit 64 ;;
esac
cd /root
state=/root/nomvium-filter-lab/var/db/nomvium-filter/filter.state
sha256 "$state"
if [ "$#" -eq 0 ]; then
    sha256 -C /var/db/kernel.SHA256 /bsd
else
    sha256 -c /root/handoff.sha256
fi
if [ ! -d /var/nsd/filter-lab ]; then
    mkdir /var/nsd/filter-lab
    cat > /root/lab.conf <<'NSD'
server:
    ip-address: 127.0.0.1
    port: 15455
    username: "_nsd"
    chroot: ""
    zonesdir: "/var/nsd/filter-lab"
    pidfile: "/var/nsd/filter-lab/nsd.pid"
    logfile: "/var/nsd/filter-lab/nsd.log"
    zonelistfile: "/var/nsd/filter-lab/zone.list"
    xfrdfile: "/var/nsd/filter-lab/xfrd.state"
    xfrdir: "/var/nsd/filter-lab"
remote-control:
    control-enable: no
zone:
    name: "lab.example."
    zonefile: "lab.zone"
NSD
    cat > /var/nsd/filter-lab/lab.zone <<'ZONE'
$ORIGIN lab.example.
$TTL 60
@ IN SOA ns hostmaster ( 1 60 60 86400 60 )
@ IN NS ns
ns IN A 192.0.2.53
ads IN A 192.0.2.10
except IN A 192.0.2.11
private IN A 192.0.2.12
ZONE
    chown _nsd:_nsd /var/nsd/filter-lab
fi
nsd-checkconf /root/lab.conf
unbound-checkconf /root/guard.conf
auth=
resolver=
standby=
standby_launcher=
front=
admitted=
paired=
withdraw() {
    if [ -n "$admitted" ]; then
        rm /var/run/nv-primary.ready
        admitted=
    fi
}
retire() {
    failed=0
    if [ -n "$front" ]; then
        kill -TERM "$front" || failed=1
        wait "$front" || failed=1
        front=
        if [ "$crosshost" = 1 ]; then
            echo NV_LINK_STOPPED
        else
            echo "NV_ROUTES $(cat "$NV_SERVICE_RUN/routes")"
        fi
    fi
    withdraw
    if [ -n "$paired" ]; then
        rm /var/run/nv-routes
        paired=
    fi
    if [ -n "$standby" ]; then
        if [ -n "$standby_launcher" ]; then
            # A failed run must wake the launcher that owns the child wait.
            kill -TERM "$standby" || failed=1
            wait "$standby" || failed=1
        else
            unbound-control -c /root/standby.conf stop
            wait "$standby"
            echo NV_STANDBY_STOPPED
        fi
        standby=
    fi
    if [ -n "$resolver" ]; then
        kill -TERM "$resolver" || failed=1
        wait "$resolver" || failed=1
        resolver=
    fi
    if [ -n "$auth" ]; then
        kill -TERM "$auth" && wait "$auth" || exit 1
        auth=
    fi
    [ "$failed" -eq 0 ]
}
trap retire EXIT
nsd -d -c /root/lab.conf >/root/auth.log 2>&1 &
auth=$!
sleep 2
kill -0 "$auth"
query() {
    echo "NV_QUERY $1 $2"
    dig +time=3 +tries=1 +noall +comments +answer @127.0.0.1 -p "$1" "$2.lab.example." A > /root/reply
    cat /root/reply
    awk -v code="$3" -v ip="$4" -v name="$2.lab.example." '
        /status:/ { if (index($0,"status: " code ",")==0) bad=1; status++ }
        !/^;/ && NF { if (NF!=5 || $1!=name || $3!="IN" || $4!="A" || $5!=ip) bad=1; answers++ }
        END {exit (bad || status!=1 || answers!=(ip!=""))}' /root/reply
    echo NV_END
}
query 15455 ads NOERROR 192.0.2.10
start_guarded() {
    if [ "$launch" -le "$crashes" ]; then
        NV_CRASH_GENERATION=$launch
        export NV_CRASH_GENERATION
        /usr/local/libexec/nomvium-lab-consumer crash-child >/root/resolver.log 2>&1 &
    else
        unbound -d -p -c /root/guard.conf >/root/resolver.log 2>&1 &
    fi
    resolver=$!
    i=0
    until unbound-control -c /root/guard.conf status >/dev/null 2>&1; do
        i=$((i+1))
        [ "$i" -le 20 ]
        sleep 1
    done
    query 15353 ads REFUSED ""
    /usr/local/libexec/nomvium-lab-consumer load
    echo NV_HANDOFF_CLEAN
    sha256 "$state"
}
start_standby() {
    [ ! -e /var/run/nv-primary.ready ]
    unbound-checkconf /root/standby.conf
    unbound -d -p -c /root/standby.conf >/root/standby.log 2>&1 &
    standby=$!
    i=0
    until unbound-control -c /root/standby.conf status >/dev/null 2>&1; do
        i=$((i+1))
        [ "$i" -le 20 ]
        sleep 1
    done
    query 15354 ads REFUSED ""
    /usr/local/libexec/nomvium-lab-consumer standby
    sha256 -c /root/handoff.sha256
    [ "$(sha256 -q "$state")" = "$clean" ]
    echo NV_STANDBY_CLEAN
    sha256 "$state"
    query 15354 ads NXDOMAIN ""
    query 15354 except NOERROR 192.0.2.11
    query 15354 private NOERROR 192.0.2.12
    /usr/local/libexec/nomvium-lab-consumer front >"$NV_SERVICE_RUN/routes" &
    front=$!
    sleep 1
    kill -0 "$front" "$standby"
    echo "NV_FRONT $front $standby"
}
# Publish both membership and preference in one rename. Only the
# surviving resolver remains eligible throughout guard restoration.
publish_routes() {
    (set -C; printf '%s' "$1" > /var/run/nv-routes.new)
    mv /var/run/nv-routes.new /var/run/nv-routes
    paired=yes
}
pair_load() {
    case "$1" in
        1|3|5) config=/root/guard.conf; port=15353; role=load ;;
        2|4|6) config=/root/standby.conf; port=15354; role=standby ;;
        *) exit 1 ;;
    esac
    [ ! -e "$NV_SERVICE_RUN/stop" ]
    sha256 -c /root/handoff.sha256
    if [ "$1" -gt 1 ]; then
        [ "$(sha256 -q "$state")" = "$clean" ]
    fi
    if unbound-control -c "$config" status >/dev/null 2>&1; then
        exit 1
    fi
    unbound-checkconf "$config"
    if [ "$1" -le 4 ]; then
        NV_CRASH_GENERATION=$1
        export NV_CRASH_GENERATION
        /usr/local/libexec/nomvium-lab-consumer crash-child >"/root/$role.log" 2>&1 &
    else
        unbound -d -p -c "$config" >"/root/$role.log" 2>&1 &
    fi
    member=$!
    if [ "$role" = load ]; then
        resolver=$member
    else
        standby=$member
        standby_launcher=
        if [ "$1" -le 4 ]; then standby_launcher=yes; fi
    fi
    i=0
    until unbound-control -c "$config" status >/dev/null 2>&1; do
        i=$((i+1))
        [ "$i" -le 20 ]
        sleep 1
    done
    query "$port" ads REFUSED ""
    /usr/local/libexec/nomvium-lab-consumer "$role"
    if [ "$1" -eq 1 ]; then clean=$(sha256 -q "$state"); fi
    echo NV_HANDOFF_CLEAN
    sha256 "$state"
    query "$port" ads NXDOMAIN ""
    query "$port" except NOERROR 192.0.2.11
    query "$port" private NOERROR 192.0.2.12
    kill -0 "$member" "$auth"
    sha256 -c /root/handoff.sha256
    [ "$(sha256 -q "$state")" = "$clean" ]
    echo "NV_ADMIT $1 $port $member"
}
if [ "${NV_BIDIRECTIONAL-}" = 1 ]; then
    [ "${1-}:$NV_FAILOVER:$NV_CRASH_LAB:$NV_RECOVER" = persistent:1:4:1 ]
    [ "${NV_SERVICE_RUN%.*}" = /root/service ]
    [ ! -e /var/run/nv-routes ] && [ ! -L /var/run/nv-routes ] || exit 1
    pair_load 1
    pair_load 2
    publish_routes PS
    /usr/local/libexec/nomvium-lab-consumer front >"$NV_SERVICE_RUN/routes" &
    front=$!
    sleep 1
    echo "NV_FRONT $front"
    delay=1
    for generation in 1 2 3 4 5; do
        kill -0 "$front" "$resolver" "$standby" "$auth"
        [ "$(sha256 -q "$state")" = "$clean" ]
        case "$generation" in
            1|3|5) active=$resolver; survivor=S ;;
            2|4) active=$standby; survivor=P ;;
        esac
        echo "NV_READY $generation $active"
        touch "$NV_SERVICE_RUN/ready.$generation"
        result=0
        wait "$active" || result=$?
        if [ "$survivor" = S ]; then resolver=; else standby=; fi
        publish_routes "$survivor"
        if [ "$generation" -eq 5 ]; then
            [ "$result" -eq 0 ]
            [ -f "$NV_SERVICE_RUN/stop" ]
            echo "NV_REAPED 5 0"
            retire
            trap - EXIT
            echo NV_HANDOFF_STOPPED
            exit 0
        fi
        [ "$result" -eq 137 ]
        [ -s "$NV_SERVICE_RUN/reaped.$generation" ]
        cat "$NV_SERVICE_RUN/reaped.$generation"
        echo "NV_REAPED $generation $result"
        echo "NV_BACKOFF $generation $delay"
        touch "$NV_SERVICE_RUN/offline.$generation"
        sleep "$delay"
        rm "$NV_SERVICE_RUN/offline.$generation"
        delay=$((delay*2))
        kill -0 "$auth" "$front"
        query 15455 ads NOERROR 192.0.2.10
        pair_load "$((generation+2))"
        if [ "$survivor" = S ]; then publish_routes SP; else publish_routes PS; fi
    done
    exit 1
fi
crashes=0
failover=${NV_FAILOVER-0}
last=2
continuous=0
delay=1
if [ "${1-}" = persistent ]; then
    case "${NV_RECOVER-}:${NV_CRASH_LAB-}" in
        :) ;;
        :1) crashes=1 ;;
        :2) crashes=2; last=3 ;;
        1:) continuous=1 ;;
        1:4) continuous=1; crashes=4 ;;
        *) exit 1 ;;
    esac
fi
launch=1
start_guarded
if [ "${1-}" = persistent ]; then
    # The crash fixture owns its child until kernel-confirmed retirement.
    [ "${NV_SERVICE_RUN%.*}" = /root/service ]
    clean=$(sha256 -q "$state")
    if [ "$failover" = 1 ]; then
        [ "$crashes" -eq 4 ]
        start_standby
    fi
    while :; do
        generation=$launch
        kill -0 "$auth" "$resolver"
        [ "$(sha256 -q "$state")" = "$clean" ]
        if [ "$failover" = 1 ]; then
            kill -0 "$front" "$standby"
            (set -C; : > /var/run/nv-primary.ready)
            admitted=yes
        fi
        if [ "${crosshost-0}" = 1 ]; then
            query 15353 ads NXDOMAIN ""
            query 15353 except NOERROR 192.0.2.11
            query 15353 private NOERROR 192.0.2.12
            sha256 -c /root/handoff.sha256
            [ "$(sha256 -q "$state")" = "$clean" ]
            if [ "$generation" = 1 ]; then
                [ ! -e /var/run/nv-primary.ready ]
                /usr/local/libexec/nomvium-lab-consumer front >"$NV_SERVICE_RUN/link" &
                front=$!
                sleep 1
                echo "NV_LINK $front"
            fi
            kill -0 "$front" "$resolver" "$auth"
            (set -C; : > /var/run/nv-primary.ready)
            admitted=yes
        fi
        echo "NV_READY $generation $resolver"
        if [ "$continuous" -eq 0 ] || [ "$generation" -le "$((crashes+1))" ]; then
            touch "$NV_SERVICE_RUN/ready.$generation"
        fi
        result=0
        wait "$resolver" || result=$?
        resolver=
        if [ "$failover" = 1 ] || [ "${crosshost-0}" = 1 ]; then
            withdraw
        fi
        if [ "$generation" -le "$crashes" ]; then
            [ "$result" -eq 137 ]
            [ -s "$NV_SERVICE_RUN/reaped.$generation" ]
            cat "$NV_SERVICE_RUN/reaped.$generation"
        else
            [ "$result" -ne 127 ]
        fi
        echo "NV_REAPED $generation $result"
        if [ "${crosshost-0}" = 1 ] && [ "$generation" = 1 ]; then
            echo NV_OFFLINE >/dev/tty00
            sleep 6
            echo NV_REJOIN >/dev/tty00
        fi
        if [ -f "$NV_SERVICE_RUN/stop" ]; then
            [ "$result" -eq 0 ]
            retire
            trap - EXIT
            echo NV_HANDOFF_STOPPED
            exit 0
        fi
        if [ "$continuous" -eq 1 ]; then
            # Keep only the current recovery log without a bounded observer.
            if [ "$crashes" -eq 0 ]; then
                exec > "$NV_SERVICE_RUN/recovery.log" 2>&1
            fi
            echo "NV_BACKOFF $generation $delay"
            if [ "$failover" = 1 ]; then
                touch "$NV_SERVICE_RUN/offline.$generation"
            fi
            sleep "$delay"
            if [ "$failover" = 1 ]; then
                rm "$NV_SERVICE_RUN/offline.$generation"
            fi
            if [ "$delay" -lt 8 ]; then
                delay=$((delay*2))
            fi
            [ ! -e "$NV_SERVICE_RUN/stop" ]
        else
            [ "$generation" -lt "$last" ]
        fi
        kill -0 "$auth"
        sha256 -c /root/handoff.sha256
        [ "$(sha256 -q "$state")" = "$clean" ]
        if [ "$continuous" -eq 1 ] || [ "$result" -ne 0 ]; then
            # No replacement over a responding resolver or a changed authority.
            if unbound-control -c /root/guard.conf status >/dev/null 2>&1; then
                exit 1
            fi
            unbound-checkconf /root/guard.conf
            query 15455 ads NOERROR 192.0.2.10
            sha256 -c /root/handoff.sha256
            [ "$(sha256 -q "$state")" = "$clean" ]
        fi
        [ ! -e "$NV_SERVICE_RUN/stop" ]
        launch=$((generation+1))
        start_guarded
    done
fi
if [ "$#" -eq 1 ]; then
    i=0
    until pgrep -x getty >/dev/null; do
        i=$((i+1))
        [ "$i" -lt 150 ]
        sleep 1
    done
    sleep 3
    echo NV_MULTIUSER
fi
query 15353 ads NXDOMAIN ""
query 15353 except NOERROR 192.0.2.11
query 15353 private NOERROR 192.0.2.12
if [ "$#" -eq 1 ]; then
    i=0
    while [ "$(sha256 -q /bsd)" = "$(cat /root/handoff.kernel)" ]; do
        i=$((i+1))
        [ "$i" -lt 260 ]
        sleep 2
    done
    sleep 3
    sha256 -C /var/db/kernel.SHA256 /bsd
    echo "NV_RELINK $(sha256 -q /bsd)"
    kill -0 "$resolver" "$auth"
    query 15353 ads NXDOMAIN ""
    sha256 -c /root/handoff.sha256
fi
retire
trap - EXIT
sync
echo NV_HANDOFF_STOPPED
