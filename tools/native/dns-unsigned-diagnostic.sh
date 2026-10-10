#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Fixed synthetic diagnostic in the supervisor-owned disposable guest only.
set -eu
[ "$(uname -srm)" = 'OpenBSD 7.9 amd64' ]
[ "$(id -u)" = 0 ]
lab=$(mktemp -d /var/dns-lab-unsigned.XXXXXXXX)
resolver_pid=
authority_pid=
initial_binaries=$(sha256 -q /usr/sbin/unbound /usr/sbin/nsd /usr/sbin/unbound-control)
cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    for pid in "$resolver_pid" "$authority_pid"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            if kill -0 "$pid" 2>/dev/null; then status=1; fi
        fi
    done
    if pgrep -f "$lab/" > /dev/null; then status=1; fi
    if [ "$initial_binaries" != "$(sha256 -q /usr/sbin/unbound /usr/sbin/nsd /usr/sbin/unbound-control)" ]; then status=1; fi
    rm -rf "$lab"
    if [ -e "$lab" ]; then status=1; fi
    if [ "$status" = 0 ]; then printf 'UNSIGNEDCLEANUP\tprocesses-paths-base\tPASS\n'; fi
    exit "$status"
}
trap cleanup EXIT HUP INT TERM
chmod 755 "$lab"
mkdir "$lab/data" "$lab/nsd"
cp /var/dns-lab-fixtures/* "$lab/data/"
chmod -R a+rX "$lab/data"
chown _nsd:_nsd "$lab/nsd"
chmod 700 "$lab/nsd"
cat > "$lab/nsd.conf" <<CONFIG
server:
    ip-address: 127.0.0.1
    port: 15454
    username: "_nsd"
    chroot: ""
    zonesdir: "$lab/data"
    pidfile: "$lab/nsd/nsd.pid"
    logfile: "$lab/nsd/nsd.log"
    zonelistfile: "$lab/nsd/zone.list"
    xfrdfile: "$lab/nsd/xfrd.state"
    xfrdir: "$lab/nsd"
remote-control:
    control-enable: no
zone:
    name: "secure.test."
    zonefile: "secure.zone"
zone:
    name: "unsigned.secure.test."
    zonefile: "unsigned.zone"
CONFIG
chmod 644 "$lab/nsd.conf"
nsd-checkconf "$lab/nsd.conf"
nsd-checkzone secure.test. "$lab/data/secure.zone"
nsd-checkzone unsigned.secure.test. "$lab/data/unsigned.zone"
nsd -d -c "$lab/nsd.conf" > "$lab/authority-start.log" 2>&1 &
authority_pid=$!
attempt=0
until [ "$(dig +time=1 +tries=1 +short -p 15454 @127.0.0.1 ok.secure.test. A)" = '192.0.2.30' ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 20 ] || exit 1
    sleep 1
done
export_file() {
    label=$1
    path=$2
    maximum=$3
    [ "$(wc -c < "$path" | awk '{print $1}')" -le "$maximum" ]
    printf 'UNSIGNEDBEGIN\t%s\t%s\n' "$arm" "$label"
    cat "$path"
    printf '\nUNSIGNEDEND\t%s\t%s\t%s\n' "$arm" "$label" "$result"
}
query() {
    label=$1
    port=$2
    address=$3
    name=$4
    kind=$5
    shift 5
    result=0
    dig +time=10 +tries=1 +dnssec +noall +comments +question +answer +authority -p "$port" "$address" "$name" "$kind" "$@" > "$lab/$arm/$label.log" 2>&1 || result=$?
    export_file "$label" "$lab/$arm/$label.log" 65536
}
original_sequence() {
    query warm-valid 15353 @127.0.0.1 ok.secure.test. A
    query warm-tcp 15353 @127.0.0.1 ok.secure.test. A +tcp
    query warm-ip6 15353 @::1 ok.secure.test. A
    for name in bogus expired future; do query "warm-$name" 15353 @127.0.0.1 "$name.secure.test." A; done
}
for arm in cold original ds-primed; do
    mkdir "$lab/$arm"
    chown _unbound:_unbound "$lab/$arm"
    chmod 700 "$lab/$arm"
    cat > "$lab/$arm.conf" <<CONFIG
server:
    interface: 127.0.0.1@15353
    interface: ::1@15353
    username: "_unbound"
    chroot: ""
    directory: "$lab/$arm"
    pidfile: "$lab/$arm/unbound.pid"
    use-syslog: no
    logfile: "$lab/$arm/resolver.log"
    verbosity: 1
    val-log-level: 2
    access-control: 0.0.0.0/0 refuse
    access-control: ::0/0 refuse
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
    do-not-query-localhost: no
    local-zone: "test." nodefault
    trust-anchor-file: "$lab/data/anchor"
    edns-buffer-size: 512
    outbound-msg-retry: 1
    infra-cache-min-rtt: 50
    infra-cache-max-rtt: 500
    val-max-restart: 1
    serve-expired: no
    prefetch: no
remote-control:
    control-enable: yes
    control-interface: "$lab/$arm/control.sock"
stub-zone:
    name: "secure.test."
    stub-addr: 127.0.0.1@15454
    stub-first: no
stub-zone:
    name: "unsigned.secure.test."
    stub-addr: 127.0.0.1@15454
    stub-first: no
CONFIG
    chmod 644 "$lab/$arm.conf"
    unbound-checkconf "$lab/$arm.conf"
    unbound -d -c "$lab/$arm.conf" > "$lab/$arm/start.log" 2>&1 &
    resolver_pid=$!
    attempt=0
    until unbound-control -c "$lab/$arm.conf" status > "$lab/$arm/status.log" 2>&1; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 20 ] || exit 1
        sleep 1
    done
    printf 'UNSIGNEDMETA\t%s\tresolver-pid\t%s\n' "$arm" "$resolver_pid"
    printf 'UNSIGNEDMETA\t%s\tauthority-pid\t%s\n' "$arm" "$authority_pid"
    printf 'UNSIGNEDMETA\t%s\tconfig-sha256\t%s\n' "$arm" "$(sha256 -q "$lab/$arm.conf")"
    for file in secure.zone unsigned.zone anchor; do
        printf 'UNSIGNEDMETA\t%s\t%s\t%s\n' "$arm" "$file-sha256" "$(sha256 -q "$lab/data/$file")"
    done
    if [ "$arm" != cold ]; then original_sequence; fi
    if [ "$arm" = ds-primed ]; then query prime-ds 15353 @127.0.0.1 unsigned.secure.test. DS; fi
    result=0
    unbound-control -c "$lab/$arm.conf" dump_infra > "$lab/$arm/infra-before.log"
    export_file infra-before "$lab/$arm/infra-before.log" 65536
    for trial in 1 2 3 4; do query "target-$trial" 15353 @127.0.0.1 ok.unsigned.secure.test. A; done
    unbound-control -c "$lab/$arm.conf" dump_infra > "$lab/$arm/infra-after.log"
    result=0
    export_file infra-after "$lab/$arm/infra-after.log" 65536
    query parent-ds 15454 @127.0.0.1 unsigned.secure.test. DS
    query parent-key 15454 @127.0.0.1 secure.test. DNSKEY
    query child-soa 15454 @127.0.0.1 unsigned.secure.test. SOA
    query child-answer 15454 @127.0.0.1 ok.unsigned.secure.test. A
    query resolver-ds 15353 @127.0.0.1 unsigned.secure.test. DS
    query control-valid 15353 @127.0.0.1 ok.secure.test. A
    query control-bogus 15353 @127.0.0.1 bogus.secure.test. A
    kill -0 "$resolver_pid"
    kill "$resolver_pid"
    wait "$resolver_pid" || true
    if kill -0 "$resolver_pid" 2>/dev/null; then exit 1; fi
    resolver_pid=
    result=0
    export_file resolver-log "$lab/$arm/resolver.log" 1048576
    for file in secure.zone unsigned.zone anchor; do
        [ "$(sha256 -q "$lab/data/$file")" = "$(sha256 -q "/var/dns-lab-fixtures/$file")" ]
    done
    printf 'UNSIGNEDREAPED\t%s\tPASS\n' "$arm"
done
