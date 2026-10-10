#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Fixed synthetic peers in the runner-owned guest; no service installation.
set -eu
[ "$(uname -srm)" = 'OpenBSD 7.9 amd64' ]
[ "$(id -u)" = 0 ]
resolver=/usr/sbin/unbound
checker=/usr/sbin/unbound-checkconf
controller=/usr/sbin/unbound-control
comparison=0
if [ "$#" -ne 0 ]; then
    # Only the authenticated source fixture transfers this reviewed helper.
    # shellcheck source=tools/native/serving-fixture.sh
    . /var/dns-lab-source-input/serving-fixture.sh
    serving_setup "$@"
else
    lab=$(mktemp -d /var/dns-lab-security.XXXXXXXX)
fi
resolver_pid=
authority_pid=
capture_pid=
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        printf 'Native security fixture failed; synthetic diagnostics follow.\n'
        for diagnostic in "$lab"/*.log "$lab/unbound/resolver.log" "$lab/nsd/nsd.log"; do
            if [ -f "$diagnostic" ]; then printf '\nDiagnostic: %s\n' "$diagnostic"; cat "$diagnostic"; fi
        done
    fi
    for pid in "$capture_pid" "$resolver_pid" "$authority_pid"; do
        if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    done
    if [ "$comparison" = 1 ]; then serving_raw security; fi
    rm -rf "$lab"
    if [ "$comparison" = 1 ]; then
        serving_cleanup "$resolver_pid" "$authority_pid" "$capture_pid" || exit 1
    fi
}
trap cleanup EXIT HUP INT TERM
chmod 755 "$lab"
mkdir "$lab/data" "$lab/nsd" "$lab/unbound"
cp /var/dns-lab-fixtures/* "$lab/data/"
chmod -R a+rX "$lab/data"
chown _nsd:_nsd "$lab/nsd"
chown _unbound:_unbound "$lab/unbound"
chmod 700 "$lab/nsd" "$lab/unbound"
cat > "$lab/nsd.conf" <<EOF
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
EOF
cat > "$lab/unbound.conf" <<EOF
server:
    interface: 127.0.0.1@15353
    interface: ::1@15353
    username: "_unbound"
    chroot: ""
    directory: "$lab/unbound"
    pidfile: "$lab/unbound/unbound.pid"
    use-syslog: no
    logfile: "$lab/unbound/resolver.log"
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
    control-interface: "$lab/unbound/control.sock"
stub-zone:
    name: "secure.test."
    stub-addr: 127.0.0.1@15454
    stub-first: no
stub-zone:
    name: "unsigned.secure.test."
    stub-addr: 127.0.0.1@15454
    stub-first: no
EOF
nsd-checkconf "$lab/nsd.conf"
chmod 644 "$lab/nsd.conf" "$lab/unbound.conf"
nsd-checkzone secure.test. "$lab/data/secure.zone"
nsd-checkzone unsigned.secure.test. "$lab/data/unsigned.zone"
printf 'SECURITYRECEIPT\tnsd-sha256\t%s\n' "$(sha256 -q /usr/sbin/nsd)"
printf 'SECURITYRECEIPT\tfd-soft-limit\t%s\n' "$(ulimit -Sn)"
printf 'SECURITYRECEIPT\tfd-hard-limit\t%s\n' "$(ulimit -Hn)"
nsd -v
"$checker" "$lab/unbound.conf"
cp "$lab/unbound.conf" "$lab/baseline.conf"
if [ "$comparison" = 1 ]; then serving_profile; fi
start_authority() {
    nsd -d -c "$lab/nsd.conf" >> "$lab/authority-start.log" 2>&1 &
    authority_pid=$!
    attempt=0
    until [ "$(dig +time=1 +tries=1 +short -p 15454 @127.0.0.1 ok.secure.test A)" = '192.0.2.30' ]; do
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 15 ]; then cat "$lab/authority-start.log"; cat "$lab/nsd/nsd.log"; exit 1; fi
        sleep 1
    done
}
start_authority
"$resolver" -d -c "$lab/unbound.conf" > "$lab/resolver-start.log" 2>&1 &
resolver_pid=$!
pass() { printf 'RESULT\t%s\tPASS\n' "$1"; }
query() { dig +time=10 +tries=1 +dnssec +noall +comments +answer -p 15353 "$@"; }
expect_status() { grep -q "status: $2," "$1"; }
expect_ad() { grep -Eq 'flags: [^;]*[[:space:]]ad([[:space:]]|;)' "$1"; }
expect_no_ad() { ! grep -Eq 'flags: [^;]*[[:space:]]ad([[:space:]]|;)' "$1"; }
expect_failed() {
    expect_status "$1" SERVFAIL
    expect_no_ad "$1"
    if grep -Eq '^[^;].*[[:space:]]IN[[:space:]]' "$1"; then return 1; fi
}
attempt=0
until query @127.0.0.1 ok.secure.test A > "$lab/valid.log" && expect_status "$lab/valid.log" NOERROR && expect_ad "$lab/valid.log"; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 15 ]; then cat "$lab/valid.log"; cat "$lab/unbound/resolver.log"; exit 1; fi
    sleep 1
done
if [ "$comparison" = 1 ]; then serving_observe before "$resolver_pid"; fi
grep -Eq 'IN[[:space:]]+A[[:space:]]+192\.0\.2\.30$' "$lab/valid.log"; pass dnssec-valid
query +tcp @127.0.0.1 ok.secure.test A > "$lab/tcp.log"
expect_status "$lab/tcp.log" NOERROR; expect_ad "$lab/tcp.log"; pass dnssec-tcp
query @::1 ok.secure.test A > "$lab/ip6.log"
expect_status "$lab/ip6.log" NOERROR; expect_ad "$lab/ip6.log"; pass dnssec-ipv6
[ "$(dig +time=2 +tries=1 +short -p 15454 @127.0.0.1 bogus.secure.test A)" = '192.0.2.99' ]
for name in bogus expired future; do
    query @127.0.0.1 "$name.secure.test" A > "$lab/$name.log"
    expect_failed "$lab/$name.log"
    pass "dnssec-$name"
done
query @127.0.0.1 ok.unsigned.secure.test A > "$lab/unsigned.log"
expect_status "$lab/unsigned.log" NOERROR; expect_no_ad "$lab/unsigned.log"
grep -Eq 'IN[[:space:]]+A[[:space:]]+192\.0\.2\.40$' "$lab/unsigned.log"; pass dnssec-unsigned
query @127.0.0.1 absent.secure.test A > "$lab/negative.log"
expect_status "$lab/negative.log" NXDOMAIN; expect_ad "$lab/negative.log"; pass dnssec-negative
query @127.0.0.1 ok.secure.test AAAA > "$lab/nodata.log"
expect_status "$lab/nodata.log" NOERROR; expect_ad "$lab/nodata.log"
if grep -Eq 'IN[[:space:]]+AAAA[[:space:]]' "$lab/nodata.log"; then exit 1; fi
pass dnssec-nodata
tcpdump -n -l -i lo0 'tcp port 15454' > "$lab/upstream-tcp.log" 2> "$lab/capture.log" &
capture_pid=$!
sleep 1
query +bufsize=512 @127.0.0.1 large.secure.test TXT > "$lab/large.log"
expect_status "$lab/large.log" NOERROR; expect_ad "$lab/large.log"
grep -q 'Truncated, retrying in TCP mode' "$lab/large.log"
grep -q 'IN[[:space:]]*TXT' "$lab/large.log"
sleep 1
kill "$capture_pid"; wait "$capture_pid" || true
if [ "$comparison" = 1 ]; then serving_reaped "$capture_pid"; fi
capture_pid=
grep -q '\.15454' "$lab/upstream-tcp.log"; pass dnssec-tcp-fallback
apply() {
    "$checker" "$lab/candidate.conf"
    chmod 644 "$lab/candidate.conf"
    mv "$lab/candidate.conf" "$lab/unbound.conf"
    "$controller" -c "$lab/unbound.conf" reload
    sleep 1
}
sed "s|$lab/data/anchor|$lab/data/wrong-anchor|" "$lab/baseline.conf" > "$lab/candidate.conf"
apply
query @127.0.0.1 ok.secure.test A > "$lab/trust.log"
expect_failed "$lab/trust.log"; pass dnssec-wrong-anchor
cp "$lab/baseline.conf" "$lab/candidate.conf"; apply
query @127.0.0.1 ok.secure.test A > "$lab/trust-restored.log"
expect_status "$lab/trust-restored.log" NOERROR; expect_ad "$lab/trust-restored.log"; pass dnssec-trust-restored
cp "$lab/baseline.conf" "$lab/candidate.conf"
# Fixture-only validator clock override; does not change the guest system clock.
sed "/    verbosity: 1/a\\
    val-override-date: $(cat "$lab/data/clock-override")" "$lab/baseline.conf" > "$lab/candidate.conf"
apply
query @127.0.0.1 ok.secure.test A > "$lab/clock.log"
expect_failed "$lab/clock.log"; pass dnssec-clock-override
cp "$lab/baseline.conf" "$lab/candidate.conf"; apply
query @127.0.0.1 cache.secure.test A > "$lab/cache-prime.log"
expect_status "$lab/cache-prime.log" NOERROR; expect_ad "$lab/cache-prime.log"
[ "$(dig +time=2 +tries=1 +short -p 15454 @127.0.0.1 cold.secure.test A)" = '192.0.2.35' ]
kill "$authority_pid"; wait "$authority_pid" || true
if [ "$comparison" = 1 ]; then serving_reaped "$authority_pid"; fi
authority_pid=
query @127.0.0.1 cache.secure.test A > "$lab/cache.log"
expect_status "$lab/cache.log" NOERROR; expect_ad "$lab/cache.log"
grep -Eq 'IN[[:space:]]+A[[:space:]]+192\.0\.2\.34$' "$lab/cache.log"; pass upstream-cache
started=$(date +%s)
query @127.0.0.1 cold.secure.test A > "$lab/unavailable.log"
elapsed=$(($(date +%s) - started))
expect_failed "$lab/unavailable.log"
[ "$elapsed" -le 12 ]; printf 'METRIC\tupstream-failure-seconds\t%s\n' "$elapsed"; pass upstream-unavailable
start_authority
"$controller" -c "$lab/unbound.conf" flush_infra all
"$controller" -c "$lab/unbound.conf" flush_zone secure.test.
query @127.0.0.1 cold.secure.test A > "$lab/recovered.log"
expect_status "$lab/recovered.log" NOERROR; expect_ad "$lab/recovered.log"
grep -Eq 'IN[[:space:]]+A[[:space:]]+192\.0\.2\.35$' "$lab/recovered.log"; pass upstream-recovered
printf 'Synthetic diagnostic log follows.\n'
cat "$lab/unbound/resolver.log"
cat "$lab/upstream-tcp.log"
if [ "$comparison" = 1 ]; then serving_observe after "$resolver_pid"; fi
