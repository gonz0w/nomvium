#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Isolated fixture only: never install services or change the base configuration.
set -eu
[ "$(uname -srm)" = 'OpenBSD 7.9 amd64' ]
[ "$(id -u)" = 0 ]
lab=$(mktemp -d /var/unbound/dns-lab.XXXXXXXX)
daemon_pid=
cleanup() {
    if [ -n "$daemon_pid" ]; then
        kill "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
    fi
    rm -rf "$lab"
}
trap cleanup EXIT HUP INT TERM
printf 'RECEIPT\tos\t%s\n' "$(uname -srm)"
printf 'RECEIPT\tkernel\t%s\n' "$(uname -v)"
printf 'RECEIPT\tkernel-file\t%s\n' "$(sha256 -q /bsd)"
printf 'RECEIPT\tpatches\t%s\n' "$(syspatch -l | tr '\n' ',')"
for binary in unbound unbound-checkconf unbound-control dig; do
    path=$(command -v "$binary")
    printf 'RECEIPT\tbinary\t%s\t%s\n' "$path" "$(sha256 -q "$path")"
done
unbound -V > "$lab/build.log" 2>&1
cat "$lab/build.log"
printf 'RECEIPT\tversion\t%s\n' "$(sed -n 's/^Version //p' "$lab/build.log")"
cat > "$lab/unbound.conf" <<EOF
server:
    interface: 127.0.0.1@15353
    interface: ::1@15353
    username: "_unbound"
    chroot: ""
    directory: "$lab"
    pidfile: "$lab/unbound.pid"
    use-syslog: no
    logfile: ""
    access-control: 0.0.0.0/0 refuse
    access-control: ::0/0 refuse
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
    local-zone: "home.arpa." static
    local-data: "router.home.arpa. 60 IN A 192.0.2.10"
    local-data: "router.home.arpa. 60 IN AAAA 2001:db8::10"
    local-data: "alias.home.arpa. 60 IN CNAME router.home.arpa."
    local-zone: "2.0.192.in-addr.arpa." static
    local-data: "10.2.0.192.in-addr.arpa. 60 IN PTR router.home.arpa."
remote-control:
    control-enable: yes
    control-interface: "$lab/control.sock"
EOF
chown -R _unbound:_unbound "$lab"
unbound-checkconf "$lab/unbound.conf"
printf 'RECEIPT\tmodules\t%s\n' "$(unbound-checkconf -o module-config "$lab/unbound.conf")"
cp "$lab/unbound.conf" "$lab/baseline.conf"
unbound -d -c "$lab/unbound.conf" > "$lab/daemon.log" 2>&1 &
daemon_pid=$!
query() { dig +time=2 +tries=1 +short -p 15353 "$@"; }
pass() { printf 'RESULT\t%s\tPASS\n' "$1"; }
attempt=0
until [ "$(query @127.0.0.1 router.home.arpa A)" = '192.0.2.10' ]; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 15 ]; then cat "$lab/daemon.log"; exit 1; fi
    sleep 1
done
[ "$(query @127.0.0.1 router.home.arpa A)" = '192.0.2.10' ]; pass udp4
[ "$(query +tcp @127.0.0.1 router.home.arpa A)" = '192.0.2.10' ]; pass tcp4
[ "$(query @::1 router.home.arpa A)" = '192.0.2.10' ]; pass udp6
[ "$(query +tcp @::1 router.home.arpa A)" = '192.0.2.10' ]; pass tcp6
[ "$(query @127.0.0.1 router.home.arpa AAAA)" = '2001:db8::10' ]; pass aaaa
[ "$(query @127.0.0.1 alias.home.arpa CNAME)" = 'router.home.arpa.' ]; pass alias
dig +time=2 +tries=1 -p 15353 @127.0.0.1 missing.home.arpa A > "$lab/negative.log"
if ! grep -q 'status: NXDOMAIN' "$lab/negative.log"; then cat "$lab/negative.log"; exit 1; fi
pass negative
[ "$(query @127.0.0.1 10.2.0.192.in-addr.arpa PTR)" = 'router.home.arpa.' ]; pass reverse
printf 'server:\n unknown-fixture-option: yes\n' > "$lab/invalid.conf"
if unbound-checkconf "$lab/invalid.conf"; then exit 1; fi
[ "$(query @127.0.0.1 router.home.arpa A)" = '192.0.2.10' ]; pass invalid-preserves
sed 's/IN A 192.0.2.10/IN A 192.0.2.20/' "$lab/baseline.conf" > "$lab/candidate.conf"
chown _unbound:_unbound "$lab/candidate.conf"
unbound-checkconf "$lab/candidate.conf"
mv "$lab/candidate.conf" "$lab/unbound.conf"
unbound-control -c "$lab/unbound.conf" reload
attempt=0
until [ "$(query @127.0.0.1 router.home.arpa A)" = '192.0.2.20' ]; do
    attempt=$((attempt + 1)); [ "$attempt" -lt 15 ]; sleep 1
done
pass reload
unbound-checkconf "$lab/baseline.conf"
cp "$lab/baseline.conf" "$lab/rollback.conf"
mv "$lab/rollback.conf" "$lab/unbound.conf"
unbound-control -c "$lab/unbound.conf" reload
attempt=0
until [ "$(query @127.0.0.1 router.home.arpa A)" = '192.0.2.10' ]; do
    attempt=$((attempt + 1)); [ "$attempt" -lt 15 ]; sleep 1
done
pass rollback
