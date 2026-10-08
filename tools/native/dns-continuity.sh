#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Fixture rc.d/login-class changes exist only in the disposable snapshot.
set -eu
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 ]]
[[ -x /var/dns-lab-probe ]]
service=/etc/rc.d/dns_lab_continuity
fixture_user=_dns_lab_cont
[[ ! -e $service ]]
if id "$fixture_user" >/dev/null 2>&1; then exit 1; fi
if grep -q '^dns_lab_continuity:' /etc/login.conf; then exit 1; fi
lab=$(mktemp -d /var/dns-lab-continuity.XXXXXXXX)
chmod 755 "$lab"
probe_pid=
controller_pid=
resolver_pid=
class_changed=no
user_created=no
cp -p /etc/login.conf "$lab/login.conf.before"
cleanup() {
    code=$?
    trap - EXIT HUP INT TERM
    if [[ -n $controller_pid ]]; then
        kill -KILL "$controller_pid" 2>/dev/null || true
        wait "$controller_pid" 2>/dev/null || true
    fi
    if [[ -n $probe_pid ]]; then
        touch "$lab/stop"
        wait "$probe_pid" 2>/dev/null || true
    fi
    if [[ -n $resolver_pid ]]; then
        "$service" stop || code=1
        if kill -0 "$resolver_pid" 2>/dev/null; then
            kill "$resolver_pid" 2>/dev/null || true
            code=1
        fi
    fi
    if [[ $class_changed = yes ]]; then
        cp -p "$lab/login.conf.before" /etc/login.conf
        cap_mkdb /etc/login.conf || code=1
        cmp -s "$lab/login.conf.before" /etc/login.conf || code=1
    fi
    if [[ $user_created = yes ]]; then
        userdel -p false "$fixture_user" || code=1
        attempts=0
        while id "$fixture_user" >/dev/null 2>&1 && [[ $attempts -lt 100 ]]; do
            attempts=$((attempts + 1))
            sleep 0.1
        done
        if id "$fixture_user" >/dev/null 2>&1; then code=1; fi
    fi
    rm -f "$service"
    for file in launch-limits queries.jsonl resources.tsv events.tsv resolver.log; do
        if [[ -f $lab/$file ]]; then
            printf 'BEGIN\t%s\n' "$file"
            cat "$lab/$file"
            printf 'END\t%s\n' "$file"
        fi
    done
    if [[ $code = 0 ]]; then printf 'RESULT\tcontinuity-cleanup\tPASS\n'; fi
    rm -rf "$lab"
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
mkdir "$lab/state"
chmod 700 "$lab/state"
cat > "$lab/baseline.conf" <<EOF
server:
    interface: 127.0.0.1@15353
    interface: ::1@15353
    username: "$fixture_user"
    chroot: ""
    directory: "$lab/state"
    pidfile: "$lab/state/unbound.pid"
    use-syslog: no
    logfile: ""
    verbosity: 1
    num-threads: 1
    outgoing-range: 4096
    access-control: 0.0.0.0/0 refuse
    access-control: ::0/0 refuse
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
    local-zone: "home.arpa." static
    local-data: "router.home.arpa. 60 IN A 192.0.2.10"
remote-control:
    control-enable: yes
    control-interface: "$lab/state/control.sock"
    control-use-cert: no
EOF
sed 's/192.0.2.10/192.0.2.20/' "$lab/baseline.conf" > "$lab/new.conf"
cp "$lab/baseline.conf" "$lab/unbound.conf"
chmod 644 "$lab/"*.conf
# Match the fixture rc.d name, preserving the installed daemon class unchanged.
cat >> /etc/login.conf <<'EOF'

dns_lab_continuity:\
    :openfiles-cur=6144:\
    :openfiles-max=6144:\
    :tc=daemon:
EOF
class_changed=yes
cap_mkdb /etc/login.conf
# Unbound applies its configured user's login context after root startup.
# Give the temporary user the same class; do not alter the base _unbound account.
useradd -g _unbound -L dns_lab_continuity -d "$lab/state" -s /sbin/nologin "$fixture_user"
user_created=yes
attempts=0
while ! id "$fixture_user" >/dev/null 2>&1; do
    attempts=$((attempts + 1))
    [[ $attempts -lt 100 ]]
    sleep 0.1
done
chown "$fixture_user":_unbound "$lab/state"
cat > "$lab/launch" <<EOF
#!/bin/ksh
set -eu
printf '%s %s\n' "\$(ulimit -Sn)" "\$(ulimit -Hn)" > "$lab/launch-limits"
exec /usr/sbin/unbound -d -c "$lab/unbound.conf" >> "$lab/resolver.log" 2>&1
EOF
chmod 700 "$lab/launch"
escaped=$(printf '%s' "$lab" | sed 's/\./[.]/g')
cat > "$service" <<EOF
#!/bin/ksh
daemon="$lab/launch"
daemon_timeout=15
. /etc/rc.d/rc.subr
pexp="/usr/sbin/unbound -d -c $escaped/unbound[.]conf"
rc_bg=YES
rc_reload=NO
rc_configtest() { /usr/sbin/unbound-checkconf "$lab/unbound.conf"; }
rc_cmd \$1
EOF
chmod 755 "$service"
rcctl -f start dns_lab_continuity
resolver_pid=$(cat "$lab/state/unbound.pid")
[[ $(cat "$lab/launch-limits") = '6144 6144' ]]
printf 'RESULT\tservice-login-class\tPASS\n'
unbound-control -c "$lab/unbound.conf" status
printf 'RESEARCH\trc-subr-sha256\t%s\n' "$(sha256 -q /etc/rc.d/rc.subr)"
printf 'RESEARCH\tinstalled-login-conf-sha256\t%s\n' "$(sha256 -q "$lab/login.conf.before")"
printf 'RESEARCH\tresolver-pid\t%s\n' "$resolver_pid"
printf 'RESEARCH\tkernel-maxfiles\t%s\n' "$(sysctl -n kern.maxfiles)"
printf 'RESEARCH\tdaemon-login-class\t%s\n' "$(userinfo "$fixture_user" | awk '$1 == "class" {print $2}')"
printf 'RESEARCH\toutgoing-range\t%s\n' "$(unbound-checkconf -o outgoing-range "$lab/unbound.conf")"
sample_resources() {
    phase=$1
    kill -0 "$resolver_pid"
    [[ $(cat "$lab/state/unbound.pid") = "$resolver_pid" ]]
    fstat -p "$resolver_pid" > "$lab/fstat.$phase"
    fds=$(awk '$4 ~ /^[0-9]+[*]?$/ {n++} END {print n+0}' "$lab/fstat.$phase")
    rss=$(ps -p "$resolver_pid" -o rss= | tr -d ' ')
    [[ $fds -gt 0 && $rss -gt 0 ]]
    [[ $(ps -p "$resolver_pid" -o uid= | tr -d ' ') = $(id -u "$fixture_user") ]]
    printf '%s\t%s\t%s\n' "$phase" "$fds" "$rss" >> "$lab/resources.tsv"
}
expect() {
    value=$1
    dig @127.0.0.1 -p 15353 router.home.arpa A +short +tries=1 +time=2 > "$lab/observed"
    [[ $(cat "$lab/observed") = "$value" ]]
}
set_phase() {
    printf '%s\n' "$1" > "$lab/phase.next"
    mv "$lab/phase.next" "$lab/phase"
    printf '%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >> "$lab/events.tsv"
}
collect() {
    # Require multiple completed samples from each transport in every phase.
    # Missing/stalled clients fail; host parsing later checks every retained error.
    attempts=0
    while ! awk -v phase="$1" '
        /"phase"/ && index($0,"\"phase\":\"" phase "\"") {
            for (i=1;i<=4;i++) if(index($0,"\"stream\":\"" streams[i] "\"")) counts[i]++
        }
        BEGIN {streams[1]="udp4";streams[2]="tcp4";streams[3]="udp6";streams[4]="tcp6"}
        END {for(i=1;i<=4;i++) if(counts[i]<8) exit 1}
        ' "$lab/queries.jsonl"; do
        kill -0 "$probe_pid"
        attempts=$((attempts + 1))
        [[ $attempts -lt 100 ]]
        sleep 0.1
    done
    sample_resources "$1"
}
mkfifo "$lab/block"
cat > "$lab/publisher" <<EOF
#!/bin/ksh
set -eu
mode=\$1
case \$mode in
    prepare|published|acklost|apply20) source="$lab/new.conf" ;;
    apply10) source="$lab/baseline.conf" ;;
    *) exit 1 ;;
esac
cp "\$source" "$lab/candidate.conf"
unbound-checkconf "$lab/candidate.conf"
if [[ \$mode != prepare ]]; then mv "$lab/candidate.conf" "$lab/unbound.conf"; fi
if [[ \$mode = acklost || \$mode = apply20 || \$mode = apply10 ]]; then
    unbound-control -c "$lab/unbound.conf" reload
fi
if [[ \$mode = prepare || \$mode = published || \$mode = acklost ]]; then
    touch "$lab/ready"
    read -r blocked < "$lab/block"
fi
EOF
chmod 700 "$lab/publisher"
cut_controller() {
    mode=$1
    rm -f "$lab/ready"
    "$lab/publisher" "$mode" > "$lab/publisher.$mode.log" 2>&1 &
    controller_pid=$!
    attempts=0
    while [[ ! -f $lab/ready ]]; do
        kill -0 "$controller_pid"
        attempts=$((attempts + 1))
        [[ $attempts -lt 100 ]]
        sleep 0.1
    done
    kill -KILL "$controller_pid"
    wait "$controller_pid" 2>/dev/null && return 1
    if kill -0 "$controller_pid" 2>/dev/null; then return 1; fi
    controller_pid=
}
expect 192.0.2.10
set_phase baseline
/var/dns-lab-probe "$lab" > "$lab/probe.log" 2>&1 &
probe_pid=$!
while [[ ! -f $lab/queries.jsonl ]]; do kill -0 "$probe_pid"; sleep 0.1; done
collect baseline
set_phase prepare-kill
cut_controller prepare
expect 192.0.2.10
cmp -s "$lab/baseline.conf" "$lab/unbound.conf"
collect prepare-kill
printf 'RESULT\tcontroller-prepare-kill\tPASS\n'
set_phase published-kill
cut_controller published
expect 192.0.2.10
cmp -s "$lab/new.conf" "$lab/unbound.conf"
collect published-kill
printf 'RESULT\tcontroller-published-drift\tPASS\n'
set_phase reload
"$lab/publisher" apply20
expect 192.0.2.20
collect reload
printf 'RESULT\tcontroller-reload\tPASS\n'
set_phase rollback
"$lab/publisher" apply10
expect 192.0.2.10
collect rollback
printf 'RESULT\tcontroller-rollback\tPASS\n'
set_phase acklost-kill
cut_controller acklost
expect 192.0.2.20
collect acklost-kill
printf 'RESULT\tcontroller-lost-acknowledgement\tPASS\n'
set_phase recovered
"$lab/publisher" apply10
expect 192.0.2.10
collect recovered
printf 'RESULT\tcontroller-recovered\tPASS\n'
touch "$lab/stop"
wait "$probe_pid"
probe_pid=
if grep -Ei 'cannot increase|max open fds|too many open files|reducing' "$lab/resolver.log"; then exit 1; fi
printf 'RESULT\tservice-fd-diagnostics\tPASS\n'
