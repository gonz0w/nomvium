#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Fixture rc.d/login-class changes exist only in the disposable snapshot.
set -eu
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 ]]
[[ -x /var/dns-lab-probe ]]
mode=continuity
if [[ $# = 1 && ( $1 = nsd-drain || $1 = nsd-cap || $1 = record-collisions || $1 = nsd-held || $1 = flight || $1 = authority || $1 = diagnostic-fresh || $1 = diagnostic-repaired || $1 = diagnostic-short-fresh || $1 = diagnostic-short-repaired || $1 = diagnostic-bounded-fresh || $1 = diagnostic-bounded-repaired || $1 = diagnostic-trace4 || $1 = diagnostic-log3-first || $1 = diagnostic-log4-first || $1 = diagnostic-log4-second || $1 = diagnostic-log3-second || $1 = retry-1-500 || $1 = retry-5-500 || $1 = retry-1-2000 || $1 = retry-5-2000 || $1 = retry-discard-1900 || $1 = retry-discard-5000 ) ]]; then mode=$1; elif [[ $# != 0 ]]; then exit 1; fi
authority_mode=no
if [[ $mode = nsd-drain || $mode = nsd-cap || $mode = authority || $mode = record-collisions || $mode = nsd-held || $mode = diagnostic-* ]]; then authority_mode=yes; fi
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
authority_pid=
diagnostic_capture_pid=
client_capture_pid=
nsd_cap_pid=
nsd_cap_main=
nsd_cap_active=no
nsd_cap_watch=
drain_trial=
drain_pid=
drain_active=no
drain_watch=
trace_active=no
trace_watch_pid=
class_changed=no
user_created=no
cp -p /etc/login.conf "$lab/login.conf.before"
cleanup() {
    code=$?
    trap - EXIT HUP INT TERM
    if [[ $mode = nsd-drain && ( $drain_active = yes || -n $drain_watch ) ]]; then drain_stop_trace || code=1; fi
    if [[ $mode = nsd-cap ]]; then
        if [[ $nsd_cap_active = yes || -n $nsd_cap_watch ]]; then cap_trace_stop || code=1; fi
        if [[ -f $lab/nsd-cap.ktrace && ! -f $lab/nsd-cap.ktrace.b64 ]]; then
            openssl base64 -in "$lab/nsd-cap.ktrace" > "$lab/nsd-cap.ktrace.b64" || code=1
        fi
    fi
    if [[ -n $trace_watch_pid ]]; then
        touch "$lab/trace/stop"
        wait "$trace_watch_pid" 2>/dev/null || code=1
    fi
    if [[ $trace_active = yes && -n $resolver_pid ]]; then
        ktrace -c -f "$lab/trace/native.ktrace" -p "$resolver_pid" || code=1
    fi
    if [[ -f $lab/trace/native.ktrace && ! -f $lab/trace/native.ktrace.b64 ]]; then
        openssl base64 -in "$lab/trace/native.ktrace" > "$lab/trace/native.ktrace.b64" || code=1
    fi
    if [[ -n $controller_pid ]]; then
        kill -KILL "$controller_pid" 2>/dev/null || true
        wait "$controller_pid" 2>/dev/null || true
    fi
    if [[ -n $probe_pid ]]; then
        touch "$lab/stop"
        wait "$probe_pid" 2>/dev/null || true
    fi
    if [[ -n $diagnostic_capture_pid ]]; then
        kill -INT "$diagnostic_capture_pid" 2>/dev/null || true
        wait "$diagnostic_capture_pid" 2>/dev/null || true
        if kill -0 "$diagnostic_capture_pid" 2>/dev/null; then code=1; fi
    fi
    if [[ -f $lab/diagnostic.pcap ]]; then
        openssl base64 -in "$lab/diagnostic.pcap" > "$lab/diagnostic.pcap.b64" || code=1
    fi
    if [[ -n $client_capture_pid ]]; then
        kill -INT "$client_capture_pid" 2>/dev/null || true
        wait "$client_capture_pid" 2>/dev/null || true
        if kill -0 "$client_capture_pid" 2>/dev/null; then code=1; fi
    fi
    if [[ -f $lab/client-udp.pcap ]]; then
        openssl base64 -in "$lab/client-udp.pcap" > "$lab/client-udp.pcap.b64" || code=1
    fi
    if [[ -n $resolver_pid ]]; then
        "$service" stop || code=1
        if kill -0 "$resolver_pid" 2>/dev/null; then
            kill "$resolver_pid" 2>/dev/null || true
            code=1
        fi
    fi
    if [[ -n $authority_pid ]]; then
        kill "$authority_pid" 2>/dev/null || true
        wait "$authority_pid" 2>/dev/null || true
    fi
    if [[ -n $nsd_cap_pid ]]; then
        attempts=0
        while kill -0 "$nsd_cap_pid" 2>/dev/null && [[ $attempts -lt 100 ]]; do
            attempts=$((attempts + 1)); sleep 0.1
        done
        if kill -0 "$nsd_cap_pid" 2>/dev/null; then kill "$nsd_cap_pid" 2>/dev/null || true; code=1; fi
    fi
    if [[ -n $drain_pid ]]; then
        attempts=0
        while kill -0 "$drain_pid" 2>/dev/null && [[ $attempts -lt 100 ]]; do attempts=$((attempts + 1)); sleep 0.1; done
        if kill -0 "$drain_pid" 2>/dev/null; then
            if [[ $(ps -p "$drain_pid" -o user=,args=) = '_nsd nsd: server 1 (nsd)' ]]; then kill "$drain_pid" 2>/dev/null || true; fi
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
    if [[ $mode = nsd-drain ]]; then drain_export || code=1; fi
    for file in nsd-cap-sysctl.log nsd-cap-selection.log nsd-cap.jsonl nsd-cap.ktrace.b64 nsd-cap-profile.tsv nsd-cap-owner.log nsd-cap-events.tsv nsd-cap-kdump.log nsd-cap-decode.log nsd-cap-watch.log nsd-cap-probe.log nsd-cap-zone nsd-cap-nsd.conf nsd-cap-unbound.conf nsd-cap-control.log nsd-cap-validation.log nsd-cap-soa.log nsd-cap-direct.log trace/profile.tsv trace/native.ktrace.b64 trace/kdump.log trace/decode.log trace/watch.log record-corpus.log record-validation.log record-observations.tsv record-types.log record-serial.log record-profile.tsv record-probe.log record-nsd.conf record-unbound.conf nsd-held-direct.log nsd-held-nsd.conf nsd-held-unbound.conf nsd-held.jsonl nsd-held-events.tsv nsd-held-observations.tsv nsd-held-corpus.log nsd-held-profile.tsv nsd-held-probe.log nsd-held-validation.log launch-limits queries.jsonl resources.tsv events.tsv resolver.log update-observations.log cache-observations.log flights.jsonl flight-events.tsv flight-probe.log authority-observations.tsv authority-cache.log authority-fixtures.log authority-profile.tsv authority-probe.log authority-types.log authority-serial.log zone-status soa-observed nsd/nsd.log diagnostic-observations.log diagnostic-cache.log diagnostic-profile.tsv diagnostic.pcap.b64 diagnostic-capture.log diagnostic-reset.log retries.jsonl retry-events.tsv retry-profile.tsv retry-probe.log retry-infra.log client-udp.pcap.b64 client-udp-capture.log; do
        if [[ $mode = nsd-drain ]]; then
            case $file in launch-limits|resolver.log|nsd/nsd.log) ;; *) continue ;; esac
        fi
        if [[ $mode = nsd-cap ]]; then
            case $file in nsd-cap*|launch-limits|resolver.log|nsd/nsd.log) ;; *) continue ;; esac
        fi
        if [[ $mode = record-collisions ]]; then
            case $file in record-*|launch-limits|resolver.log|nsd/nsd.log|queries.jsonl|resources.tsv|events.tsv) ;; *) continue ;; esac
        fi
        if [[ $mode = nsd-held ]]; then
            case $file in nsd-held.*|nsd-held-*|launch-limits|resolver.log|nsd/nsd.log) ;; *) continue ;; esac
        fi
        if [[ $file = nsd/nsd.log && $authority_mode != yes ]]; then continue; fi
        if [[ -f $lab/$file ]]; then
            printf 'BEGIN\t%s\n' "$file"
            cat "$lab/$file"
            printf 'END\t%s\n' "$file"
        fi
    done
    if [[ $code = 0 ]]; then
        if [[ $mode = record-collisions ]]; then printf 'RESULT\trecord-collision-cleanup\tPASS\n';
        elif [[ $mode = nsd-cap ]]; then printf 'RESULT\tnsd-cap-cleanup\tPASS\n';
        elif [[ $mode = nsd-drain ]]; then printf 'RESULT\tnsd-drain-cleanup\tPASS\n';
        elif [[ $mode = nsd-held ]]; then printf 'RESULT\tnsd-held-cleanup\tPASS\n';
        elif [[ $mode = flight ]]; then printf 'RESULT\tflight-cleanup\tPASS\n';
        elif [[ $mode = authority ]]; then printf 'RESULT\tauthority-cleanup\tPASS\n';
        elif [[ $mode = diagnostic-* ]]; then printf 'RESULT\tdiagnostic-cleanup\tPASS\n';
        elif [[ $mode = retry-* ]]; then printf 'RESULT\tretry-cleanup\tPASS\n';
        else printf 'RESULT\tcontinuity-cleanup\tPASS\n'; fi
    fi
    rm -rf "$lab"
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
mkdir "$lab/state"
chmod 700 "$lab/state"
mkdir "$lab/data" "$lab/nsd"
cp /var/dns-lab-fixtures/* "$lab/data/"
chmod -R a+rX "$lab/data"
chown _nsd:_nsd "$lab/nsd"
chmod 700 "$lab/nsd"
touch "$lab/update-observations.log" "$lab/cache-observations.log"
if [[ $authority_mode = yes ]]; then
    [[ -f /var/dns-lab-authority ]]
    # shellcheck source=tools/native/dns-authority.sh
    . /var/dns-lab-authority
    prepare_authority
    if [[ $mode = record-collisions ]]; then
        # shellcheck source=tools/native/dns-record-collisions.sh
        . /var/dns-lab-record-collisions
        prepare_records
    fi
    if [[ $mode = nsd-cap ]]; then
        # shellcheck source=tools/native/dns-nsd-cap.sh
        . /var/dns-lab-nsd-cap
        prepare_nsd_cap
    fi
    if [[ $mode = nsd-drain ]]; then
        # shellcheck source=tools/native/dns-nsd-drain.sh
        . /var/dns-lab-nsd-drain
        prepare_nsd_drain
    fi
    if [[ $mode = nsd-held ]]; then
        # shellcheck source=tools/native/dns-nsd-held.sh
        . /var/dns-lab-nsd-held
    fi
    if [[ $mode = diagnostic-* ]]; then
        # shellcheck source=tools/native/dns-authority-diagnostic.sh
        . /var/dns-lab-authority-diagnostic
    fi
fi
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
chmod 644 "$lab/nsd.conf"
if [[ $authority_mode = yes ]]; then configure_authority_nsd; fi
if [[ $mode = nsd-drain || $mode = nsd-held || $mode = nsd-cap ]]; then
    sed '/minimal-responses: yes/a\
    tcp-timeout: 15' "$lab/nsd.conf" > "$lab/nsd.next"
    mv "$lab/nsd.next" "$lab/nsd.conf"
fi
nsd-checkconf "$lab/nsd.conf"
nsd-checkzone secure.test. "$lab/data/secure.zone"
nsd-checkzone unsigned.secure.test. "$lab/data/unsigned.zone"
start_authority() {
    nsd -d -c "$lab/nsd.conf" >> "$lab/authority-start.log" 2>&1 &
    authority_pid=$!
    attempts=0
    while [[ $(dig @127.0.0.1 -p 15454 cache.secure.test A +short +time=1 +tries=1) != 192.0.2.34 ]]; do
        attempts=$((attempts + 1))
        [[ $attempts -lt 15 ]]
        sleep 1
    done
}
stop_authority() {
    kill "$authority_pid"
    wait "$authority_pid" 2>/dev/null || true
    if kill -0 "$authority_pid" 2>/dev/null; then return 1; fi
    authority_pid=
}
start_authority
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
    do-not-query-localhost: no
    local-zone: "test." nodefault
    trust-anchor-file: "$lab/data/anchor"
    outbound-msg-retry: 1
    infra-cache-min-rtt: 50
    infra-cache-max-rtt: 500
    val-max-restart: 1
    serve-expired: no
    prefetch: no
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
stub-zone:
    name: "secure.test."
    stub-addr: 127.0.0.1@15454
    stub-first: no
stub-zone:
    name: "unsigned.secure.test."
    stub-addr: 127.0.0.1@15454
    stub-first: no
EOF
if [[ $authority_mode = yes ]]; then configure_authority_resolver; fi
if [[ $mode = diagnostic-* ]]; then configure_diagnostic; fi
if [[ $mode = retry-* ]]; then
    # shellcheck source=tools/native/dns-retry.sh
    . /var/dns-lab-retry
    configure_retry
fi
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
printf 'RESEARCH\tnsd-sha256\t%s\n' "$(sha256 -q /usr/sbin/nsd)"
if [[ $mode = record-collisions ]]; then run_records; exit 0; fi
if [[ $mode = nsd-held ]]; then run_nsd_held; exit 0; fi
if [[ $mode = nsd-cap ]]; then run_nsd_cap; exit 0; fi
if [[ $mode = nsd-drain ]]; then run_nsd_drain; exit 0; fi
if [[ $mode = authority ]]; then run_authority; exit 0; fi
if [[ $mode = diagnostic-* ]]; then run_diagnostic; exit 0; fi
if [[ $mode = retry-* ]]; then run_retry; exit 0; fi
if [[ $mode = flight ]]; then
    service_starts() {
        awk '/info: start of service \(unbound / {n++} END {print n+0}' "$lab/resolver.log"
    }
    wait_reload() {
        previous=$1
        attempts=0
        while [[ $(service_starts) -le $previous ]]; do
            kill -0 "$resolver_pid"
            attempts=$((attempts + 1))
            [[ $attempts -lt 100 ]]
            sleep 0.1
        done
        [[ $(service_starts) = $((previous + 1)) ]]
        unbound-control -c "$lab/unbound.conf" status
    }
    # Only this unsigned private island bypasses validation. The preceding signed
    # suite remains separate evidence. Longer peer RTT bounds allow the barrier.
    sed -e 's/infra-cache-min-rtt: 50/infra-cache-min-rtt: 2000/' \
        -e 's/infra-cache-max-rtt: 500/infra-cache-max-rtt: 5000/' \
        -e '/local-zone: "test." nodefault/a\
    domain-insecure: "flight.test."' "$lab/baseline.conf" > "$lab/flight.conf"
    cat >> "$lab/flight.conf" <<'EOF'
forward-zone:
    name: "flight.test."
    forward-addr: 127.0.0.1@15554
    forward-first: no
EOF
    chmod 644 "$lab/flight.conf"
    unbound-checkconf "$lab/flight.conf"
    mv "$lab/flight.conf" "$lab/unbound.conf"
    initial_starts=$(service_starts)
    unbound-control -c "$lab/unbound.conf" reload
    wait_reload "$initial_starts"
    /var/dns-lab-probe "$lab" flight > "$lab/flight-probe.log" 2>&1 &
    probe_pid=$!
    wait_flight() {
        attempts=0
        while [[ ! -f $lab/$1 || $(cat "$lab/$1") != "$2" ]]; do
            kill -0 "$probe_pid"
            attempts=$((attempts + 1))
            [[ $attempts -lt 100 ]]
            sleep 0.1
        done
    }
    wait_flight flight-peer-ready ready
    sequence=0
    for operation in baseline reload keep-cache record-only; do
        for round in 1 2 3 4 5 6 7 8; do
            for stream in tcp4 tcp6; do
                sequence=$((sequence + 1))
                token="$operation-$stream-$round"
                printf '%s\n' "$token" > "$lab/flight-arm.next"
                mv "$lab/flight-arm.next" "$lab/flight-arm"
                wait_flight flight-pending "$token"
                # A response/error before the control operation is a harness
                # failure, not a valid in-flight trial.
                if [[ -f $lab/flight-completed && $(cat "$lab/flight-completed") = "$token" ]]; then exit 1; fi
                printf '%s\tPENDING\n' "$token" >> "$lab/flight-events.tsv"
                starts_before=$(service_starts)
                case $operation in
                    baseline) unbound-control -c "$lab/unbound.conf" status ;;
                    reload) unbound-control -c "$lab/unbound.conf" reload ;;
                    keep-cache) unbound-control -c "$lab/unbound.conf" reload_keep_cache ;;
                    record-only) unbound-control -c "$lab/unbound.conf" local_data "change-$sequence.home.arpa. 60 IN A 192.0.2.20" ;;
                esac
                printf '%s\tCONTROL_OK\n' "$token" >> "$lab/flight-events.tsv"
                if [[ $operation = reload || $operation = keep-cache ]]; then
                    # Control acknowledgement can precede actual reinitialization.
                    # Keep the peer blocked through the new service-start receipt.
                    wait_reload "$starts_before"
                    printf '%s\tRELOAD_OBSERVED\n' "$token" >> "$lab/flight-events.tsv"
                else
                    [[ $(service_starts) = "$starts_before" ]]
                fi
                printf '%s\n' "$token" > "$lab/flight-release.next"
                mv "$lab/flight-release.next" "$lab/flight-release"
                wait_flight flight-done "$token"
                [[ $(cat "$lab/state/unbound.pid") = "$resolver_pid" ]]
                kill -0 "$resolver_pid"
                [[ $(ps -p "$resolver_pid" -o uid= | tr -d ' ') = $(id -u "$fixture_user") ]]
                dig @127.0.0.1 -p 15353 router.home.arpa A +short +tries=1 +time=2 > "$lab/flight-recovered"
                [[ $(cat "$lab/flight-recovered") = 192.0.2.10 ]]
                printf '%s\tRECOVERED\n' "$token" >> "$lab/flight-events.tsv"
            done
        done
    done
    wait "$probe_pid"
    probe_pid=
    if grep -Ei 'cannot increase|max open fds|too many open files|reducing' "$lab/resolver.log"; then exit 1; fi
    printf 'RESULT\tflight-held-trials\tPASS\n'
    exit 0
fi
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
# Keep the independent router stream running through all update/cache experiments.
control() { unbound-control -c "$lab/unbound.conf" "$@"; }
runtime_query() {
    dig @127.0.0.1 -p 15353 runtime.home.arpa "$1" +short +tries=1 +time=2 | sort
}
observe_runtime() {
    printf 'OBSERVATION\t%s\n' "$1" >> "$lab/update-observations.log"
    control list_local_data > "$lab/local-data.$1"
    awk '$1 == "router.home.arpa." || $1 == "runtime.home.arpa." {print}' "$lab/local-data.$1" >> "$lab/update-observations.log"
}
cache_query() {
    label=$1
    name=$2
    kind=$3
    address=$4
    transport=$5
    output="$lab/cache.$label.log"
    if [[ $transport = tcp ]]; then
        dig "$address" +tcp -p 15353 "$name" "$kind" +dnssec +tries=1 +time=10 +noall +comments +answer +authority > "$output"
    else
        dig "$address" -p 15353 "$name" "$kind" +dnssec +tries=1 +time=10 +noall +comments +answer +authority > "$output"
    fi
    printf 'CACHE\t%s\n' "$label" >> "$lab/cache-observations.log"
    cat "$output" >> "$lab/cache-observations.log"
}
authenticated() {
    grep -q "status: $2," "$lab/cache.$1.log"
    grep -Eq 'flags: [^;]*[[:space:]]ad([[:space:]]|;)' "$lab/cache.$1.log"
}
prime_cache() {
    prefix=$1
    control flush_infra all
    control flush_zone secure.test.
    cache_query "$prefix-positive" cache.secure.test A @127.0.0.1 udp
    authenticated "$prefix-positive" NOERROR
    grep -Eq 'IN[[:space:]]+A[[:space:]]+192\.0\.2\.34$' "$lab/cache.$prefix-positive.log"
    cache_query "$prefix-negative" absent.secure.test A @127.0.0.1 udp
    authenticated "$prefix-negative" NXDOMAIN
    cache_query "$prefix-nodata" ok.secure.test AAAA @127.0.0.1 udp
    authenticated "$prefix-nodata" NOERROR
    if grep -Eq '^[^;].*[[:space:]]IN[[:space:]]+AAAA[[:space:]]' "$lab/cache.$prefix-nodata.log"; then return 1; fi
}
prime_cache prime
stop_authority
published_before=$(sha256 -q "$lab/unbound.conf")
set_phase runtime-add
control local_data 'runtime.home.arpa. 60 IN A 192.0.2.10'
[[ $(runtime_query A) = 192.0.2.10 ]]
[[ $(sha256 -q "$lab/unbound.conf") = "$published_before" ]]
observe_runtime runtime-add
cache_query runtime-add-cached cache.secure.test A @127.0.0.1 tcp
authenticated runtime-add-cached NOERROR
collect runtime-add
printf 'RESULT\truntime-add-drift\tPASS\n'
set_phase runtime-append
control local_data 'runtime.home.arpa. 60 IN A 192.0.2.20'
control local_data 'runtime.home.arpa. 60 IN AAAA 2001:db8::20'
expected=$(printf '192.0.2.10\n192.0.2.20')
[[ $(runtime_query A) = "$expected" ]]
[[ $(runtime_query AAAA) = 2001:db8::20 ]]
observe_runtime runtime-append
cache_query runtime-append-cached cache.secure.test A @127.0.0.1 tcp
authenticated runtime-append-cached NOERROR
collect runtime-append
printf 'RESULT\truntime-add-is-additive\tPASS\n'
set_phase runtime-specific-remove
control local_data_remove 'runtime.home.arpa. 60 IN A 192.0.2.10'
[[ $(runtime_query A) = 192.0.2.20 ]]
[[ $(runtime_query AAAA) = 2001:db8::20 ]]
observe_runtime runtime-specific-remove
cache_query runtime-specific-remove-cached cache.secure.test A @127.0.0.1 tcp
authenticated runtime-specific-remove-cached NOERROR
collect runtime-specific-remove
printf 'RESULT\truntime-specific-remove\tPASS\n'
set_phase runtime-name-remove
control local_data_remove runtime.home.arpa.
dig @127.0.0.1 -p 15353 runtime.home.arpa AAAA +tries=1 +time=2 +noall +comments +answer > "$lab/removed.log"
grep -q 'status: NXDOMAIN,' "$lab/removed.log"
[[ -z $(runtime_query A) && -z $(runtime_query AAAA) ]]
observe_runtime runtime-name-remove
cache_query runtime-name-remove-cached cache.secure.test A @127.0.0.1 tcp
authenticated runtime-name-remove-cached NOERROR
collect runtime-name-remove
printf 'RESULT\truntime-name-remove-all-types\tPASS\n'
set_phase runtime-readd
control local_data 'runtime.home.arpa. 60 IN A 192.0.2.20'
[[ $(runtime_query A) = 192.0.2.20 ]]
[[ $(sha256 -q "$lab/unbound.conf") = "$published_before" ]]
observe_runtime runtime-readd
cache_query runtime-readd-cached cache.secure.test A @127.0.0.1 tcp
authenticated runtime-readd-cached NOERROR
collect runtime-readd
printf 'RESULT\truntime-readd-drift\tPASS\n'

set_phase keep-cache
control reload_keep_cache
expect 192.0.2.10
cache_query retained-positive cache.secure.test A @127.0.0.1 tcp
authenticated retained-positive NOERROR
grep -Eq 'IN[[:space:]]+A[[:space:]]+192\.0\.2\.34$' "$lab/cache.retained-positive.log"
cache_query retained-negative absent.secure.test A @::1 udp
authenticated retained-negative NXDOMAIN
cache_query retained-nodata ok.secure.test AAAA @::1 tcp
authenticated retained-nodata NOERROR
if grep -Eq '^[^;].*[[:space:]]IN[[:space:]]+AAAA[[:space:]]' "$lab/cache.retained-nodata.log"; then exit 1; fi
collect keep-cache
printf 'RESULT\tkeep-cache-authenticated-positive\tPASS\n'
printf 'RESULT\tkeep-cache-authenticated-negative\tPASS\n'
printf 'RESULT\tkeep-cache-authenticated-nodata\tPASS\n'
[[ -z $(runtime_query A) ]]
observe_runtime keep-cache
printf 'RESULT\tkeep-cache-reconciles-runtime-drift\tPASS\n'
set_phase reload-flush
control reload
cache_query flushed-positive cache.secure.test A @127.0.0.1 udp
grep -q 'status: SERVFAIL,' "$lab/cache.flushed-positive.log"
if grep -Eq 'flags: [^;]*[[:space:]]ad([[:space:]]|;)|^[^;].*[[:space:]]IN[[:space:]]' "$lab/cache.flushed-positive.log"; then exit 1; fi
collect reload-flush
printf 'RESULT\tordinary-reload-drops-positive-cache\tPASS\n'
set_phase cache-recovered
start_authority
prime_cache recovered
cache_query recovered-bogus bogus.secure.test A @127.0.0.1 udp
grep -q 'status: SERVFAIL,' "$lab/cache.recovered-bogus.log"
if grep -Eq 'flags: [^;]*[[:space:]]ad([[:space:]]|;)|^[^;].*[[:space:]]IN[[:space:]]' "$lab/cache.recovered-bogus.log"; then exit 1; fi
collect cache-recovered
printf 'RESULT\tcache-authority-recovered\tPASS\n'
printf 'RESULT\tupdate-validation-remains-enforced\tPASS\n'
# Publish the record explicitly; a cache-preserving reload must restore it from disk.
set_phase runtime-persisted
sed '/local-data: "router.home.arpa./a\
    local-data: "runtime.home.arpa. 60 IN A 192.0.2.20"' "$lab/baseline.conf" > "$lab/persisted.conf"
chmod 644 "$lab/persisted.conf"
unbound-checkconf "$lab/persisted.conf"
mv "$lab/persisted.conf" "$lab/unbound.conf"
control reload_keep_cache
[[ $(runtime_query A) = 192.0.2.20 ]]
observe_runtime runtime-persisted
collect runtime-persisted
printf 'RESULT\tpublished-runtime-record-reconciled\tPASS\n'
touch "$lab/stop"
wait "$probe_pid"
probe_pid=
if grep -Ei 'cannot increase|max open fds|too many open files|reducing' "$lab/resolver.log"; then exit 1; fi
printf 'RESULT\tservice-fd-diagnostics\tPASS\n'
