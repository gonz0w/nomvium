#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Sourced only by the disposable shared service fixture, never a product helper.
: "${mode:?}" "${lab:?}"
authority_pid=${authority_pid-}
resolver_pid=${resolver_pid-}
fixture_user=${fixture_user-}
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 && ( $mode = nsd-drain || $mode = nsd-cap || $mode = authority || $mode = record-collisions || $mode = nsd-held || $mode = diagnostic-* ) ]]
[[ $lab = /var/dns-lab-continuity.* && -d $lab/state && -d $lab/nsd ]]

write_authority_zone() {
    output=$1
    serial=$2
    last=$3
    cat > "$output" <<EOF
\$ORIGIN home.arpa.
\$TTL 0
@ 120 IN SOA ns.home.arpa. hostmaster.home.arpa. ( $serial 60 60 86400 120 )
@ IN NS ns.home.arpa.
ns IN A 127.0.0.1
router IN A 192.0.2.$last
cache 120 IN A 192.0.2.$last
host IN AAAA 2001:db8::$last
alias IN CNAME router.home.arpa.
EOF
    if [[ $last = 20 ]]; then
        printf 'added IN A 192.0.2.20\nhost IN A 192.0.2.20\n' >> "$output"
    fi
    chmod 644 "$output"
}
prepare_authority() {
    for index in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do
        last=10
        if [[ $index = 2 || $index = 4 || ( $index -ge 7 && $((index % 2)) = 1 ) ]]; then last=20; fi
        write_authority_zone "$lab/zone.$index" "$((2026100800 + index))" "$last"
        nsd-checkzone home.arpa. "$lab/zone.$index"
    done
    cp "$lab/zone.1" "$lab/data/home.zone"
    sed 's/router IN A 192.0.2.10/router IN A NOT_A_VALID_IP/' "$lab/zone.1" > "$lab/bad.zone"
    touch "$lab/authority-observations.tsv" "$lab/authority-cache.log" "$lab/authority-types.log"
    for file in zone.1 zone.2 zone.3 zone.4 zone.5 zone.6 zone.7 zone.8 zone.9 zone.10 zone.11 zone.12 zone.13 zone.14 bad.zone; do
        printf 'FILE\t%s\n' "$file" >> "$lab/authority-fixtures.log"
        cat "$lab/$file" >> "$lab/authority-fixtures.log"
    done
    printf 'nsd-fd-soft\t%s\nnsd-fd-hard\t%s\n' "$(ulimit -Sn)" "$(ulimit -Hn)" > "$lab/authority-profile.tsv"
    printf 'nsd-control-sha256\t%s\n' "$(sha256 -q /usr/sbin/nsd-control)" >> "$lab/authority-profile.tsv"
    printf 'nsd-checkzone-sha256\t%s\n' "$(sha256 -q /usr/sbin/nsd-checkzone)" >> "$lab/authority-profile.tsv"
}
configure_authority_nsd() {
    sed -e '/ip-address: 127.0.0.1/a\
    ip-address: ::1\
    minimal-responses: yes' \
        -e 's/control-enable: no/control-enable: yes/' \
        -e "/control-enable: yes/a\\
    control-interface: \"$lab/nsd/control.sock\"" "$lab/nsd.conf" > "$lab/nsd.next"
    cat >> "$lab/nsd.next" <<'EOF'
zone:
    name: "home.arpa."
    zonefile: "home.zone"
EOF
    mv "$lab/nsd.next" "$lab/nsd.conf"
    chmod 644 "$lab/nsd.conf"
}
configure_authority_resolver() {
    sed -e 's/local-zone: "home.arpa." static/local-zone: "home.arpa." nodefault/' \
        -e '/local-data: "router.home.arpa./d' \
        -e '/local-zone: "home.arpa." nodefault/a\
    domain-insecure: "home.arpa."' "$lab/baseline.conf" > "$lab/baseline.next"
    cat >> "$lab/baseline.next" <<'EOF'
stub-zone:
    name: "home.arpa."
    stub-addr: 127.0.0.1@15454
    stub-first: no
EOF
    mv "$lab/baseline.next" "$lab/baseline.conf"
}
authority_control() { nsd-control -c "$lab/nsd.conf" "$@"; }
resolver_control() { unbound-control -c "$lab/unbound.conf" "$@"; }
served_serial() {
    authority_control zonestatus home.arpa. > "$lab/zone-status"
    # NSD 4.15.2 primary zonestatus has no served-serial; query the serving worker.
    grep -Eq '^[[:space:]]*state: primary$' "$lab/zone-status"
    dig @127.0.0.1 -p 15454 home.arpa SOA +tries=1 +time=2 +noall +comments +answer > "$lab/soa-observed"
    awk '$4 == "SOA" {print $7}' "$lab/soa-observed"
}
wait_authority_serial() {
    expected_serial=$1
    attempts=0
    while [[ $(served_serial) != "$expected_serial" ]]; do
        kill -0 "$authority_pid"
        attempts=$((attempts + 1))
        [[ $attempts -lt 100 ]]
        sleep 0.1
    done
}
authority_phase() {
    printf '%s\n' "$1" > "$lab/phase.next"
    mv "$lab/phase.next" "$lab/phase"
    printf '%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >> "$lab/events.tsv"
}
authority_collect() {
    phase=$1
    attempts=0
    while ! awk -v phase="$phase" '
        BEGIN {split("nsd-udp4 nsd-tcp4 nsd-udp6 nsd-tcp6 resolver-udp4 resolver-tcp4 resolver-udp6 resolver-tcp6", streams," ")}
        index($0,"\"phase\":\"" phase "\"") {
            for(i=1;i<=8;i++) if(index($0,"\"stream\":\"" streams[i] "\"")) counts[i]++
        }
        END {for(i=1;i<=8;i++) if(counts[i]<8) exit 1}
        ' "$lab/queries.jsonl"; do
        kill -0 "$probe_pid"
        attempts=$((attempts + 1))
        [[ $attempts -lt 100 ]]
        sleep 0.1
    done
    [[ $(cat "$lab/state/unbound.pid") = "$resolver_pid" ]]
    kill -0 "$resolver_pid"
    [[ $(ps -p "$resolver_pid" -o uid= | tr -d ' ') = $(id -u "$fixture_user") ]]
    [[ $(cat "$lab/nsd/nsd.pid") = "$authority_pid" ]]
    fstat -p "$resolver_pid" > "$lab/fstat.$phase"
    fds=$(awk '$4 ~ /^[0-9]+[*]?$/ {n++} END {print n+0}' "$lab/fstat.$phase")
    rss=$(ps -p "$resolver_pid" -o rss= | tr -d ' ')
    [[ $fds -gt 0 && $rss -gt 0 ]]
    printf '%s\t%s\t%s\n' "$phase" "$fds" "$rss" >> "$lab/resources.tsv"
}
authority_observe() {
    phase=$1
    file=$2
    serial=$3
    value=$4
    wait_authority_serial "$serial"
    printf 'SERIAL\t%s\n' "$phase" >> "$lab/authority-serial.log"
    cat "$lab/zone-status" "$lab/soa-observed" >> "$lab/authority-serial.log"
    for port in 15454 15353; do
        dig @127.0.0.1 -p "$port" router.home.arpa A +short +tries=1 +time=2 > "$lab/router.$port"
        [[ $(cat "$lab/router.$port") = "$value" ]]
    done
    cmp -s "$lab/$file" "$lab/data/home.zone"
    starts=$(awk '/info: start of service \(unbound / {n++} END {print n+0}' "$lab/resolver.log")
    [[ $starts = 1 ]]
    [[ $(sha256 -q "$lab/unbound.conf") = "$resolver_conf_hash" ]]
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$phase" "$file" "$(sha256 -q "$lab/data/home.zone")" "$serial" "$(cat "$lab/router.15454")" "$(cat "$lab/router.15353")" "$starts" >> "$lab/authority-observations.tsv"
    authority_collect "$phase"
}
authority_unloaded() {
    attempts=0
    while :; do
        served_serial > "$lab/serial-after-invalid"
        if grep -q 'status: SERVFAIL,' "$lab/soa-observed"; then break; fi
        attempts=$((attempts + 1))
        [[ $attempts -lt 100 ]]
        sleep 0.1
    done
    [[ ! -s $lab/serial-after-invalid ]]
    printf 'SERIAL\tnative-invalid\n' >> "$lab/authority-serial.log"
    cat "$lab/zone-status" "$lab/soa-observed" >> "$lab/authority-serial.log"
    for port in 15454 15353; do
        dig @127.0.0.1 -p "$port" router.home.arpa A +tries=1 +time=2 +noall +comments +answer > "$lab/rejected.$port"
        grep -q 'status: SERVFAIL,' "$lab/rejected.$port"
        grep -q 'ANSWER: 0,' "$lab/rejected.$port"
    done
    cmp -s "$lab/bad.zone" "$lab/data/home.zone"
    [[ $(sha256 -q "$lab/unbound.conf") = "$resolver_conf_hash" ]]
    [[ $(awk '/info: start of service \(unbound / {n++} END {print n+0}' "$lab/resolver.log") = 1 ]]
    printf 'native-invalid\tbad.zone\t%s\tunloaded\tSERVFAIL\tSERVFAIL\t1\n' "$(sha256 -q "$lab/data/home.zone")" >> "$lab/authority-observations.tsv"
    authority_collect native-invalid
}
authority_cache_query() {
    label=$1
    port=$2
    name=$3
    output="$lab/authority-cache.$label"
    dig @127.0.0.1 -p "$port" "$name" A +tries=1 +time=2 +noall +comments +answer +authority > "$output"
    printf 'CACHE\t%s\n' "$label" >> "$lab/authority-cache.log"
    cat "$output" >> "$lab/authority-cache.log"
}
authority_prime_cache() {
    resolver_control flush_zone home.arpa.
    authority_cache_query prime-positive 15353 cache.home.arpa
    authority_cache_query prime-negative 15353 added.home.arpa
    authority_cache_query prime-nodata 15353 host.home.arpa
    grep -q 'status: NXDOMAIN,' "$lab/authority-cache.prime-negative"
    grep -q 'ANSWER: 0,' "$lab/authority-cache.prime-nodata"
}
authority_cut() {
    cut=$1
    rm -f "$lab/authority-ready"
    "$lab/authority-publisher" "$cut" > "$lab/publisher.$cut.log" 2>&1 &
    controller_pid=$!
    attempts=0
    while [[ ! -f $lab/authority-ready ]]; do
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
authority_publish() {
    index=$1
    cp "$lab/zone.$index" "$lab/authority-candidate"
    chmod 644 "$lab/authority-candidate"
    nsd-checkzone home.arpa. "$lab/authority-candidate"
    mv "$lab/authority-candidate" "$lab/data/home.zone"
    authority_control reload home.arpa.
    wait_authority_serial "$((2026100800 + index))"
}
run_authority() {
    : "${authority_pid:?}" "${resolver_pid:?}" "${fixture_user:?}"
    nsd -v 2>&1
    resolver_conf_hash=$(sha256 -q "$lab/unbound.conf")
    printf 'unbound-config-sha256\t%s\n' "$resolver_conf_hash" >> "$lab/authority-profile.tsv"
    printf 'nsd-master-pid\t%s\n' "$authority_pid" >> "$lab/authority-profile.tsv"
    [[ -S $lab/nsd/control.sock ]]
    authority_control status
    mkfifo "$lab/authority-block"
    cat > "$lab/authority-publisher" <<EOF
#!/bin/ksh
set -eu
cut=\$1
case \$cut in
    prepare|published) index=2 ;;
    acklost) index=4 ;;
    *) exit 1 ;;
esac
cp "$lab/zone.\$index" "$lab/authority-candidate"
chmod 644 "$lab/authority-candidate"
nsd-checkzone home.arpa. "$lab/authority-candidate"
if [[ \$cut != prepare ]]; then mv "$lab/authority-candidate" "$lab/data/home.zone"; fi
if [[ \$cut = acklost ]]; then
    nsd-control -c "$lab/nsd.conf" reload home.arpa.
    attempts=0
    while [[ \$(dig @127.0.0.1 -p 15454 home.arpa SOA +short +tries=1 +time=2 | awk '{print \$3}') != 2026100804 ]]; do
        attempts=\$((attempts + 1))
        [[ \$attempts -lt 100 ]]
        sleep 0.1
    done
fi
touch "$lab/authority-ready"
read -r blocked < "$lab/authority-block"
EOF
    chmod 700 "$lab/authority-publisher"
    authority_prime_cache
    authority_phase baseline
    /var/dns-lab-probe "$lab" authority > "$lab/authority-probe.log" 2>&1 &
    probe_pid=$!
    while [[ ! -f $lab/queries.jsonl ]]; do kill -0 "$probe_pid"; sleep 0.1; done
    authority_observe baseline zone.1 2026100801 192.0.2.10
    printf 'RESULT\tauthority-baseline\tPASS\n'
    authority_phase invalid-candidate
    if nsd-checkzone home.arpa. "$lab/bad.zone" > "$lab/check-bad.log" 2>&1; then exit 1; fi
    authority_observe invalid-candidate zone.1 2026100801 192.0.2.10
    printf 'RESULT\tauthority-invalid-preserves\tPASS\n'
    authority_phase prepare-kill
    authority_cut prepare
    authority_observe prepare-kill zone.1 2026100801 192.0.2.10
    printf 'RESULT\tauthority-prepare-kill\tPASS\n'
    authority_phase published-kill
    authority_cut published
    authority_observe published-kill zone.2 2026100801 192.0.2.10
    printf 'RESULT\tauthority-published-drift\tPASS\n'
    authority_phase reload
    authority_control reload home.arpa.
    authority_observe reload zone.2 2026100802 192.0.2.20
    printf 'RESULT\tauthority-reload\tPASS\n'
    for kind in positive negative nodata; do
        case $kind in positive) name=cache.home.arpa ;; negative) name=added.home.arpa ;; nodata) name=host.home.arpa ;; esac
        authority_cache_query "stale-$kind" 15353 "$name"
        authority_cache_query "direct-$kind" 15454 "$name"
    done
    for address in @127.0.0.1 @::1; do
        for port in 15454 15353; do
            printf 'TYPES\t%s\t%s\n' "$address" "$port" >> "$lab/authority-types.log"
            dig "$address" +tcp -p "$port" host.home.arpa AAAA +short +tries=1 +time=2 > "$lab/type.aaaa"
            [[ $(cat "$lab/type.aaaa") = 2001:db8::20 ]]
            cat "$lab/type.aaaa" >> "$lab/authority-types.log"
            dig "$address" +tcp -p "$port" alias.home.arpa CNAME +short +tries=1 +time=2 > "$lab/type.alias"
            [[ $(cat "$lab/type.alias") = router.home.arpa. ]]
            cat "$lab/type.alias" >> "$lab/authority-types.log"
        done
    done
    printf 'RESULT\tauthority-aaaa-alias\tPASS\n'
    printf 'RESULT\tauthority-cache-drift-observed\tPASS\n'
    authority_phase cache-flush
    resolver_control flush_zone home.arpa.
    authority_cache_query flushed-positive 15353 cache.home.arpa
    authority_cache_query flushed-negative 15353 added.home.arpa
    authority_cache_query flushed-nodata 15353 host.home.arpa
    authority_observe cache-flush zone.2 2026100802 192.0.2.20
    printf 'RESULT\tauthority-cache-reconciled\tPASS\n'
    authority_phase rollback
    authority_publish 3
    authority_observe rollback zone.3 2026100803 192.0.2.10
    printf 'RESULT\tauthority-rollback\tPASS\n'
    authority_phase acklost-kill
    authority_cut acklost
    authority_observe acklost-kill zone.4 2026100804 192.0.2.20
    printf 'RESULT\tauthority-lost-acknowledgement\tPASS\n'
    authority_phase recovered
    authority_publish 5
    authority_observe recovered zone.5 2026100805 192.0.2.10
    printf 'RESULT\tauthority-recovered\tPASS\n'
    authority_phase native-invalid
    cp "$lab/bad.zone" "$lab/authority-candidate"
    chmod 644 "$lab/authority-candidate"
    mv "$lab/authority-candidate" "$lab/data/home.zone"
    before_lines=$(wc -l < "$lab/nsd/nsd.log" | tr -d ' ')
    authority_control reload home.arpa.
    attempts=0
    while ! tail -n "+$((before_lines + 1))" "$lab/nsd/nsd.log" | grep -Eqi 'bad.*address|syntax error|invalid.*address|failed.*zone|cannot.*zone|could.*zone|zone.*error'; do
        attempts=$((attempts + 1))
        [[ $attempts -lt 100 ]]
        sleep 0.1
    done
    authority_unloaded
    printf 'RESULT\tauthority-native-invalid-unloads\tPASS\n'
    # Keep deliberate outage and repair inside the fault phase; retain every sample.
    authority_publish 6
    resolver_control flush_zone home.arpa.
    authority_phase repaired
    authority_observe repaired zone.6 2026100806 192.0.2.10
    printf 'RESULT\tauthority-repaired\tPASS\n'
    for index in 7 8 9 10 11 12 13 14; do
        phase="repeat-$((index - 6))"
        last=10
        if [[ $((index % 2)) = 1 ]]; then last=20; fi
        authority_phase "$phase"
        authority_publish "$index"
        authority_observe "$phase" "zone.$index" "$((2026100800 + index))" "192.0.2.$last"
    done
    printf 'RESULT\tauthority-repeated-publication\tPASS\n'
    touch "$lab/stop"
    wait "$probe_pid"
    probe_pid=
    if grep -Ei 'cannot increase|max open fds|too many open files|reducing' "$lab/resolver.log"; then exit 1; fi
    printf 'RESULT\tauthority-resolver-independent\tPASS\n'
}
