#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Paired disposable research arms; not a production publisher or repair policy.
: "${mode:?}" "${lab:?}"
[[ $mode = diagnostic-fresh || $mode = diagnostic-repaired ]]
configure_diagnostic() {
    sed -e 's/verbosity: 1/verbosity: 3/' -e '/verbosity: 3/a\
    log-servfail: yes' "$lab/baseline.conf" > "$lab/diagnostic.next"
    mv "$lab/diagnostic.next" "$lab/baseline.conf"
}
diagnostic_cache() {
    printf 'CACHE\t%s\n' "$1" >> "$lab/diagnostic-cache.log"
    for command in dump_cache dump_infra stats_noreset; do
        printf 'CONTROL\t%s\n' "$command" >> "$lab/diagnostic-cache.log"
        resolver_control "$command" > "$lab/control.$command"
        [[ $(wc -l < "$lab/control.$command") -lt 3000 ]]
        cat "$lab/control.$command" >> "$lab/diagnostic-cache.log"
    done
}
diagnostic_snapshot() {
    snapshot_phase=$1
    {
        printf 'OBSERVATION\t%s\n' "$snapshot_phase"
        printf 'FILE\t%s\n' "$(sha256 -q "$lab/data/home.zone")"
        authority_control zonestatus home.arpa.
    } >> "$lab/diagnostic-observations.log"
    for port in 15454 15353; do
        for type in SOA A; do
            name=home.arpa
            if [[ $type = A ]]; then name=router.home.arpa; fi
            printf 'QUERY\t%s\t%s\n' "$port" "$type" >> "$lab/diagnostic-observations.log"
            dig @127.0.0.1 -p "$port" "$name" "$type" +tries=1 +time=2 +noall +comments +answer >> "$lab/diagnostic-observations.log"
        done
    done
    [[ $(sha256 -q "$lab/unbound.conf") = "$resolver_conf_hash" ]]
    [[ $(awk '/info: start of service \(unbound / {n++} END {print n+0}' "$lab/resolver.log") = 1 ]]
    authority_collect "$snapshot_phase"
}
run_diagnostic() {
    : "${authority_pid:?}" "${resolver_pid:?}" "${fixture_user:?}"
    nsd -v 2>&1
    resolver_conf_hash=$(sha256 -q "$lab/unbound.conf")
    printf 'unbound-config-sha256\t%s\nnsd-master-pid\t%s\n' "$resolver_conf_hash" "$authority_pid" >> "$lab/authority-profile.tsv"
    printf 'arm\t%s\n' "$mode" > "$lab/diagnostic-profile.tsv"
    for option in verbosity log-servfail outbound-msg-retry infra-cache-min-rtt infra-cache-max-rtt val-max-restart; do
        printf '%s\t%s\n' "$option" "$(unbound-checkconf -o "$option" "$lab/unbound.conf")" >> "$lab/diagnostic-profile.tsv"
    done
    # IPv4 UDP captures the fixed resolver-to-NSD stub, plus identifiable direct clients.
    tcpdump -n -i lo0 -s 4096 -c 15000 -w "$lab/diagnostic.pcap" 'ip and udp port 15454' > "$lab/diagnostic-capture.log" 2>&1 &
    diagnostic_capture_pid=$!
    attempts=0
    while ! grep -q 'listening on lo0' "$lab/diagnostic-capture.log"; do
        kill -0 "$diagnostic_capture_pid"
        attempts=$((attempts + 1)); [[ $attempts -lt 100 ]]; sleep 0.1
    done
    authority_prime_cache
    authority_phase baseline
    /var/dns-lab-probe "$lab" authority > "$lab/authority-probe.log" 2>&1 &
    probe_pid=$!
    while [[ ! -f $lab/queries.jsonl ]]; do kill -0 "$probe_pid"; sleep 0.1; done
    diagnostic_snapshot baseline
    for index in 2 3 4 5; do
        authority_phase "history-$index"
        authority_publish "$index"
        diagnostic_snapshot "history-$index"
    done
    authority_phase fault
    if [[ $mode = diagnostic-repaired ]]; then
        cp "$lab/bad.zone" "$lab/authority-candidate"
        chmod 644 "$lab/authority-candidate"
        mv "$lab/authority-candidate" "$lab/data/home.zone"
        authority_control reload home.arpa.
        attempts=0
        while :; do
            served_serial > "$lab/serial-after-invalid"
            if grep -q 'status: SERVFAIL,' "$lab/soa-observed"; then break; fi
            attempts=$((attempts + 1)); [[ $attempts -lt 100 ]]; sleep 0.1
        done
    fi
    diagnostic_snapshot fault
    diagnostic_cache fault
    # Retain the repair interval in the fault phase, as in the preceding experiment.
    authority_publish 6
    resolver_control flush_zone home.arpa.
    authority_phase repaired
    diagnostic_snapshot repaired
    diagnostic_cache repaired
    for index in 7 8 9 10 11 12 13 14; do
        authority_phase "update-$((index - 6))"
        authority_publish "$index"
        diagnostic_snapshot "update-$((index - 6))"
    done
    diagnostic_cache after-updates
    authority_phase flush-zone
    resolver_control flush_zone home.arpa.
    diagnostic_snapshot flush-zone
    diagnostic_cache flush-zone
    authority_phase flush-infra
    resolver_control flush_infra 127.0.0.1
    diagnostic_snapshot flush-infra
    diagnostic_cache flush-infra
    touch "$lab/stop"; wait "$probe_pid"; probe_pid=
    # Capture truncation or diagnostic loss invalidates this narrow comparison.
    kill -0 "$diagnostic_capture_pid"
    kill -INT "$diagnostic_capture_pid"; wait "$diagnostic_capture_pid"; diagnostic_capture_pid=
    grep -Eq '^0 packets dropped by kernel$' "$lab/diagnostic-capture.log"
    [[ $(wc -c < "$lab/resolver.log") -lt 16777216 ]]
    printf 'RESULT\tdiagnostic-complete\tPASS\n'
}
