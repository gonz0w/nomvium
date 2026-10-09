#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Paired disposable research arms; not a production publisher or repair policy.
: "${mode:?}" "${lab:?}"
diagnostic_profile=legacy
diagnostic_verbosity=3
resolver_pid=${resolver_pid-}
case $mode in
    diagnostic-fresh) diagnostic_arm=fresh ;;
    diagnostic-repaired) diagnostic_arm=repaired ;;
    diagnostic-short-fresh) diagnostic_profile=short; diagnostic_arm=fresh ;;
    diagnostic-short-repaired) diagnostic_profile=short; diagnostic_arm=repaired ;;
    diagnostic-bounded-fresh) diagnostic_profile=bounded; diagnostic_arm=fresh ;;
    diagnostic-bounded-repaired) diagnostic_profile=bounded; diagnostic_arm=repaired ;;
    diagnostic-log3-first|diagnostic-log3-second) diagnostic_profile=logging; diagnostic_arm=fresh ;;
    diagnostic-log4-first|diagnostic-log4-second) diagnostic_profile=logging; diagnostic_arm=fresh; diagnostic_verbosity=4 ;;
    diagnostic-trace4) diagnostic_profile=tracing; diagnostic_arm=fresh; diagnostic_verbosity=4 ;;
    *) exit 1 ;;
esac
configure_diagnostic() {
    sed -e "s/verbosity: 1/verbosity: $diagnostic_verbosity/" -e '/verbosity: [34]/a\
    log-servfail: yes' "$lab/baseline.conf" > "$lab/diagnostic.next"
    mv "$lab/diagnostic.next" "$lab/baseline.conf"
    if [[ $diagnostic_profile = bounded ]]; then
        sed -e 's/outbound-msg-retry: 1/outbound-msg-retry: 5/' \
            -e 's/infra-cache-max-rtt: 500/infra-cache-max-rtt: 2000/' \
            -e '/verbosity: 3/a\
    discard-timeout: 5000' "$lab/baseline.conf" > "$lab/diagnostic.next"
        mv "$lab/diagnostic.next" "$lab/baseline.conf"
    fi
}
diagnostic_trace_start() {
    mkdir "$lab/trace"; chmod 700 "$lab/trace"
    printf 'pid\t%s\npoints\tci\nmax-raw-bytes\t8388608\nmax-text-bytes\t16777216\nmax-polls\t100\n' "$resolver_pid" > "$lab/trace/profile.tsv"
    for tool in ktrace kdump; do
        printf '%s-sha256\t%s\n' "$tool" "$(sha256 -q "/usr/bin/$tool")" >> "$lab/trace/profile.tsv"
    done
    ktrace -t ci -f "$lab/trace/native.ktrace" -p "$resolver_pid"
    trace_active=yes
    (
        attempts=0
        while [[ ! -f $lab/trace/stop ]]; do
            if [[ $(wc -c < "$lab/trace/native.ktrace") -ge 8388608 ]]; then
                printf 'size\n' > "$lab/trace/guard"
                break
            fi
            attempts=$((attempts + 1))
            if [[ $attempts -ge 100 ]]; then printf 'polls\n' > "$lab/trace/guard"; break; fi
            sleep 0.1
        done
        ktrace -c -f "$lab/trace/native.ktrace" -p "$resolver_pid"
    ) > "$lab/trace/watch.log" 2>&1 &
    trace_watch_pid=$!
}
diagnostic_trace_stop() {
    [[ $trace_active = yes && -n $trace_watch_pid ]]
    touch "$lab/trace/stop"
    wait "$trace_watch_pid"; trace_watch_pid=
    ktrace -c -f "$lab/trace/native.ktrace" -p "$resolver_pid"; trace_active=no
    [[ -s $lab/trace/native.ktrace && $(wc -c < "$lab/trace/native.ktrace") -lt 8388608 ]]
    if [[ -f $lab/trace/guard ]]; then
        [[ $(cat "$lab/trace/guard") = polls ]]
        printf 'stop\tpolls\n' >> "$lab/trace/profile.tsv"
    else printf 'stop\tcontroller\n' >> "$lab/trace/profile.tsv"; fi
    # Native decoding is bounded and retains all traced PIDs, not a filtered view.
    (ulimit -f 32768; kdump -H -T -n -d -x -m 128 -t ci -f "$lab/trace/native.ktrace") > "$lab/trace/kdump.log" 2> "$lab/trace/decode.log"
    [[ ! -s $lab/trace/decode.log && ! -s $lab/trace/watch.log ]]
    [[ $(wc -c < "$lab/trace/kdump.log") -lt 16777216 ]]
    printf 'raw-bytes\t%s\nraw-sha256\t%s\ntext-sha256\t%s\n' "$(wc -c < "$lab/trace/native.ktrace" | tr -d ' ')" "$(sha256 -q "$lab/trace/native.ktrace")" "$(sha256 -q "$lab/trace/kdump.log")" >> "$lab/trace/profile.tsv"
    openssl base64 -in "$lab/trace/native.ktrace" > "$lab/trace/native.ktrace.b64"
}
diagnostic_reset() {
    printf 'RESET\t%s\nCONTROL\tbefore\n' "$1" >> "$lab/diagnostic-reset.log"
    resolver_control dump_infra > "$lab/diagnostic-infra.before"
    [[ $(wc -l < "$lab/diagnostic-infra.before") -lt 2000 ]]
    cat "$lab/diagnostic-infra.before" >> "$lab/diagnostic-reset.log"
    resolver_control flush_infra all
    printf 'CONTROL\tafter\n' >> "$lab/diagnostic-reset.log"
    resolver_control dump_infra > "$lab/diagnostic-infra.after"
    [[ $(wc -l < "$lab/diagnostic-infra.after") -lt 2000 ]]
    # Only the initial reset is idle. Concurrent traffic can repopulate later.
    if [[ $1 = initial ]]; then [[ ! -s $lab/diagnostic-infra.after ]]; fi
    cat "$lab/diagnostic-infra.after" >> "$lab/diagnostic-reset.log"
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
    # Keep the original log-volume gate during collection as well as at completion.
    [[ $(wc -c < "$lab/resolver.log") -lt 16777216 ]]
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
    if [[ $diagnostic_profile != legacy ]]; then
        for option in discard-timeout unknown-server-time-limit; do
            printf '%s\t%s\n' "$option" "$(unbound-checkconf -o "$option" "$lab/unbound.conf")" >> "$lab/diagnostic-profile.tsv"
        done
        diagnostic_reset initial
    fi
    if [[ $diagnostic_profile = logging || $diagnostic_profile = tracing ]]; then
        for option in logfile use-syslog; do
            printf '%s\t%s\n' "$option" "$(unbound-checkconf -o "$option" "$lab/unbound.conf")" >> "$lab/diagnostic-profile.tsv"
        done
    fi
    # IPv4 UDP captures the fixed resolver-to-NSD stub, plus identifiable direct clients.
    tcpdump -n -i lo0 -s 4096 -c 15000 -w "$lab/diagnostic.pcap" 'ip and udp port 15454' > "$lab/diagnostic-capture.log" 2>&1 &
    diagnostic_capture_pid=$!
    attempts=0
    while ! grep -q 'listening on lo0' "$lab/diagnostic-capture.log"; do
        kill -0 "$diagnostic_capture_pid"
        attempts=$((attempts + 1)); [[ $attempts -lt 100 ]]; sleep 0.1
    done
    authority_prime_cache
    if [[ $diagnostic_profile = tracing ]]; then diagnostic_trace_start; fi
    authority_phase baseline
    /var/dns-lab-probe "$lab" authority > "$lab/authority-probe.log" 2>&1 &
    probe_pid=$!
    while [[ ! -f $lab/queries.jsonl ]]; do kill -0 "$probe_pid"; sleep 0.1; done
    diagnostic_snapshot baseline
    for index in 2 3 4 5; do
        authority_phase "history-$index"
        authority_publish "$index"
        diagnostic_snapshot "history-$index"
        if [[ $diagnostic_profile = tracing && $index = 2 ]]; then diagnostic_trace_stop; fi
    done
    authority_phase fault
    if [[ $diagnostic_arm = repaired ]]; then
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
    if [[ $diagnostic_profile = legacy ]]; then resolver_control flush_infra 127.0.0.1;
    else diagnostic_reset flush-infra; fi
    diagnostic_snapshot flush-infra
    diagnostic_cache flush-infra
    touch "$lab/stop"; wait "$probe_pid"; probe_pid=
    # Capture truncation or diagnostic loss invalidates this narrow comparison.
    sleep 2
    kill -0 "$diagnostic_capture_pid"
    kill -INT "$diagnostic_capture_pid"; wait "$diagnostic_capture_pid"; diagnostic_capture_pid=
    grep -Eq '^0 packets dropped by kernel$' "$lab/diagnostic-capture.log"
    [[ $(wc -c < "$lab/resolver.log") -lt 16777216 ]]
    printf 'RESULT\tdiagnostic-complete\tPASS\n'
}
