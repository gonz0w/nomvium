#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Controlled unsigned peer and bounded profile matrix, only in the snapshot guest.
: "${lab:?}" "${mode:?}"
discard_timeout=
case $mode in
    retry-1-500) retries=1; max_rtt=500 ;;
    retry-5-500) retries=5; max_rtt=500 ;;
    retry-1-2000) retries=1; max_rtt=2000 ;;
    retry-5-2000) retries=5; max_rtt=2000 ;;
    retry-discard-1900) retries=5; max_rtt=2000; discard_timeout=1900 ;;
    retry-discard-5000) retries=5; max_rtt=2000; discard_timeout=5000 ;;
    *) exit 1 ;;
esac
configure_retry() {
    sed -e 's/verbosity: 1/verbosity: 3/' -e '/verbosity: 3/a\
    log-servfail: yes' -e "s/outbound-msg-retry: 1/outbound-msg-retry: $retries/" \
        -e "s/infra-cache-max-rtt: 500/infra-cache-max-rtt: $max_rtt/" \
        -e '/local-zone: "test." nodefault/a\
    domain-insecure: "retry.test."' "$lab/baseline.conf" > "$lab/retry.next"
    cat >> "$lab/retry.next" <<'EOF'
stub-zone:
    name: "retry.test."
    stub-addr: 127.0.0.1@15554
    stub-first: no
EOF
    mv "$lab/retry.next" "$lab/baseline.conf"
    # Preserve the baseline's native default in the first arm; retain protection
    # with a longer bounded deadline only in the second disposable arm.
    if [[ $discard_timeout = 5000 ]]; then
        sed '/verbosity: 3/a\
    discard-timeout: 5000' "$lab/baseline.conf" > "$lab/retry.next"
        mv "$lab/retry.next" "$lab/baseline.conf"
    fi
}
run_retry() {
    : "${resolver_pid:?}" "${fixture_user:?}"
    resolver_conf_hash=$(sha256 -q "$lab/unbound.conf")
    printf 'arm\t%s\nconfig-sha256\t%s\n' "$mode" "$resolver_conf_hash" > "$lab/retry-profile.tsv"
    for option in verbosity log-servfail outbound-msg-retry infra-cache-min-rtt infra-cache-max-rtt val-max-restart; do
        printf '%s\t%s\n' "$option" "$(unbound-checkconf -o "$option" "$lab/unbound.conf")" >> "$lab/retry-profile.tsv"
    done
    if [[ -n $discard_timeout ]]; then
        for option in discard-timeout unknown-server-time-limit; do
            printf '%s\t%s\n' "$option" "$(unbound-checkconf -o "$option" "$lab/unbound.conf")" >> "$lab/retry-profile.tsv"
        done
        [[ $(unbound-checkconf -o discard-timeout "$lab/unbound.conf") = "$discard_timeout" ]]
        [[ $(unbound-checkconf -o unknown-server-time-limit "$lab/unbound.conf") = 376 ]]
        tcpdump -n -i lo0 -s 4096 -c 15000 -w "$lab/client-udp.pcap" 'udp port 15353' > "$lab/client-udp-capture.log" 2>&1 &
        client_capture_pid=$!
        attempts=0
        while ! grep -q 'listening on lo0' "$lab/client-udp-capture.log"; do
            kill -0 "$client_capture_pid"
            attempts=$((attempts + 1)); [[ $attempts -lt 100 ]]; sleep 0.1
        done
    fi
    tcpdump -n -i lo0 -s 4096 -c 15000 -w "$lab/diagnostic.pcap" 'ip and udp port 15554' > "$lab/diagnostic-capture.log" 2>&1 &
    diagnostic_capture_pid=$!
    attempts=0
    while ! grep -q 'listening on lo0' "$lab/diagnostic-capture.log"; do
        kill -0 "$diagnostic_capture_pid"
        attempts=$((attempts + 1)); [[ $attempts -lt 100 ]]; sleep 0.1
    done
    /var/dns-lab-probe "$lab" retry > "$lab/retry-probe.log" 2>&1 &
    probe_pid=$!
    wait_retry() {
        attempts=0
        while [[ ! -f $lab/$1 || $(cat "$lab/$1") != "$2" ]]; do
            kill -0 "$probe_pid"
            attempts=$((attempts + 1)); [[ $attempts -lt 600 ]]; sleep 0.05
        done
    }
    sequence=0
    for round in 1 2; do
        [[ $round = 1 || $round = 2 ]]
        for stream in udp4 tcp4 udp6 tcp6; do
            for scenario in immediate delay-250 delay-750 drop-first blackhole cached-recovery flushed-recovery; do
                sequence=$((sequence + 1))
                wait_retry retry-pending "$sequence"
                reset=yes
                if [[ $scenario = cached-recovery ]]; then reset=no; fi
                printf 'OBSERVATION\t%s\nCONTROL\tbefore\n' "$sequence" >> "$lab/retry-infra.log"
                unbound-control -c "$lab/unbound.conf" dump_infra > "$lab/retry-infra.before"
                [[ $(wc -l < "$lab/retry-infra.before") -lt 2000 ]]
                cat "$lab/retry-infra.before" >> "$lab/retry-infra.log"
                if [[ $reset = yes ]]; then
                    unbound-control -c "$lab/unbound.conf" flush_zone retry.test.
                    # IP-only flush matches port 53, not this high-port fixture.
                    # Empty only this disposable resolver's infrastructure cache.
                    unbound-control -c "$lab/unbound.conf" flush_infra all
                fi
                printf 'CONTROL\tafter\n' >> "$lab/retry-infra.log"
                unbound-control -c "$lab/unbound.conf" dump_infra > "$lab/retry-infra.after"
                [[ $(wc -l < "$lab/retry-infra.after") -lt 2000 ]]
                if [[ $reset = yes ]]; then [[ ! -s $lab/retry-infra.after ]]; fi
                cat "$lab/retry-infra.after" >> "$lab/retry-infra.log"
                printf '%s\t%s\t%s\t%s\t%s\n' "$sequence" "$stream" "$scenario" "$reset" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$lab/retry-events.tsv"
                printf '%s\n' "$sequence" > "$lab/retry-go.next"
                mv "$lab/retry-go.next" "$lab/retry-go"
                wait_retry retry-done "$sequence"
                [[ $(cat "$lab/state/unbound.pid") = "$resolver_pid" ]]
                kill -0 "$resolver_pid"
                [[ $(sha256 -q "$lab/unbound.conf") = "$resolver_conf_hash" ]]
                [[ $(ps -p "$resolver_pid" -o uid= | tr -d ' ') = $(id -u "$fixture_user") ]]
                fstat -p "$resolver_pid" > "$lab/retry.fstat"
                fds=$(awk '$4 ~ /^[0-9]+[*]?$/ {n++} END {print n+0}' "$lab/retry.fstat")
                rss=$(ps -p "$resolver_pid" -o rss= | tr -d ' ')
                [[ $fds -gt 0 && $rss -gt 0 ]]
                printf '%s\t%s\t%s\n' "$sequence" "$fds" "$rss" >> "$lab/resources.tsv"
            done
        done
    done
    wait "$probe_pid"; probe_pid=
    [[ $(awk '/info: start of service \(unbound / {n++} END {print n+0}' "$lab/resolver.log") = 1 ]]
    if grep -Ei 'cannot increase|max open fds|too many open files|reducing.*(ports|fds)' "$lab/resolver.log"; then exit 1; fi
    # Drain the native BPF read-timeout buffer after the peer's final packet.
    # Exact peer-write/capture matching remains a required host postcondition.
    sleep 2
    kill -0 "$diagnostic_capture_pid"
    kill -INT "$diagnostic_capture_pid"; wait "$diagnostic_capture_pid"; diagnostic_capture_pid=
    grep -Eq '^0 packets dropped by kernel$' "$lab/diagnostic-capture.log"
    if [[ -n $client_capture_pid ]]; then
        kill -0 "$client_capture_pid"
        kill -INT "$client_capture_pid"; wait "$client_capture_pid"; client_capture_pid=
        grep -Eq '^0 packets dropped by kernel$' "$lab/client-udp-capture.log"
    fi
    [[ $(wc -c < "$lab/resolver.log") -lt 16777216 ]]
    printf 'RESULT\tretry-complete\tPASS\n'
}
