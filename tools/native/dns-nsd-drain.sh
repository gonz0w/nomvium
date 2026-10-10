#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Isolated research: fresh owned NSD per trial, never a live publication helper.
: "${mode:?}" "${lab:?}"
authority_pid=${authority_pid-}
resolver_pid=${resolver_pid-}
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 && $mode = nsd-drain ]]
[[ $lab = /var/dns-lab-continuity.* ]]

prepare_nsd_drain() {
    for generation in 1 2; do
        write_authority_zone "$lab/nsd-drain-zone.$generation" "$((2026100800 + generation))" "$((generation * 10))"
        index=1
        while [[ $index -le 2000 ]]; do
            printf 'bulk IN AAAA 2001:db8:%x::%x\n' "$generation" "$index" >> "$lab/nsd-drain-zone.$generation"
            index=$((index + 1))
        done
        nsd-checkzone home.arpa. "$lab/nsd-drain-zone.$generation" > "$lab/nsd-drain-validation.$generation" 2>&1
    done
    cp "$lab/nsd-drain-zone.1" "$lab/data/home.zone"
    mkdir "$lab/nsd-drain"
}
drain_mark() {
    printf '%s\n' "$token" > "$lab/$1.next"; mv "$lab/$1.next" "$lab/$1"
}
drain_wait() {
    attempts=0
    while [[ ! -f $lab/$1 || $(cat "$lab/$1") != "$token" ]]; do
        kill -0 "$probe_pid"
        attempts=$((attempts + 1)); [[ $attempts -lt 150 ]]
        sleep 0.1
    done
}
drain_event() {
    printf '%s\t%s\n' "$1" "$(/var/dns-lab-probe "$lab" nsd-cap-stamp)" >> "$drain_trial/events.tsv"
}
drain_owner() {
    ps -ww -p "$authority_pid" -o pid=,ppid=,user=,args= > "$drain_trial/root"
    ps -axww -o pid=,ppid=,user=,args= > "$lab/drain-processes"
    awk -v parent="$authority_pid" \
        '$2 == parent && $3 == "_nsd" && $4 == "nsd:" && $5 == "main" && $6 == "(nsd)" && NF == 6 {print}' "$lab/drain-processes" > "$drain_trial/main"
    [[ $(wc -l < "$drain_trial/main") -eq 1 ]]
    drain_main=$(awk '{print $1}' "$drain_trial/main")
    awk -v parent="$drain_main" \
        '$2 == parent && $3 == "_nsd" && $4 == "nsd:" && $5 == "server" && $6 == "1" && $7 == "(nsd)" && NF == 7 {print}' "$lab/drain-processes" > "$drain_trial/worker"
    [[ $(wc -l < "$drain_trial/worker") -eq 1 ]]
    drain_pid=$(awk '{print $1}' "$drain_trial/worker")
    cat "$drain_trial/root" "$drain_trial/main" "$drain_trial/worker" > "$drain_trial/owner.log"
    [[ $(ps -p "$drain_pid" -o ktrace= | tr -d ' ') = 0 ]]
    printf 'launch\t%s\nmain\t%s\nworker\t%s\nktrace-before\t0\n' "$authority_pid" "$drain_main" "$drain_pid" >> "$drain_trial/profile.tsv"
}
drain_stop_trace() {
    typeset drain_stop_code=0
    if [[ -n $drain_watch ]]; then
        touch "$drain_trial/stop"
        wait "$drain_watch" || drain_stop_code=1
        drain_watch=
    fi
    if [[ $drain_active = yes ]]; then
        # This private file was attached to exactly one worker without inheritance.
        # File-scoped clearing also works after that worker exits; never target a reused PID.
        if ktrace -c -f "$drain_trial/native.ktrace"; then drain_active=no; else drain_stop_code=1; fi
    fi
    return "$drain_stop_code"
}
drain_export() {
    for file in nsd-drain.jsonl nsd-drain-profile.tsv nsd-drain-nsd.conf nsd-drain-unbound.conf nsd-drain-zone.1 nsd-drain-zone.2 nsd-drain-validation.1 nsd-drain-validation.2 nsd-drain-probe.log; do
        if [[ -f $lab/$file ]]; then printf 'BEGIN\t%s\n' "$file"; cat "$lab/$file"; printf 'END\t%s\n' "$file"; fi
    done
    for number in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48; do
        directory="$lab/nsd-drain/$number"
        if [[ -f $directory/native.ktrace && ! -f $directory/native.ktrace.b64 ]]; then openssl base64 -in "$directory/native.ktrace" > "$directory/native.ktrace.b64"; fi
        for file in profile.tsv events.tsv owner.log after-owner.log reset.log native.ktrace.b64 kdump.log decode.log watch.log control.log validation.log before-soa.log before-a.log after-soa.log after-a.log; do
            if [[ -f $directory/$file ]]; then
                printf 'BEGIN\tnsd-drain/%s/%s\n' "$number" "$file"
                cat "$directory/$file"
                printf 'END\tnsd-drain/%s/%s\n' "$number" "$file"
            fi
        done
    done
}
drain_observe() {
    stage=$1
    generation=$2
    cmp -s "$lab/data/home.zone" "$lab/nsd-drain-zone.$generation"
    wait_authority_serial "$((2026100800 + generation))"
    cat "$lab/soa-observed" > "$drain_trial/$stage-soa.log"
    dig @127.0.0.1 -p 15454 router.home.arpa A +noall +comments +answer +time=2 +tries=1 > "$drain_trial/$stage-a.log"
    [[ $(dig @127.0.0.1 -p 15454 router.home.arpa A +short +time=2 +tries=1) = "192.0.2.$((generation * 10))" ]]
    cmp -s "$lab/nsd.conf" "$lab/nsd-drain-nsd.conf"
    cmp -s "$lab/unbound.conf" "$lab/nsd-drain-unbound.conf"
    [[ $(cat "$lab/state/unbound.pid") = "$resolver_pid" ]]
    printf '%s-disk\t%s\n%s-disk-sha256\t%s\n' "$stage" "$generation" "$stage" "$(sha256 -q "$lab/data/home.zone")" >> "$drain_trial/profile.tsv"
}
run_nsd_drain() {
    cp "$lab/nsd.conf" "$lab/nsd-drain-nsd.conf"
    cp "$lab/unbound.conf" "$lab/nsd-drain-unbound.conf"
    printf 'nsd-version\t%s\ntcp-timeout\t%s\nnsd-config\t%s\nresolver-config\t%s\nzone-1\t%s\nzone-2\t%s\nktrace-sha256\t%s\nkdump-sha256\t%s\npoints\tci\nmax-polls\t150\nmax-raw-bytes\t8388608\nmax-text-bytes\t16777216\nmax-total-trace-bytes\t16777216\nsequence-seconds\t480\n' \
        "$(nsd -v 2>&1 | head -1)" "$(nsd-checkconf -o tcp-timeout "$lab/nsd.conf")" \
        "$(sha256 -q "$lab/nsd.conf")" "$(sha256 -q "$lab/unbound.conf")" \
        "$(sha256 -q "$lab/nsd-drain-zone.1")" "$(sha256 -q "$lab/nsd-drain-zone.2")" \
        "$(sha256 -q /usr/bin/ktrace)" "$(sha256 -q /usr/bin/kdump)" > "$lab/nsd-drain-profile.tsv"
    drain_started=$(date +%s)
    drain_total=0
    /var/dns-lab-probe "$lab" nsd-drain > "$lab/nsd-drain-probe.log" 2>&1 &
    probe_pid=$!
    sequence=0
    for operation in status publish reject; do
        for reader in prompt delayed; do
            for round in 1 2 3 4; do
                for stream in tcp4 tcp6; do
                    sequence=$((sequence + 1))
                    [[ $(($(date +%s) - drain_started)) -lt 480 ]]
                    token="$operation-$reader-$stream-$round"
                    drain_trial="$lab/nsd-drain/$sequence"
                    mkdir "$drain_trial"
                    touch "$drain_trial/events.tsv" "$drain_trial/control.log" "$drain_trial/validation.log" "$drain_trial/watch.log" "$drain_trial/reset.log"
                    drain_reset=initial
                    if [[ $sequence -gt 1 ]]; then
                        stop_authority
                        if [[ -n $drain_pid ]]; then
                            attempts=0
                            while kill -0 "$drain_pid" 2>/dev/null && [[ $attempts -lt 100 ]]; do attempts=$((attempts + 1)); sleep 0.1; done
                            if kill -0 "$drain_pid" 2>/dev/null; then exit 1; fi
                            drain_pid=
                        fi
                        if dig @127.0.0.1 -p 15454 router.home.arpa A +short +time=1 +tries=1 > "$drain_trial/reset.log" 2>&1; then exit 1; else reset_code=$?; fi
                        [[ $reset_code = 9 ]]
                        drain_reset=udp-port-unavailable
                        cp "$lab/nsd-drain-zone.1" "$lab/data/home.zone"
                        start_authority
                    fi
                    drain_event TRIAL_STARTED
                    printf 'token\t%s\nreset\t%s\n' "$token" "$drain_reset" > "$drain_trial/profile.tsv"
                    drain_observe before 1
                    drain_owner
                    ktrace -t ci -f "$drain_trial/native.ktrace" -p "$drain_pid"
                    drain_active=yes
                    (
                        attempts=0
                        while [[ ! -f $drain_trial/stop ]]; do
                            if [[ $(wc -c < "$drain_trial/native.ktrace") -ge 8388608 ]]; then printf 'size\n' > "$drain_trial/guard"; break; fi
                            attempts=$((attempts + 1))
                            if [[ $attempts -ge 150 ]]; then printf 'polls\n' > "$drain_trial/guard"; break; fi
                            sleep 0.1
                        done
                        ktrace -c -f "$drain_trial/native.ktrace"
                    ) > "$drain_trial/watch.log" 2>&1 &
                    drain_watch=$!
                    drain_mark nsd-drain-arm
                    drain_wait nsd-drain-pending
                    sleep 1
                    drain_mark nsd-drain-ready
                    drain_wait nsd-drain-barrier
                    drain_event CONTROL_STARTED
                    served_generation=1
                    case $operation in
                        status) authority_control status >> "$drain_trial/control.log" ;;
                        publish)
                            cp "$lab/nsd-drain-zone.2" "$lab/drain-candidate"
                            nsd-checkzone home.arpa. "$lab/drain-candidate" >> "$drain_trial/validation.log" 2>&1
                            mv "$lab/drain-candidate" "$lab/data/home.zone"
                            authority_control reload home.arpa. >> "$drain_trial/control.log"
                            served_generation=2 ;;
                        reject)
                            if nsd-checkzone home.arpa. "$lab/bad.zone" >> "$drain_trial/validation.log" 2>&1; then exit 1; else rejected_code=$?; fi
                            printf 'rejected-exit\t%s\n' "$rejected_code" >> "$drain_trial/profile.tsv" ;;
                    esac
                    drain_event CONTROL_COMPLETED
                    drain_observe after "$served_generation"
                    drain_event FRESH_STATE_OBSERVED
                    if [[ $reader = delayed ]]; then sleep 5; fi
                    drain_event RELEASE
                    drain_mark nsd-drain-release
                    drain_wait nsd-drain-response-done
                    drain_event RESPONSE_DONE
                    sleep 0.1
                    drain_stop_trace
                    [[ ! -f $drain_trial/guard && ! -s $drain_trial/watch.log ]]
                    if kill -0 "$drain_pid" 2>/dev/null; then
                        ps -ww -p "$drain_pid" -o pid=,ppid=,user=,args= > "$drain_trial/after-owner.log"
                        drain_after=$(ps -p "$drain_pid" -o ktrace= | tr -d ' ')
                        [[ $drain_after = 0 ]]
                    else drain_after=gone; drain_pid=; : > "$drain_trial/after-owner.log"; fi
                    printf 'ktrace-after\t%s\nraw-bytes\t%s\nraw-sha256\t%s\n' \
                        "$drain_after" "$(wc -c < "$drain_trial/native.ktrace" | tr -d ' ')" "$(sha256 -q "$drain_trial/native.ktrace")" >> "$drain_trial/profile.tsv"
                    (ulimit -f 32768; kdump -H -T -n -d -x -m 128 -t ci -f "$drain_trial/native.ktrace") > "$drain_trial/kdump.log" 2> "$drain_trial/decode.log"
                    [[ ! -s $drain_trial/decode.log && $(wc -c < "$drain_trial/kdump.log") -lt 16777216 ]]
                    printf 'text-sha256\t%s\n' "$(sha256 -q "$drain_trial/kdump.log")" >> "$drain_trial/profile.tsv"
                    drain_total=$((drain_total + $(wc -c < "$drain_trial/native.ktrace") + $(wc -c < "$drain_trial/kdump.log")))
                    [[ $drain_total -lt 16777216 ]]
                    drain_event TRACE_STOPPED
                    drain_mark nsd-drain-fresh-arm
                    drain_wait nsd-drain-done
                    drain_event TRIAL_DONE
                done
            done
        done
    done
    wait "$probe_pid"; probe_pid=
    [[ $(($(date +%s) - drain_started)) -lt 480 ]]
    printf 'RESULT\tnsd-drain-trials\tPASS\n'
}
