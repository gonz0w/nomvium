#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Capability first: trace one owned serving worker, no zone mutation during trace.
: "${mode:?}" "${lab:?}"
authority_pid=${authority_pid-}
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 && $mode = nsd-cap ]]
[[ $lab = /var/dns-lab-continuity.* ]]

prepare_nsd_cap() {
    write_authority_zone "$lab/data/home.zone" 2026100801 10
    index=1
    while [[ $index -le 2000 ]]; do
        printf 'bulk IN AAAA 2001:db8:1::%x\n' "$index" >> "$lab/data/home.zone"
        index=$((index + 1))
    done
    nsd-checkzone home.arpa. "$lab/data/home.zone" > "$lab/nsd-cap-validation.log" 2>&1
    cp "$lab/data/home.zone" "$lab/nsd-cap-zone"
}
cap_wait() {
    attempts=0
    while [[ ! -f $lab/$1 || $(cat "$lab/$1") != "$2" ]]; do
        kill -0 "$probe_pid"
        attempts=$((attempts + 1)); [[ $attempts -lt 150 ]]
        sleep 0.1
    done
}
cap_event() {
    printf '%s\t%s\t%s\n' "$stream" "$1" "$(/var/dns-lab-probe "$lab" nsd-cap-stamp)" >> "$lab/nsd-cap-events.tsv"
}
cap_owner() {
    ps -ww -p "$authority_pid" -o pid=,ppid=,user=,args= > "$lab/cap-root"
    # NSD's originally launched process becomes xfrd; its child is main.
    ps -axww -o pid=,ppid=,user=,args= > "$lab/cap-processes"
    {
        printf 'SELECT\t%s\n' "$1"
        cat "$lab/cap-root"
        awk -v parent="$authority_pid" '$2 == parent {print}' "$lab/cap-processes"
    } >> "$lab/nsd-cap-selection.log"
    awk -v parent="$authority_pid" \
        '$2 == parent && $3 == "_nsd" && $4 == "nsd:" && $5 == "main" && $6 == "(nsd)" && NF == 6 {print}' "$lab/cap-processes" > "$lab/cap-main"
    [[ $(wc -l < "$lab/cap-main") -eq 1 ]]
    found_main=$(awk '{print $1}' "$lab/cap-main")
    if [[ -n $nsd_cap_main ]]; then [[ $found_main = "$nsd_cap_main" ]]; fi
    nsd_cap_main=$found_main
    awk -v parent="$nsd_cap_main" '$2 == parent {print}' "$lab/cap-processes" >> "$lab/nsd-cap-selection.log"
    awk -v parent="$nsd_cap_main" \
        '$2 == parent && $3 == "_nsd" && $4 == "nsd:" && $5 == "server" && $6 == "1" && $7 == "(nsd)" && NF == 7 {print}' "$lab/cap-processes" > "$lab/cap-worker"
    [[ $(wc -l < "$lab/cap-worker") -eq 1 ]]
    found=$(awk '{print $1}' "$lab/cap-worker")
    if [[ -n $nsd_cap_pid ]]; then [[ $found = "$nsd_cap_pid" ]]; fi
    nsd_cap_pid=$found
    kill -0 "$nsd_cap_pid"
    printf 'OWNER\t%s\n' "$1" >> "$lab/nsd-cap-owner.log"
    cat "$lab/cap-root" "$lab/cap-main" "$lab/cap-worker" >> "$lab/nsd-cap-owner.log"
}
cap_trace_stop() {
    typeset cap_stop_code=0
    if [[ -n $nsd_cap_watch ]]; then
        touch "$lab/cap-stop"
        wait "$nsd_cap_watch" || cap_stop_code=1
        nsd_cap_watch=
    fi
    if [[ $nsd_cap_active = yes ]]; then
        if ktrace -c -f "$lab/nsd-cap.ktrace" -p "$nsd_cap_pid"; then nsd_cap_active=no; else cap_stop_code=1; fi
    fi
    return "$cap_stop_code"
}
run_nsd_cap() {
    touch "$lab/nsd-cap-owner.log" "$lab/nsd-cap-events.tsv"
    cap_owner before
    cp "$lab/nsd.conf" "$lab/nsd-cap-nsd.conf"
    cp "$lab/unbound.conf" "$lab/nsd-cap-unbound.conf"
    printf 'nsd-version\t%s\ntcp-timeout\t%s\nlaunch\t%s\nmaster\t%s\nworker\t%s\nnsd-config\t%s\nresolver-config\t%s\nzone\t%s\npoints\tci\nmax-polls\t150\nmax-raw-bytes\t8388608\nmax-text-bytes\t16777216\n' \
        "$(nsd -v 2>&1 | head -1)" "$(nsd-checkconf -o tcp-timeout "$lab/nsd.conf")" \
        "$authority_pid" "$nsd_cap_main" "$nsd_cap_pid" "$(sha256 -q "$lab/nsd.conf")" "$(sha256 -q "$lab/unbound.conf")" \
        "$(sha256 -q "$lab/data/home.zone")" > "$lab/nsd-cap-profile.tsv"
    for tool in ktrace kdump; do
        printf '%s-sha256\t%s\n' "$tool" "$(sha256 -q "/usr/bin/$tool")" >> "$lab/nsd-cap-profile.tsv"
    done
    : > "$lab/nsd-cap-sysctl.log"
    for setting in net.inet.tcp.sendspace net.inet.tcp.recvspace; do
        if sysctl -n "$setting" > "$lab/cap-setting-value" 2> "$lab/cap-setting-error"; then
            setting_code=0
            setting_value=$(cat "$lab/cap-setting-value")
        else
            setting_code=$?
            [[ $setting_code -eq 1 && ! -s $lab/cap-setting-value ]]
            setting_value=unavailable
        fi
        {
            printf '%s\t%s\n%s-exit\t%s\n' "$setting" "$setting_value" "$setting" "$setting_code"
        } >> "$lab/nsd-cap-profile.tsv"
        awk -v setting="$setting" '{printf "%s\t%s\n", setting, $0}' "$lab/cap-setting-error" >> "$lab/nsd-cap-sysctl.log"
    done
    printf 'ktrace-before\t%s\n' "$(ps -p "$nsd_cap_pid" -o ktrace= | tr -d ' ')" >> "$lab/nsd-cap-profile.tsv"
    ktrace -t ci -f "$lab/nsd-cap.ktrace" -p "$nsd_cap_pid"
    nsd_cap_active=yes
    (
        attempts=0
        while [[ ! -f $lab/cap-stop ]]; do
            if [[ $(wc -c < "$lab/nsd-cap.ktrace") -ge 8388608 ]]; then printf 'size\n' > "$lab/cap-guard"; break; fi
            attempts=$((attempts + 1))
            if [[ $attempts -ge 150 ]]; then printf 'polls\n' > "$lab/cap-guard"; break; fi
            sleep 0.1
        done
        ktrace -c -f "$lab/nsd-cap.ktrace" -p "$nsd_cap_pid"
    ) > "$lab/nsd-cap-watch.log" 2>&1 &
    nsd_cap_watch=$!
    /var/dns-lab-probe "$lab" nsd-cap > "$lab/nsd-cap-probe.log" 2>&1 &
    probe_pid=$!
    for stream in tcp4 tcp6; do
        printf '%s\n' "$stream" > "$lab/nsd-cap-arm.next"; mv "$lab/nsd-cap-arm.next" "$lab/nsd-cap-arm"
        cap_wait nsd-cap-pending "$stream"
        sleep 1
        printf '%s\n' "$stream" > "$lab/nsd-cap-ready.next"; mv "$lab/nsd-cap-ready.next" "$lab/nsd-cap-ready"
        cap_wait nsd-cap-barrier "$stream"
        cap_event CONTROL_STARTED
        authority_control status >> "$lab/nsd-cap-control.log"
        cap_event CONTROL_COMPLETED
        printf '%s\n' "$stream" > "$lab/nsd-cap-release.next"; mv "$lab/nsd-cap-release.next" "$lab/nsd-cap-release"
        cap_wait nsd-cap-done "$stream"
    done
    wait "$probe_pid"; probe_pid=
    cap_trace_stop
    [[ ! -f $lab/cap-guard && ! -s $lab/nsd-cap-watch.log ]]
    [[ -s $lab/nsd-cap.ktrace && $(wc -c < "$lab/nsd-cap.ktrace") -lt 8388608 ]]
    (ulimit -f 32768; kdump -H -T -n -d -x -m 128 -t ci -f "$lab/nsd-cap.ktrace") > "$lab/nsd-cap-kdump.log" 2> "$lab/nsd-cap-decode.log"
    [[ ! -s $lab/nsd-cap-decode.log && $(wc -c < "$lab/nsd-cap-kdump.log") -lt 16777216 ]]
    printf 'raw-bytes\t%s\nraw-sha256\t%s\ntext-sha256\t%s\nktrace-after\t%s\n' \
        "$(wc -c < "$lab/nsd-cap.ktrace" | tr -d ' ')" "$(sha256 -q "$lab/nsd-cap.ktrace")" \
        "$(sha256 -q "$lab/nsd-cap-kdump.log")" "$(ps -p "$nsd_cap_pid" -o ktrace= | tr -d ' ')" >> "$lab/nsd-cap-profile.tsv"
    openssl base64 -in "$lab/nsd-cap.ktrace" > "$lab/nsd-cap.ktrace.b64"
    cmp -s "$lab/data/home.zone" "$lab/nsd-cap-zone"
    cmp -s "$lab/nsd.conf" "$lab/nsd-cap-nsd.conf"
    cmp -s "$lab/unbound.conf" "$lab/nsd-cap-unbound.conf"
    cap_owner after
    wait_authority_serial 2026100801
    cat "$lab/soa-observed" > "$lab/nsd-cap-soa.log"
    dig @127.0.0.1 -p 15454 router.home.arpa A +noall +comments +answer +time=2 +tries=1 > "$lab/nsd-cap-direct.log"
    [[ $(dig @127.0.0.1 -p 15454 router.home.arpa A +short +time=2 +tries=1) = 192.0.2.10 ]]
    printf 'RESULT\tnsd-cap-trials\tPASS\n'
}
