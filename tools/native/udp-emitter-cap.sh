#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# One private executable; standalone core controls, never resolver placement.
set -eu
umask 077
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 ]]
lab=$(mktemp -d /var/dns-lab-emitter.XXXXXXXX)
chmod 700 "$lab"
arms='absent-untraced off-traced on-traced on-untraced off-untraced'
files='profile.tsv probe.log owner-before.log owner-after.log watch.log guard.log decode.log kdump.log native.ktrace.b64'
probe_pid='' watch_pid='' active=no arm=''
for file in compiler.log compiler-version.log common.tsv; do : > "$lab/$file"; done
for name in $arms; do
    for file in $files; do : > "$lab/$name.$file"; done
done
owner() {
    ps -ww -p "$probe_pid" -o pid=,ppid=,user=,args= > "$lab/$arm.$1"
    awk -v pid="$probe_pid" -v parent="$$" -v exe="$lab/utrace-probe" -v dir="$lab" \
        '$1 == pid && $2 == parent && $3 == "_unbound" && $4 == exe && $5 == dir && NF == 5 { found++ } END { exit found != 1 }' "$lab/$arm.$1"
}
stop_trace() {
    typeset result=0
    if [[ -n $watch_pid ]]; then
        touch "$lab/$arm.stop"
        wait "$watch_pid" || result=1
        watch_pid=''
    fi
    if [[ $active = yes ]]; then
        if ktrace -c -f "$lab/$arm.native.ktrace"; then active=no; else result=1; fi
    fi
    return "$result"
}
cleanup() {
    typeset code=$?
    trap - EXIT HUP INT TERM
    set +e
    stop_trace || code=1
    exec 3>&-
    if [[ -n $probe_pid ]]; then
        if kill -0 "$probe_pid" 2>/dev/null; then
            ps -ww -p "$probe_pid" -o pid=,ppid= > "$lab/cleanup-owner"
            if awk -v pid="$probe_pid" -v parent="$$" '$1 == pid && $2 == parent {found++} END {exit found != 1}' "$lab/cleanup-owner"; then
                kill -KILL "$probe_pid" || code=1
            else code=1; fi
        fi
        wait "$probe_pid" 2>/dev/null
        probe_pid=''
    fi
    for name in $arms; do
        if [[ -f $lab/$name.native.ktrace ]]; then
            openssl base64 -in "$lab/$name.native.ktrace" > "$lab/$name.native.ktrace.b64" || code=1
        fi
    done
    for file in compiler.log compiler-version.log common.tsv; do
        printf 'BEGIN\t%s\n' "$file"; cat "$lab/$file"; printf 'END\t%s\n' "$file"
    done
    for name in $arms; do
        for file in $files; do
            printf 'BEGIN\t%s.%s\n' "$name" "$file"
            cat "$lab/$name.$file" || code=1
            printf 'END\t%s.%s\n' "$name" "$file"
        done
    done
    rm -rf "$lab"
    [[ ! -e $lab ]] || code=1
    rm -f /var/dns-lab-emitter.c /var/dns-lab-emitter.h
    [[ ! -e /var/dns-lab-emitter.c && ! -e /var/dns-lab-emitter.h ]] || code=1
    if [[ $code -eq 0 ]]; then printf 'RESULT\temitter-cleanup\tPASS\n'; fi
    exit "$code"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
await_line() {
    typeset attempts=0
    while ! grep -q "^$1" "$lab/$arm.probe.log"; do
        kill -0 "$probe_pid"
        attempts=$((attempts + 1)); [[ $attempts -lt 40 ]]
        sleep 0.1
    done
}
cp /var/dns-lab-emitter.c "$lab/probe.c"
cp /var/dns-lab-emitter.h "$lab/udp-probe-emitter.h"
cc --version > "$lab/compiler-version.log" 2>&1
(ulimit -f 4096; cc -std=c99 -O2 -Wall -Wextra -Werror -Wl,-z,now -o "$lab/utrace-probe" "$lab/probe.c") > "$lab/compiler.log" 2>&1
[[ ! -s $lab/compiler.log ]]
for file in probe.c udp-probe-emitter.h utrace-probe; do
    printf 'before:%s\t%s\n' "$file" "$(sha256 -q "$lab/$file")" >> "$lab/common.tsv"
done
for file in /usr/bin/cc /usr/bin/ktrace /usr/bin/kdump /usr/sbin/unbound /usr/sbin/unbound-checkconf /usr/sbin/unbound-control; do
    printf 'before:%s\t%s\n' "$file" "$(sha256 -q "$file")" >> "$lab/common.tsv"
done
for arm in $arms; do
    unset NOMVIUM_UDP_PROBE
    case $arm in
        absent-untraced) mode=absent; traced=no ;;
        off-traced) mode=off; traced=yes; export NOMVIUM_UDP_PROBE=off ;;
        on-traced) mode=on; traced=yes; export NOMVIUM_UDP_PROBE=on ;;
        on-untraced) mode=on; traced=no; export NOMVIUM_UDP_PROBE=on ;;
        off-untraced) mode=off; traced=no; export NOMVIUM_UDP_PROBE=off ;;
        *) exit 1 ;;
    esac
    printf 'parent\t%s\nlab\t%s\nmode\t%s\ntraced\t%s\nexecutable-sha256\t%s\n' \
        "$$" "$lab" "$mode" "$traced" "$(sha256 -q "$lab/utrace-probe")" > "$lab/$arm.profile.tsv"
    mkfifo "$lab/$arm.control.fifo"
    "$lab/utrace-probe" "$lab" < "$lab/$arm.control.fifo" > "$lab/$arm.probe.log" 2>&1 &
    probe_pid=$!
    exec 3> "$lab/$arm.control.fifo"
    await_line READY
    owner owner-before.log
    before=$(ps -p "$probe_pid" -o ktrace= | tr -d ' ')
    [[ $before = 0 ]]
    printf 'pid\t%s\nktrace-before\t%s\n' "$probe_pid" "$before" >> "$lab/$arm.profile.tsv"
    if [[ $traced = yes ]]; then
        ktrace -t cui -f "$lab/$arm.native.ktrace" -p "$probe_pid"
        active=yes
        (
            attempts=0
            while [[ ! -f $lab/$arm.stop ]]; do
                if [[ $(wc -c < "$lab/$arm.native.ktrace") -ge 8388608 ]]; then printf 'size\n' > "$lab/$arm.guard.log"; break; fi
                attempts=$((attempts + 1))
                if [[ $attempts -ge 100 ]]; then printf 'polls\n' > "$lab/$arm.guard.log"; break; fi
                sleep 0.1
            done
            ktrace -c -f "$lab/$arm.native.ktrace"
        ) > "$lab/$arm.watch.log" 2>&1 &
        watch_pid=$!
    fi
    printf a >&3
    await_line BATCHDONE
    stop_trace
    [[ ! -s $lab/$arm.watch.log && ! -s $lab/$arm.guard.log ]]
    owner owner-after.log
    after=$(ps -p "$probe_pid" -o ktrace= | tr -d ' ')
    [[ $after = 0 ]]
    printf 'ktrace-after\t%s\n' "$after" >> "$lab/$arm.profile.tsv"
    if [[ $traced = yes ]]; then
        bytes=$(wc -c < "$lab/$arm.native.ktrace" | tr -d ' ')
        hash=$(sha256 -q "$lab/$arm.native.ktrace")
        [[ $bytes -gt 0 && $bytes -lt 8388608 ]]
    else bytes=0; hash=absent; [[ ! -e $lab/$arm.native.ktrace ]]; fi
    printf 'raw-bytes\t%s\nraw-sha256\t%s\n' "$bytes" "$hash" >> "$lab/$arm.profile.tsv"
    printf c >&3
    exec 3>&-
    finished_pid=$probe_pid
    if wait "$probe_pid"; then probe_pid=''; else probe_pid=''; exit 1; fi
    if ps -p "$finished_pid" -o pid= > "$lab/after-reap"; then exit 1; fi
    [[ ! -s $lab/after-reap ]]
    printf 'reaped\t%s\n' "$finished_pid" >> "$lab/$arm.profile.tsv"
    if [[ $traced = yes ]]; then
        [[ $(wc -c < "$lab/$arm.native.ktrace") -eq $bytes && $(sha256 -q "$lab/$arm.native.ktrace") = "$hash" ]]
        (ulimit -f 32768; kdump -H -T -n -d -x -m 128 -t cui -f "$lab/$arm.native.ktrace") > "$lab/$arm.kdump.log" 2> "$lab/$arm.decode.log"
        [[ ! -s $lab/$arm.decode.log && $(wc -c < "$lab/$arm.kdump.log") -lt 16777216 ]]
        printf 'post-clear-bytes\t%s\npost-clear-sha256\t%s\ntext-sha256\t%s\n' \
            "$(wc -c < "$lab/$arm.native.ktrace" | tr -d ' ')" "$(sha256 -q "$lab/$arm.native.ktrace")" \
            "$(sha256 -q "$lab/$arm.kdump.log")" >> "$lab/$arm.profile.tsv"
    else printf 'post-clear-bytes\t0\npost-clear-sha256\tabsent\ntext-sha256\tabsent\n' >> "$lab/$arm.profile.tsv"; fi
    printf 'RESULT\temitter-%s\tPASS\n' "$arm"
done
for file in probe.c udp-probe-emitter.h utrace-probe; do
    printf 'after:%s\t%s\n' "$file" "$(sha256 -q "$lab/$file")" >> "$lab/common.tsv"
done
for file in /usr/bin/cc /usr/bin/ktrace /usr/bin/kdump /usr/sbin/unbound /usr/sbin/unbound-checkconf /usr/sbin/unbound-control; do
    printf 'after:%s\t%s\n' "$file" "$(sha256 -q "$file")" >> "$lab/common.tsv"
done
printf 'RESULT\temitter-identities\tPASS\n'
