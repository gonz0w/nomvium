#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Disposable standalone capability. No daemon, account or base service changes.
set -eu
umask 077
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 ]]
lab=$(mktemp -d /var/dns-lab-usertrace.XXXXXXXX)
chmod 700 "$lab"
probe_pid='' watch_pid='' active=no
for file in profile.tsv compiler.log compiler-version.log probe.log owner-before.log owner-after.log watch.log guard.log decode.log kdump.log; do
    : > "$lab/$file"
done
owner() {
    ps -ww -p "$probe_pid" -o pid=,ppid=,user=,args= > "$lab/$1"
    awk -v pid="$probe_pid" -v parent="$$" -v exe="$lab/utrace-probe" -v dir="$lab" \
        '$1 == pid && $2 == parent && $3 == "_unbound" && $4 == exe && $5 == dir && NF == 5 { found++ } END { exit found != 1 }' "$lab/$1"
}
stop_trace() {
    typeset result=0
    if [[ -n $watch_pid ]]; then
        touch "$lab/stop"
        wait "$watch_pid" || result=1
        watch_pid=
    fi
    if [[ $active = yes ]]; then
        if ktrace -c -f "$lab/native.ktrace"; then active=no; else result=1; fi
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
            # A direct child remains ours until reaped; never signal another PID.
            ps -ww -p "$probe_pid" -o pid=,ppid= > "$lab/cleanup-owner"
            if awk -v pid="$probe_pid" -v parent="$$" '$1 == pid && $2 == parent {found++} END {exit found != 1}' "$lab/cleanup-owner"; then
                kill -KILL "$probe_pid" || code=1
            else
                code=1
            fi
        fi
        wait "$probe_pid" 2>/dev/null
        probe_pid=
    fi
    # Preserve partial raw traces even when compilation, collection or decoding fails.
    if [[ -f $lab/native.ktrace ]]; then
        openssl base64 -in "$lab/native.ktrace" > "$lab/native.ktrace.b64" || code=1
    else
        : > "$lab/native.ktrace.b64"
    fi
    for file in profile.tsv compiler.log compiler-version.log probe.log owner-before.log owner-after.log watch.log guard.log decode.log kdump.log native.ktrace.b64; do
        printf 'BEGIN\t%s\n' "$file"
        cat "$lab/$file" || code=1
        printf 'END\t%s\n' "$file"
    done
    rm -rf "$lab"
    [[ ! -e $lab ]] || code=1
    rm -f /var/dns-lab-usertrace.c
    [[ ! -e /var/dns-lab-usertrace.c ]] || code=1
    if [[ $code -eq 0 ]]; then printf 'RESULT\tusertrace-cleanup\tPASS\n'; fi
    exit "$code"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
await_line() {
    typeset attempts=0
    while ! grep -q "^$1" "$lab/probe.log"; do
        kill -0 "$probe_pid"
        attempts=$((attempts + 1)); [[ $attempts -lt 40 ]]
        sleep 0.1
    done
}
cp /var/dns-lab-usertrace.c "$lab/probe.c"
cc --version > "$lab/compiler-version.log" 2>&1
cc -std=c99 -O2 -Wall -Wextra -Werror -Wl,-z,now -o "$lab/utrace-probe" "$lab/probe.c" > "$lab/compiler.log" 2>&1
[[ ! -s $lab/compiler.log ]]
printf 'source-sha256\t%s\nexecutable-sha256\t%s\ncc-sha256\t%s\nktrace-sha256\t%s\nkdump-sha256\t%s\n' \
    "$(sha256 -q "$lab/probe.c")" "$(sha256 -q "$lab/utrace-probe")" "$(sha256 -q /usr/bin/cc)" \
    "$(sha256 -q /usr/bin/ktrace)" "$(sha256 -q /usr/bin/kdump)" > "$lab/profile.tsv"
printf 'parent\t%s\nlab\t%s\npoints\tcui\nmax-polls\t100\nmax-raw-bytes\t8388608\nmax-text-bytes\t16777216\n' "$$" "$lab" >> "$lab/profile.tsv"
mkfifo "$lab/control.fifo"
"$lab/utrace-probe" "$lab" < "$lab/control.fifo" > "$lab/probe.log" 2>&1 &
probe_pid=$!
exec 3> "$lab/control.fifo"
await_line READY
owner owner-before.log
before=$(ps -p "$probe_pid" -o ktrace= | tr -d ' ')
[[ $before = 0 ]]
printf 'pid\t%s\nktrace-before\t%s\n' "$probe_pid" "$before" >> "$lab/profile.tsv"
ktrace -t cui -f "$lab/native.ktrace" -p "$probe_pid"
active=yes
(
    attempts=0
    while [[ ! -f $lab/stop ]]; do
        if [[ $(wc -c < "$lab/native.ktrace") -ge 8388608 ]]; then printf 'size\n' > "$lab/guard.log"; break; fi
        attempts=$((attempts + 1))
        if [[ $attempts -ge 100 ]]; then printf 'polls\n' > "$lab/guard.log"; break; fi
        sleep 0.1
    done
    ktrace -c -f "$lab/native.ktrace"
) > "$lab/watch.log" 2>&1 &
watch_pid=$!
printf a >&3
await_line BATCHDONE
stop_trace
[[ ! -s $lab/watch.log && ! -s $lab/guard.log ]]
owner owner-after.log
after=$(ps -p "$probe_pid" -o ktrace= | tr -d ' ')
[[ $after = 0 ]]
bytes=$(wc -c < "$lab/native.ktrace" | tr -d ' ')
hash=$(sha256 -q "$lab/native.ktrace")
[[ $bytes -gt 0 && $bytes -lt 8388608 ]]
printf 'ktrace-after\t%s\nraw-bytes\t%s\nraw-sha256\t%s\n' "$after" "$bytes" "$hash" >> "$lab/profile.tsv"
printf c >&3
exec 3>&-
finished_pid=$probe_pid
if wait "$probe_pid"; then probe_pid=; else probe_pid=; exit 1; fi
if ps -p "$finished_pid" -o pid= > "$lab/after-reap"; then exit 1; fi
[[ ! -s $lab/after-reap ]]
printf 'reaped\t%s\npost-clear-bytes\t%s\npost-clear-sha256\t%s\n' "$finished_pid" \
    "$(wc -c < "$lab/native.ktrace" | tr -d ' ')" "$(sha256 -q "$lab/native.ktrace")" >> "$lab/profile.tsv"
[[ $(wc -c < "$lab/native.ktrace") -eq $bytes && $(sha256 -q "$lab/native.ktrace") = "$hash" ]]
(ulimit -f 32768; kdump -H -T -n -d -x -m 128 -t cui -f "$lab/native.ktrace") > "$lab/kdump.log" 2> "$lab/decode.log"
[[ ! -s $lab/decode.log && $(wc -c < "$lab/kdump.log") -lt 16777216 ]]
printf 'text-sha256\t%s\n' "$(sha256 -q "$lab/kdump.log")" >> "$lab/profile.tsv"
printf 'RESULT\tusertrace-collected\tPASS\n'
