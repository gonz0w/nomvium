#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Synthetic filesystem qualification in a disposable guest, never a source apply.
set -eu
umask 077
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 && $(id -g) = 0 ]]
[[ $# = 1 && $1 = +([0-9a-f]) && ${#1} = 64 ]]
expected=$1
input=/var/dns-lab-research-copy-tests
[[ -f $input && ! -L $input && $(stat -f '%Lp:%u:%g:%l' "$input") = 700:0:0:1 ]]
[[ $(sha256 -q "$input") = "$expected" ]]
lab=$(mktemp -d /var/dns-lab-research-copy.XXXXXXXX)
chmod 700 "$lab"
pid='' mask=''
for file in profile.tsv tests-022.log tests-077.log owners.tsv guard.log; do : > "$lab/$file"; done
owner() {
    ps -ww -p "$pid" -o pid=,ppid=,uid=,gid=,args= > "$lab/owner-current" || return 1
    awk -v pid="$pid" -v parent="$$" -v exe="$lab/copy-tests" \
        '$1 == pid && $2 == parent && $3 == 0 && $4 == 0 && $5 == exe && $6 == "-test.v" && $7 == "-test.run=^Test(Prepare|Ownership)" && $8 == "-test.timeout=180s" && NF == 8 {found++} END {exit found != 1}' "$lab/owner-current"
}
cleanup() {
    typeset code=$?
    trap - EXIT HUP INT TERM
    set +e
    if [[ -n $pid ]]; then
        if kill -0 "$pid" 2>/dev/null; then
            # Signal only the still-owned direct child with the exact executable.
            if owner; then kill -KILL "$pid" || code=1; else code=1; fi
        fi
        wait "$pid" 2>/dev/null
        pid=''
    fi
    # Export capped partial evidence even after timeout, native failure or drift.
    for file in profile.tsv tests-022.log tests-077.log owners.tsv guard.log; do
        printf 'BEGIN\t%s\n' "$file"
        dd if="$lab/$file" bs=4096 count=1024 2>/dev/null || code=1
        printf 'END\t%s\n' "$file"
    done
    rm -rf "$lab"
    rm -f "$input"
    [[ ! -e $lab && ! -L $lab && ! -e $input && ! -L $input ]] || code=1
    if [[ $code -eq 0 ]]; then printf 'RESULT\tresearch-copy-cleanup\tPASS\n'; fi
    exit "$code"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cp "$input" "$lab/copy-tests"
chmod 700 "$lab/copy-tests"
printf 'platform\t%s\nuid\t0\ngid\t0\nparent\t%s\nlab\t%s\nmax-polls\t1000\npoll-seconds\t0.2\nmax-log-bytes\t4194304\nfile-limit-blocks\t65536\ntest-timeout\t180s\nmasks\t022,077\nexecutable-before\t%s\n' \
    "$(uname -srm)" "$$" "$lab" "$(sha256 -q "$lab/copy-tests")" > "$lab/profile.tsv"
[[ $(sha256 -q "$lab/copy-tests") = "$expected" ]]
for binary in unbound unbound-control unbound-checkconf; do
    printf 'stock-before-%s\t%s\n' "$binary" "$(sha256 -q "/usr/sbin/$binary")" >> "$lab/profile.tsv"
done
for mask in 022 077; do
    mkdir "$lab/tmp-$mask"
    chmod 700 "$lab/tmp-$mask"
    (
        umask "$mask"
        export TMPDIR="$lab/tmp-$mask"
        # OpenBSD ksh uses 512-byte blocks; the largest sparse fixture is 16 MiB+1.
        ulimit -f 65536
        exec "$lab/copy-tests" -test.v '-test.run=^Test(Prepare|Ownership)' -test.timeout=180s
    ) > "$lab/tests-$mask.log" 2>&1 &
    pid=$!
    attempts=0
    until owner; do
        attempts=$((attempts + 1)); [[ $attempts -lt 40 ]]
        kill -0 "$pid"
        sleep 0.05
    done
    awk -v mask="$mask" '{printf "OWNER\t%s\t%s\t%s\t%s\t%s\t%s %s %s %s\n", mask, $1, $2, $3, $4, $5, $6, $7, $8}' "$lab/owner-current" >> "$lab/owners.tsv"
    polls=0
    while kill -0 "$pid" 2>/dev/null; do
        bytes=$(wc -c < "$lab/tests-$mask.log" | tr -d '[:space:]')
        if [[ $bytes -gt 4194304 || $polls -ge 1000 ]]; then
            printf 'LIMIT\t%s\t%s\t%s\n' "$mask" "$polls" "$bytes" >> "$lab/guard.log"
            exit 1
        fi
        polls=$((polls + 1))
        sleep 0.2
    done
    status=0
    wait "$pid" || status=$?
    [[ -z $(ps -p "$pid" -o pid=) ]]
    printf 'REAP\t%s\t%s\n' "$mask" "$pid" >> "$lab/owners.tsv"
    pid=''
    bytes=$(wc -c < "$lab/tests-$mask.log" | tr -d '[:space:]')
    printf 'RUN\t%s\t%s\t%s\t%s\n' "$mask" "$polls" "$bytes" "$status" >> "$lab/guard.log"
    [[ $status -eq 0 && $bytes -le 4194304 && -z $(ls -A "$lab/tmp-$mask") ]]
    printf 'TMP\t%s\tEMPTY\n' "$mask" >> "$lab/owners.tsv"
    printf 'RESULT\tresearch-copy-%s\tPASS\n' "$mask"
done
printf 'executable-after\t%s\n' "$(sha256 -q "$lab/copy-tests")" >> "$lab/profile.tsv"
[[ $(sha256 -q "$lab/copy-tests") = "$expected" && $(sha256 -q "$input") = "$expected" ]]
for binary in unbound unbound-control unbound-checkconf; do
    printf 'stock-after-%s\t%s\n' "$binary" "$(sha256 -q "/usr/sbin/$binary")" >> "$lab/profile.tsv"
done
