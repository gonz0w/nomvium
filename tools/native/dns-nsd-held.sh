#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Research only: held partial client frames through single-zone publication cuts.
: "${mode:?}" "${lab:?}"
authority_pid=${authority_pid-}
resolver_pid=${resolver_pid-}
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 && $mode = nsd-held ]]
[[ $lab = /var/dns-lab-continuity.* ]]

held_wait() {
    key=$1
    expected=$2
    attempts=0
    while [[ ! -f $lab/$key || $(cat "$lab/$key") != "$expected" ]]; do
        kill -0 "$probe_pid"
        attempts=$((attempts + 1))
        [[ $attempts -lt 150 ]]
        sleep 0.1
    done
}
held_event() {
    printf '%s\t%s\t%s\n' "$token" "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$lab/nsd-held-events.tsv"
}
held_observe() {
    stage=$1
    disk_serial=$2
    disk_last=$3
    served=$4
    served_last=$5
    cmp -s "$lab/data/home.zone" "$lab/held-zone.$disk_serial"
    wait_authority_serial "$served"
    {
        printf 'OBSERVATION\t%s-%s\n' "$token" "$stage"
        cat "$lab/zone-status" "$lab/soa-observed"
        printf 'DIRECT\n'
        dig @127.0.0.1 -p 15454 router.home.arpa A +noall +comments +answer +time=2 +tries=1
        printf 'RESOLVER\n'
        dig @127.0.0.1 -p 15353 router.home.arpa A +noall +comments +answer +time=2 +tries=1
    } >> "$lab/nsd-held-direct.log"
    [[ $(dig @127.0.0.1 -p 15454 router.home.arpa A +short +time=2 +tries=1) = "192.0.2.$served_last" ]]
    [[ $(dig @127.0.0.1 -p 15353 router.home.arpa A +short +time=2 +tries=1) = "192.0.2.$served_last" ]]
    kill -0 "$authority_pid"
    [[ $(cat "$lab/state/unbound.pid") = "$resolver_pid" ]]
    [[ $(sha256 -q "$lab/unbound.conf") = "$held_resolver_hash" ]]
    [[ $(sha256 -q "$lab/nsd.conf") = "$held_nsd_hash" ]]
    starts=$(awk '/info: start of service \(unbound / {n++} END {print n+0}' "$lab/resolver.log")
    [[ $starts = 1 ]]
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$token" "$stage" "$disk_serial" "192.0.2.$disk_last" "$(sha256 -q "$lab/data/home.zone")" \
        "$served" "192.0.2.$served_last" "$authority_pid" "$resolver_pid" "$held_nsd_hash" "$held_resolver_hash" "$starts" \
        >> "$lab/nsd-held-observations.tsv"
}
held_zone() {
    write_authority_zone "$lab/held-zone.$1" "$1" "$2"
    nsd-checkzone home.arpa. "$lab/held-zone.$1" >> "$lab/nsd-held-validation.log" 2>&1
    printf 'FILE\t%s\n' "$1" >> "$lab/nsd-held-corpus.log"
    cat "$lab/held-zone.$1" >> "$lab/nsd-held-corpus.log"
}
held_cut() {
    rm -f "$lab/held-ready" "$lab/held-block"
    mkfifo "$lab/held-block"
    # Inputs are fixed fixture modes/paths and generated integer serials only.
    /bin/ksh "$lab/held-publisher" "$operation" "$next_serial" &
    controller_pid=$!
    attempts=0
    while [[ ! -f $lab/held-ready ]]; do
        kill -0 "$controller_pid"
        attempts=$((attempts + 1))
        [[ $attempts -lt 100 ]]
        sleep 0.1
    done
    kill -KILL "$controller_pid"
    if wait "$controller_pid"; then return 1; else cut_code=$?; fi
    [[ $cut_code = 137 ]]
    if kill -0 "$controller_pid" 2>/dev/null; then return 1; fi
    printf '%s\tKILLED\t%s\t%s\n' "$token" "$controller_pid" "$cut_code" >> "$lab/nsd-held-profile.tsv"
    controller_pid=
    rm -f "$lab/held-block"
}
run_nsd_held() {
    touch "$lab/nsd-held-events.tsv" "$lab/nsd-held-observations.tsv" "$lab/nsd-held-corpus.log" "$lab/nsd-held-validation.log"
    cp "$lab/nsd.conf" "$lab/nsd-held-nsd.conf"
    cp "$lab/unbound.conf" "$lab/nsd-held-unbound.conf"
    held_resolver_hash=$(sha256 -q "$lab/unbound.conf")
    held_nsd_hash=$(sha256 -q "$lab/nsd.conf")
    printf 'nsd-version\t%s\ntcp-timeout\t%s\nnsd-pid\t%s\nnsd-config\t%s\nresolver-config\t%s\n' \
        "$(nsd -v 2>&1 | head -1)" "$(nsd-checkconf -o tcp-timeout "$lab/nsd.conf")" \
        "$authority_pid" "$held_nsd_hash" "$held_resolver_hash" > "$lab/nsd-held-profile.tsv"
    cat > "$lab/held-publisher" <<EOF_PUBLISHER
#!/bin/ksh
set -eu
operation=\$1
serial=\$2
cp "$lab/held-zone.\$serial" "$lab/authority-candidate"
chmod 644 "$lab/authority-candidate"
nsd-checkzone home.arpa. "$lab/authority-candidate" >/dev/null 2>&1
if [[ \$operation != prepare-kill ]]; then mv "$lab/authority-candidate" "$lab/data/home.zone"; fi
if [[ \$operation = acklost-kill ]]; then
    nsd-control -c "$lab/nsd.conf" reload home.arpa.
    attempts=0
    while [[ \$(dig @127.0.0.1 -p 15454 home.arpa SOA +short +time=1 +tries=1 | awk '{print \$3}') != \$serial ]]; do
        attempts=\$((attempts + 1))
        [[ \$attempts -lt 100 ]]
        sleep 0.1
    done
fi
touch "$lab/held-ready"
read -r blocked < "$lab/held-block"
EOF_PUBLISHER
    current_serial=2026100801
    current_last=10
    held_zone "$current_serial" "$current_last"
    /var/dns-lab-probe "$lab" nsd-held > "$lab/nsd-held-probe.log" 2>&1 &
    probe_pid=$!
    sequence=0
    for operation in baseline reload prepare-kill published-kill acklost-kill rejected; do
        for round in 1 2 3 4 5 6 7 8; do
            for stream in tcp4 tcp6; do
                sequence=$((sequence + 1))
                token="$operation-$stream-$round"
                next_serial=$((2026100801 + sequence))
                next_last=20
                if [[ $current_last = 20 ]]; then next_last=10; fi
                held_zone "$next_serial" "$next_last"
                printf '%s\n' "$token" > "$lab/nsd-held-arm.next"
                mv "$lab/nsd-held-arm.next" "$lab/nsd-held-arm"
                held_wait nsd-held-pending "$token"
                held_event PENDING
                disk_serial=$current_serial
                disk_last=$current_last
                served=$current_serial
                served_last=$current_last
                case $operation in
                    baseline) authority_control status ;;
                    reload)
                        cp "$lab/held-zone.$next_serial" "$lab/authority-candidate"
                        chmod 644 "$lab/authority-candidate"
                        nsd-checkzone home.arpa. "$lab/authority-candidate" >> "$lab/nsd-held-validation.log" 2>&1
                        mv "$lab/authority-candidate" "$lab/data/home.zone"
                        authority_control reload home.arpa.
                        disk_serial=$next_serial; disk_last=$next_last; served=$next_serial; served_last=$next_last ;;
                    prepare-kill|published-kill|acklost-kill)
                        held_cut
                        if [[ $operation != prepare-kill ]]; then disk_serial=$next_serial; disk_last=$next_last; fi
                        if [[ $operation = acklost-kill ]]; then served=$next_serial; served_last=$next_last; fi ;;
                    rejected)
                        if nsd-checkzone home.arpa. "$lab/bad.zone" >> "$lab/nsd-held-validation.log" 2>&1; then exit 1; fi
                        printf '%s\tREJECTED\n' "$token" >> "$lab/nsd-held-profile.tsv" ;;
                esac
                held_observe control "$disk_serial" "$disk_last" "$served" "$served_last"
                held_event CONTROL_OBSERVED
                case $operation in
                    prepare-kill)
                        cp "$lab/held-zone.$next_serial" "$lab/authority-candidate"
                        chmod 644 "$lab/authority-candidate"
                        nsd-checkzone home.arpa. "$lab/authority-candidate" >> "$lab/nsd-held-validation.log" 2>&1
                        mv "$lab/authority-candidate" "$lab/data/home.zone"
                        authority_control reload home.arpa. ;;
                    published-kill|acklost-kill) authority_control reload home.arpa. ;;
                esac
                if [[ $operation != baseline && $operation != rejected ]]; then current_serial=$next_serial; current_last=$next_last; fi
                held_observe recovery "$current_serial" "$current_last" "$current_serial" "$current_last"
                held_event RECOVERY_OBSERVED
                held_event RELEASE
                printf '%s\n' "$token" > "$lab/nsd-held-release.next"
                mv "$lab/nsd-held-release.next" "$lab/nsd-held-release"
                held_wait nsd-held-done "$token"
                held_event DONE
            done
        done
    done
    wait "$probe_pid"
    probe_pid=
    printf 'RESULT\tnsd-held-trials\tPASS\n'
}
