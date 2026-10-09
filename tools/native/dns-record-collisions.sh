#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Sourced only inside the owned disposable research fixture.
: "${mode:?}" "${lab:?}"
authority_pid=${authority_pid-}
resolver_pid=${resolver_pid-}
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 && $mode = record-collisions ]]
[[ $lab = /var/dns-lab-continuity.* && -d /var/dns-lab-records ]]
prepare_records() {
    for file in record-zone.1 record-zone.2 record-zone.3 record-zone.4 record-zone.5 record-zone.6 candidate.cname-a candidate.cname-aaaa candidate.cname-txt candidate.multiple-cname candidate.apex-cname candidate.case-conflict candidate.wildcard-conflict candidate.invalid-address candidate.duplicate candidate.ttl-mismatch candidate.cname-cycle candidate.outside-owner; do
        [[ -f /var/dns-lab-records/$file && ! -L /var/dns-lab-records/$file ]]
        cp "/var/dns-lab-records/$file" "$lab/$file"
        chmod 644 "$lab/$file"
        printf 'FILE\t%s\n' "$file" >> "$lab/record-corpus.log"
        cat "$lab/$file" >> "$lab/record-corpus.log"
    done
    for index in 1 2 3 4 5 6; do nsd-checkzone home.arpa. "$lab/record-zone.$index"; done
    cp "$lab/record-zone.1" "$lab/data/home.zone"
    touch "$lab/record-validation.log" "$lab/record-types.log" "$lab/record-serial.log" "$lab/record-observations.tsv"
}
record_query() {
    name=$1
    kind=$2
    printf 'QUERY\t%s:%s:%s:%s\n' "$phase" "$stream" "$name" "$kind" >> "$lab/record-types.log"
    if [[ $transport = tcp* ]]; then
        dig "$address" +tcp -p "$port" "$name" "$kind" +time=2 +tries=1 +noall +comments +question +answer +authority >> "$lab/record-types.log"
    else
        dig "$address" -p "$port" "$name" "$kind" +time=2 +tries=1 +noall +comments +question +answer +authority >> "$lab/record-types.log"
    fi
}
record_types() {
    for port in 15454 15353; do
        prefix=nsd
        if [[ $port = 15353 ]]; then prefix=resolver; fi
        for transport in udp4 tcp4 udp6 tcp6; do
            stream="$prefix-$transport"
            address=@127.0.0.1
            if [[ $transport = *6 ]]; then address=@::1; fi
            for kind in A AAAA CNAME; do record_query switch.home.arpa. "$kind"; done
            record_query new.wild.home.arpa. A
            record_query occupied.wild.home.arpa. A
            record_query new.branch.wild.home.arpa. A
        done
    done
}
record_observe() {
    phase=$1
    disk_index=$2
    served_index=$3
    cmp -s "$lab/record-zone.$disk_index" "$lab/data/home.zone"
    wait_authority_serial "$((2026100900 + served_index))"
    printf 'SERIAL\t%s\n' "$phase" >> "$lab/record-serial.log"
    cat "$lab/zone-status" "$lab/soa-observed" >> "$lab/record-serial.log"
    [[ $(sha256 -q "$lab/nsd.conf") = "$record_nsd_hash" ]]
    [[ $(sha256 -q "$lab/unbound.conf") = "$record_resolver_hash" ]]
    starts=$(awk '/info: start of service \(unbound / {n++} END {print n+0}' "$lab/resolver.log")
    [[ $starts = 1 ]]
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$phase" "$disk_index" "$(sha256 -q "$lab/data/home.zone")" \
        "$((2026100900 + served_index))" "$authority_pid" "$resolver_pid" "$record_nsd_hash" "$record_resolver_hash" "$starts" >> "$lab/record-observations.tsv"
    case $phase in candidate-*) ;; *) record_types ;; esac
    authority_collect "$phase"
}
record_publish() {
    index=$1
    cp "$lab/record-zone.$index" "$lab/record-candidate"
    chmod 644 "$lab/record-candidate"
    nsd-checkzone home.arpa. "$lab/record-candidate"
    mv "$lab/record-candidate" "$lab/data/home.zone"
    authority_control reload home.arpa.
    wait_authority_serial "$((2026100900 + index))"
    resolver_control flush_zone home.arpa.
}
record_cut() {
    cut=$1
    index=$2
    rm -f "$lab/record-ready" "$lab/record-block"
    mkfifo "$lab/record-block"
    /bin/ksh "$lab/record-publisher" "$cut" "$index" &
    controller_pid=$!
    attempts=0
    while [[ ! -f $lab/record-ready ]]; do
        kill -0 "$controller_pid"
        attempts=$((attempts + 1)); [[ $attempts -lt 100 ]]; sleep 0.1
    done
    kill -KILL "$controller_pid"
    if wait "$controller_pid"; then return 1; else code=$?; fi
    [[ $code = 137 ]]
    if kill -0 "$controller_pid" 2>/dev/null; then return 1; fi
    printf 'CUT\t%s\t%s\t%s\n' "$cut" "$controller_pid" "$code" >> "$lab/record-profile.tsv"
    controller_pid=
    rm -f "$lab/record-block"
}
run_records() {
    record_nsd_hash=$(sha256 -q "$lab/nsd.conf")
    record_resolver_hash=$(sha256 -q "$lab/unbound.conf")
    cp "$lab/nsd.conf" "$lab/record-nsd.conf"
    cp "$lab/unbound.conf" "$lab/record-unbound.conf"
    printf 'nsd-version\t%s\nnsd-pid\t%s\nnsd-config\t%s\nresolver-config\t%s\n' \
        "$(nsd -v 2>&1 | head -1)" "$authority_pid" "$record_nsd_hash" "$record_resolver_hash" > "$lab/record-profile.tsv"
    cat > "$lab/record-publisher" <<EOF_PUBLISHER
#!/bin/ksh
set -eu
cut=\$1
index=\$2
cp "$lab/record-zone.\$index" "$lab/record-candidate"
chmod 644 "$lab/record-candidate"
nsd-checkzone home.arpa. "$lab/record-candidate"
if [[ \$cut != prepare ]]; then mv "$lab/record-candidate" "$lab/data/home.zone"; fi
if [[ \$cut = acklost ]]; then
    nsd-control -c "$lab/nsd.conf" reload home.arpa.
    attempts=0
    while [[ \$(dig @127.0.0.1 -p 15454 home.arpa SOA +short +time=1 +tries=1 | awk '{print \$3}') != \$((2026100900 + index)) ]]; do
        attempts=\$((attempts + 1)); [[ \$attempts -lt 100 ]]; sleep 0.1
    done
fi
touch "$lab/record-ready"
read -r blocked < "$lab/record-block"
EOF_PUBLISHER
    resolver_control flush_zone home.arpa.
    authority_phase baseline
    /var/dns-lab-probe "$lab" authority > "$lab/record-probe.log" 2>&1 &
    probe_pid=$!
    while [[ ! -f $lab/queries.jsonl ]]; do kill -0 "$probe_pid"; sleep 0.1; done
    record_observe baseline 1 1
    for candidate in cname-a cname-aaaa cname-txt multiple-cname apex-cname case-conflict wildcard-conflict invalid-address duplicate ttl-mismatch cname-cycle outside-owner; do
        authority_phase "candidate-$candidate"
        if nsd-checkzone home.arpa. "$lab/candidate.$candidate" > "$lab/record-check" 2>&1; then exit_code=0; else exit_code=$?; fi
        [[ $exit_code = 0 || $exit_code = 1 ]]
        {
            printf 'CANDIDATE\t%s\nEXIT\t%s\n' "$candidate" "$exit_code"
            cat "$lab/record-check"
        } >> "$lab/record-validation.log"
        # Classify all candidates, including accepted hazards, without publishing.
        record_observe "candidate-$candidate" 1 1
    done
    authority_phase prepared-cut
    record_cut prepare 2
    record_observe prepared-cut 1 1
    authority_phase cname-published
    record_publish 2
    record_observe cname-published 2 2
    authority_phase published-cut
    record_cut published 3
    resolver_control flush_zone home.arpa.
    record_observe published-cut 3 2
    authority_phase address-recovered
    authority_control reload home.arpa.
    wait_authority_serial 2026100903
    resolver_control flush_zone home.arpa.
    record_observe address-recovered 3 3
    authority_phase acklost-cut
    record_cut acklost 4
    resolver_control flush_zone home.arpa.
    record_observe acklost-cut 4 4
    authority_phase acklost-recovered
    authority_control reload home.arpa.
    wait_authority_serial 2026100904
    resolver_control flush_zone home.arpa.
    record_observe acklost-recovered 4 4
    authority_phase wildcard-cname
    record_publish 5
    record_observe wildcard-cname 5 5
    authority_phase restored-address
    record_publish 6
    record_observe restored-address 6 6
    touch "$lab/stop"; wait "$probe_pid"; probe_pid=
    printf 'RESULT\trecord-collision-complete\tPASS\n'
}
