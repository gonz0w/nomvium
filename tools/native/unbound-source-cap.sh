#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Owned disposable source preparation, with a separately selected private build gate.
set -eu
umask 077
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 ]]
input=/var/dns-lab-source-input
lab=$(mktemp -d /var/dns-lab-source.XXXXXXXX)
chmod 700 "$lab"
build=0 serving=0 serving_root='' official_copy=0 diagnostic_build=0 startup=0 startup_root='' traced=0
failure_profile='' driver_status=0 failure_postconditions=0
[[ $# -le 1 ]]
case ${1:-} in '' ) ;; --build ) build=1 ;; --serve ) build=1 serving=1 ;; --copy ) build=1 official_copy=1 ;; --diagnostic-build ) build=1 diagnostic_build=1 ;; --untraced-startup ) build=1 diagnostic_build=1 startup=1 ;; --traced-startup ) build=1 diagnostic_build=1 startup=1 traced=1 ;; --startup-interruption ) build=1 diagnostic_build=1 startup=1 traced=1 failure_profile=owned-interruption ;; --startup-raw-guard ) build=1 diagnostic_build=1 startup=1 traced=1 failure_profile=sampled-raw-guard ;; * ) exit 1 ;; esac
files='profile.tsv authenticate.log tamper-manifest.log tamper-patch.log release.log extract-patched.log targets.log patch-check.log patch-apply.log patched.log release-after.log guard.log'
export_bound=7340032
if [[ $build = 1 ]]; then
    files="$files build-profile.tsv build-inputs.json build-driver.log build-flags.log compiler.log linker.log build.log config.h config.log config.status Makefile libtool stock-version.log rebuilt-version.log stock-ldd.log rebuilt-ldd.log build-artifacts.tsv build-libraries.tsv patched-after.log"
    export_bound=31457280
fi
if [[ $serving = 1 ]]; then
    files="$files serving-profile.tsv serving-driver.log stock-protocol.log stock-security.log rebuilt-protocol.log rebuilt-security.log serving-source-after.log"
    serving_root=$(mktemp -d /var/dns-lab-serving.XXXXXXXX)
    chmod 755 "$serving_root"
fi
if [[ $official_copy = 1 ]]; then
    files="$files official-copy-profile.tsv official-copy.log copy-patched-after.log copy-release-after.log copy-build-after.tsv"
fi
if [[ $diagnostic_build = 1 ]]; then
    files="$files diagnostic-build-profile.tsv diagnostic-build-inputs.json diagnostic-build-driver.log diagnostic-build-flags.log diagnostic-compiler.log diagnostic-linker.log diagnostic-build.log diagnostic-config.h diagnostic-config.log diagnostic-config.status diagnostic-Makefile diagnostic-libtool diagnostic-stock-version.log diagnostic-rebuilt-version.log diagnostic-stock-ldd.log diagnostic-rebuilt-ldd.log diagnostic-build-artifacts.tsv diagnostic-build-libraries.tsv diagnostic-patched-after.log diagnostic-release-after.log diagnostic-control-after.tsv diagnostic-header-limits.log diagnostic-tools-after.tsv"
    export_bound=125829120
fi
if [[ $startup = 1 ]]; then
    files="$files startup-driver.json startup-tools-before.tsv startup-tools-after.tsv startup-patched-after.log startup-release-after.log startup-control-after.tsv startup-diagnostic-after.tsv"
    startup_root=$(mktemp -d /var/dns-lab-startup.XXXXXXXX)
    chmod 755 "$startup_root"
fi
operation_pid='' watcher_pid=''
for file in $files; do
    : > "$lab/$file"
done
stop_owned() {
    typeset pid=$1
    if [[ -n $pid ]]; then
        if ps -p "$pid" -o pid=,ppid= | awk -v pid="$pid" -v parent="$$" '$1 == pid && $2 == parent {found++} END {exit found != 1}'; then
            kill -KILL "$pid" 2>/dev/null || :
        fi
        wait "$pid" 2>/dev/null || :
    fi
}
cleanup() {
    typeset code=$? bytes=0 size cleanup_ok=1
    trap - EXIT HUP INT TERM
    set +e
    stop_owned "$watcher_pid"
    stop_owned "$operation_pid"
    for file in $files; do
        printf 'BEGIN\t%s\n' "$file"
        size=$(wc -c < "$lab/$file")
        bytes=$((bytes + size))
        if [[ $bytes -ge $export_bound ]]; then
            printf 'artifact export bound exceeded\n'
            code=1 cleanup_ok=0
        else
            cat "$lab/$file" || { code=1; cleanup_ok=0; }
        fi
        printf 'END\t%s\n' "$file"
    done
    if [[ $serving = 1 ]]; then
        rm -rf "$serving_root"
        [[ ! -e $serving_root ]] || code=1
        if [[ ! -e $serving_root ]]; then printf 'SERVINGROOT\t%s\tABSENT\n' "$serving_root"; fi
    fi
    if [[ $startup = 1 ]]; then
        rm -rf "$startup_root" || cleanup_ok=0
        [[ ! -e $startup_root ]] || { code=1; cleanup_ok=0; }
        if [[ ! -e $startup_root ]]; then printf 'STARTUPROOT\t%s\tABSENT\n' "$startup_root"; fi
    fi
    rm -rf "$lab" "$input" || cleanup_ok=0
    [[ ! -e $lab && ! -e $input ]] || { code=1; cleanup_ok=0; }
    if [[ $build = 1 && ! -e $lab && ! -e $input ]]; then printf 'BUILDPATHS\tABSENT\n'; fi
    [[ $cleanup_ok = 1 ]] || code=1
    if [[ $code -eq 0 || ( -n $failure_profile && $driver_status = 1 && $failure_postconditions = 1 && $cleanup_ok = 1 ) ]]; then
        printf 'RESULT\tunbound-source-cleanup\tPASS\n'
        if [[ $build = 1 ]]; then printf 'RESULT\tunbound-build-cleanup\tPASS\n'; fi
        if [[ $serving = 1 ]]; then printf 'RESULT\tunbound-serving-cleanup\tPASS\n'; fi
        if [[ $official_copy = 1 ]]; then printf 'RESULT\tofficial-copy-cleanup\tPASS\n'; fi
        if [[ $diagnostic_build = 1 ]]; then printf 'RESULT\tdiagnostic-build-cleanup\tPASS\n'; fi
        if [[ -n $failure_profile ]]; then
            printf 'RESULT\tstartup-failure-cleanup\tPASS\n'
        else
            if [[ $startup = 1 ]]; then printf 'RESULT\tuntraced-startup-cleanup\tPASS\n'; fi
            if [[ $traced = 1 ]]; then printf 'RESULT\ttraced-startup-cleanup\tPASS\n'; fi
        fi
    fi
    exit "$code"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# All operations are fixed commands. A native watchdog bounds each direct child;
# failed or guarded logs are exported by cleanup before host rejection.
bounded() {
    typeset log=$1 child watcher result=0 file_limit=4096 log_limit=2097152
    shift
    # Budget rejection fixtures must exceed the adapter's 16-MiB file bound.
    # Only this test receives the reviewed 32-MiB limit; log cap stays 2 MiB.
    if [[ $official_copy = 1 && $log = official-copy.log ]]; then file_limit=65536; fi
    # The traced JSON retains raw/decoded/helper originals, all inside the
    # reviewed aggregate export bound. Do not truncate at the old 2-MiB log cap.
    if [[ $traced = 1 && $log = startup-driver.json ]]; then
        file_limit=245760
        log_limit=125829120
    fi
    (ulimit -f "$file_limit"; exec "$@") > "$lab/$log" 2>&1 &
    child=$!
    operation_pid=$child
    (
        attempts=0
        while kill -0 "$child" 2>/dev/null; do
            attempts=$((attempts + 1))
            if [[ $attempts -ge 300 || $(wc -c < "$lab/$log") -ge $log_limit ]]; then
                printf 'operation deadline or log bound\n' >> "$lab/guard.log"
                # Direct child remains owned until parent reaps it.
                if ps -p "$child" -o pid=,ppid= | awk -v pid="$child" -v parent="$$" '$1 == pid && $2 == parent {found++} END {exit found != 1}'; then
                    kill -KILL "$child"
                fi
                exit 1
            fi
            sleep 1
        done
    ) &
    watcher=$!
    watcher_pid=$watcher
    wait "$child" || result=$?
    operation_pid=
    stop_owned "$watcher"
    watcher_pid=
    [[ $(wc -c < "$lab/$log") -lt $log_limit && ! -s $lab/guard.log ]] || result=1
    return "$result"
}
base_digest=$(sha256 -q /etc/signify/openbsd-79-base.pub)
[[ $base_digest = b7ee8e7981549a1f707a4ed05115a99959a5f9e34b9bed9f9a098be17dd7e4b1 ]]
[[ $(sha256 -q "$input/openbsd-79-base.pub") = "$base_digest" ]]
printf 'lab\t%s\nbase-key-sha256\t%s\npins-sha256\t%s\nextractor-sha256\t%s\nsignify-sha256\t%s\npatch-sha256\t%s\nstock-before-sha256\t%s\n' \
    "$lab" "$base_digest" "$(sha256 -q "$input/pins.json")" "$(sha256 -q "$input/extractor")" \
    "$(sha256 -q /usr/bin/signify)" "$(sha256 -q /usr/bin/patch)" "$(sha256 -q /usr/sbin/unbound)" > "$lab/profile.tsv"
for file in SHA256.sig openbsd-79-base.pub src.tar.gz 023_unbound.patch.sig; do
    printf '%s-sha256\t%s\n%s-bytes\t%s\n' "$file" "$(sha256 -q "$input/$file")" "$file" "$(wc -c < "$input/$file" | tr -d ' ')" >> "$lab/profile.tsv"
done
(
    cd "$input"
    signify -Veq -x SHA256.sig -m "$lab/SHA256" -p /etc/signify/openbsd-79-base.pub
    signify -Cq -x SHA256.sig -p /etc/signify/openbsd-79-base.pub src.tar.gz
    signify -Veq -x 023_unbound.patch.sig -m "$lab/023_unbound.patch" -p /etc/signify/openbsd-79-base.pub
    printf 'manifest-signature\tVERIFIED\narchive-checksum\tVERIFIED\npatch-signature\tVERIFIED\n'
) > "$lab/authenticate.log" 2>&1
cp "$input/SHA256.sig" "$lab/tamper-manifest.sig"
printf x >> "$lab/tamper-manifest.sig"
if signify -Veq -x "$lab/tamper-manifest.sig" -m "$lab/tamper-manifest" -p /etc/signify/openbsd-79-base.pub > "$lab/tamper-manifest.log" 2>&1; then exit 1; fi
cp "$input/023_unbound.patch.sig" "$lab/tamper-patch.sig"
printf x >> "$lab/tamper-patch.sig"
if signify -Veq -x "$lab/tamper-patch.sig" -m "$lab/tamper-patch" -p /etc/signify/openbsd-79-base.pub > "$lab/tamper-patch.log" 2>&1; then exit 1; fi
printf 'RESULT\tunbound-source-authenticated\tPASS\n'
bounded release.log "$input/extractor" extract "$input/src.tar.gz" "$lab/release" "$input/pins.json"
bounded extract-patched.log "$input/extractor" extract "$input/src.tar.gz" "$lab/patched" "$input/pins.json"
bounded targets.log "$input/extractor" patch-check "$lab/023_unbound.patch" "$lab/patched" "$input/pins.json"
bounded patch-check.log patch -u -f -d "$lab/patched" -p0 -F0 -V none -C -i "$lab/023_unbound.patch"
if grep -Ei 'offset|fuzz|reject|revers|failed|skip' "$lab/patch-check.log"; then exit 1; fi
bounded patch-apply.log patch -u -f -d "$lab/patched" -p0 -F0 -V none -i "$lab/023_unbound.patch"
if grep -Ei 'offset|fuzz|reject|revers|failed|skip' "$lab/patch-apply.log"; then exit 1; fi
bounded patched.log "$input/extractor" verify "$lab/patched" patched "$input/pins.json"
bounded release-after.log "$input/extractor" verify "$lab/release" release "$input/pins.json"
printf 'stock-after-sha256\t%s\n' "$(sha256 -q /usr/sbin/unbound)" >> "$lab/profile.tsv"
printf 'RESULT\tunbound-source-reconstructed\tPASS\n'
if [[ $build = 1 ]]; then
    ksh "$input/build-stage.sh" "$lab"
    bounded patched-after.log "$input/extractor" verify "$lab/patched" patched "$input/pins.json"
    printf 'RESULT\tunbound-private-build\tPASS\n'
fi
if [[ $serving = 1 ]]; then
    printf 'root\t%s\n' "$serving_root" > "$lab/serving-profile.tsv"
    for file in /var/dns-lab-fixtures/*; do
        printf 'corpus:%s\t%s\n' "${file##*/}" "$(sha256 -q "$file")" >> "$lab/serving-profile.tsv"
    done
    "$input/builder" --serve "$lab" "$serving_root" > "$lab/serving-driver.log" 2>&1
    bounded serving-source-after.log "$input/extractor" verify "$lab/patched" patched "$input/pins.json"
    for binary in unbound unbound-checkconf unbound-control; do
        printf 'stock-after:%s\t%s\nrebuilt-after:%s\t%s\n' "$binary" "$(sha256 -q /usr/sbin/$binary)" "$binary" "$(sha256 -q "$lab/objects/$binary")" >> "$lab/serving-profile.tsv"
    done
    printf 'RESULT\tunbound-serving-comparison\tPASS\n'
fi

if [[ $diagnostic_build = 1 ]]; then
    chmod 755 "$lab/patched" "$lab/patched/usr.sbin"
    diagnostic_status=0
    ksh "$input/build-stage.sh" "$lab" --diagnostic || diagnostic_status=$?
    bounded diagnostic-patched-after.log "$input/extractor" verify "$lab/patched" patched "$input/pins.json"
    bounded diagnostic-release-after.log "$input/extractor" verify "$lab/release" release "$input/pins.json"
    for binary in unbound unbound-checkconf unbound-control unbound-host unbound-anchor; do
        printf '%s\t%s\t%s\n' "$binary" "$(wc -c < "$lab/objects/$binary" | tr -d ' ')" "$(sha256 -q "$lab/objects/$binary")" >> "$lab/diagnostic-control-after.tsv"
    done
    cmp -s "$lab/build-artifacts.tsv" "$lab/diagnostic-control-after.tsv"
    for tool in "$input/builder" "$input/extractor" /usr/bin/signify /usr/bin/patch /usr/sbin/unbound /usr/sbin/unbound-checkconf /usr/sbin/unbound-control /usr/bin/cc /usr/bin/ld /usr/bin/make /usr/bin/ar /usr/bin/ranlib /usr/bin/strip /usr/bin/yacc /usr/bin/lex /bin/ksh /bin/sh /usr/bin/ldd; do
        printf '%s\t%s\n' "$tool" "$(sha256 -q "$tool")" >> "$lab/diagnostic-tools-after.tsv"
    done
    [[ $diagnostic_status = 0 ]]
    printf 'RESULT\tdiagnostic-native-build\tPASS\n'
fi

if [[ $startup = 1 ]]; then
    cp "$lab/diagnostic-tools-after.tsv" "$lab/startup-tools-before.tsv"
    for tool in /bin/ps /usr/bin/fstat /etc/login.conf; do
        printf '%s\t%s\n' "$tool" "$(sha256 -q "$tool")" >> "$lab/startup-tools-before.tsv"
    done
    if [[ $traced = 1 ]]; then
        for tool in /usr/bin/ktrace /usr/bin/kdump /usr/include/sys/ktrace.h; do
            printf '%s\t%s\n' "$tool" "$(sha256 -q "$tool")" >> "$lab/startup-tools-before.tsv"
        done
        if [[ $failure_profile = owned-interruption ]]; then
            bounded startup-driver.json "$input/builder" --startup-interruption "$lab" "$startup_root" || driver_status=$?
        elif [[ $failure_profile = sampled-raw-guard ]]; then
            bounded startup-driver.json "$input/builder" --startup-raw-guard "$lab" "$startup_root" || driver_status=$?
        else
            bounded startup-driver.json "$input/builder" --traced-startup "$lab" "$startup_root"
        fi
    else
        bounded startup-driver.json "$input/builder" --startup "$lab" "$startup_root"
    fi
    bounded startup-patched-after.log "$input/extractor" verify "$lab/patched" patched "$input/pins.json"
    bounded startup-release-after.log "$input/extractor" verify "$lab/release" release "$input/pins.json"
    for binary in unbound unbound-checkconf unbound-control unbound-host unbound-anchor; do
        printf '%s\t%s\t%s\n' "$binary" "$(wc -c < "$lab/objects/$binary" | tr -d ' ')" "$(sha256 -q "$lab/objects/$binary")" >> "$lab/startup-control-after.tsv"
        printf '%s\t%s\t%s\n' "$binary" "$(wc -c < "$lab/diagnostic-objects/$binary" | tr -d ' ')" "$(sha256 -q "$lab/diagnostic-objects/$binary")" >> "$lab/startup-diagnostic-after.tsv"
    done
    cmp -s "$lab/build-artifacts.tsv" "$lab/startup-control-after.tsv"
    cmp -s "$lab/diagnostic-build-artifacts.tsv" "$lab/startup-diagnostic-after.tsv"
    for tool in "$input/builder" "$input/extractor" /usr/bin/signify /usr/bin/patch /usr/sbin/unbound /usr/sbin/unbound-checkconf /usr/sbin/unbound-control /usr/bin/cc /usr/bin/ld /usr/bin/make /usr/bin/ar /usr/bin/ranlib /usr/bin/strip /usr/bin/yacc /usr/bin/lex /bin/ksh /bin/sh /usr/bin/ldd /bin/ps /usr/bin/fstat /etc/login.conf; do
        printf '%s\t%s\n' "$tool" "$(sha256 -q "$tool")" >> "$lab/startup-tools-after.tsv"
    done
    if [[ $traced = 1 ]]; then
        for tool in /usr/bin/ktrace /usr/bin/kdump /usr/include/sys/ktrace.h; do
            printf '%s\t%s\n' "$tool" "$(sha256 -q "$tool")" >> "$lab/startup-tools-after.tsv"
        done
    fi
    cmp -s "$lab/startup-tools-before.tsv" "$lab/startup-tools-after.tsv"
    if [[ -n $failure_profile ]]; then
        printf 'FAILUREDRIVER\t%s\t%s\n' "$failure_profile" "$driver_status"
        printf 'FAILUREPOSTCONDITIONS\t%s\tCHECKED\n' "$failure_profile"
        failure_postconditions=1
        # Even an unexpectedly successful driver cannot pass the failure fixture.
        # Original nonzero status and all exports/postconditions remain separate.
        exit 1
    else
        printf 'RESULT\tuntraced-startup-controls\tPASS\n'
        if [[ $traced = 1 ]]; then printf 'RESULT\ttraced-startup-controls\tPASS\n'; fi
    fi
fi

if [[ $official_copy = 1 ]]; then
    # The capability root stays private; only the already authenticated source
    # ancestor needs the copy adapter's reviewed 0755 mode. No file mode changes.
    chmod 755 "$lab/patched" "$lab/patched/usr.sbin"
    printf 'lab\t%s\nparent\t%s\nmask\t077\ndeadline\t180s\npatch-kind\tcomment-only\nfile-limit-blocks\t65536\nmax-log-bytes\t2097152\n' "$lab" "$$" > "$lab/official-copy-profile.tsv"
    for tool in "$input/copier" "$input/extractor" "$input/builder" /usr/bin/signify /usr/bin/patch /usr/sbin/unbound /usr/sbin/unbound-checkconf /usr/sbin/unbound-control /usr/bin/cc /usr/bin/ld /usr/bin/make /usr/bin/ar /usr/bin/ranlib /usr/bin/strip /usr/bin/yacc /usr/bin/lex /bin/ksh /bin/sh /usr/bin/ldd; do
        printf 'before:%s\t%s\n' "$tool" "$(sha256 -q "$tool")" >> "$lab/official-copy-profile.tsv"
    done
    bounded official-copy.log env NOMVIUM_OFFICIAL_COPY_LAB="$lab" TMPDIR="$lab/tmp" "$input/copier" -test.v '-test.run=^TestOfficialSourceCopy$' -test.timeout=180s
    child=$(awk -F '\t' '$1 == "OFFICIALPROCESS" {print $2}' "$lab/official-copy.log")
    case $child in '' | *[!0-9]* ) exit 1 ;; esac
    if kill -0 "$child" 2>/dev/null; then exit 1; fi
    printf 'reaped\t%s\n' "$child" >> "$lab/official-copy-profile.tsv"
    bounded copy-patched-after.log "$input/extractor" verify "$lab/patched" patched "$input/pins.json"
    bounded copy-release-after.log "$input/extractor" verify "$lab/release" release "$input/pins.json"
    for binary in unbound unbound-checkconf unbound-control unbound-host unbound-anchor; do
        printf '%s\t%s\t%s\n' "$binary" "$(wc -c < "$lab/objects/$binary" | tr -d ' ')" "$(sha256 -q "$lab/objects/$binary")" >> "$lab/copy-build-after.tsv"
    done
    cmp -s "$lab/build-artifacts.tsv" "$lab/copy-build-after.tsv"
    for tool in "$input/copier" "$input/extractor" "$input/builder" /usr/bin/signify /usr/bin/patch /usr/sbin/unbound /usr/sbin/unbound-checkconf /usr/sbin/unbound-control /usr/bin/cc /usr/bin/ld /usr/bin/make /usr/bin/ar /usr/bin/ranlib /usr/bin/strip /usr/bin/yacc /usr/bin/lex /bin/ksh /bin/sh /usr/bin/ldd; do
        printf 'after:%s\t%s\n' "$tool" "$(sha256 -q "$tool")" >> "$lab/official-copy-profile.tsv"
    done
    printf 'RESULT\tofficial-source-copy\tPASS\n'
fi
