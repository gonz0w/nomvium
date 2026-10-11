#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Called only after the source fixture authenticates and verifies both trees.
set -eu
umask 077
lab=$1
[[ $(uname -srm) = 'OpenBSD 7.9 amd64' && $(id -u) = 0 ]]
[[ $lab = /var/dns-lab-source.* && -d $lab && ! -L $lab ]]
suffix=${lab#/var/dns-lab-source.}
[[ ${#suffix} -eq 8 ]]
case $suffix in *[!a-zA-Z0-9]* ) exit 1 ;; esac
input=/var/dns-lab-source-input
objects=$lab/objects
prefix='' temp=$lab/tmp
case ${2:-} in
    '' ) ;;
    --diagnostic ) prefix=diagnostic- objects=$lab/diagnostic-objects temp=$lab/diagnostic-tmp ;;
    * ) exit 1 ;;
esac
printf 'builder-sha256\t%s\npath\t/bin:/usr/bin:/sbin:/usr/sbin\nlocale\tC\nmakeobjdir\t%s\nbsdsrcdir\t%s\nbsdobjdir\t%s\ntmpdir\t%s\nmake-overrides\tabsent\n' \
    "$(sha256 -q "$input/builder")" "$objects" "$lab/patched" "$objects" "$temp" > "$lab/${prefix}build-profile.tsv"
for tool in /usr/bin/cc /usr/bin/ld /usr/bin/make /usr/bin/ar /usr/bin/ranlib /usr/bin/strip /usr/bin/yacc /usr/bin/lex /bin/ksh /bin/sh /usr/bin/ldd; do
    printf 'tool:%s\t%s\n' "$tool" "$(sha256 -q "$tool")" >> "$lab/${prefix}build-profile.tsv"
done
for binary in unbound unbound-checkconf unbound-control; do
    printf 'stock-before:%s\t%s\n' "$binary" "$(sha256 -q "/usr/sbin/$binary")" >> "$lab/${prefix}build-profile.tsv"
done
status=0
if [[ -n $prefix ]]; then
    "$input/builder" --diagnostic "$lab" > "$lab/${prefix}build-driver.log" 2>&1 || status=$?
else
    "$input/builder" "$lab" > "$lab/build-driver.log" 2>&1 || status=$?
fi
# Preserve partial generated configuration even when compilation fails.
for file in config.h config.log config.status Makefile libtool; do
    if [[ -f $objects/$file && ! -L $objects/$file ]]; then
        [[ $(wc -c < "$objects/$file") -lt 4194304 ]]
        cp "$objects/$file" "$lab/${prefix}$file"
    fi
done
[[ $status = 0 ]]
for binary in unbound unbound-checkconf unbound-control unbound-host unbound-anchor; do
    [[ -f $objects/$binary && ! -L $objects/$binary && -x $objects/$binary ]]
    printf '%s\t%s\t%s\n' "$binary" "$(wc -c < "$objects/$binary" | tr -d ' ')" "$(sha256 -q "$objects/$binary")" >> "$lab/${prefix}build-artifacts.tsv"
done
# The runner bounded version/linker requests; no private resolver serves DNS.
for binary in unbound unbound-checkconf unbound-control; do
    printf 'stock-after:%s\t%s\n' "$binary" "$(sha256 -q "/usr/sbin/$binary")" >> "$lab/${prefix}build-profile.tsv"
done
for arm in stock rebuilt; do
    awk '$NF ~ /^\/usr\/lib\/.*\.so\.[0-9.]+$/ || $NF == "/usr/libexec/ld.so" {print $NF}' "$lab/${prefix}$arm-ldd.log" | sort -u > "$lab/${prefix}$arm-libraries"
    while IFS= read -r library; do
        case "$library" in /usr/lib/*.so.* | /usr/libexec/ld.so ) ;; * ) exit 1 ;; esac
        printf '%s\t%s\t%s\n' "$arm" "$library" "$(sha256 -q "$library")" >> "$lab/${prefix}build-libraries.tsv"
    done < "$lab/${prefix}$arm-libraries"
done
