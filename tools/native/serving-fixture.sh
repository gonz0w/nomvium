#!/bin/ksh
# SPDX-License-Identifier: BSD-3-Clause
# Sourced only by the fixed protocol/security fixtures in the disposable guest.
serving_file_policy() {
    # Match the original DNS fixture, not the private source/build umask. Copies
    # owned by root must remain readable after the resolver drops privileges.
    # Per-daemon directories retain their explicitly selected mode 700.
    umask 022
}

serving_setup() {
    [ "$#" = 3 ] && [ "$1" = --compare ]
    # Used by the calling protocol/security script after this sourced setup.
    # shellcheck disable=SC2034
    lab=$2 binary_dir=$3 comparison=1
    case $lab in
        /var/dns-lab-serving.????????/protocol|/var/dns-lab-serving.????????/security) ;;
        *) return 1 ;;
    esac
    suffix=${lab#/var/dns-lab-serving.}
    suffix=${suffix%%/*}
    case $suffix in *[!a-zA-Z0-9]*) return 1 ;; esac
    [ -d "${lab%/*}" ] && [ ! -L "${lab%/*}" ] && [ ! -e "$lab" ]
    case $binary_dir in
        /usr/sbin) ;;
        /var/dns-lab-source.????????/objects)
            suffix=${binary_dir#/var/dns-lab-source.}
            suffix=${suffix%%/*}
            case $suffix in *[!a-zA-Z0-9]*) return 1 ;; esac
            [ ! -L "${binary_dir%/*}" ] && [ ! -L "$binary_dir" ] ;;
        *) return 1 ;;
    esac
    resolver=$binary_dir/unbound
    checker=$binary_dir/unbound-checkconf
    controller=$binary_dir/unbound-control
    for program in "$resolver" "$checker" "$controller"; do
        [ -f "$program" ] && [ ! -L "$program" ] && [ -x "$program" ]
    done
    serving_file_policy
    mkdir -m 700 "$lab"
}

serving_profile() {
    printf 'SERVING\tparent\t%s\nSERVING\tbinary-dir\t%s\nSERVING\tlab\t%s\n' "$$" "$binary_dir" "$lab"
    printf 'SERVING\tfd-soft\t%s\nSERVING\tfd-hard\t%s\n' "$(ulimit -Sn)" "$(ulimit -Hn)"
    printf 'SERVING\tfile-umask\t%s\n' "$(umask)"
    # Filter before exporting: userinfo's password field must never be retained.
    class=$(userinfo _unbound | awk -F '\t' '$1 == "class" {print $2}')
    printf 'SERVING\taccount-class\t%s\nSERVING\taccount-uid\t%s\nSERVING\taccount-gid\t%s\n' "${class:-<empty>}" "$(id -u _unbound)" "$(id -g _unbound)"
    printf 'SERVING\tlogin-conf\t%s\nSERVING\tbaseline-config\t%s\n' "$(sha256 -q /etc/login.conf)" "$(sha256 -q "$lab/baseline.conf")"
    for binary in unbound unbound-checkconf unbound-control; do
        printf 'SERVING\tbinary:%s\t%s\n' "$binary" "$(sha256 -q "$binary_dir/$binary")"
    done
    for file in /var/dns-lab-fixtures/*; do
        printf 'CORPUS\t%s\t%s\n' "${file##*/}" "$(sha256 -q "$file")"
    done
}

serving_observe() {
    cut=$1 observed_pid=$2
    # One process-wide identity snapshot avoids mixing credentials from separate ps calls.
    row=$(ps -ww -p "$observed_pid" -o pid=,ppid=,ruid=,uid=,svuid=,rgid=,gid=,svgid=,supgid=,procflags=,ktrace=)
    [ -n "$row" ]
    printf 'IDENTITY\t%s\t%s\n' "$cut" "$row"
    for field in state pledge; do
        value=$(ps -ww -p "$observed_pid" -o "$field=" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        printf 'OBSERVE\t%s\t%s\t%s\n' "$cut" "$field" "${value:-<empty>}"
    done
    value=$("$controller" -c "$lab/unbound.conf" status | sed -n '/^modules:/p')
    [ -n "$value" ]
    printf 'OBSERVE\t%s\tmodules\t%s\n' "$cut" "$value"
    printf 'OBSERVE\t%s\tconfig\t%s\nOBSERVE\t%s\tlogin-conf\t%s\n' "$cut" "$(sha256 -q "$lab/unbound.conf")" "$cut" "$(sha256 -q /etc/login.conf)"
    # Fixed filename below a validated alphanumeric root; observe mode, not names.
    # shellcheck disable=SC2012
    printf 'OBSERVE\t%s\tconfig-mode\t%s\n' "$cut" "$(ls -ld "$lab/unbound.conf" | awk '{print $1}')"
    for binary in unbound unbound-checkconf unbound-control; do
        printf 'OBSERVE\t%s\tbinary:%s\t%s\n' "$cut" "$binary" "$(sha256 -q "$binary_dir/$binary")"
    done
}

serving_reaped() {
    if ps -p "$1" -o pid= | grep -q '[0-9]'; then return 1; fi
    printf 'SERVINGPROCESS\t%s\tABSENT\n' "$1"
}

serving_raw() {
    if [ "$1" = protocol ]; then
        if [ -f "$lab/query-receipts.log" ]; then cat "$lab/query-receipts.log"; fi
        names='negative'
    else
        names='valid tcp ip6 bogus expired future unsigned negative nodata large trust trust-restored clock cache-prime cache unavailable recovered'
    fi
    for name in $names; do
        if [ -f "$lab/$name.log" ]; then
            while IFS= read -r line; do printf 'QUERY\t%s\t%s\n' "$name" "$line"; done < "$lab/$name.log"
        fi
    done
    for diagnostic in "$lab/daemon.log" "$lab/resolver-start.log" "$lab/unbound/resolver.log"; do
        if [ -f "$diagnostic" ]; then
            while IFS= read -r line; do printf 'DIAGNOSTIC\t%s\t%s\n' "${diagnostic##*/}" "$line"; done < "$diagnostic"
        fi
    done
}

serving_cleanup() {
    for finished_pid in "$@"; do
        if [ -n "$finished_pid" ]; then
            # Children were signalled before wait; observations after reaping never signal.
            serving_reaped "$finished_pid" || return 1
        fi
    done
    [ ! -e "$lab" ]
    printf 'SERVINGPATH\t%s\tABSENT\n' "$lab"
}
