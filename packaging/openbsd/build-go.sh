#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu

package_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$package_dir/../.." && pwd)
cd "$root"

mode=${1:-}
[ "$#" -eq 1 ] || exit 64
case "$mode" in
    preflight|stage)
        [ "$(uname -s)" = OpenBSD ] && [ "$(uname -r)" = 8.0 ] && [ "$(id -u)" != 0 ] || exit 77
        GOARCH=$(uname -m)
        case "$GOARCH" in amd64|arm64) ;; *) exit 77 ;; esac
        export GOARCH
        ;;
    check) ;;
    *) exit 64 ;;
esac

export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOENV=off GOWORK=off
export GOVCS=off CGO_ENABLED=0 GOFLAGS='' GOMAXPROCS=2 GOOS=openbsd
go="$root/.tools/go/bin/go"
version=$(cat "$root/.go-version")
sdk=$("$go" version)
if [ "$mode" = check ]; then
    case "$sdk" in
        "go version go$version "*) ;;
        *) printf 'Package Go toolchain must match .go-version.\n' >&2; exit 1 ;;
    esac
elif [ "$sdk" != "go version go$version openbsd/$GOARCH" ]; then
    printf 'Native package SDK must match .go-version and the OpenBSD host architecture.\n' >&2
    exit 77
fi

build_role() {
    member=$1
    shift
    if [ "$mode" = check ]; then
        output="$scratch/role"
    else
        output="$stage/$member"
        [ ! -e "$output" ] && [ ! -L "$output" ] || exit 77
    fi
    "$go" build -mod=readonly -p=2 -buildvcs=false -trimpath "$@" -o "$output" "./cmd/${member##*/}"
    if [ "$mode" = check ]; then
        python3 "$package_dir/check-go-images.py" "$GOARCH" "$output" "$member"
    fi
    printf 'compiled OpenBSD/%s %s\n' "$GOARCH" "$member"
}

build_roles() {
    build_role libexec/nomvium-publisher -tags=nomvium_publisher
    build_role libexec/nomvium-filter-publisher -tags=nomvium_publisher
    build_role libexec/nomvium-publication-enroll -tags=nomvium_publisher
    build_role libexec/nomvium-resolver-owner
    build_role libexec/nomvium-setup
    build_role libexec/nomvium-management
    build_role libexec/nomvium-filter-management
    build_role libexec/nomvium-feed-updater -tags=nomvium_filter_source
    build_role libexec/nomvium-commission
    build_role sbin/nomvium-admin
}

case "$mode" in
    check)
        python3 tools/storage_preflight.py
        export GOCACHE="$root/.tools/go-build-cache" GOMODCACHE="$root/.tools/go-mod-cache"
        scratch=$(mktemp -d "$root/.tools/package-go.XXXXXXXX")
        trap 'rm -f -- "$scratch/role"; rmdir -- "$scratch"' 0
        trap 'exit 1' HUP INT TERM
        for GOARCH in amd64 arm64; do
            export GOARCH
            build_roles
        done
        ;;
    stage)
        stage="$package_dir/.source-package/root/usr/local"
        [ -d "$stage/libexec" ] && [ -d "$stage/sbin" ] || exit 77
        build_roles
        ;;
    preflight) ;;
esac
