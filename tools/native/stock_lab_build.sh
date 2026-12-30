#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Isolated OpenBSD package builder only. Both pin files contain public hashes.
set -eu
umask 077
export PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin
export HOME=/build/builder TMPDIR=/build/builder/tmp GOCACHE=/build/builder/cache
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOFLAGS='' GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 GOMAXPROCS=2
test "$(id -un)" = builder
test "$(uname -srm)" = "OpenBSD 8.0 amd64"
cd "$HOME"
test "$(cd verified && git rev-parse HEAD)" = c36a475b25be77452093d051419259f13fd1e27f
test -z "$(cd verified && git status --porcelain)"
mkdir custody
cd custody
tar -xf /tmp/candidate.tar
go=/build/builder/nv/.tools/go/bin/go
test "$("$go" version)" = "go version go$(cat src/.go-version) openbsd/amd64"
anchor=$(cat /tmp/anchor)
test "${#anchor}" = 64
case "$anchor" in *[!0-9a-f]*) exit 77 ;; esac
mkdir -p stage/usr/local/libexec
tags=nomvium_installer_lab
case "$#:${1-}" in
    0:) ;;
    1:persistent) tags=nomvium_installer_lab,nomvium_handoff_lab,nomvium_auto_lab,nomvium_persistent_lab ;;
    1:crash) tags=nomvium_installer_lab,nomvium_handoff_lab,nomvium_auto_lab,nomvium_persistent_lab,nomvium_observer_lab,nomvium_crash_lab ;;
    1:crosshost) tags=nomvium_installer_lab,nomvium_handoff_lab,nomvium_auto_lab,nomvium_persistent_lab,nomvium_observer_lab,nomvium_crash_lab,nomvium_crosshost_lab ;;
    1:repeat) tags=nomvium_installer_lab,nomvium_handoff_lab,nomvium_auto_lab,nomvium_persistent_lab,nomvium_observer_lab,nomvium_crash_lab,nomvium_repeat_lab ;;
    1:sustained) tags=nomvium_installer_lab,nomvium_handoff_lab,nomvium_auto_lab,nomvium_persistent_lab,nomvium_observer_lab,nomvium_crash_lab,nomvium_sustained_lab ;;
    1:failover) tags=nomvium_installer_lab,nomvium_handoff_lab,nomvium_auto_lab,nomvium_persistent_lab,nomvium_observer_lab,nomvium_crash_lab,nomvium_sustained_lab,nomvium_failover_lab ;;
    1:bidirectional) tags=nomvium_installer_lab,nomvium_handoff_lab,nomvium_auto_lab,nomvium_persistent_lab,nomvium_observer_lab,nomvium_crash_lab,nomvium_sustained_lab,nomvium_failover_lab,nomvium_bidirectional_lab ;;
    1:observed) tags=nomvium_installer_lab,nomvium_handoff_lab,nomvium_auto_lab,nomvium_persistent_lab,nomvium_observer_lab ;;
    1:automatic) tags=nomvium_installer_lab,nomvium_handoff_lab,nomvium_auto_lab ;;
    1:handoff) tags=nomvium_installer_lab,nomvium_handoff_lab ;;
    *) exit 77 ;;
esac
member=$PWD/stage/usr/local/libexec/nomvium-lab-consumer
child=$PWD/stage/usr/local/libexec/nomvium-lab-enroll
sector=$(cat /tmp/management.pin)
test "${#sector}" = 64
case "$sector" in *[!0-9a-f]*) exit 77 ;; esac
(cd src && "$go" build -mod=readonly -p=2 -buildvcs=false -trimpath -tags=nomvium_installer_lab -o "$child" ./tools/filter-lab/enroll)
chmod 0555 "$child"
pin=$(sha256 -q "$child")
sha256 "$child"
(cd src && "$go" build -mod=readonly -p=2 -buildvcs=false -trimpath -tags="$tags" -ldflags "-X main.stockLaunchKey=$anchor -X main.managementPin=$sector -X main.enrollmentPin=$pin" -o "$member" ./cmd/nomvium-setup)
chmod 0555 "$member"
sha256 "$member"
printf '%s\n' '@owner root' '@group wheel' '@mode 0555' 'libexec/nomvium-lab-consumer' 'libexec/nomvium-lab-enroll' >PLIST
echo 'Disposable original installer custody experiment' >DESCR
archive=nomvium-lab-0.0.0.tgz
pkg_create -B "$PWD/stage" -p /usr/local -A amd64 -d DESCR -f PLIST -W c.104.0 -P 'local/nomvium:=:nomvium-0.0.0' -D COMMENT='Disposable installer research' -D FULLPKGPATH=local/nomvium-lab -D PORTSDIR=/usr/ports "$PWD/$archive"
sha256 "$archive"
python3.14 -I -S -B src/tools/native/stock_lab_site.py "$(sha256 -q "$archive")" "$(sha256 -q "$member")"
echo SITE_READY
