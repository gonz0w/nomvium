#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Only in the NIC-free disposable clone. Never start an installed service.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
[ "$(uname -srm)" = 'OpenBSD 8.0 amd64' ]
[ "$(id -u)" = 0 ]
ifconfig -a > /root/interfaces
awk '/^[^[:space:]]/ { if ($1=="lo0:") lo=1; else if ($1 !~ /^(enc0|pflog0|pfsync0):$/) bad=1 } END {exit (!lo || bad)}' /root/interfaces
umask 022
dir=/var/unbound/nomvium
bin=/usr/local/libexec
cd /root
case "$1" in
install)
    [ ! -e /etc/rc.local ]
    [ ! -e /dev/cd2c ] && (cd /dev && sh MAKEDEV cd2)
    mkdir /mnt3 /mnt4
    mount -t cd9660 -o ro /dev/cd1c /mnt3
    mount -t cd9660 -o ro /dev/cd2c /mnt4
    # A fresh controller supplies the measurement outside all three CDs.
    # Bind both site files and this run's companion before placement.
    check_site() {
        [ "$(sha256 -q /mnt3/companion /mnt4/filter.catalog /mnt4/filter-a.rpz | sha256 -q)" = "$1" ]
    }
    swapped=$(sha256 -q /mnt3/companion /mnt4/filter-a.rpz /mnt4/filter.catalog | sha256 -q)
    if check_site "$swapped"; then exit 1; fi
    check_site "$2"
    echo NV_SITE_BOUND
    [ ! -e /mnt3/filter.catalog ] && [ ! -e /mnt2/filter.catalog ]
    mkdir "$dir" /var/nsd/filter-lab
    mkdir -m 0700 /root/nomvium-recovery-lab /root/nomvium-clean-lab
    if [ "$#" -eq 3 ]; then
        # Private, independently pinned lab build disk. No signing secrets
        # are ever created on this disk. No target execution from it.
        mkdir /mnt5
        mount -t ffs -o ro,nodev,nosuid,noexec /dev/sd1a /mnt5
        (
            set -eu
            cd /mnt5/builder/lab-artifacts
            [ "$(sha256 -q SHA256)" = "$3" ]
            sha256 -c SHA256
            (cd bootweave && signify -Cq -p ../nomvium-lab-companion.pub -x SHA256.sig stock-supervisor site80.tgz)
            pub=/etc/signify/nomvium-native-pkg.pub
            [ ! -e "$pub" ] && [ ! -L "$pub" ] || exit 1
            install -m 0444 nomvium-native-pkg.pub "$pub"
            for archive in nomvium-nsd-4.15.2p0.tgz nomvium-0.0.0.tgz; do
                signify -zV -p "$pub" -x "$archive" -m /dev/null
            done
            # pkg_add must also verify the signatures under its own policy.
            # OpenBSD sh supports the data limit. Apply to pkg_add only.
            # shellcheck disable=SC3045
            ulimit -d 524288
            PKG_PATH=$PWD pkg_add -I "$PWD/nomvium-nsd-4.15.2p0.tgz" "$PWD/nomvium-0.0.0.tgz"
            rm "$pub"
            cd /var/empty
            for package in nomvium-nsd-4.15.2p0 nomvium-0.0.0; do
                [ "$(pkg_info -e "$package")" = "inst:$package" ]
            done
            pkg_info -qL nomvium-0.0.0 > /root/native-members
            for role in nomvium-publication-enroll nomvium-resolver-owner nomvium-setup; do
                grep -Fxq "$bin/$role" /root/native-members
                [ "$(stat -f '%u:%g:%Lp:%l' "$bin/$role")" = 0:0:555:1 ]
            done
        )
        umount /mnt5
        printf '\nNV_NATIVE_INSTALLED\n'
    else
        [ "$#" -eq 2 ]
        mkdir -p "$bin"
        for file in nomvium-publication-enroll nomvium-resolver-owner nomvium-setup; do
            [ ! -e "$bin/$file" ]
            install -m 0555 "/mnt2/$file" "$bin/$file"
        done
    fi
    install -m 0500 /mnt2/channel-test /root/channel-test
    # A single disposable, signed test package. No trust or key is exported.
    install -m 0500 /mnt2/stock-setup.sh /root/stock-setup.sh
    mkdir -m 0700 /root/native-package
    (
        set -eu
        umask 077
        cd /root/native-package
        mkdir -p stage/usr/local/libexec
        install -m 0555 /root/channel-test stage/usr/local/libexec/nomvium-lab-consumer
        printf '%s\n' '@owner root' '@group wheel' '@mode 0555' 'libexec/nomvium-lab-consumer' > PLIST
        echo 'Disposable setup process test' > DESCR
        archive=nomvium-lab-0.0.0.tgz
        pkg_create -B /root/native-package/stage -p /usr/local -d DESCR -f PLIST \
            -D COMMENT='Disposable setup process test' -D FULLPKGPATH=local/nomvium-lab \
            -D PORTSDIR=/usr/ports "/root/native-package/$archive"
        [ -s "$archive" ]
        printf '\nNV_PACKAGE_CREATED\n'
        pub=/etc/signify/nomvium-lab-pkg.pub
        [ ! -e "$pub" ] && [ ! -L "$pub" ] || exit 1
        signify -G -n -p "$pub" -s nomvium-lab-pkg.sec
        mkdir /var/db/bootweave /var/db/bootweave/packages
        signed=/var/db/bootweave/packages/$archive
        signify -zS -s nomvium-lab-pkg.sec -m "$archive" -x "$signed"
        rm nomvium-lab-pkg.sec
        other=/etc/signify/openbsd-80-base.pub
        [ -s "$other" ]
        if signify -zV -p "$other" -x "$signed" -m /dev/null >/dev/null 2>&1; then exit 1; fi
        echo NV_PACKAGE_WRONG_KEY_REFUSED
        signify -zV -p "$pub" -x "$signed" -m /dev/null
        echo NV_PACKAGE_VERIFIED
        checksum=$(sha256 -q "$signed")
        /bin/sh /root/stock-setup.sh packages "$checksum"
        [ "$(sha256 -q "$signed")" = "$checksum" ]
        rm "$pub"
        cmp -s /root/channel-test /usr/local/libexec/nomvium-lab-consumer
        printf '\nNV_PACKAGE_INSTALLED\n'
    )
    install -m 0500 /mnt2/recovery-test /root/recovery-test
    install -m 0500 /mnt2/filter80-boot.sh /etc/rc.local
    install -m 0644 /mnt2/guard.conf /root/guard.conf
    cat > /root/lab.conf <<'NSD'
server:
    ip-address: 127.0.0.1
    port: 15455
    username: "_nsd"
    chroot: ""
    zonesdir: "/var/nsd/filter-lab"
    pidfile: "/var/nsd/filter-lab/nsd.pid"
    logfile: "/var/nsd/filter-lab/nsd.log"
    zonelistfile: "/var/nsd/filter-lab/zone.list"
    xfrdfile: "/var/nsd/filter-lab/xfrd.state"
    xfrdir: "/var/nsd/filter-lab"
remote-control:
    control-enable: no
zone:
    name: "lab.example."
    zonefile: "lab.zone"
NSD
    cat > /var/nsd/filter-lab/lab.zone <<'ZONE'
$ORIGIN lab.example.
$TTL 60
@ IN SOA ns hostmaster ( 1 60 60 86400 60 )
@ IN NS ns
ns IN A 192.0.2.53
ads IN A 192.0.2.10
except IN A 192.0.2.11
private IN A 192.0.2.12
ZONE
    chown _nsd:_nsd /var/nsd/filter-lab
    sync
    exit 0
    ;;
placed) [ -d /root/nomvium-attempt ] ;;
cold) [ ! -e /mnt2/filter80.sh ] ;;
*) exit 64 ;;
esac
sha256 -c /root/fixture.sha256
echo NV_FILES_OK
if "$bin/nomvium-setup"; then exit 1; else [ "$?" = 77 ]; fi
if [ "$1" = placed ]; then
    /root/channel-test -test.run '^Test(SetupChannel|OriginalEndpoint|ConsoleMustMatchLaunch)$' -test.v -test.timeout 60s
    /root/recovery-test -test.run '^TestNativeSeedInterruption$' -test.v -test.timeout 60s
    sha256 /root/nomvium-recovery-lab/var/db/nomvium-filter/filter.state > /root/interrupted.sha256
    cat /root/interrupted.sha256
    echo NV_LOADING
else
    /root/recovery-test -test.run '^TestNativeRecoveryRefusal$' -test.v -test.timeout 60s
    cat /root/interrupted.sha256
    echo NV_RECOVERY_REFUSED
fi
if "$bin/nomvium-publication-enroll" --filter-seed; then exit 1; else [ "$?" = 77 ]; fi
if "$bin/nomvium-publication-enroll" --filter; then exit 1; else [ "$?" = 77 ]; fi
if "$bin/nomvium-resolver-owner" 2>/root/owner.err; then exit 1; else [ "$?" = 1 ]; fi
cat /root/owner.err
grep -qx 'publisher native launch, resource and reload-settlement qualification unavailable' /root/owner.err
[ ! -e /var/db/nomvium-filter/filter.state ]
echo NV_REFUSED
if [ "$1" = placed ]; then ifconfig lo0 inet 127.0.0.1/8; fi
nsd-checkconf /root/lab.conf
unbound-checkconf /root/guard.conf
nsd -d -c /root/lab.conf >/root/auth.log 2>&1 &
auth=$!
sleep 2
kill -0 "$auth" || { tail /root/auth.log; exit 1; }
control() {
    unbound-control -c /root/guard.conf "$@"
}
start_resolver() {
    unbound -d -p -c /root/guard.conf >/root/resolver.log 2>&1 &
    resolver=$!
    i=0
    until control status >/dev/null 2>&1; do
        i=$((i+1))
        if [ "$i" -gt 20 ]; then
            tail /root/auth.log /root/resolver.log
            exit 1
        fi
        sleep 1
    done
}
query() {
    echo "NV_QUERY $1 $2"
    dig +time=3 +tries=1 +noall +comments +answer @127.0.0.1 -p "$1" "$2.lab.example." A
    echo NV_END
}
guard() {
    query 15353 ads
    control local_zone . refuse
    control rpz_disable nomvium-rpz-a.
    control rpz_disable nomvium-rpz-b.
}
start_resolver
query 15455 ads
guard
if [ "$1" = cold ]; then
    # Invalid standby while the guard is held. Never alter the active file.
    [ ! -e "$dir/filter-b.rpz" ]
    printf 'invalid zone\n' > "$dir/filter-b.rpz"
    if control auth_zone_reload nomvium-rpz-b. > /root/reload.log 2>&1; then exit 1; fi
    cat /root/reload.log
    printf 'error failed to read nomvium-rpz-b.\n' | cmp -s - /root/reload.log
    control status >/dev/null
    echo NV_RELOAD_REFUSED
    query 15353 except
    control list_auth_zones > /root/failed-zones
    cat /root/failed-zones
    grep -Eq '^nomvium-rpz-b\.[[:space:]]expired([[:space:]]|$)' /root/failed-zones
    kill -TERM "$resolver"
    wait "$resolver"
    echo NV_RETIRED
    rm "$dir/filter-b.rpz"
    sha256 -c /root/fixture.sha256
    start_resolver
    guard
fi
if [ "$1" = placed ]; then
    /root/recovery-test -test.run '^TestNativeFirstLoad$' -test.v -test.timeout 60s
    sha256 /root/nomvium-clean-lab/var/db/nomvium-filter/filter.state > /root/clean.sha256
else
    sha256 -c /root/clean.sha256
    /root/recovery-test -test.run '^TestNativeCleanRestart$' -test.v -test.timeout 60s
fi
sha256 -c /root/clean.sha256
cat /root/clean.sha256
query 15353 ads
query 15353 except
query 15353 private
kill -TERM "$resolver" "$auth"
wait "$resolver"
wait "$auth"
sha256 -c /root/fixture.sha256
echo NV_STOPPED
sync
