#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Fixed disposable image research only. Never run on the host or a live network.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
[ "$(uname -srm)" = 'OpenBSD 7.9 amd64' ]
[ "$(id -u)" = 0 ]
[ "$#" = 1 ]
key=/etc/signify/openbsd-79-syspatch.pub
[ "$(sha256 -q "$key")" = '68aa67092732966f152fb832d2f34a256e4b0bc4759d5b74a79ead8eb8435fed' ]
state=/var/nomvium-image-stage
case "$1" in
patch)
    umask 022
    # Stock install.sub removes data limits for kernel linking. A single-user
    # shell inherits 128 MiB, which aborts stock ld. This applies only to offline
    # artifact construction inside the fixed 2-GiB, independently bounded VM.
    # shellcheck disable=SC3045
    ulimit -d unlimited
    printf 'NOMVIUM_IMAGE_DATA_LIMIT:'
    # shellcheck disable=SC3045
    ulimit -d
    mkdir "$state"
    chmod 700 "$state"
    mirror=/home/nomvium-image-mirror/syspatch/7.9/amd64
    mkdir -p "$mirror"
    cp /mnt2/SHA256.sig "$mirror/SHA256.sig"
    [ "$(sha256 -q "$mirror/SHA256.sig")" = 'aa7a384f7e5dd66aa1dc144986b4e4633cd2f0862c4e669120893965c36db961' ]
    set -- /mnt2/syspatch79-*.tgz
    [ "$#" = 34 ]
    cp "$@" "$mirror/"
    signify -Vep "$key" -x "$mirror/SHA256.sig" -m "$mirror/SHA256"
    (cd "$mirror" && sha256 -c SHA256)
    printf 'file:///home/nomvium-image-mirror\n' > /etc/installurl
    syspatch -c > "$state/initial"
    cmp /mnt2/expected.lst "$state/initial"
    printf 'NOMVIUM_PATCH_INPUTS_VERIFIED\n'
    if syspatch; then
        :
    else
        failure=$?
        printf 'NOMVIUM_PATCH_FAILURE_DIAGNOSTICS_BEGIN\n'
        # Fixed disposable paths, bounded original log bytes; never retry or
        # repair a failed native relink. Diagnostics do not override its status.
        (dd if=/usr/share/relink/kernel/GENERIC.MP/relink.log bs=1024 count=32 2>/dev/null
         df -k / /usr /home
         # OpenBSD sh supports this fixed native-only diagnostic.
         # shellcheck disable=SC3045
         ulimit -a) || :
        printf '\nNOMVIUM_PATCH_FAILURE_DIAGNOSTICS_END\n'
        exit "$failure"
    fi
    syspatch -l > "$state/installed"
    cmp /mnt2/expected.lst "$state/installed"
    syspatch -c > "$state/pending"
    [ ! -s "$state/pending" ]
    cp /mnt2/expected.lst "$state/expected"
    cp /mnt2/image-stage.sh "$state/stage.sh"
    cmp /mnt2/image-stage.sh "$state/stage.sh"
    chmod 400 "$state/expected" "$state/stage.sh"
    printf '\n/bin/sh /var/nomvium-image-stage/stage.sh observe\n' >> /etc/rc.firsttime
    printf 'NOMVIUM_PREBOOT_BEGIN\n'
    sysctl -n kern.boottime
    sha256 -q /bsd
    printf 'NOMVIUM_PREBOOT_END\n'
    sync
    printf 'NOMVIUM_PATCH_COMPLETE\n'
    ;;
observe)
    # Stock rc consumes rc.firsttime. This marker additionally rejects replay;
    # it is an image experiment condition, never a transferable run permit.
    mkdir "$state/observed-once"
    syspatch -l > "$state/observed"
    cmp "$state/expected" "$state/observed"
    syspatch -c > "$state/pending-after-boot"
    [ ! -s "$state/pending-after-boot" ]
    printf 'NOMVIUM_OBSERVED_BEGIN\n'
    sysctl -n kern.boottime
    sysctl -n kern.osversion
    sha256 -q /bsd.booted
    sha256 -q /bsd
    sha256 -q /usr/libexec/ld.so
    sha256 -q /usr/lib/libc.so.103.0
    sha256 -q /usr/lib/libcrypto.so.57.2
    printf 'NOMVIUM_OBSERVED_END\n'
    printf 'NOMVIUM_OBSERVATION_COMPLETE\n'
    sync
    halt
    ;;
*) exit 1 ;;
esac
