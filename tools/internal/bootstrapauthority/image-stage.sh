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
patch|patch-audit)
    patch_mode=$1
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
    printf 'NOMVIUM_PATCH_APPLICATION_COMPLETE\n'
    cp /mnt2/expected.lst "$state/expected"
    cp /mnt2/image-stage.sh "$state/stage.sh"
    cmp /mnt2/image-stage.sh "$state/stage.sh"
    chmod 400 "$state/expected" "$state/stage.sh"
    if [ "$patch_mode" = patch-audit ]; then
        umask 077
        printf 'NOMVIUM_AUDIT_INPUT_COPY_BEGIN\n'
        install -m 500 /mnt2/audit.bin "$state/audit"
        [ "$(sha256 -q "$state/audit")" = "$(cat /mnt2/audit.sha256)" ]
        mkdir /home/nomvium-bootstrap-input
        count=0
        while IFS= read -r name; do
            case "$name" in ''|.|..|*[!a-zA-Z0-9._-]*) exit 1 ;; esac
            count=$((count + 1))
            [ "$count" -le 79 ]
            install -m 600 "/mnt2/$name" "/home/nomvium-bootstrap-input/$name"
        done < /mnt2/assets.lst
        [ "$count" = 79 ]
        printf 'NOMVIUM_AUDIT_INPUT_COPY_END\n'
        printf '\n/bin/sh /var/nomvium-image-stage/stage.sh observe-audit\n' >> /etc/rc.firsttime
    else
        printf '\n/bin/sh /var/nomvium-image-stage/stage.sh observe\n' >> /etc/rc.firsttime
    fi
    printf 'NOMVIUM_PREBOOT_BEGIN\n'
    sysctl -n kern.boottime
    sha256 -q /bsd
    printf 'NOMVIUM_PREBOOT_END\n'
    sync
    printf 'NOMVIUM_PATCH_COMPLETE\n'
    ;;
observe|observe-audit)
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
    if [ "$1" = observe-audit ]; then
        printf 'NOMVIUM_NATIVE_AUDIT_STARTED\n'
        if "$state/audit" --native-construction-audit > "$state/audit.json" 2> "$state/audit.stderr"; then
            audit_status=0
        else
            audit_status=$?
        fi
        printf 'NOMVIUM_NATIVE_AUDIT_FINISHED\n'
        printf 'NOMVIUM_CONSTRUCTION_AUDIT_BEGIN\n'
        cat "$state/audit.json"
        printf 'NOMVIUM_CONSTRUCTION_AUDIT_END\n'
        cat "$state/audit.stderr"
        printf 'NOMVIUM_AUDIT_STATUS:%s\n' "$audit_status"
        [ "$audit_status" = 0 ]
    fi
    printf 'NOMVIUM_OBSERVATION_COMPLETE\n'
    sync
    halt
    ;;
*) exit 1 ;;
esac
