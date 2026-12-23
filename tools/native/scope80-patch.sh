#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Single-user, NIC-free clone only. No fallback to a network mirror.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
[ "$(uname -srm)" = 'OpenBSD 8.0 amd64' ]
[ "$(id -u)" = 0 ]
key=/etc/signify/openbsd-80-syspatch.pub
[ "$(sha256 -q "$key")" = 0bf6c50ec8fdcf97f88a981c837deccd0a66cd69eb821dec35c8798a95ed3d8d ]
[ "$(sha256 -q /mnt2/SHA256.sig)" = d3ae0b41822fcfae1d2e57d545cadb68b6e22cc4bef3ea4e0e91bc9d1838da1f ]
mirror=/var/scope-mirror/syspatch/8.0/amd64
umask 022
mkdir -p "$mirror"
cp /mnt2/SHA256.sig /mnt2/*.tgz "$mirror/"
chmod 444 "$mirror"/*
cd "$mirror"
signify -Veq -p "$key" -x SHA256.sig -m SHA256
sha256 -c SHA256
printf 'file:///var/scope-mirror\n' > /etc/installurl
cd /
# The installer already unpacked and relinked this kernel. Single-user
# boot has not raised the data limit for the next link.
# OpenBSD sh supports the data segment flag on this fixed target.
# shellcheck disable=SC3045
ulimit -d 1048576
ldconfig
syslogd
sha256 -C /var/db/kernel.SHA256 /bsd
before=$(sha256 -q /bsd)
syspatch || { tail /usr/share/relink/kernel/GENERIC.MP/relink.log; exit 1; }
sha256 -C /var/db/kernel.SHA256 /bsd
after=$(sha256 -q /bsd)
[ "$before" != "$after" ]
syspatch -c > /var/scope-pending
[ ! -s /var/scope-pending ]
echo PATCHES_BEGIN
syspatch -l
echo PATCHES_END
echo "NEW_KERNEL $after"
sync
