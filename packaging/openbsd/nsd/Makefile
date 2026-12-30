# SPDX-License-Identifier: BSD-3-Clause
# Appliance-local completion patch; no maintained Unbound fork is selected.
PACKAGE= nomvium-nsd-4.15.2p0.tgz
ROOT= ${.CURDIR}/../../..
WORK= ${.CURDIR}/.source-package
STAGE= ${WORK}/root
ARCHIVE= ${.CURDIR}/inputs/nsd-4.15.2.tar.gz

all:
	@echo 'Native source recipe only; exact package/queued-reload acceptance is pending.' >&2
	@exit 77

source-package:
	@test "$$(uname -s)" = OpenBSD && test "$$(uname -r)" = 8.0
	@test "$$(id -u)" != 0
	@test ! -e '${WORK}'
	@test -f '${ARCHIVE}' && test ! -L '${ARCHIVE}'
	@umask 077; mkdir '${WORK}'
	# Existing verifier requires the authenticated archive and every exact patch
	# pre/postimage, then retains a fresh prepared source. No download or NSD run.
	python3 '${ROOT}/research/nsd-completion/check.py' prepare '${ARCHIVE}' '${WORK}/source'
	cd '${WORK}/source/nsd-4.15.2' && ./configure --prefix=/usr/local --with-configdir=/var/nsd/etc --with-zonesdir=/var/nsd/zones --with-user=_nsd --with-ssl=/usr --with-libevent=no --disable-dnstap --disable-systemd --disable-xdp
	cd '${WORK}/source/nsd-4.15.2' && make -j2 nsd nsd-control nsd-checkzone nsd-checkconf
	install -d -m 0755 '${STAGE}/usr/local/sbin' '${STAGE}/usr/local/share/nomvium-nsd'
	install -m 0555 '${WORK}/source/nsd-4.15.2/nsd' '${WORK}/source/nsd-4.15.2/nsd-control' '${WORK}/source/nsd-4.15.2/nsd-checkzone' '${WORK}/source/nsd-4.15.2/nsd-checkconf' '${STAGE}/usr/local/sbin/'
	install -m 0444 '${WORK}/source/nsd-4.15.2/LICENSE' '${STAGE}/usr/local/share/nomvium-nsd/LICENSE'
	install -m 0444 '${WORK}/source/nsd-4.15.2/simdzone/LICENSE' '${STAGE}/usr/local/share/nomvium-nsd/LICENSE.simdzone'
	install -m 0444 '${WORK}/source/nsd-4.15.2/doc/LICENSE' '${STAGE}/usr/local/share/nomvium-nsd/LICENSE.documentation'
	install -m 0444 '${ROOT}/LICENSE' '${STAGE}/usr/local/share/nomvium-nsd/LICENSE.Nomvium'
	install -m 0444 '${ROOT}/research/nsd-completion/manifest.json' '${STAGE}/usr/local/share/nomvium-nsd/completion-source.json'
	# Resolve actual native-base library versions, never guessed SONAMEs. Refuse
	# ambiguous retained versions; native artifact/+CONTENTS binding is still due.
	@set -e; set -- /usr/lib/libc.so.*; { test "$$#" = 1 && test -f "$$1" && test ! -L "$$1"; } || exit 77; c=$$(basename "$$1" | sed 's/^libc\.so\./c./'); \
	set -- /usr/lib/libcrypto.so.*; { test "$$#" = 1 && test -f "$$1" && test ! -L "$$1"; } || exit 77; crypto=$$(basename "$$1" | sed 's/^libcrypto\.so\./crypto./'); \
	set -- /usr/lib/libssl.so.*; { test "$$#" = 1 && test -f "$$1" && test ! -L "$$1"; } || exit 77; ssl=$$(basename "$$1" | sed 's/^libssl\.so\./ssl./'); \
	if ! printf '%s\n' "$$c" | grep -Eq '^c\.[0-9]+\.[0-9]+$$' || ! printf '%s\n' "$$crypto" | grep -Eq '^crypto\.[0-9]+\.[0-9]+$$' || ! printf '%s\n' "$$ssl" | grep -Eq '^ssl\.[0-9]+\.[0-9]+$$'; then exit 77; fi; \
	python3 '${ROOT}/packaging/openbsd/check-stage.py' PLIST '${STAGE}'; \
	pkg_create -B '${STAGE}' -p /usr/local -A "$$(uname -m)" -d DESCR -f PLIST -W "$$c" -W "$$crypto" -W "$$ssl" -D COMMENT='Nomvium appliance-local NSD completion source' -D FULLPKGPATH=local/nomvium-nsd -D PORTSDIR=/usr/ports '${WORK}/${PACKAGE}'
	@test -s '${WORK}/${PACKAGE}'
