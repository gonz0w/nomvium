# SPDX-License-Identifier: BSD-3-Clause
# Native source-package recipe only. Portable checks never invoke pkg_create.
PACKAGE= nomvium-0.0.0.tgz
ROOT= ${.CURDIR}/../..
WORK= ${.CURDIR}/.source-package
STAGE= ${WORK}/root
NOMVIUM_GO_ENV= GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOENV=off GOWORK=off GOVCS=off CGO_ENABLED=0 GOFLAGS= GOMAXPROCS=2 GOOS=openbsd GOARCH=$$(uname -m)

all:
	@echo 'No qualified release package; native package/commission/DNS acceptance is pending.' >&2
	@exit 77

# Fresh retained staging only; no install, signing, service, account, credential,
# resource-setting, overwrite or cleanup target. Dependencies are supplied locally.
source-package:
	sh ./build-go.sh preflight
	@test ! -e '${WORK}'
	@umask 077; mkdir '${WORK}'
	install -d -m 0755 '${STAGE}/usr/local/libexec' '${STAGE}/usr/local/sbin' '${STAGE}/usr/local/share/nomvium' '${STAGE}/usr/local/share/doc/nomvium'
	sh ./build-go.sh stage
	cd '${ROOT}' && cc -std=c11 -Wall -Wextra -Werror -o '${STAGE}/usr/local/libexec/nomvium-entry' native/entry/main.c native/entry/entry.c native/entry/system.c
	chmod 0555 '${STAGE}/usr/local/libexec/'* '${STAGE}/usr/local/sbin/nomvium-admin'
	install -m 0444 commissioning.json '${STAGE}/usr/local/share/nomvium/commissioning.json'
	install -m 0444 '${ROOT}/LICENSE' '${STAGE}/usr/local/share/doc/nomvium/LICENSE'
	@set -e; toolroot=$$(cd '${ROOT}' && env ${NOMVIUM_GO_ENV} .tools/go/bin/go env GOROOT); \
	for notice in LICENSE PATENTS; do \
	install -m 0444 "$$toolroot/$$notice" '${STAGE}/usr/local/share/doc/nomvium/'"$$notice.Go"; \
	for module in crypto net sys text; do \
	install -m 0444 "$$toolroot/src/vendor/golang.org/x/$$module/$$notice" '${STAGE}/usr/local/share/doc/nomvium/'"$$notice.Go-x-$$module"; \
	done; done
	# Only inspect a closed stage. Recheck the inventory after metadata inspection.
	python3 '${ROOT}/packaging/openbsd/check-stage.py' PLIST '${STAGE}'
	python3 '${ROOT}/packaging/openbsd/check-go-images.py' "$$(uname -m)" '${STAGE}/usr/local'
	# Development version, not a release pin. Actual +CONTENTS/ABI/signatures and
	# full local dependency/base-library allocation remain native qualification.
	@set -e; set -- /usr/lib/libc.so.*; { test "$$#" = 1 && test -f "$$1" && test ! -L "$$1"; } || exit 77; \
	libspec=$$(basename "$$1" | sed 's/^libc\.so\./c./'); \
	if ! printf '%s\n' "$$libspec" | grep -Eq '^c\.[0-9]+\.[0-9]+$$'; then exit 77; fi; \
	python3 '${ROOT}/packaging/openbsd/check-stage.py' PLIST '${STAGE}'; \
	pkg_create -B '${STAGE}' -p /usr/local -A "$$(uname -m)" -d DESCR -f PLIST -W "$$libspec" -P 'local/nomvium-nsd:=:nomvium-nsd-4.15.2p0' -D COMMENT='Private DNS and filtering appliance source candidate' -D FULLPKGPATH=local/nomvium -D PORTSDIR=/usr/ports '${WORK}/${PACKAGE}'
	@test -s '${WORK}/${PACKAGE}'
