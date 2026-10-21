# Appliance-local NSD completion source

This patch implements the approved source direction in
[the completion contract](../../docs/milestones/M2/nsd-completion-extension.md).
It is kept in Nomvium only. No upstream submission, installed binary or native
qualification is implied. The publisher/management entrypoints remain refusing.

`manifest.json` pins the retained NSD4.15.2 archive, upstream commit and every
changed source pre/postimage. The new C/header ship alongside the patch. The
archive includes simdzone; its actual parser is used by both NSD and these tests.
NSD's original license headers and archive license remain in the prepared tree;
the new Nomvium files use BSD-3-Clause. No dependency is fetched by this tool.

`check.py prepare RETAINED_ARCHIVE FRESH_DIRECTORY` verifies the exact archive,
extracts only bounded regular files/directories, applies the patch without fuzz,
checks every postimage and copies the new module. It refuses existing outputs.
Use the repository's bounded portable child runner for checks.

The host fixture uses `/usr/bin/cc`, existing OpenSSL3 headers/libraries and the
bundled mini_event implementation. Configure explicitly in **compile-only cross
mode** so Autoconf cannot run socket/fork probes:

```
configure --build=x86_64-apple-darwin --host=aarch64-apple-darwin \
  --with-ssl=/opt/homebrew/opt/openssl@3 --with-libevent=no \
  --disable-dnstap --disable-systemd --disable-xdp
make -j2 nsd nsd-control nsd-checkzone
```

The build triplet is synthetic on the arm64 Mac solely to force cross mode.
This is Darwin header/compiler/link checking, not an OpenBSD cross-build or
runtime feature qualification. No produced daemon/control/validator is executed.

After the parser library is built, `check.py unit WORK FRESH_EVIDENCE` links the
actual new module and actual bundled parser. Only newly created synthetic fixture
inodes get a test-only `fstat` uid projection. The production module has no test
mode or root-role override. Tests retain their files and execute no fork, process
signal, DNS, credential or service operation. They exercise captured-byte parsing,
hash/SOA/include failures, exact terminal-event admission, readiness/retirement
ordering, generation binding and sticky failure. Actual NSD IPC/fork/readiness,
queue admission and terminal receipts still require native qualification.

The owned profile is intentionally narrow: one ordinary primary zone and one
UDP/TCP worker, without independent data/configuration writers. The existing
authenticated control path gains fixed `nomvium_begin` and `nomvium_status`
operations. There is no new listener or credential provisioning. A separate
installed-profile proof must bind that endpoint to this exact patched binary,
configuration, process lineage and bounded resource closure. Parsed status cannot
issue that authority. A failed reload can leave mixed/unknown serving state.

The ten-second internal retirement wait and two-second Go helper windows are
provisional source bounds, not measured target timing. The complete serving
generation overlap, shared record, parser buffer/stack, P/M/helpers, libraries
and any thread/cache allocations must fit the unchanged 134217727-byte ceiling.
Native queued-work settlement, continuity, crash/recovery, installed filesystem,
resource and cleanup gates remain mandatory before either installed entrypoint
can be enabled.
