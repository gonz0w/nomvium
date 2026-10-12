# Native traced no-query startup controls

Scope: [#119](https://github.com/gonz0w/nomvium/issues/119), the two traced
`off`/`on` controls in [CONTROL-02](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md),
PROBE-07/PROBE-08/M1-09. Parent [#55](https://github.com/gonz0w/nomvium/issues/55)
retains native injected failures and the complete post-start resource profile;
[#56/#57](../milestones/github-roadmap-index.md) retain packet/emission/serving
and capability acceptance. This is authorized isolated M1 research, with no
installation, production patch adoption or live network changes.

## Lifecycle and authentication

`tools/dns-lab.py --traced-startup` creates the existing restricted disposable
OpenBSD guest, authenticates installed-key patches/source and completes fresh
unchanged and diagnostic five-executable builds. It repeats all eight
[untraced baseline controls](untraced-startup-controls.md), then runs two traced
controls using that same diagnostic executable and fixed loopback configuration.
No DNS queries are sent to these controls. Their expected USER activity is zero;
that cannot qualify successful resolver emissions.

The [startup driver](../../tools/unbound-build/startup.go) calls the merged
[collector](startup-trace-collector.md) only after independently observed startup.
Its serial lifecycle callbacks attach before SIGTERM, finish at a terminal
unreaped child, or abort before final group signaling and `Wait`. Actual zero
exit, resolver/helper reap and independent PID/group absence remain required.
A collection error stays failed even if cleanup succeeds. The existing eight-arm
receipt/analyzer remains separate and cannot acquire traced acceptance implicitly.

Native `fstat` distinguishes the parent's Go-held writable close-on-exec capture
(`we`) from the child's duplicated writable FD 2 (`w`). Validate those access flags
separately, then match device/inode/mode; never discard the close-on-exec bit.
Native `ps -H`, child/parent `fstat`, exact zero/attached trace flags and held
stderr descriptor observations qualify the adapter's real input format. Native
`ktrace`, `kdump` and installed `sys/ktrace.h` are hashed before/after the controls;
the header must match the authenticated matched-build input inventory. Native
preprocessor output supplies syscall/sysret/I/O/USER/root/inheritance mask values.
This combines source/tool provenance with full original raw bytes and the owned
fixed decoder command; a caller-supplied text hash alone authenticates no trace.

[The host analyzer](../../tools/traced-startup-report.py) strictly admits both
complete matched builds, source/config/tool/binary lineage, eight original arms,
two additional unique owned arms, pre/post metadata, raw/decoded/stderr hashes,
three fixed bounded helpers per trace, file clear, actual orderly exit and all
owned path/VM postconditions. It replays original decoded/stderr bytes through
the same pinned Go checker on the host, including the complete successful FD-2
summary write, ordinary syscall/I/O envelope, zero USER and terminal `exit(0)`.
A semantic replay supplies consistency; native file/tool/provenance observations
supply the independent authentication. Exported original JSON and binary trace,
decoder and stderr artifacts remain local, with public hashes in the receipt.

## Bounds and remaining work

Retain the existing build/control bounds: ten-second startup/shutdown waits,
thirty-second/300-poll collector window, exclusive 8-MiB raw, 16-MiB decoded,
2-MiB stderr and 64-KiB metadata/helper-stderr admission. Each fixed trace helper
has a one-second command deadline and separate bounded output/reap/absence waits.
The shell's independent 300-second control watchdog retains a 120-MiB JSON-log
limit and 120-MiB cumulative artifact-export admission, below the outer 128-MiB
transport limit. The enlarged JSON cap retains duplicated decoder/helper originals
instead of silently truncating them at the old 2-MiB builder log limit. This is
an aggregate evidence admission bound, not a claim that kernel trace growth can
never overshoot between samples. The Go loop samples every 20 ms between bounded
native metadata commands; those serial commands can delay the next sample. The
outer watchdog samples once per second. Cadence and guard overshoot under pressure
still require the separate native small-guard/interruption qualification in #55.

Portable lifecycle tests require callbacks before reaping and preserve original
attachment, collection and guard errors. Host analyzer regressions reject wrong
modes/counts, drifted tools/header/builds, inherited tracing, changed native routing,
filtered decoder output, unsuccessful writes, altered exits and unknown cleanup.
Synthetic raw bytes in these tests are not native trace authentication.

Candidate execution and failed attempts are recorded below after freezing a clean
signed implementation. Cross-build/portable success supplies no native acceptance.
The complete post-start FD/resource profile, forced native interruption/small-guard
runs, packet joins, actual emissions, diagnostic serving/capability matrix, historical
EOF/25/460 SERVFAIL, recovery, backend selection, production confinement, load/soak
and explicit personal-use stability acceptance remain open.

## Original native descriptor admission failure

The first run `83945720-a83a-4908-85b0-2d7e5ada8cf0` on signed source
`e7e4ed085171b9db128c096fc27fe6f31d34bfcb`, tree
`ca697052579cc7f57508561cc615933deb745574`, base
`6cdd7b5e05f5bd10a425184d8fdb2d6bd5bad8de` ran
`2026-10-12T00:29:52.408448+00:00` through
`2026-10-12T01:16:43.836820+00:00` UTC. Both complete builds and all eight
baseline arms passed, but traced-off PID 9503 was rejected before attachment:
`stderr descriptor shape/inode/mode/routing disagreement`. No ktrace helper ran,
no trace was attached, raw capture remained empty, and traced-on never ran.
The started traced-off child was killed during owned cleanup (exit -1), reaped
and independently absent. This supplies no passing traced-control evidence.

The child FD 2 was `w`; parent PID 83796 held FD 3 as `we` for the same device
`4,4`, inode `1658891`, mode `100600`. The collector incorrectly required identical
access flags instead of validating the Go close-on-exec parent capture and its
exec-duplicated child descriptor separately. The correction requires parent `we`
and child `w`, preserving device/inode/mode/ownership and duplicate/namespace
checks. Portable regressions reject a missing parent close-on-exec bit and a child
that retains it. The native thread observation was TID 114082; no attached-thread
or trace-flag qualification is borrowed from this failed attempt.

The original report remains failed, with source/baseline unchanged and original
JSON/log/artifacts retained. Owned control/source/object/input paths were removed;
VM PID 11836 exited zero without escalation, independently verified absent together
with its group. Report SHA-256 `385aa8de504f8e31414ff37600638a98b3c507635aa153e723b77e45f89045c9`.
A fresh corrected candidate must repeat the complete native run.

## Original native capture replacement failure

The second run `10e87c5f-f226-43d6-b6ff-be7debf98bc5` on signed source
`22ac9dd967f3d0cb1796b878dc4088c453afb8cf`, tree
`b30316d0b36cbfc4e6e2ff11e7579e6237716836`, base
`6cdd7b5e05f5bd10a425184d8fdb2d6bd5bad8de` ran
`2026-10-12T01:21:24.469822+00:00` through
`2026-10-12T02:00:44.771090+00:00` UTC. Both complete builds, all eight baseline
arms and traced-off PID 68889/TID 451592 passed. Traced-on PID 18318/TID 229591
failed during attachment: the capture path temporarily disappeared. Its attachment
helper was killed (exit -1), reaped and independently absent; file-scoped clear
exited zero. The resolver was killed during owned cleanup (exit -1), reaped and
independently absent. No passing traced-on or complete two-control acceptance is
borrowed from this run.

Default ktrace file creation unlinks the pre-created capture before reopening it.
That breaks the collector's required capture identity and races with guards. The
fixed attachment now uses `-a` on the already exclusive, empty owned file, preserving
its inode. A behavioral regression exercises append versus replacement while the
guard checks the original identity; nonempty-file and swapped-inode rejection
remain required. The successful off arm cannot justify default file replacement: an
inode may be reused when a replacement completes before sampling.

The original failed report/logs/JSON/raw/decoded/stderr artifacts remain unchanged.
Owned control/source/object/input paths were removed; VM PID 45243 exited zero
without escalation and was independently absent with its group. Source and base
image remained unchanged. Report SHA-256
`f8b7041f2e1f90a7241065a4a1631d1aabbe4222665403a1e5853361f20a4d5c`.
A fresh corrected candidate must repeat the entire native run.
