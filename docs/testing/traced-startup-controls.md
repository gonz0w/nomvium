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
