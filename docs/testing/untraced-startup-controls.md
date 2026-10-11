# Untraced no-query startup controls

Scoped research: [#115](https://github.com/gonz0w/nomvium/issues/115), parent
[#55](https://github.com/gonz0w/nomvium/issues/55). Requirements: CONTROL-01,
untraced CONTROL-02 / PROBE-07, normal bounded cleanup from CONTROL-03 / PROBE-08 /
M1-09. The [merged build/control Test Design](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md)
and [probe EDD](../milestones/M1/UDP-PROBE-EDD.md) remain authoritative.
This fixture starts development-only foreground resolvers in a disposable guest.
It never installs a service or changes a live network.

## Execution contract

`tools/dns-lab.py --untraced-startup` independently repeats stock cases,
installed-key authentication/tamper rejection, full release reconstruction and
both matched five-executable builds. The cumulative callback patch, C emitter,
default hooks, wrapper and compiler flags remain unchanged. Full source/build/
stock/tool receipts are checked again after execution. Build-only
`--diagnostic-build` retains its original compilation-only behavior.

The native Go builder's `--startup` entry point admits only root-owned fixed
private lab/startup namespaces and the existing exact original/candidate identities.
It serially runs stock, unchanged, diagnostic absent/off/on and present-empty/ON/
invalid arms. All diagnostic modes use one executable hash. Each child gets a
scrubbed environment: fixed PATH/locale plus only the explicitly selected probe
mode. Unset and present-empty remain distinct.

One fixed configuration binds UDP/TCP on IPv4/IPv6 loopback port 15359, uses one
thread and `_unbound`, disables remote control, syslog, daemonization and pidfiles,
and refuses the root namespace to prevent recursion. It has no automatic anchor
configuration. Readiness uses startup stderr plus owned process and `fstat`
observations, never a DNS query or management request. Native observed IDs/groups,
session, argv, tracing/confinement flags, pledge and four listeners must match.
The direct-launch profile has no chroot/pledge; production confinement stays open.

The driver explicitly sets inherited soft/hard FD limits to 6144; this avoids Go's
automatic exec restoration of an earlier soft limit. It records the parent's actual
limits and each daemon's `ps` soft-memory-limit observation. These establish no
post-start FD-limit value or complete resource profile. See the
[OpenBSD ps keyword definitions](https://man.openbsd.org/OpenBSD-7.9/ps.1).

Valid children receive SIGTERM only after observed startup, while still unreaped.
The driver retains PID/session ownership until all signaling is complete, polls
terminal state, sends final group cleanup before Wait, and then observes PID/group
absence without further signals. A terminal-only group-signal EPERM may be admitted
only after witnessed terminal state, completed Wait and independent PID/group
absence; its actual errno remains recorded. Every other signal error, unknown reap,
remaining group, guard or deadline fails. Wait/reap and absence observations are
bounded separately; uncertainty never becomes a successful cleanup claim.

Startup/shutdown policy budgets are ten seconds each; metadata commands have a
one-second deadline and 64-KiB output bound. Complete stderr is captured on FD 2,
must be strictly smaller than 2 MiB, and is preserved in the JSON receipt even on
failure. Native outer file limits/watchdog and the existing 128-MiB transport bound
remain active. A failed capture/encoding/export fails. Daemon, startup, source,
object/input paths and the outer guest must have independent cleanup receipts.

Stock/unchanged arms require orderly zero exit and no research summary. Valid
diagnostic arms require one canonical expected-mode zero summary using the
[portable checker](startup-summary-checker.md), after service-stop diagnostics.
Invalid values require exit 1 and the existing PID-bound fixed fatal diagnostic,
with no startup or summary. Exact authenticated source places validation before
`run_daemon`; untraced observations do not measure arbitrarily brief transient
listeners or independently authenticate a native summary write.

The host checker rejects missing/duplicate/skipped arms, untyped counters/booleans,
mode or executable swaps, configuration/source/tool drift, ownership/listener/
confinement mismatches, partial/duplicate/active/faulted/misordered summaries and
unproven process/path cleanup. It preserves full original build/source checks.

## Remaining gates

The two traced arms, raw-trace/decoder/stderr-write authentication, native forced
interruption and small-guard failure runs remain #55. Portable supervisor guard/
deadline regressions do not satisfy those native failures. Actual probe emissions,
packet/client coverage, diagnostic serving/capability matrix (#56/#57), historical
failure cause, backend adoption, recovery/load/soak, M1 and personal-use acceptance
remain open. Preserve historical EOF/25/460 SERVFAIL and all prior failed/skipped
receipts. No production source patch, installer, new runtime dependency or live
cutover is adopted.

Candidate-specific portable and native receipts are recorded after checking a
clean signed implementation. Until then, this contract supplies no execution result.
