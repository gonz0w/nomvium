# Native diagnostic resolver build and control Test Design

Status: Scoped research Test Design; matched compilation implemented and observed,
eight untraced startup/shutdown controls observed in their component receipt;
two traced no-query controls observed in their separate receipt. Fixed injected
failures and a fresh normal repeat have separate
[native receipts](../../testing/native-failure-qualification.md). Complete post-start
resource observations remain unimplemented; the separate
[resource-profile Test Design](NATIVE-RESOURCE-PROFILE-TDD.md) supplies #129 review scope.
Owner: Cam. Date: 2026-10-11. Tracking:
[#109](https://github.com/gonz0w/nomvium/issues/109). Parent:
[probe EDD](UDP-PROBE-EDD.md), [complete Test Design](UDP-PROBE-TDD.md) and
[authorized isolated M1 research](README.md). Compilation evidence is owned by
[#111](https://github.com/gonz0w/nomvium/issues/111); startup/shutdown execution
remains owned by [#55](https://github.com/gonz0w/nomvium/issues/55).

This packet specifies the next implementation slice: authenticate and copy the
existing cumulative patch, compile the complete resolver natively, and observe
startup, mode rejection and orderly shutdown without probe-corpus queries.
The [source audit](../../research/unbound-probe-build-readiness.md) supplies
independent full-tree identities. This design supplies requirements; the separate
[candidate-specific compilation receipt](../../testing/diagnostic-native-build.md)
records BUILD-01/BUILD-02. The untraced receipt linked below qualifies only its
eight planned controls; the later traced receipt qualifies its two no-query arms.
Fixed injected failures are qualified only by the separate native receipts above;
complete resource-profile and broader acceptance remain unqualified.

The bounded [portable checker #113](https://github.com/gonz0w/nomvium/issues/113)
implements CONTROL-02 text/trace consistency admission with CONTROL-03 parser
bounds. Its [contract and portable receipt](../../testing/startup-summary-checker.md)
do not establish native startup, collection, complete stderr capture, descriptor
routing, build identity or teardown. The collector must independently authenticate
those inputs before a checker result can contribute to native acceptance.

## Requirement mapping

| Test | Requirement | Observable acceptance |
|---|---|---|
| BUILD-01 | PROBE-01 / M1-01 | Installed-key authentication and tamper rejection; immutable original and independently inventoried separate six-target candidate. |
| BUILD-02 | PROBE-01 / M1-01 | Two fresh native object roots, unchanged wrapper/configure and matched flags, headers, tools, configuration and libraries; five executables per build. |
| CONTROL-01 | PROBE-01 / M1-09 | One unchanged diagnostic executable supplies absent/off/on controls and rejects three invalid values before daemon startup. |
| CONTROL-02 | PROBE-07 / M1-09 | Exact single post-cleanup stderr summary, mode and zero activity/fault/live counters; traced arms independently authenticate its native write. |
| CONTROL-03 | PROBE-08 / M1-09 | Bounded commands/artifacts, retained failures, owned process reaping, private-file clear and independent guest teardown. |

These are component observations. PROBE-02's four 27-case baseline combinations,
PROBE-03–PROBE-06 packet/client flows, recorded USER coverage and the forty-trial
capability matrix remain separate. A no-query zero summary cannot qualify actual
resolver emission hooks or complete PROBE-07. The standalone default-hook
[receipt](../../testing/native-emitter.md) remains a prerequisite with its own scope.

## Source and copy admission

Begin from a clean signed/DCO implementation candidate with fresh `make verify`,
relevant supervisor/copy race checks and bounded patch/parser fuzz evidence.
Use a fresh restricted disposable OpenBSD 7.9 AMD64 research guest. Authenticate
the pinned release and official patch 023 using the installed base key; repeat
tampered manifest/patch rejection and full 658-file reconstruction checks.
Preserve existing stock protocol/security setup checks separately from this new
diagnostic gate. Guest egress stays disabled after authenticated bootstrap.

Compile the unchanged private control first. Then use the owned copy adapter with
`ServiceCallbackFoundation()` and the committed `udp-callback.patch`. Recheck all
six pre/post identities, patch digest and full 413-file candidate content/modes
against the independent audit. The candidate contains the embedded default-hook
core; portable context headers/test shims are never build inputs. No added file,
make-rule change, whitelist callback, library rebuild or fallback patch tool is
permitted. Check independent inodes and all 407 untargeted files. Reject incomplete
or drifted candidates before compilation, retaining typed progress and unproven
postconditions.

Maintain exclusive control of authenticated original/release source, unchanged
objects and stock programs. Recheck full identities after copying, diagnostic
compilation and all controls. Recheck candidate source around compilation and
execution. Admission is an observation, not a future immutability guarantee.

## Matched native compilation

Extend the bounded native builder explicitly for an admitted candidate source and
separate fresh object/temp directories, preserving its owned session supervision.
Reject arbitrary roots/overrides. Never rewrite or relocate the original source
to satisfy the current builder's fixed path. Both builds use the unchanged BSD
wrapper and shipped configure with their pinned digests and existing no-pthreads/
port-randomisation options.

Record actual commands, PATH/locale/umask, expanded CC/CFLAGS/COPTS/LDFLAGS and
configure options per build. Match flags/options and inputs; retain expected source,
object and temp path differences explicitly. Reject unexpected `/etc/mk.conf`,
environment overrides, borrowed generated headers, extra link flags or
`NV_UDP_CLOCK`/`NV_UDP_TRACE`/summary-write substitutions. Use base OpenBSD tools
and real default hooks. The standalone driver's C99/Werror command is not the
resolver's BSD-wrapper profile. Retain every diagnostic; never relax flags, alter
the wrapper or hide warnings to obtain success.

Inventory the existing conservative header/rule/clang/static-input superset before
and after both builds, distinguishing inventory from proof of compiler reads.
Retain both generated `config.h`, `config.log`, `config.status`, Makefile and libtool,
compiler/linker/make/tool digests, installed `sys/ktrace.h` identity and native
payload/label limits. Separate header-limit observations cannot prove resolver path
coverage. Compile/link the embedded implementation and its actual users with no
synthetic ABI definitions.

Require all five expected executables per object root. Record hashes/sizes,
version/features and native resolved library paths/digests for resolver/checkconf/
control; match library closure and built features to the unchanged control.
Different build hashes remain visible; matching banners do not prove byte
reproducibility. Enabled/disabled diagnostic arms use the same executable hash.
Never run `make install` or replace base tools.

## Startup and shutdown controls

The [collector implementation prerequisite #117](https://github.com/gonz0w/nomvium/issues/117)
supplies the [owned adapter contract and portable evidence](../../testing/startup-trace-collector.md).
The [native integration component #119](https://github.com/gonz0w/nomvium/issues/119)
uses it through the owned startup lifecycle for two traced off/on no-query controls;
[its separate contract/receipt](../../testing/traced-startup-controls.md) retains
candidate-specific authentication and cleanup. Native injected failures, complete
post-start resource limits and broader acceptance remain #55.

The bounded [untraced component #115](https://github.com/gonz0w/nomvium/issues/115)
implements eight untraced arms below. Its [contract and receipts](../../testing/untraced-startup-controls.md)
distinguish inherited FD limits from observed soft-memory limits. The two traced
arms, complete post-start resource profile, native injected-failure qualification
and broad acceptance stay here.

Use one fixed synthetic loopback-only configuration and owned foreground direct
children, one at a time, with one resolver thread and independent startup
observations. Prevent external recursion, automatic trust-anchor work and accidental
corpus traffic. Reuse the prior direct-launch research profile; report its actual
lack of daemon chroot/pledge. The standalone driver's chroot/`stdio` pledge cannot
be borrowed. Measure real/effective/saved IDs, groups, limits, executable, listeners
and process flags before shutdown. Missing/changed observations fail the matched
profile. This does not decide production confinement.

| Arm | Executable | Environment | Trace | Expected result |
|---|---|---|---|---|
| Stock control | Stock | Absent | Off | Startup/orderly exit; no diagnostic summary. |
| Unchanged control | Fresh unchanged build | Absent | Off | Same startup/exit profile; no diagnostic summary. |
| Diagnostic default | One diagnostic build | Absent | Off | Summary mode 1; all counters zero. |
| Diagnostic disabled traced | Same diagnostic build | `off` | On | Mode 1, zero counters, no utrace/USER. |
| Diagnostic enabled traced | Same diagnostic build | `on` | On | Mode 2, zero counters, no corpus emissions. |
| Diagnostic enabled untraced | Same diagnostic build | `on` | Off | Mode 2, zero counters, no trace artifact. |
| Diagnostic disabled untraced | Same diagnostic build | `off` | Off | Mode 1, zero counters, no trace artifact. |
| Empty value | Same diagnostic build | Present empty string | Off | Nonzero exit, fixed invalid-mode diagnostic; no startup/listener/summary. |
| Wrong case | Same diagnostic build | `ON` | Off | Same invalid-mode rejection. |
| Unknown value | Same diagnostic build | `invalid` | Off | Same invalid-mode rejection. |

Unset and present-empty are different inputs. Record the exact mode before spawn,
without dumping inherited environment. Require validation before `run_daemon` and
privilege reduction. After independent startup observations, send SIGTERM only
to the still-owned unreaped foreground child. Require zero exit and completed
original cleanup, not just a signal receipt. Retain complete bounded stderr through
exit. Stock/unchanged controls retain the same non-probe configuration and launch.

Each valid diagnostic arm requires exactly one complete `NV_UDP_SUMMARY 1` line:
mode, last sequence, successful emissions, clock/emission/identity/stack/cap faults
and live objects. Every counter is zero in this profile. Match the writer's schema;
missing, duplicate, partial, malformed or nonzero output fails. Source order puts
the writer after `run_daemon` returns and before final logfile cleanup, but cannot
establish a native write or completed cleanup by itself.

Attach `ktrace -a -t cui -p` only to the owned traced child after startup, without
inheritance/group tracing. Decode full `kdump -H -T -n -d -x -m 128 -t cui`.
Join complete summary bytes to an owned native stderr write CALL and successful
RET; PID/thread/FD/counts must agree. Require syscall/I/O coverage through orderly
exit; never clear before the summary to obtain a clean result. Clear only its
private trace file, reap and observe absence. Zero USER activity is expected even
when enabled here, and is not successful resolver-emission coverage. Positive and
timeout paths must qualify actual hooks separately in #56/#57.

## Bounds, failures and cleanup

The proposed [native startup failure packet](NATIVE-CONTROL-FAILURE-TDD.md),
[design #121](https://github.com/gonz0w/nomvium/issues/121), specifies the deterministic
post-attachment interruption and small-guard experiments below. It requires separate
original failed reports and independent failure-postcondition admission before a
fresh clean ten-control repeat. Implementation/native qualification and complete
post-start resource limits remain #55; this link supplies no failure result.

Retain copy limits: 2,000 entries, 16 MiB/file, 32 MiB/tree. Retain builder limits
per object root: 20,000 entries, 512 MiB total, 64 MiB/artifact, 8 MiB/command log,
30-second metadata commands and 3,600-second build deadline. Builds run sequentially.
Admit a finite 10,800-second outer source/build/control operation deadline, covering
both existing build maxima plus setup without changing either build deadline.
The controller remains able to report progress while waiting. Timeouts stay failed.

Bound each startup/shutdown/invalid-mode wait to ten seconds, trace to thirty
seconds/300 polls, raw trace to 8 MiB and decoded trace to 16 MiB/arm. Limit each
control stderr log to 2 MiB and all exported evidence to 128 MiB. Do not retain the
old single-build 32-MiB transport cap and silently truncate the second build.
Record all bounds in the execution receipt.

Regressions reject incomplete builds/copies, input/config/library drift, mode or
executable swaps, skipped/duplicate/missing arms, forged ownership, failed/short/
other-PID summary writes, malformed counters, unexpected USER, guard trips and
missing clear/reap/teardown. Force fixed test-only child interruption and a small
guard bound in separate native failure runs, preserving failed reports and partial
public logs before removal, then repeat a clean run. Failures cannot count as passing
controls or overwrite earlier evidence.

Supervise build groups while an unreaped leader owns the session; never signal
a negative PID after reaping. Shutdown/escalation targets matching owned children.
Verify independent resolver/helper/group absence, private-file trace clear, source/
tool/image postconditions, removal of owned candidate/object/input/control paths,
and outer VM PID/group disappearance even on failure. Unknown cleanup or failed
collection cannot return a passing result.

## Review and remaining acceptance

Freeze and verify a signed clean implementation before native execution. Retain
original report/log/artifact hashes, source/tree/base, public config/corpus and
helper/analyzer/tool identities. Later documentation preserves every executed input
and refers to its original candidate. This packet supplies no control result;
compilation observations remain in the separate candidate-specific receipt.

The bounded [native compilation component #111](https://github.com/gonz0w/nomvium/issues/111)
implements BUILD-01/BUILD-02 first, preserving real compiler/header/library failures
before CONTROL-01–CONTROL-03 implementation. Startup/summary controls remain #55.
Its `--diagnostic-build` fixture never starts a diagnostic resolver; version/linker
queries are build metadata. Completion still leaves diagnostic 27-case serving controls,
authenticated collector/packet joins and the full matrix open before broader probe
acceptance. Preserve historical EOF/25/460 SERVFAIL, M1 recovery, backend selection,
load/soak and personal-use gates. Proposed qualification profile #53 is independent;
this functional experiment neither approves budgets nor supplies performance
evidence. No installation or live cutover is authorized.
