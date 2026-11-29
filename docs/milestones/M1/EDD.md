# Native resolver qualification design

Status: Draft. Related: [PRD](PRD.md), [Test Design](TDD.md).
Isolated research spike authorized on 2026-10-08; see [scope](README.md).

The initial harness uses a checksum-pinned independent OpenBSD image copy,
QEMU snapshots and restricted user networking with loopback-only SSH. There are
no host mounts, bridged interfaces or outside guest routes. A supervisor owns the
guest process group and tears it down on controller EOF, failure or termination.
The runner rotates and revokes the public fixture bootstrap key before tests.
Independent queries use the guest's base `dig` against loopback Unbound on port
15353. The next slice adds authenticated offline syspatches/reboot and a separate
native NSD process on loopback port 15454 serving freshly signed test zones. A Go
standard-library fixture writer supplies Ed25519 signatures, signed denial and
deliberate faults. No private signing key is persisted. Fixed local trust anchors
establish an isolated validation island without bypassing DNSSEC globally.
Separate VM/client networks and production authority selection remain subsequent work.

The next authorized fixture slice tests native service launch and publication
continuity. A temporary guest-only `rc.d` script has a matching login class with
6144 soft/hard open-file limits, one Unbound thread and outgoing-range 4096.
An exec wrapper records inherited launch limits; these are not a measurement of
Unbound's effective limits after initialization. The installed base service and
its class remain unchanged. Restore the original login configuration/database and
remove the fixture script after the experiment. This is a research profile, not
an adopted appliance configuration.
Create a temporary disabled-login daemon user with the same fixture class and
remove it on cleanup. Unbound's user-context setup can replace the limits inherited
from `rc.d`; matching the service and daemon-user classes tests both contexts
without changing the base `_unbound` account. Record the actual daemon-user class
and check effective UID during resource observations.

A separately launched Go standard-library recorder continuously queries the fixed
synthetic A record through IPv4/IPv6 UDP/TCP. It retains every response, error,
sequence, phase, timestamp and elapsed query duration. Fixed loopback endpoints,
two-second operation deadlines, five-minute runtime and per-stream sample bounds
keep this development tool narrow. It is not the 500 QPS acceptance workload.
A separate publication worker validates private candidates, replaces the fixture
file and requests ordinary native reload. Kill it at explicit preparation,
published-but-not-reloaded and reloaded-but-unacknowledged barriers. Observe disk
and served answers separately, then run a new worker to reload/restore. Record
the unchanged resolver PID and sampled FD/RSS observations for every phase.
Full product transaction recovery, all native reload paths, cache continuity,
resource pressure, crash-at-every-cut and peak resources remain later gates.

The update/cache extension retains this same continuous local-record stream and
service profile while comparing ordinary reload, `reload_keep_cache` and runtime
`local_data`/`local_data_remove`. An independent native NSD serves the signed fixture
corpus. Prime authenticated positive, NXDOMAIN and NODATA responses, then stop the
authority before runtime updates and cache-preserving reload. Query observations
must prove the expected answer/RCODE and AD flag; ordinary reload must lose the
primed positive answer while the authority remains unavailable. Restore the authority
and recheck valid/bogus DNSSEC behavior. Disable prefetch and serve-expired so those
features cannot mask cache loss. Cache sizes and thread count stay fixed.

Use a separate synthetic runtime name: prove addition is additive, exact-RR removal
preserves the other address family, name removal removes all RR types, runtime edits
do not modify the published file, reload reconciles back to that file, and explicit
validated publication makes the record survive reload. Neither this experiment nor
bulk command success establishes atomic RRset replacement or multi-record publication.
Retain scoped local-data listings and raw signed-cache query results for independent
host verification. Keep experimental `fast_reload` outside the stability baseline.

The held-query extension runs separately using the same disposable service/user
profile. A Go standard-library peer listens only on guest IPv4 loopback port 15554
and withholds unsigned synthetic A replies for unique names under `flight.test`.
Only this private forwarding island is marked insecure; it supplies no DNSSEC
evidence. The signed validation suite remains required and separate.
The native controller arms one IPv4/IPv6 TCP query at a time, waits for its matching
upstream receipt and verifies no completion marker before the control operation.
Release the held reply only after the native operation returns; reloads additionally
require a new service-start log receipt and healthy control status, since acknowledgement
can precede reinitialization. Compare baseline
status, ordinary reload, cache-preserving reload and an actual record addition,
eight trials per transport/method (64 total), without client retries. Require an
unchanged resolver PID/effective UID and a healthy independent local answer after
every operation. Retain original client and upstream request bytes, response/error,
timestamps and ordered pending/control/recovery barriers. Characterization completion
is distinct from continuity acceptance; any query error keeps the latter failed.
The peer and client are development fixtures with bounded runtime/request counts;
they do not establish product forwarding, DNSSEC, pressure or load support.

The private-authority comparison adds an unsigned `home.arpa` zone to the same
owned NSD fixture, with IPv4/IPv6 loopback query listeners and a private Unix control
socket. Unbound uses a fixed non-fallback stub and a namespace-specific insecure
setting; its configuration remains unchanged throughout zone publication. A native
validator checks candidates before atomic file replacement. NSD reload acceptance
is queued, so poll the authoritative SOA serial and independently query A before
reporting observation. Primary-zone `zonestatus` reports `state: primary` without
a served serial in NSD 4.15.2; retain that metadata and the raw authoritative SOA
reply separately. Restore old contents using a higher serial rather
than decreasing the serial. Retain published file hashes, served serials, direct
answers and resolver answers separately.

Kill the fixture publisher at prepared, published-before-reload and reloaded-before-
acknowledgement barriers. Exercise malformed candidate rejection, intentionally
bypassed validation/native zone unloading, repair and eight further replacements. Query
continuously through direct NSD and Unbound over IPv4/IPv6 UDP/TCP; the sampled A
record has zero TTL so cache hits cannot mask a serving interruption. Separate
120-second positive, NXDOMAIN and NODATA fixtures characterize stale resolver state
after publication and targeted namespace flushing. Check AAAA and alias postconditions.
Require unchanged resolver PID/configuration and no resolver reinitialization.
Retain the deliberately injected SERVFAIL replies separately from validated
publication errors; any error still keeps the all-phase continuity result failed.
Keep the fault phase active through repair and scoped cache reconciliation, then
start the repaired phase after NSD again serves the validated SOA generation.
This is single-zone functional research; it does not establish atomic multi-zone
publication, signed local-zone updates, held NSD connections, durable journal recovery,
privilege isolation, resource capacity or a production backend decision.

## Fixture boundary

The SERVFAIL diagnosis compares two fresh native process/state directories in one
patched disposable guest. Both use the same synthetic corpus, warm positive/negative
cache, serial history, short retry profile and eight further validated replacements.
One arm omits the malformed reload; the other unloads the zone, repairs it and flushes
the namespace. Keep every query error while collecting all phase observations rather
than aborting on a resolver-answer mismatch. Enable query verbosity and SERVFAIL
diagnostics from startup, retaining configuration hashes and one service-start receipt.
Bounded IPv4 loopback UDP capture observes the fixed resolver/NSD stub and direct
clients; preserve raw PCAP, native capture-loss receipts and cache/infrastructure/stats
before/after later namespace/infrastructure flushes. A host parser checks the declared
loopback/UDP/public-corpus scope and rejects truncated, dropped or capped capture.
These diagnostic flushes are interventions, not an adopted repair policy. Logging
changes timing; this comparison neither explains the earlier failure by itself nor
establishes representative continuity, load or backend acceptance.

The private-authority timing comparison repeats the same 17 phases in four fresh
states: short/bounded profiles, each without and with malformed reload/repair.
Short retains one retry, 500 ms maximum RTT and the native 1900 ms discard deadline;
bounded uses five retries, 2000 ms maximum RTT and a 5000 ms discard deadline.
Record actual native values and the 376 ms initial timeout; keep verbosity 3 and
the existing two-second client deadline matched. Before priming or query traffic,
flush all infrastructure in the disposable resolver and require an empty native
snapshot. Preserve infrastructure/cache history through publication/repair. The
final infrastructure intervention also flushes all entries, recording before/after
snapshots; concurrent queries may repopulate entries, so that snapshot is an
observation rather than a cold-state assertion. Drain capture for two seconds,
retain every failed query and collect all native arms before host analysis.
This compares combined profiles, not individual timer causation or production policy.

The logging comparison repeats the fresh 17-phase authority sequence in four
independent daemon states, ordered verbosity 3, 4, 4, 3. This reverses the pair order
once while keeping one retry, 50/500 ms minimum/maximum RTT, 1900 ms discard and
376 ms initial timeout, two-second client deadlines, corpus and cache interventions
matched. Verify actual verbosity, stderr logging (`logfile` empty, syslog disabled),
configuration/PID stability and empty initial infrastructure before priming. The
owned service appends to a normal guest file in every arm. Preserve every query,
phase snapshot, timeout reason, cache/statistics and IPv4 UDP capture; keep the
16 MiB resolver log bound during collection and at completion. Collect all four
native arms before host analysis. Compare client exchange distributions, log bytes
and packet response times as fixture observations. This varies diagnostic work and
file writes together; it does not isolate write blocking, socket consumption or
kernel scheduling, and a passing repeat does not resolve the retained failures.

The syscall diagnostic runs the fresh verbosity-4 authority sequence with base
`ktrace -t ci -p` attached only to the owned resolver PID, without descendants,
environment or other processes. Attach after priming, detach after the first
replacement or a guard of 100 polls at 0.1-second intervals. A size guard detaches
at 8 MiB; exceeding the acceptance bound fails the fixture. Clear tracing on
all exits before service shutdown, explicitly naming the same owned trace file. Keep the binary trace and native `kdump`
decode (absolute microsecond timestamps, thread IDs, decimal returns, hex I/O,
128 displayed bytes per I/O). Limit accepted binary/text traces to 8/16 MiB and
retain tool hashes, PID, guard reason and artifact hashes. The host transport
bound is 64 MiB for this additional evidence; the existing 16 MiB resolver-log
bound is unchanged. Decode all recorded PIDs rather than filtering away mistakes.

The host checks CALL/RET pairs and descriptor/I/O/return agreement, allowing only
attachment/detachment boundary calls. For a successful numeric return, emitted
I/O byte counts must agree. Preserve I/O emitted before an error return or
RESTART/JUSTRETURN as unsuccessful, with the paired return and displayed-payload
hash; it cannot count as a completed read, log write, timer or socket exchange.
Failed I/O cannot borrow a successful wire match from another socket lifetime.
Successful analyses without such I/O keep their existing output; the native
coverage, integrity and continuity gates remain unchanged.
Correlate complete DNS reply bytes with
capture only when both observed read and packet are unique. Retain ambiguity and
signed capture-to-read offsets; do not assume microsecond ordering precision.
Correlated completed reads establish observed delivery to the resolver process,
not timer-callback ordering, user-space completion or a blocked-write cause.
The synthetic-only trace includes no host/SSH process or real query history.
This is an instrumentation capability slice, not failure reproduction or acceptance.

A separate retrospective host analysis may join unique complete outgoing query
and incoming reply bytes with the retained capture within an observed, closed
IPv4 UDP socket lifetime. Keep descriptor generations across reuse; omit missing
opens/closes, multiple sends/reads, duplicate wires and mismatched capture identity.
This narrow model requires one observed syscall thread and rejects unsupported
descriptor operations. Retain send/read return times and signed capture offsets.
Preserve the original native report and identify the later analysis source
separately. Do not assign a timer to a socket from nearby log lines or derive
timer deadlines/callback completion from these exchanges.

The subsequent [release-pinned Unbound review](../../research/unbound-udp-timeouts.md)
supplies the proposed next diagnostic boundary. A timer-selection log precedes
actual pending-timer arm; socket delivery does not prove pending-query acceptance,
and iterator timeout wording can follow several error paths. Preserve those stages
and identify pending/timer/attempt lifetimes across object reuse. A future fixture
must first qualify OpenBSD user-trace recording and establish exact source/patch,
build and event-library lineage. Matched uninstrumented/probe-disabled/probe-enabled
builds remain distinct from the stock binary. Do not replace the installed binary
or weaken its confinement. Capture explicit timer arm/cancel/fire, reply matching,
callback entry/completion and worker/iterator outcome with bounded records; define
the format in that fixture's scoped implementation design. Existing raw reports
remain immutable, and no stock-runtime fix or earlier-failure resolution is inferred
from the source review, retrospective log observations or an instrumentation repeat.

The controlled retry extension holds query verbosity at 3 and independently varies
`outbound-msg-retry` (1/5) and `infra-cache-max-rtt` (500/2000 ms), keeping the 50 ms
minimum and other fixture options unchanged. Each profile starts fresh native daemon
state. A Go standard-library peer bound only to guest IPv4 loopback UDP port 15554
serves the scoped unsigned `retry.test.` island. It records exact request/reply bytes,
receive/write timestamps, deliberate drops and delayed writes even after client
failure. Two rounds exercise every client UDP/TCP IPv4/IPv6 transport with immediate,
250/750 ms delayed, first-request loss and silent-peer cases. Requery the silent
name with the now-responsive peer before and after scoped namespace/infrastructure
flushing. Names are unique across ordinary trials, with the same name reused only
for this recovery sequence. Cold infrastructure resets isolate individual trials;
the unflushed recovery retains both message and infrastructure state, not just one.
For cold trials, clear all infrastructure entries only in the disposable resolver
and require an empty native dump afterward. Retain before/after dumps for each trial;
an acknowledged IP-only flush cannot prove a high-port fixture entry was reset.
Retain raw capture and independently correlate every peer write to captured packets.
Client deadlines are 12 seconds and peer trials 14 seconds; the complete probe has a
six-minute bound. This fixed 56-trial profile is neither a rate nor a production
timeout recommendation, and it does not identify the earlier timeout cause by itself.

The UDP discard comparison reuses the 56-trial probe in two fresh arms with five
outbound retries and a 2000 ms maximum RTT. Record actual `discard-timeout` and
`unknown-server-time-limit` values: the first arm requires the native 1900/376 ms
defaults, the second changes only the discard deadline to 5000 ms. The protection
remains bounded in both arms. Independently capture guest client UDP port 15353
over IPv4/IPv6 as well as the upstream peer. Bound and reap both owned tcpdump
processes, retaining zero-loss receipts and raw PCAP. TCP client results retain
raw probe replies; this extension does not capture/reassemble TCP. Keep failures
even if a captured UDP reply disagrees with a failed client read. No production
timeout or earlier private-authority root-cause decision follows from this intervention.

Use a disposable OpenBSD guest with separate synthetic DNS client and controlled
authoritative peers. Restrict fixture networking so DHCP/RA/listeners cannot reach
the operator's LAN. Resolver root access and native configuration changes are
allowed only inside the declared disposable fixture. Guest credentials remain
outside source; sanitize manifests. No SSH target or host inventory is embedded
in this packet. Select an available lab mechanism after the scoped review.

## Native experiments

Collect OS/patch and binary/build/module receipts before exercising behavior.
Use deterministic authoritative zones with signed-valid, signed-bogus and unsigned
answers; retain serials/trust anchors as synthetic public fixture inputs. Independent
clients check answers and timing, while control observations inspect daemon state.
Actual clients must exercise UDP/TCP and IPv4/IPv6; compilation cannot waive them.

Evaluate only commands/capabilities present in the measured build. Prepare private
candidate files, validate them with native check tools, and measure changes with
a continuing query stream. Separate record-only, policy and listener changes;
some changes may require a restart. Compare ordinary/cache-preserving/incremental
paths where present without relying on newer experimental upstream commands.

## Publication and recovery experiment

Capture before/after files, observed daemon generation and independent answers.
Interrupt preparation, validation, file publication, native reload, postcondition
checks and durable acknowledgement separately. Simulate lost responses and failed
rollback. Record which generation is actually serving rather than guessing from
command exit. File replacement, multiple daemon updates and cache state are not
assumed atomic. M1 results select the subsequent apply/recovery ADR.

During controller death, healthy native DNS must keep serving. During an intentional
resolver kill/reboot, measure actual outage and recovery separately; this test
does not claim a single daemon survives its own termination. Independent expiry
and filtering semantics are later native gates and cannot be inferred from M1.

## Privilege and abuse

Keep native control inaccessible to query clients. Confirm listener ACLs with
unauthorized IPv4/IPv6 peers. Constrain collection output/time and account for
children, FDs and memory. Test invalid file permissions/owners/symlinks and blocked
diagnostic paths in the guest. Characterize actual local peer credential and
pledge/unveil support before choosing the product boundary; no confinement claim
is made by a cross-build or read of a manual.

## Load and evidence

Run the [frozen qualification profile](QUALIFICATION-PROFILE.md) against controlled answers. Preserve comparable
baseline/candidate corpus, arrival schedule, durations and client counts. Record
timeouts/RCODEs, p50/p95/p99, CPU/RSS/FDs, cache state, restart/reload timestamps and
resource recovery. Keep errors visible; do not discard failing samples or infer
success from an empty log. Teardown verifies guest/peer processes and isolated
network resources were removed. An interrupted or unverified cleanup is unqualified.

## Decisions remaining

The lab transport, supported resolver build/modules, authoritative backend,
native operation set, privilege transport, persistence and outage budgets require
recorded evidence/review. M1 does not define speculative HTTP routes or daemon names.

The NSD connection extension uses six operations with eight IPv4 and eight IPv6
TCP trials each (96 total). A successful warm query proves the exact connection
was accepted. Send its next length header and only 16 DNS bytes, hold the remaining
question until status, validated reload, publisher death at preparation/file
replacement/lost acknowledgement, or rejected-candidate checks finish. Reconcile
from the validated file and fresh authoritative SOA/A observation before releasing
the remaining bytes. A second fresh connection independently checks recovery.
Keep file, newly served and held-connection answers separate: a surviving old
worker may answer from its previous generation. Record every error without retry.
The owned NSD has a 15-second TCP timeout; client/marker/runtime bounds constrain
the fixture. Retain exact native configs, raw SOA/direct/resolver queries, corpus,
cut exit status and ordered barriers. This single-zone experiment tests accepted
connection survival with a partial next request, not a complete admitted query,
zone transfers, concurrent publications, durable journal recovery or backend adoption.

The subsequent [release-pinned NSD TCP review](../../research/nsd-tcp-drain.md)
scopes a separate proposed admitted-query experiment. Establish owned-worker TCP
trace capability first; a full client write or paused reader cannot prove a processed
query with an unfinished server answer. Keep prompt/delayed-reader profiles,
admission coverage, held-answer continuity and fresh recovery separate. This is a
research plan; the source review itself added no native result or production operation.

Its first capability implementation uses `--nsd-cap`: two status-only TCP trials,
IPv4 then IPv6, in one observed `_nsd` serving worker directly descended from the
owned master, itself a child of the launched xfrd process. Trace only the worker PID with base `ktrace -t ci`, before accept through
connection close, with a 150-poll/0.1-second and 8/16 MiB binary/text guard. No
descendant inheritance or publication occurs. A 2,000-address synthetic AAAA answer
and pre-connect 1,024-byte requested client receive buffer exercise backpressure;
retain the effective buffer, 128-byte prefix, complete frame and every partial
failure. Pause reading for at least one second before an acknowledged guest barrier
and timestamp status start/end separately. Probe the two legacy TCP buffer sysctls
without changing them; retain values, exit codes and diagnostics. An explicit
unsupported-name receipt leaves that setting unavailable. Never infer server socket
buffers from these sysctls or the client's measured receive buffer. Require exact
request reads and response byte progress in accepted,
closed socket lifetimes, separating descriptor reuse and ambiguous writes. Clear the
owned trace on every exit and verify worker disappearance during guest cleanup.
This capability precedes the proposed 48-trial publication matrix; it cannot pass
publication/drain continuity. Existing Unbound analysis remains process-strict by
default; NSD decoding is an explicit separate caller choice.
The [initial native findings](../../testing/native-lab.md#owned-nsd-tcp-capability-findings)
and later host-only checker correction establish narrow status-only coverage while
preserving every original failed report. No publication experiment or production
operation is adopted by this evidence.

The next `--nsd-drain` research selector implements the proposed 48-trial matrix:
status, validated publication/reload and rejected candidate; prompt/five-second delayed
reads; four repetitions on TCP IPv4/IPv6. Each trial starts a fresh owned NSD instance
with generation 1; publication installs generation 2. Resetting between trials occurs
outside the measured connection window. Keep Unbound unchanged. Trace the original
serving worker only, from before accept through explicit close or a recorded terminal
process exit. A private file-scoped trace clear handles worker retirement without
targeting a possibly reused PID; no inheritance or global clearing is permitted.
Retain ownership before attachment and live identity/zero tracing flags or worker
absence afterward. A process-exit boundary must remain distinct from a completed
close return.

The client records all actual partial bytes and validates every record of successful
answers. Compare each displayed syscall fragment against retained client bytes where
available; count unverified post-barrier display bytes in failed partial answers
without claiming their missing tail was validated. Before-control fragments must
match retained bytes. Require complete server reads, a response header with the fixed
question/count, positive successful response progress and unwritten frame bytes at
the barrier before claiming processed/unfinished coverage. Already completed frames,
connections ended before the barrier and ambiguous writes remain separate outcomes.

Timestamp control start/end, fresh SOA/A postcondition, release, response completion
and trace stop separately. Delayed reads wait five seconds after the postcondition;
retain the actual interval. Stop tracing before the independent fresh TCP A query.
Generation-1 answers from the held old worker are labeled separately from the fresh
generation-2 publication state. The fixture keeps a 15-second connection deadline,
150 trace polls, 8/16 MiB per-trace limits, an additional 16 MiB aggregate raw-plus-text
trace budget, a 40 MiB transport budget and an eight-minute trial-sequence bound.
Native collection and host rejection preserve the original failed reports. These
trials do not resolve earlier partial-request or Unbound failures or adopt M2.

The record-collision extension classifies twelve deterministic candidate files
with native `nsd-checkzone`: CNAME/data, multiple-target, apex, case and wildcard
conflicts, malformed data, duplicate records, mixed TTLs, a CNAME cycle and foreign
owner data. Retain every exit/diagnostic and leave the published zone unchanged
regardless of validator acceptance. Native acceptance is not a semantic safety
policy. Six separate validated generations replace address RRsets with a CNAME
and back, remove a wildcard and restore it as a CNAME, then restore the address
baseline using a higher serial. Kill the owned publisher after preparation, after
file replacement and after observed reload without acknowledgement. Retain disk
and served generations separately, then reconcile via reload and an explicit
disposable namespace flush. Use a fixed Unbound stub with no resolver reload.
Across 21 phases, the existing eight-stream Go recorder retains every sentinel
response/error. Nine serving-state observations additionally query six record
cases on every direct/resolver IPv4/IPv6 UDP/TCP path (432 dig observations). Test
RRset replacement, CNAME target/family, wildcard synthesis, existing-owner NODATA
and closest-encloser NXDOMAIN. This is unsigned single-zone research; no import
policy, arbitrary names, concurrent writers, signed updates or durable product
transaction design is implemented.

The `--usertrace-cap` research selector qualifies instrumentation separately from
Unbound. Compile a fixed C fixture with OpenBSD base `cc`, retaining source,
compiler/tool/executable digests and compiler diagnostics. It looks up `_unbound`
before tracing, chroots into a root-owned private directory, drops supplementary
groups and all UID/GID privileges, closes extra descriptors and pledges `stdio`.
Only inherited stdin/stdout remain necessary. This standalone process does not
establish Unbound's confinement policy or patched source/build equivalence.

Emit five bounded versioned markers with sequence, fixed stage and monotonic
timestamp. Emit the first before PID-only `ktrace -t cui` attachment, three after
the controller handshake, and the last after private-file clearing. Reassert
`pledge("stdio")` while traced. Require successful emission results, exact USER
payloads with paired successful syscall returns and complete handshake/output
I/O. Preserve PID/thread headers using full hexadecimal `kdump`; label-only output
cannot establish ownership. Record live parent/identity and zero tracing flags
before attachment/after clearing, then reap the fixture and verify absence.

Bound each command wait to five seconds, tracing to 100 polls of 0.1 seconds,
raw/text to 8/16 MiB and the host command to 180 seconds. A size/time guard clears
only the owned private trace and fails the capability. Preserve compiler, guard,
probe, ownership, raw binary and decoded text even if collection/analysis fails.
The existing patched native protocol/security baseline and VM teardown still apply.
No resolver instrumentation, service installation or live configuration is added.

The [source/build-lineage review](../../research/unbound-build-lineage.md) pins the
OpenBSD 7.9 release archive, base key, manifest and source patch 023 separately from
the authenticated binary syspatch. A future native build capability must match the
guest's installed base key and use native `signify` before any source execution.
Validate archive paths, types, modes, duplicate members, patch targets and exact
unpatched/patched inventories; reject partial application, fuzz, offsets or unexpected
changes. Preserve a separate release tree and check the pinned patched Unbound digest.

Build an uninstrumented private control with base compiler/make, the BSD wrapper
and shipped patched `configure`. Keep all source, objects, generated files and logs
under owned lab directories. Record effective flags/environment, generated config
files, compiler/linker/make identities, built versus active modules, resolved native
libraries and static/header inputs. Do not install artifacts, replace base executables,
rebuild unwind/libevent or change account classes. Stock/rebuilt runs require fresh
states with the same fixture configuration, class, limits and independent corpus.
Observe daemon real/effective/saved IDs, groups, chroot/process flags and actual
pledge promises before/after; helper confinement is not daemon evidence. Preserve
failed logs and identity differences. Compile success and functional comparison
are separate gates; neither matching banners nor assumed byte reproducibility
qualifies behavior. This review implements no native builder or resolver probes.

The next `--unbound-source-cap` slice qualifies native source preparation separately
from compilation. Transfer the four pinned public assets, trusted pins and a Go
standard-library extractor into the restricted guest. Match the installed base key,
use native `signify` for both embedded signatures and verify the source archive's
signed checksum. The native Go fixture checks lengths/hashes again, streams at most
2 GiB decompressed data/150,000 archive entries, and selects only the Unbound and
unwind-library source roots. Validate all member names; selected members must be
unique regular files/directories, with reviewed modes and archive UID 0/123, GID 0.
Ignore only reviewed pax atime/mtime metadata; reject other extended metadata.
Map output ownership to the fixture caller; never restore archive ownership or times.
Limit selected files to 16 MiB each/32 MiB total. Use a newly created mode-700
destination and safe directory-relative writes; no symlink traversal or overwrites.

Retain the release tree, reconstruct a separate patched tree, check the exact signed
patch body and 256 existing targets, then use base `patch -u -f -p0 -F0 -V none`
for dry-run/application. Reject offsets/fuzz/reversal/reject diagnostics and verify
both full selected-tree and Unbound-subtree counts/byte digests afterward. Bound
each extraction/patch operation to 300 seconds, each log to 2 MiB, aggregate exported
text to 8 MiB and the native command to 1,500 seconds. Export partial logs before
rejection and remove only owned input/tree directories. The Go extractor is host
cross-built development tooling, not a native compiler qualification. No retrieved
source, configure, resolver rebuild, resolver probe or unwind rebuild runs here.

The subsequent `--unbound-build-cap` slice extends the authenticated source fixture
with private uninstrumented compilation only. Run the unchanged BSD wrapper's
`all` target with base make/compiler and the shipped patched configure. Use an
empty newly created private `MAKEOBJDIR`, private source/object/temp environment,
base PATH and C locale; scrub inherited compiler/make overrides and reject
`/etc/mk.conf`. Do not invoke `obj`, `install`, configure regeneration or unwind/
libevent builds. Capture effective wrapper flags and object location before building.

The native Go runner starts a dedicated session per command and keeps the shell
leader alive after command completion with an inherited pipe. Kill its owned group
before reaping the leader, then independently observe group absence. This prevents
PID reuse and covers configure/make/compiler descendants. Bound compilation to
3,600 seconds, each of seven identity/version/ldd commands to 30 seconds, each log
to 8 MiB, individual generated files to 64 MiB, and aggregate objects to 512 MiB/
20,000 members. Poll disk bounds every second and apply a 64 MiB process file-size
limit. Object symlinks must stay within the private object directory. Export partial
logs/configuration even on failure; original source preparation bounds still apply.
Latch diagnostic write/size failures and reject them independently of command exit
status, including failures observed during final output draining.
The host command is bounded to 7,200 seconds and exported text to 32 MiB; copied
generated configuration is limited to 4 MiB each. Supervisor teardown remains the
final fallback if the controller is interrupted.

Retain compiler/linker versions, base tool digests, config.h/config.log/config.status/
Makefile/libtool, all five built executable sizes/hashes, stock/rebuilt banners and
resolved dynamic library paths/hashes. Inventory base headers, compiler resource
files, BSD make rules, relevant static archives and startup objects before/after;
this conservative superset identifies supplied inputs rather than proving each was
read. Reassert the complete pinned patched source inventory after compilation and
all three stock executable hashes before/after. Version requests do not serve DNS.
Built modules are observed; active rebuilt modules and actual daemon confinement
require the subsequent fresh-state stock/rebuilt 27-case comparison. Compile success
does not qualify behavioral equivalence, byte reproducibility, probes or stability.

The `--unbound-serving-cap` slice independently extends that authenticated build
with four sequential fresh fixture states: stock protocol/security, then rebuilt
protocol/security. Reuse the same reviewed protocol/security scripts and public
signed corpus. Select absolute resolver/checkconf/control paths as literal arguments;
never replace base programs or use PATH injection. A newly owned mode-755 serving
root supplies identical protocol/security configuration paths across arms. Require
absent per-suite paths before launch and verified child/path cleanup afterward.
No cache, process or authority state carries between arms. Base account classes,
login configuration and stock binaries remain unchanged.

Use the same direct root launch followed by the resolver's `_unbound` privilege
reduction as the existing baseline. This fixture explicitly has `chroot: ""`;
it is not the rc.d/6144-FD publication profile or a production confinement design.
Retain launch soft/hard FD limits, the filtered base account class (never userinfo's
password field), numeric account IDs and login.conf hash. After readiness and after
all checks, record one native ps identity row with PID/parent, real/effective/saved
UID/GID, supplementary groups, process flags and tracing flags. Separately retain
state, actual pledge promises, control-status active modules and configuration/
login/binary hashes. Require stable owned daemon identity, all IDs reduced to the
base account, only its primary group, no tracing, unchanged active validator/iterator
modules and matched stock/rebuilt launch/configuration identities. The reviewed
source has no daemon pledge; empty promises and disabled chroot remain explicit
observations, never a product security acceptance.

Reuse the build runner's dedicated command sessions, latched diagnostic writer
and kill-before-reap ownership model for four 300-second fixture commands. Keep
partial stdout/stderr and independent raw dig answers on every collected exit.
Monitor the separate serving root every second: at most 2,000 members, 32 MiB total
and 8 MiB per regular file; reject links/special files except the two exact configured
Unix control sockets. Existing build object bounds, 8 MiB command output, process
file-size bound, 32 MiB transport and 7,200-second host deadline remain. Retain each
owned command-group absence and all resolver/authority/capture reaping receipts.
Reassert source and stock/rebuilt executable digests after serving. Outer cleanup
removes the independently owned serving root as well as source/input directories.
Successful compilation and fresh functional comparison remain separate evidence;
this implements no resolver source patch, tracing probe, service or live cutover.

The comparison selects the DNS fixture's `022` file-creation mask explicitly,
independently of the authenticated build's private `077` mask. Configuration copies
owned by root must remain readable after native UID reduction, including rollback;
per-daemon directories keep mode 700. Retain the selected mask and before/after
configuration modes, rejecting unreadable/drifted copies. Export bounded daemon
startup/runtime diagnostics alongside query evidence even on fixture failure.
Local static-zone negative replies retain authoritative provenance; signed stub
answers retain recursive provenance. Those distinct AA expectations are not a
stock/rebuilt difference or a reason to remove provenance checks.

## Next scoped UDP probe capability

The [probe capability EDD](UDP-PROBE-EDD.md) defines the next research slice after
the retained source/build/serving controls: separate diagnostic source, fixed
128-byte USER records, generation-safe pending/timer/socket/callback identities,
actual event-library returns, four synthetic reply/failure cases and ten matched
intervention arms. Its [Test Design](UDP-PROBE-TDD.md) supplies coverage/rejection
and teardown gates. The documents are draft research design; no probe is implemented
or run by this update. Worker conversion and pending expiry are distinct; iterator/
error-cache instrumentation and publication diagnosis require subsequent scope.
