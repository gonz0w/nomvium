# Native C completion publication and failure evidence

Status: Adopted for scoped disposable bootstrap research on 2026-10-18;
implementation and qualification remain incomplete.
Owner: Cam. Date: 2026-10-16. Connected outcome:
[#177](https://github.com/gonz0w/nomvium/issues/177), under #55/#22.
Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01, M1-09.
This amends the reviewed [complete integration packet](NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
and [C supervisor contract](C-SUPERVISOR-TDD.md) only at the internal COMMAND
metadata handoff. The [generated-input provenance amendment](NATIVE-GENERATED-INPUTS-TDD.md),
installed authority and all execution/acceptance gates remain prerequisites.

The maintainer explicitly answered "dns: yes" to adoption of this COMMAND/v2
contract on 2026-10-18, reviewed at Git blob
`e310cad1b05bd71cae8e7e36eee154040dbedc1d`. This permits the bounded encoder,
reader, independent comparison, accounting and portable tests in the existing
Draft PR #206. It does not freeze qualification profile #53, identify an AMD64
fixture, authorize a native campaign or accept any native/runtime capability.

The independently authorized bounded failure-file retention described in the
[current completion owner](../../testing/supervisor-completion.md) does not adopt
this proposal. No wire encoder/parser, new descriptor, native entry or acceptance
is supplied by this document. Keep the connected PR Draft while the declared
capability remains incomplete. The broader
qualification profile #53 remains Review/unfrozen.

## Problem, source boundary and proposed outcome

At reviewed PR195, canonical `224bdae1ad01abeec5528d9f3ef7d73847fc5aff`, tree
`808554a30fbf1077190f824d7227e6664ca5d21b`, the shared C completion policy has a
bounded pointer-free owner/control snapshot and mandatory typed publisher hook.
It deliberately does not fwrite a structure or define native encoding. The Go
handoff passes all stdout directly to the unchanged terminal-summary checker;
it neither decodes nor validates a C control snapshot. Pending qualification's
empty-output exception also cannot carry a published packet. A test-only
PUBLICATION_MODEL marker is not the missing transport.

This proposal covers the emitter, bounded reader, independent comparison,
failure originals, byte reservations, diagnostic route and tests together.
It reuses the held outer stdout on FD1; no FD13, socket, broker, sidecar, runtime
dependency or extra compiler/observer process. FD11 stays read-only capsule
input; FD12 stays read-only held image input. Neither becomes output.
History remains independently held on FD8; command stdout/stderr stay FD6/7;
outer stderr FD2 remains diagnostic evidence and must be empty for admission.

Only COMMAND/v2 uses this new envelope. Historical v1 fixtures and inert
ABI/PROFILE records keep their existing separate formats. Selection is frozen
by the trusted handoff before launch, never inferred from an output prefix or
an operator flag. No fallback from a malformed/missing v2 packet to bare summary,
empty stdout or v1 is allowed. Inert selectors require their own future producer
and remain outside this envelope.

## Proposed framing and complete field inventory

One v2 COMMAND writes one ASCII header, one body and zero or one unchanged
NV_STOP_OWNER line on the same held file, in that order:

```text
NV_BOOT_COMPLETION\t1\tbody-bytes\tsummary-bytes\n
<exact ordered body rows, ending in NV_BOOT_COMPLETION_END\t1\n>
<exact summary-bytes bytes, or nothing for pending>
```

The displayed backslash escapes mean real TAB/LF; angle-bracket text is not
literal payload. Header <=64 bytes; body 1..32768 bytes, including its end row;
summary 0..4095 bytes. Every length is determined before any write and parsed
with checked unsigned arithmetic. The reader requires exact total length,
including final LF and no suffix, second packet, blank line, CR, BOM, NUL or
unknown version. A short prefix is retained as failed raw evidence, never padded
into a record. Header lengths cannot request allocation beyond the held 64 KiB
metadata limit or hide trailing bytes. No streaming callbacks execute during
decode and no decoded field supplies a path, descriptor or signal target.

Each body row is its literal key followed by the table's ordered value tokens,
separated by single TABs and terminated by LF. Keys occur exactly once in the
listed order. Numeric tokens use canonical decimal: no plus, whitespace, leading
zero or negative zero. Signed widths are explicit; negative minimums must round
trip. `I` means int32, `U` uint32, `Q` uint64 and `S` int64. Native int/unsigned/
size_t widths require independently qualified target agreement before encoding;
no narrowing, host-layout guess or raw-structure/padding export.

`H` is exactly 130 lowercase hex characters representing all 65 bytes of a fixed
C char array, including its original terminator/tail. It preserves malformed or
zero-filled observed digests; it is not interpreted using strlen. Successful
digest comparisons separately require the expected 64 ASCII hex digits followed
by NUL. `P` is lowercase hex of the specified bounded capsule prefix; exclusively
an empty prefix is the literal `-`. It can preserve arbitrary failed bytes,
including NUL/TAB/LF, without escaping ambiguity. No raw private account file or
unrelated held content is permitted.

| Row key | Ordered values from the frozen C completion record |
| --- | --- |
| `record` | diagnostic I, native_result I, original_prefix Q, last_prefix Q, snapshot_truncated I, summary_length Q |
| `binding` | outer I, ordinal I, job I, kind I, uid U, version I, exec_end_ns Q, start_ns Q, chld I, exited I, killed I, dumped I, stop_signal I, eintr I, eagain I, echild I, esrch I, filter I, receipt_flags U, event_flags U, exec_flags U, exit_flags U, exec_note U, exit_note U, artifact H, vector H, input H |
| `capsule` | role I, job I, ordinal I, parent I, target I, phase I, child_present I, child_euid U, exec_end Q, stage_end Q, image H, source H, vector H, inputs H, namespace_id H, abi H, vm H |
| `source-file` | source_file H |
| `owner` | pid I, failed I, lost I, reaped I, clean I, history_failed I, summary I, polls U, seq U, calls U, rows U, bytes U, last Q, deadline Q, observed I, kill_attempted I, reap_attempted I, pid_attempted I, group_attempted I |
| `observe` | owner.observe, using the value-row layout below |
| `kill` | owner.kill, same layout |
| `reap` | owner.reap, same layout |
| `pid-probe` | owner.pid_probe, same layout |
| `group-probe` | owner.group_probe, same layout |
| `controls` | used I, live I, failed I, truncated I, original_set I, read_attempted I, read_errno I, guard_attempted I, guard_result I, guard_errno I, hash_attempted I, hash_fd I, hash_errno I, hash_complete I, digest_attempted I, digest_fd I, digest_result I, digest_errno I, hash_offset S, hash_wanted S, hash_result S, hash_reads Q, hash_bytes Q, read_result S, original_length Q, last_length Q, original_retained Q, last_retained Q |
| `original` | exactly original_prefix bytes as P |
| `last` | exactly last_prefix bytes as P |
| `observed-image` | controls.observed_image H |
| `observed-source` | controls.observed_source H |
| `NV_BOOT_COMPLETION_END` | literal version `1` |

Each value row has exactly 29 tokens: attempted I, result I, error I,
raw_present I, terminal I, info_present I, pid I, signo I, code I, status I,
raw U, uid U, parent I, group I, session I, channel_eof I, events U, then
event[0] and event[1], each ident Q, filter I, flags U, fflags U, data S, token I.
Always encode both fixed event slots, even if events is zero/invalid; never use
the events value to index/grow storage. Attempt/presence flags determine whether
a stored numeric value represents an operation. Unattempted initialized storage
is preserved but cannot become a fake successful observation. Invalid booleans,
counts and contradictory originals can be structurally decoded within bounds;
semantic qualification must reject them while retaining raw bytes.

Original declared/retained lengths are independent Q values, including SIZE_MAX
in failed model evidence. Prefixes cannot exceed 4097 bytes or the safe clamp
of their declared length, retained length and fixed array. Reject inconsistent
prefix/hex lengths before converting to native int or allocating. Truncation
remains failed, not a repaired 4096-byte capsule. Header summary-bytes and
record.summary_length must agree; the actual appended summary must independently
match complete checked history, not merely these copied length/summary fields.

## Publication, chronology and honest uncertainty

Freeze all values and exact body bytes before the first write. Count the full
header/body against the supplied remaining cap after reserving summary_length;
no optimistic expected-size field, formatting after first write, retry, append
repair or successful partial write. One write to the original FD1 publishes the
header/body. Preserve its original attempted/result/errno/expected/complete
acknowledgment in the completion report. Exact positive byte count is necessary;
EINTR, zero, positive short, overcount or failed subsequent guard prevents summary
and SIGSTOP. Never serialize this local acknowledgment as if it existed before
the write that produced it.

The shared policy still brackets publication and summary with actual monotonic
and completion-phase qualified guards, checks immutable snapshots, writes the
unchanged terminal summary exactly once when present and performs fixed self
SIGSTOP only after eligibility and final guard. No summary for pending, no
terminal invention, ordinary full-zero only, diagnostic failure remains failure.
Pending now has a nonempty packet with summary-bytes=0. Remove the empty-stdout
exception from the new v2 route only; keep strict historical fixture separation.

The packet is a **pre-publication snapshot**, not a self-certifying record of
later publication/summary/stop results. A record cannot report its own completed
write or future post-write guard. The current five-step completion report is
local diagnostic state; this envelope does not export it or prove those future
results occurred. Do not describe its absence as success or fabricate later
guard originals. The independent Go owner supplies actual stop/raw/cleanup and
held-output stability facts. Source-authenticated fixed code/profile and real
completion guards remain mandatory; a packet, nil callback or stop alone is
insufficient. If a later guard/summary/stop fails, retain the published prefix,
available local diagnostics and actual outer failure with unavailable future
details explicit. No extra error-report write/retry or recursive success footer.

Stop failure/unexpected resume must exit failed through the fixed entry. No
generic return-to-dispatch/re-entry or continued sequence; exact entry exit/error
behavior remains part of complete native main implementation and qualification.
If it cannot safely exit or cleanup is uncertain, independent VM teardown owns
containment; Go never adopts or signals the inner PID from this envelope.

## Go reader, authority and failure-only export

Continue the same serialized completion owner, actual StartProcess PID,
independent positive cleanup reservation and actual narrow SIGSTOP. The C handoff
copies raw outer output separately from decoded control snapshot and summary.
Decode only after provenance(actual PID), independent held routes/FD11/12
verification and complete history read. Bind version/ordinal/job/kind/child UID,
actual parent/outer, original start/exec/stage ends, image, source-file, complete
source closure, vector, installed-input, namespace, ABI and VM to the frozen
trusted specification and independently qualified native facts. Never derive
expectations, clock authorization or ownership from emitted bytes.

Reparse both C capsule prefixes and compare them byte-for-byte with the prior
parent-held expected capsule and last guarded Go read. Validate every attempted
control operation/result/error/count, held source/image digest and original
read/hash bounds. Require clean original control report, no truncation, matching
owner flags/counters and observation/kill/reap/absence values reconstructed from
the complete history under the qualified ABI. A copied clean or Matched flag is
insufficient. Parsed records have no callable fields or retained caller slices.

Pass only the exact extracted unchanged summary to existing ordinary or fixed
diagnostic history checkers. For pending require empty summary with complete
expected failed history/cause/polls/cleanup, never empty packet. Ordinary callers
cannot opt into diagnostic semantics; keys 4/12 cannot qualify as diagnostic jobs.
Then re-read and compare the original held packet/history/command streams and
verify independent outer kill, sole reap and paired absence. A later route,
source, cleanup or export failure revokes qualification; preserve the earlier
raw failed/checked evidence. Inventory/stage adapters must recheck the packet
and count any copied decoded payload, not trust an earlier comparison flag.

Failure before actual stop or decode does not authorize interpretation. After
outer cleanup, attempt only still-unread original held stdout/stderr once, up to
64 KiB plus one overflow byte each. Recheck the original regular inode, private
0600 owner/single-link/access/FD flags; follow no replacement path. Refuse unsafe
evidence but independently retain the other stream. Keep attempted-empty distinct
from unattempted/refused reads, preserve first prefixes/errors and never retry a
failed or already-attempted read. Namespace/context failure cannot grant ordinary
authority; this restricted read has only failure-export purpose. Blocking reads
remain covered by independent VM teardown, with no new timer/goroutine/window.
Uncertain cleanup/early-exit identity and export failures remain failed gates.

## Bounds, accounting and compatibility

There are 232 numeric tokens (at most 21 bytes each including TAB), 13 fixed-array
tokens (131 each including TAB), two prefixes (8195 each including TAB) and less
than 1024 bytes of row keys/end framing. The conservative body ceiling is
23989 bytes, below 32768; header 64 plus body 32768 plus summary 4095 <=36927,
within the unchanged 65536-byte outer metadata cap. The emitter must still count
actual sizes with checked arithmetic and fail instead of silently dropping facts.
No native sizeof assertion or successful model proves this implementation.

Go failure retention may carry one overflow byte per stream. The updated C handoff
reserves history +1, four streams each 64 KiB +1 and, for v2, two capsule prefixes
each 4096 +1 before launch. The future native reservation must additionally charge
independent copies and scalar/framing/error bytes before the job. Include failed outputs and skipped inventory frames within the
same <128 MiB total. Decoding must not create an uncounted third prefix/summary copy.
No admission from a payload floor alone, no increase to any per-file/aggregate cap.

The current closure has 18 registered source originals, with unchanged
32-file/256 KiB/file/4 MiB source closure limits;
an eventual encoder header must join the deterministic admitted source/dependency
map before compilation. Keep exactly four compiler invocations and honest actual
32-primary/64-process inventories; this handoff allocates no process. All initial
authentication, encoding and reads consume the original 120-second preparation,
188-second compiler, 1080-second guest, 1700-second construction and 1800-second VM
bounds. Original C 1/30-second execution, 10/40-second completion and 5/2-second
cleanup envelopes/poll caps remain; no fresh budget after failure or publication.

No native campaign is authorized by this proposal. Preserve the original failed
120-second source audit, failed/unsealed disk and Darwin EPERM/identity limitations;
do not reuse failed VMs or run an identical source audit as a transport test.

## Connected Test Design and acceptance

These are future observable gates, not checked progress boxes or new trackers.
Keep #177's existing five criteria and #55→#56→#57 relationships unchanged.

| Gate | Observable criteria and evidence |
| --- | --- |
| Field/size audit — M1-01/M1-09, LIMIT-04 | Independently enumerate every current completion/binding/capsule/owner/value/control field and width; C/Go golden bytes agree for extremes, both event slots and arbitrary prefix bytes; exact body/header/summary count fits existing caps. A newly added field fails inventory review rather than disappearing. |
| Strict parser — CONTROL-03, LIMIT-04 | Reject every missing/duplicate/reordered/unknown row/token/version; overflow, wrong hex, noncanonical integers, trailing/truncated/second packet and inconsistent prefix/summary sizes. Decode bounded failed facts without promoting semantic validity. Bounded fuzzing retains corpus/failures and exercises both parsing and canonical round trip. |
| Real publication — LIMIT-02/04, M1-09 | Actual held regular-file writes and controlled short/EINTR/zero/overcount/late/mutation faults preserve original acknowledgment/bytes; no retry/summary/stop after failure. Native syscall errors are separate from host fault models. No raw structure or test marker substitutes for encoded bytes. |
| Ordinary/diagnostic comparison — PROBE-08, CONTROL-03 | All 12 fixed jobs enforce route semantics; ten-case diagnostic inventory preserves failed status, exact independently expected raw encodings and full 1/30-second pending failures. Compiler 4/12 cannot use diagnostic admission. Copied owner/control/Matched flags disagreeing with full history or parent-held inputs reject. |
| Failure originals — M1-09, LIMIT-05 | Partial publication followed by real early terminal exit, unsafe/closed/replaced evidence, overflow in both streams, cancellation/guard failure, later attempted repair and snapshot error keep raw prefixes and original failure/cleanup. No checker on failure export; no foreign data/path/wait adoption. Preserve uncertain identity/cleanup cases as failed. |
| Held stability/accounting — LIMIT-02/04/05 | Same-size mutation after decode, FD/route/source/capsule drift, decode-copy changes, cap/aggregate underreporting and later cleanup/export failure revoke comparison; exact/overflow boundaries counted before launch, first raw bytes retained. |
| Native complete candidate — M1-01/09, PROBE-08 | Source-bound OpenBSD compilation with actual headers/ABI, mandatory real installed/profile/clock/VM/permit authority, complete main and fresh isolated qualification; exact outer PID/raw stop, inner full history, kill-before-reap and absence, native failure tests and exact supervisor replay before probe admission. Host/model/cross-build checks cannot pass it. |

Implementation, tests, documentation, compatibility and source-bound receipts
continue together in the connected Draft after explicit adoption of this contract.
No component/codec/helper merge closes #177 or supplies DNS, native integration,
security, load/soak, release, constructor or personal-use acceptance.
