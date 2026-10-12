# Native stopped-child metadata record prerequisite

Scope: [#141](https://github.com/gonz0w/nomvium/issues/141), under
[#55](https://github.com/gonz0w/nomvium/issues/55). LIMIT-02/LIMIT-04–LIMIT-05 /
CONTROL-03 / PROBE-08 / M1-01 / M1-09 follow the merged
[constructor/guard packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md),
[capability Test Design](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md) and authorized
isolated M1 research. Design PR #140 merged as
`ecffc89dcf5fac174f4a6dc24b4551e690058372`.

The [internal pure-Go reader](../../tools/unbound-build/stop_metadata.go) and
[regressions/fuzz](../../tools/unbound-build/stop_metadata_test.go) supply bounded
syntax/diagnostic preservation and separate stopped-profile value checks only.
There is no native sysctl, metadata/ABI/ownership producer, helper owner, constructor,
CLI or caller. Parsing cannot authenticate a process, kernel read, group count,
installed layout, executable/chroot/FD route, trace attachment or cleanup. Native
helper ownership and qualification remain prerequisites for constructor integration.

## Exact private grammar

This implementation issue fixed the grammar before coding. One canonical ASCII
TSV line, exactly 22 fields in this order, with one final LF:

```text
NV_STOP_META<TAB>1<TAB>RETURN<TAB>ERRNO<TAB>REQUESTED_PID<TAB>PPID<TAB>PGID<TAB>SID<TAB>RUID<TAB>EUID<TAB>SUID<TAB>RGID<TAB>EGID<TAB>SGID<TAB>NGROUPS<TAB>GROUPS<TAB>THREAD_FLAGS<TAB>PROCESS_FLAGS<TAB>EXTRA_FLAGS<TAB>TRACE_FLAGS<TAB>PLEDGE_BITS<TAB>STATE<LF>
```

TAB/LF tokens above denote single bytes. The entire record including LF is at most
4,096 bytes. Reject empty, partial, duplicate/blank/extra records, unknown tags or
versions, missing/extra fields, CRLF, NUL/non-ASCII/control bytes and oversized
input before interpretation. No padding, comments, pointer values or public schema.
All numeric fields use decimal digits alone, no sign/space/exponent/float/hex or
leading zero except `0`. The only signed token allowed is RETURN `-1` on failure.

REQUESTED_PID must match independently supplied positive signed32 identity.
On success the future native helper must obtain that value from the returned
kinfo_proc PID and independently verify it equals the request; echoing an input
PID cannot substitute for that check. On failed reads only the request remains.
The reader cannot prove that source of the value; no helper is implemented here.
Successful reads use RETURN `0`, ERRNO `0`, three positive signed32 observed
PPID/PGID/SID values, all six unsigned32 IDs, unsigned32 thread/process/extra/trace
flags, unsigned64 pledge bits and unsigned8 numeric state. Preserve high bits;
never reinterpret a negative display as missing flags. Normalized success errno
is not proof native ambient errno was zero. The future producer must capture the
actual failing errno before any subsequent call/formatting and use complete bit
patterns, not signed string displays. This reader makes no kernel-return claim.

NGROUPS is an unsigned count within independently supplied installed GroupCapacity
and the reader's fixed policy ceiling of 128. Count zero requires literal `-` for
GROUPS; positive count requires exactly that many comma-separated unsigned32 IDs.
Empty/extra/missing/noncanonical elements fail. Preserve group order, duplicates
and zero/max values diagnostically; do not sort, deduplicate or replace the list
with an effective GID. A zero count represents only the record's claim until a
native helper authenticates its read. Missing data never implies zero groups.

Failure has RETURN `-1`, positive signed32 ERRNO, matching REQUESTED_PID and literal
`-` for every subsequent field (PPID through STATE). The parsed metadata pointer
is nil, not an all-zero structure. A zero/missing errno, successful placeholders,
failed read with any value, or other return is rejected. Valid failed reads remain
parseable originals but cannot pass the separate profile check.

## Independent facts and separate profile checks

`stopMetadataABI` is a trusted internal input, never a record banner: IDBits=32,
FlagBits=32, PledgeBits=64, StateBits=8 and GroupCapacity in 1..128. Unsupported
widths/capacity fail. These are this research reader's admitted shape, not proof
of installed OpenBSD typedefs, signedness, field offsets or KI_NGROUPS. The future
native compiled ABI/installed-input gate must agree with this contract; incompatible
inputs need reviewed changes and fresh evidence, not relabelled old observations.
Tests supply explicitly synthetic facts with no host header/account authentication.

Keep three independent flag families: thread p_flag, process p_psflags and extra
p_eflag. The [official header reference](https://github.com/openbsd/src/blob/master/sys/sys/sysctl.h)
and [ps state formatter](https://github.com/openbsd/src/blob/master/bin/ps/print.c)
show distinct families; those moving sources are references only, not pinned or
installed native receipts. The constructor packet's existing pinned userland audit
remains unchanged. No new installed/kernel source authentication is claimed.

`parseStopMetadata` preserves the original complete line, actual reported return/
errno and all successful metadata. Invalid data yields an error and no trusted
parsed result; the caller must retain the entire original input separately,
including malformed/partial failures. Returned lines and group storage do not
alias caller input or another parse. There are no global mutable parser facts.

`checkStopMetadata` reparses the private retained original with the exact original
ABI and supplied owned PID, then compares every decoded identity, return/errno,
count/list and flag/state field. Changing public Record/Values/PID, or coordinating
a replacement line and decoded values, cannot repair the private original binding.
Changing the supplied ABI after parsing also fails. This protects record provenance;
it does not make an untrusted caller's chosen expected profile authoritative.

The separate supplied profile requires:

- Matching owned PID/parent and private group/session equal to PID; the parent must
  be positive signed32 and distinct from the child.
- All real/effective/saved UID/GID values equal separately supplied nonzero account
  facts, and exactly zero supplementary groups.
- Exact separately supplied nonzero stopped state and nonzero stdio pledge bits.
- Required thread/process/extra bits and no bits outside the independent allowed
  masks; each required mask must be a subset of allowed, with nonzero required
  process/extra masks. Preserve all bits even when a diagnostic cannot qualify.
- Exact supplied trace bits: before-attachment zero and post-attachment compiled
  cui/root bits are separate expected facts; neither substitutes for the other.

Masks and expected values must come from separately authenticated installed inputs
and the independently owned object. Merely providing nonzero masks cannot prove
chroot/pledge/session or exclude debugger/system/exit state. This checker never
borrows resolver validators or hardcodes host/native flag meanings. It does not
parse ps state suffixes, command/thread/fstat output or confirm complete kernel
process layout; the parent constructor must independently qualify all of those.
A successful value check is necessary research syntax/profile consistency only.

## Behavioral design and remaining work

Synthetic regressions cover zero groups, explicit failed metadata, high unsigned
bits/maximum values, group capacity and order/duplicates, count/list disagreement,
all scalar domains, bad envelopes/numbers, all six ID drift, flags/state/trace/
pledge mismatches, invalid expected facts, original/value/ABI substitution, input
and group isolation, and concurrent readers. The bounded fuzz target admits at
most 65,536 bytes while parser admission remains 4,096; check no mutation, trusted
result on error, substitution, panic, lossy success or failed-read qualification.
Focused/race/30-second two-worker fuzz and clean signed/DCO checks are recorded
only after freezing the candidate.

The exact native ABI/helper ownership grammar, fixed base-C metadata/ABI producers,
independent helper owner/bootstrap compilation, installed authentication and native
qualification remain separate bounded implementation/qualification issues. Then
constructor/namespace/process/FD checks, collector/envelope/caller/export/failure
admission and a fresh eight-arm native sequence remain pending. Existing lifecycle,
record/producer/normal/failure validators and callers are unchanged. No new runtime
or tracking dependency, Actions, base/resolver patch, public API, service, native
fixture or live-system change is supplied. Prior portable/race/fuzz evidence stays
bound to original candidates. Full LIMIT-01/CONTROL-03/#55/#22/#56/#57/#53,
historical EOF/25/460 SERVFAIL, security/recovery/load/soak, backend/stability and
explicit personal-use acceptance remain open. This is not a native result.
