# A-BOOT/1 verifier loading and shared management bootstrap

Status: adopted for scoped source work, 2026-10-20; runtime unqualified.
Continues the selected model A in the existing administrator-access Draft PR219.
Read [PRD](admin-access-PRD.md), [EDD](admin-access-EDD.md),
[Test Design](admin-access-TDD.md) and [A-CORE/1](admin-core-contract.md).
Refs A-CUSTODY/A-IDENTITY/A-SESSION/A-ABUSE/A-SCOPE/A-EFFECT and #63/#66.
The original reviewed proposal and independent literal expectations were signed
before bootstrap Go at909db01cf1c05ec80f0194ed055e832d1248ae48.

## Observable outcome and authority

One trusted startup attempt reads a bounded verifier configuration through held
file descriptors, closes every opened descriptor, and constructs exactly one
shared A-CORE Manager only after every configuration/cleanup check succeeds.
Future management adapters obtain that same Manager pointer and an immutable
opaque policy reference. No request can select a file, UID, principal or policy.
A missing, malformed, insecure, changed or unavailable configuration never creates
an automatic credential or falls back to a different access model.

The policy reference is a lookup label for a separately held future owner, not a
path, URI, zone list, generation, AuthorityStamp or grant. It establishes no owner
availability, freshness or native rights. Current records.ManualAuthority remains
a fixed-snapshot policy; there is no active/durable publication owner to resolve
this reference yet. This component must not invent a successful provider or call
R-M03 using a request catalog as supposedly current state. A later bridge must
independently resolve an authentic current owner, mapping and exact authority;
missing/unmatched/revoked policy remains unavailable. Authentication still grants
no DNS effect or permission to exceed the strict134217727-byte process maximum.

## Fixed path and trust assumptions

The sole production path is `/var/db/nomvium-management/admin.verifier` on the
OpenBSD runtime target. No flags, environment, working-directory, request path,
default search, alternate file, symlink repair or automatic directory creation.
No account or directory is created by this component. The expected private UID
is the actual effective UID, read once at startup; UID0 refuses. The future service
setup must establish a dedicated unprivileged management UID. This source check
does not prove that a UID is used exclusively by Nomvium.

The fixed chain is exactly `/`, `/var`, `/var/db`,
`/var/db/nomvium-management`, then the fixed leaf. Every component is separately
Lstat-checked before opening, opened with O_NOFOLLOW, held until validation
finishes and checked against both its held descriptor and named entry afterward.
The first three directories must be owned by UID0, have no group/world write bits,
and be ordinary directories without setuid/setgid/sticky mode bits. The private
leaf directory must be owned by the effective UID and have exactly0700 permission
bits, with no special mode bits. The file must be regular, same UID, exactly0600,
no special mode bits, exactly one hard link and size1..4096 inclusive. Directory
link counts must be positive; their actual counts are retained/compared, not
mistakenly required to equal one. No source/runtime chown/chmod, umask change,
ACL mutation, privilege transition, mount operation or security-setting change.

This is a deliberately fixed protected-ancestry profile. Darwin/OpenBSD's pinned
standard syscall package has no exported Openat, and os.Root follows symbolic
links even when an O_NOFOLLOW flag is supplied. The implementation therefore uses
full fixed paths with final-component O_NOFOLLOW on each open; it does not claim
descriptor-relative name resolution. Root-owned non-group/world-writable ancestors
and their private-directory entry must remain immutable to every other UID while
loading. Holding/comparing them checks that assumption's observed facts. The
management UID cannot rename its private directory through the root-owned parent;
it can replace the verifier within its directory. Host root is trusted and can
replace any configuration. Concurrent root namespace mutation is outside this
security guarantee; detected changes nevertheless refuse.

Only represented POSIX metadata is checked. Mode bits/UIDs do not prove absence
of ACL-derived access, hostile mounts, unusual filesystem semantics, confinement
or malicious kernel behavior. Native qualification must establish the actual
OpenBSD path/filesystem/ancestor access boundary. Darwin portable backend fixtures
are not OpenBSD file-security acceptance. No attempt is made to inspect a real
credential file or provision this path during source tests.

## Exact configuration bytes

The only encoding is these four ASCII lines, in this order, each ending in one LF:

```text
nomvium-admin-verifier-v1
principal=<identifier>
verifier=<64 lowercase hexadecimal digits>
policy=<identifier>
```

Both identifiers use existing R-M03/A-CORE syntax:1..32 bytes, first `a`..`z`, then
only lowercase ASCII letters, decimal digits or `-`. The decoded verifier is
exactly32 bytes and not all zero (the existing unset sentinel). It is the selected
model-A domain-separated verifier, never the43-character secret itself. The
loader cannot establish the digest's provisioning provenance and does not claim
that arbitrary verifier bytes correspond to an operator-held secret.

No BOM, CR, NUL, whitespace repair, blank/extra/reordered/duplicate line, comment,
unknown field, uppercase hex, padding or trailing byte is accepted. The last LF
is mandatory. Bound input to4096 before parsing; no unbounded scanner/JSON map or
file-size allocation. The parsed principal, verifier and policy are detached
copies. No raw configuration or caller-controlled OS error is returned/logged.
The verifier/reference can neither add zones nor select owner/backend APIs.

## Fixed loading sequence and race/cleanup limits

1. Production StartBootstrap takes the process-global one-attempt slot before
   any platform/UID/filesystem operation. All other callers refuse as below.
2. Require the OpenBSD production target and nonzero effective UID. For each
   of the five fixed names, in order: Lstat; validate the exact role facts above;
   open read-only/O_CLOEXEC/O_NOFOLLOW/O_NONBLOCK (also O_DIRECTORY for directories);
   Fstat the descriptor and require exact equality with the pre-open facts.
   Stop on the first failed operation/comparison. No follow/retry/repair occurs.
3. Read the held regular leaf twice using exactly one syscall.Pread per pass,
   offset0 and a fixed4097-byte buffer for each. Each pass must return no error,
   exactly the initially observed file size, at most4096 bytes, and identical bytes.
   Short reads, cap+1, EINTR and any error refuse; no seek, retry, pathname reopen
   or drain loop. A short successful regular-file read is conservatively refused.
4. In reverse order, Fstat then Lstat every held/name pair. Each must exactly
   equal that component's original facts: device, inode, UID, GID, complete mode,
   hard-link count, size, modification and change timestamps, and filesystem
   flags/generation represented by the platform. Access time is excluded because
   reads may change it. Validate role constraints again. On the first Fstat error,
   invalid role facts or mismatch, stop the validation walk immediately: do not
   perform that pair's Lstat or any remaining pairs. On the first Lstat error or
   mismatch, stop before any remaining pairs. Every acquired descriptor still
   receives its reverse-order close attempt; no parse/factory follows refusal.
5. Close every successfully opened descriptor exactly once in reverse order,
   including on all prior failures. Attempt all closes despite an earlier close
   error. A close error refuses startup; never retry a numeric descriptor after
   an uncertain close, because it may have been reused. The library cannot prove
   closure after an OS close error. The trusted startup caller must terminate
   management on failure; process exit and native receipts remain separately
   qualified. No finalizer, background cleanup or process kill is introduced.
6. Only after successful metadata/read/close checks, parse detached bytes and
   construct the Manager. Publish the complete Manager/reference together only
   on success. A factory error, nil Manager, nil private Manager state, or state
   whose principal/verifier differs from the parsed values refuses without
   publishing a Bootstrap. These are the exact malformed-factory predicates.
   The private factory is trusted implementation code; this does not establish
   provenance of arbitrary injected state. The production factory calls New;
   valid tests use a private deterministic factory, never production randomness.

The maximum loader-level call count is5 opens,10 Lstats,10 Fstats,2 Preads and5
closes, and at most5 simultaneously held descriptors/two4097-byte read buffers.
Early failures reduce work; every acquired descriptor still gets its one close
attempt. No dependency, goroutine, timer, subprocess or retry is added by loading.
A syscall may itself block; O_NONBLOCK prevents common FIFO-open blocking but is
not a filesystem I/O deadline. Source call/byte bounds are not completion-time,
allocation/RSS, default-entropy deadline or native cleanup evidence. Production
New retains A-CORE's default entropy fatal/block limits. While startup is blocked,
other bootstrap accessors refuse immediately rather than waiting on its I/O.

Two matching reads/timestamps are consistency checks, not an atomic snapshot or
protection against a malicious same-UID/root writer, an ABA replacement arranged
between observations, or restoration of an old verifier. Such a writer already
controls management credential state. There is no in-process reload; subsequent
file changes do not update this Manager. Legitimate recovery stops old management,
locally installs a newly provisioned verifier/mapping, then restarts with a fresh
epoch. An old verifier can re-enable its old secret; that accepted rollback limit
is unchanged. No actual provisioning/replacement/restart occurs in this slice.

## Source interface and sticky initialization

All declarations belong to internal/adminauth; they add no HTTP path or public
record-management envelope:

- `StartBootstrap() (*Bootstrap, error)` has no input. It attempts initialization
  once for this process, using the fixed path/runtime UID/production dependencies.
- `CurrentBootstrap() (*Bootstrap, error)` performs no I/O or initialization and
  never waits for a loading attempt. It returns the ready immutable handle only.
- `(*Bootstrap).Authentication() *Manager` returns exactly the initialized shared
  Manager pointer (nil for a nil/zero handle). All future adapters use it; none
  call New independently, reassign that Manager handle or retain a reset factory.
- `(*Bootstrap).PolicyReference() string` returns the immutable opaque reference
  (empty for a nil/zero handle). It is not trusted current-owner authority.

Bootstrap handle copies share immutable private storage and the exact Manager.
The state machine is private process-global `empty -> starting -> ready|failed`;
there is no public constructor/reset/retry/reload/Close-to-reinitialize API.
The claim/publish transitions and accessors are nonwaiting atomic operations;
no mutex is held during file/entropy I/O and no waiter goroutine is created.
Repeated Start in starting returns existing ErrBusy; in ready returns the new
fixed ErrInitialized; in failed returns ErrUnavailable. First configuration,
UID, permission, metadata, parsing, read or close failure returns new fixed
ErrConfiguration and commits failed. An unsupported production target, Manager
factory failure or invalid result returns ErrUnavailable and commits failed.
Current in empty/failed returns ErrUnavailable, in starting ErrBusy, in ready
a complete Bootstrap handle over the same immutable private storage. Each success
returns a detached wrapper, so zeroing/reassigning that exported wrapper cannot
corrupt the global ready handle. Its Authentication method still returns exactly
the same Manager pointer. Every nonnil error returns nil Bootstrap, including
ErrInitialized after a successful prior attempt. State may change between calls; refusals linearize
at the observed atomic phase. No call exposes partially initialized state.

Only fixed error classes/messages escape: ErrConfiguration means `administrator
configuration unavailable`; ErrInitialized means `administrator bootstrap already
initialized`; existing ErrBusy/ErrUnavailable keep A-CORE messages. No wrapping
of arbitrary OS text or path/verifier/principal/reference in returned errors.
A failed first attempt cannot be retried after fixing a file in the same process.
Ready access after a Manager clock poison still returns that same poisoned Manager;
it never creates a new epoch, bucket, slots or rows. Low-level New remains an
explicit trusted core constructor, not a reset/recovery path. The singleton source
API is not a protection boundary against malicious Go code in the same process.

## Independent pre-Go cases and required evidence

Before Go, a separate reviewer freezes literal full configuration bytes and
parsed/refusal outcomes, plus synthetic call/metadata/state sequences. Public
zero/ascending/all255 source patterns only; no crypto/rand fixture credentials.
Record exact error class, nil/identity result, calls/close order, manager-factory
count and state after every step. Cover format bounds/fields/canonical syntax,
all ancestor/private/file role facts, symlink/type/owner/mode/link/size changes,
held-vs-name and final substitution/ctime/content mismatch, both reads including
short/EINTR/cap+1, failure at each open/stat/read/close, all-close attempts after
failure, factory failure/nil/zero, pending concurrent Start/Current, sticky failure,
ready duplicate/getter/copy identity and poison/no-reset. No expected outcomes may
be calculated from Go. The public vector file is a distinct new artifact; prior
A-CORE oracles/JSON and all frozen evidence remain unchanged.

Implementation then needs existing independent source/evidence review and root
review, normal signed/DCO/hooks, a clean identified candidate make verify, relevant
loader/bootstrap contract tests/race/focused staticcheck/govulncheck and3-second
single-worker parser/bootstrap fuzz with explicit byte/operation caps. Any owned
portable host-file fixture uses only public-pattern bytes in temporary files and
private seams; it never calls valid production StartBootstrap or a real verifier
path. Source/native fixture/evidence boundaries stay separate. Preserve original
failures, use a new evidence prefix, update existing Draft219 by normal fast-forward
and keep it Draft for remaining management adapters/native/publication acceptance.
