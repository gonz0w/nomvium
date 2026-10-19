# Connected native bootstrap implementation

One consolidated research outcome [#177](https://github.com/gonz0w/nomvium/issues/177)
under #55/#22 in the shared #177 → #55 → #56 → #57 review batch. GitHub owns
the live branch/PR and task status; original receipts retain their historical
branches and candidates. The
[reviewed integration contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
is authorized by maintainer merge of PR176 and continuation. Requirements:
LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01/M1-09.

This batch is incomplete. GitHub owns its live status. Keep an early PR Draft
until actual installed authority, connected ownership/profile checks and the
reviewed native qualification evidence exist. Continue the same branch/PR; codecs,
fixtures, adapters and receipts do not each get a PR. No acceptance checkbox is
satisfied merely by the portable work described here.

## Implemented connected changes

The follow-up [read-only input authority audit](bootstrap-input-authority.md)
implements fixed signed asset verification and selected installed-file comparison,
with an independently bounded disposable VM owner. This remains in the same #177
implementation batch. It supplies no native bootstrap launch/permit/profile or
running-kernel/source agreement and cannot close the outcome by itself.

The C and Go capsule codecs use the exact ordered seventeen-line, 4 KiB ASCII
contract. They reject extra, duplicated, reordered, ambiguous, overflowed or
role/phase/credential-inconsistent fields. Canonical sorted file-manifest identity
composition binds file names, byte counts and hashes without changing input order.
These operations transport already authenticated facts; they supply no authority,
process reservation or proof that a target is still owned. The Go v2 handoff now supplies sealed FD11/12 transport; complete native
entry, instance authority and report publication remain missing.

The C and Go fixed registry agrees for all twelve jobs, preserving keys 1–4 and
adding dependency output to the two full compiler recipes. Key11 uses the compile
completion profile for a pending fixture; it is not a fifth compiler. The fixed C
fixture source adds negative/minimum/maximum exits, a checked OpenBSD-only
root-real/saved, _unbound-effective UID transition, intentional SIGKILL and pending.
The native C adapter keeps parent/file authority root independently of child EUID;
only job8 allows root during its known transition, while terminal waitid requires
the expected child UID. This native-only source has not been compiled or run.

History BEGIN v2 preserves the actual start and independently bound absolute end.
Both C and Go enforce a positive interval no greater than the fixed 1/30-second
profile. The Go checker additionally checks every execution row against that end;
late setup cannot borrow the v1 model's original span. Existing v1 receipts retain
the exact-span rule, framing and meaning. STEP/END and nineteen-column command
summary remain unchanged. The C owner accepts only the reviewed signed/unsigned
32-bit event-data window and retains the original signed64 record before raw32
conversion. Negative command outcomes remain failed, even with proven cleanup.

The inert C clock formatter preserves actual return/errno, emits absent time on
failure and rejects invalid/overflowing times. Go parses exact actual-PID/qualified-
clock records and computes the conservative sample plus remaining allowance after
complete read. Latency consumes budget. This arithmetic does not qualify clock
domains/rates, authenticate the sample or create a deadline capability.

The admission policy now requires an explicit original entry epoch. Time before
coordinator pickup consumes preparation and guest budget. Its reviewed floor is
22 logical jobs/34 controlled processes, including ten C command qualifications
and one inert ABI/clock job; additional profiles, controllers and actual descendants
must still be counted. The limits remain 32/64, four compiles, preparation120s,
compiles188s, guest1080s and hostVM1800s. The synthetic policy is not a native
inventory or independent host/guest-clock permit implementation.

## Original host VM envelope and current receipt admission

The independent development [VM owner](../../tools/lab-supervisor.py) now carries
one checked host monotonic epoch from before child creation through cleanup.
Birth, started-receipt I/O, selector setup, controller waiting and selector close
consume that epoch. It checks every later sample against the last valid sample,
rejects nonfinite/negative/unrepresentable clocks, and keeps the first clock failure
sticky. Reaching the original 1780-second work cutoff initiates SIGKILL before the
sole-owner wait; no PID-releasing poll or post-reap signal is introduced.

Selector waits and cleanup waits use the remaining original deadline. Reaping is
at most five seconds, absence observation at most ten seconds/200 probes, all
inside the unchanged 1800-second lifetime with its existing 20-second reservation.
An exhausted valid clock grants no new wait allowance. If the clock is broken,
a fixed existing five-second emergency reap is still attempted; timing is then
unproven and exit status must fail. Unknown wait/absence, failed kill, expiry,
late cleanup or a later clock failure cannot produce successful owner status.
Original kill errno, wait error, absence errno/count, child-reaped state, clock
error and pre-write cleanup deadline result remain distinct in the host receipt.

The receipt cannot certify its own future write or process exit. A final sample
after receipt publication also gates owner exit status; late publication fails
without rewriting the earlier snapshot as if it observed the future. The three
current bootstrap audit/construction/patch-boot controllers require both observed
zero owner exit and the shared strict receipt check: all current fields, exact
1800-second original deadline, finite ordered samples with finish strictly before
expiry, exact SIGKILL return, positive PID, proved reap/absence and no failed
clock/wait/signal facts. Missing current fields fail closed. Historical receipts
retain their original schemas, candidates and admission results; they are not
rewritten or promoted to current admission.

This closes host supervision/accounting gaps, not the native permit issuer. Python
receipt/selector I/O and process scheduling are not hard real-time primitives;
outer controller timeouts and honest uncertain outcomes remain necessary. No
native one-shot entry, durable anti-replay store, transfer budget/default, clock
qualification or metadata wire is added. The original 120-second source-audit
failure and unsealed disk still block dependent native execution. All other
120/188/1080/1700, 32/64 and strict sub-128-MiB/source bounds remain unchanged.

## Controller-held host owner lineage and receipt reads

All three current bootstrap controllers capture the start record immediately after
launch, before guest work. The controller independently retains its actual Popen
owner PID, its own PID and the pre-launch monotonic sample. The owner captures its
own/controller PIDs before creating the VM child and freezes them in both records.
Start admission requires three distinct positive exact-integer PIDs, the expected
owner/controller values, creation between launch and observation, and the exact
original 1800-second interval. Later final admission must match the captured child,
owner, controller, original epoch/deadline and bootstrap profile exactly; cleanup
cannot precede the initial observation. Re-reading/replacing the start path later
does not replace the controller-held snapshot or renew an allowance.

The start handoff uses at most 30 seconds/600 absence probes from the original
controller launch sample, clipped by the enclosing construction deadline. Only a
missing initial file may be awaited; malformed/partial/unsafe records, lost routes,
owner exit and late/rollback observations fail without repair/retry. Construction
and patch-boot serial/QMP connections share this same handoff deadline. This is
stricter setup accounting, not extra preparation or guest time. The read-only audit
uses its captured start deadline for both existing transfer checks rather than
reading the path again after patching.
The audit boot window also ends at original launch plus 300 seconds; owner
import/birth and start-record waiting cannot create a new boot allowance.

Owner records are published complete through a private 0600 temporary file and
same-directory rename in the fresh exclusive single-writer fixture namespace.
Existing target/partial routes fail; failures retain originals. This is host
fixture publication, not a crash-durable record store or a general shared-directory
transaction API. The bounded reader takes one nonblocking no-follow held read of
at most 4096 bytes (4097-byte overflow request), requiring a current-user-owned
0600 regular single-link file and unchanged descriptor/route identity, size and
timestamps. Empty/short/oversized, duplicate-key, non-ASCII raw bytes/nonfinite values, non-object
and malformed JSON fail. A vanished route after open is a failed original, not an
unpublished file that can be retried. No user path/PID is executed or signalled.

Shared final collection makes one existing 25-second communicate attempt, retains
owner status and separately records communication/receipt errors. Failed reads or
uncertain cleanup cannot be repaired by a previously valid snapshot. An owner that
remains alive after communication failure is unresolved; this helper sends no new
signal or retry and grants no admission. Original files and error facts remain
available. Current controllers require complete launch and cleanup facts; historical
native receipts keep their original schemas/candidates/admission results.

These checks establish host bookkeeping consistency in the private fixture and
actual host-owner lineage observations. A fabricated report or copied JSON is not
native VM/installed/permit authority. Python scheduling/filesystem I/O are not hard
real-time; independent host bounds and outer controller checks remain necessary.
No native guest entry, durable replay prevention, clock/transfer qualification or
new metadata wire/FD mapping is adopted. All native, DNS and stability gates and
original failed/skipped receipts remain open and unchanged.

## Installed-input comparison closure

The read-only [input audit](bootstrap-input-authority.md#authority-and-interpretation)
now closes its selected installed-file comparison with a bounded pass over the
original file/directory/symlink/alias/generated-candidate observations. Shared
metadata checks include kernel change time and reject restored-mtime content drift.
Both strict comparison and the separate generated-input diagnostic use this guard;
late failure keeps observations and original errors without granting direct-input,
writer or native admission success. All guards remain on the original context and
within existing inventory bounds. This supplies no atomic snapshot, compiler
permission or native authority; actual installed/native entry remains unfinished.

## Authenticated bundle namespace and failure closure

The same [input audit](bootstrap-input-authority.md#authority-and-interpretation)
now compares both the held bundle directory and its named route against the original
authentication metadata before and after its asset pass. It includes ownership,
group, mode, links, size, modification and kernel change time. Restored access or
membership and late namespace/route changes fail rather than becoming fresh expected
facts. The fixed-count-plus-one census and sorted asset pass preserve directory,
census, file and simultaneous original deadline errors. Bundle consumers reject
these failures before returning an installed index or creating installer/boot/patch
media. There is no input repair or retry.

Every observed failed receipt from the existing two joined asset readers survives
in the returned error; the first failed receipt no longer hides a concurrent one.
Source-profile work diagnostics remain sorted and partial, with attempted failures
retained and queued work permitted to remain unattempted. The original guard is
checked after the joined failure without renewing its allowance. Metadata resolution
and changes after the last observation remain limits. No atomic snapshot, native
source/installed agreement, issuer/entry/clock/profile authority, completion transport
adoption or native qualification follows. All existing runtime/export bounds and
original failed/skipped receipts remain unchanged.

## Key, I/O and media handoff closure

The [input audit](bootstrap-input-authority.md#authority-and-interpretation) now
carries its original context through host/native key-pair reads, each bounded
hash/archive/copy read and media write, final media/source observations and owned
descriptor cleanup. Key files remain held through a final pair comparison against
their original metadata and fixed public hashes. Either key's failure withholds
both byte results; host cache paths never establish native installed authority.
An already-expired CLI entry performs no key I/O or media-directory creation.

Short/failed reads and writes retain simultaneous original deadline errors;
late reads cannot publish their bytes through the copy. Invalid counts, missing
guards, no progress and invalid copy bounds fail. Plain EOF still completes an
otherwise clean archive drain. The cooperative checks cannot preempt a blocked
syscall or replace independent owner/VM enforcement. No extra archive reader, worker, retry or
new time allowance is introduced.

Final media readback is followed by original held-output/route and authenticated
bundle checks. Construction inventory work precedes media creation, and final
cross-build observations and descriptor cleanup use the original guard. A failed
operation withholds its digest/report but preserves any private partial output as
failed evidence. Metadata resolution and later mutations remain limitations: no
atomic snapshot, directory lock, retained launch authority or native source/kernel/
installed/entry/profile/clock/issuer/transport/qualification acceptance follows.
The completion transport proposal and all original failed/skipped native receipts
remain unchanged. These pieces and their tests/evidence share the existing
#177 → #55 → #56 → #57 batch; none is a separate helper issue or merge boundary.

## Compiler dependency admission

The internal coordinator now requires a pre-bound compiler input closure and
original dependency bytes for each of the four compiler attempts. The fixed
supervisor/replay, fixture and probe recipes share one Go definition; the existing
C command registry/contract checks still verify compiler-vector agreement. Source,
output, `-MD`/`-MF`, flags and environment are fixed. The closure identity binds
every admitted path, length and digest before any stage runs, with distinct
`installed/` and `project/` manifest namespaces. It cannot learn additional inputs
from a compiler's dependency file or a later callback mutation.

The bounded parser accepts one dependency rule for the fixed output, requires the
fixed source somewhere in its dependencies, and checks every unique path against
that prior closure. It allows whitespace and token-separating backslash-LF
continuations, with at most 4 MiB and 20,000 dependency paths. It rejects additional
rules, recipes, variables, comments, quoting/escaped names, traversal, noncanonical
aliases, missing sources and unadmitted paths. It opens no named file and evaluates
no make syntax. Other compiler formats fail closed rather than extending authority.

Dependency checks precede artifact holding/admission. Supervisor replay must retain
exactly the original dependency bytes, as well as the existing artifact equality.
The coordinator copies original bytes before validation, retains bounded oversized
failure prefixes with truncation flags, records accepted dependency digests and
includes retained dependencies in reported export accounting. Compiler stages
reserve the complete additional dependency allowance before starting; parsing and
hashing consume the original preparation/guest deadline. No phase/export ceiling
has increased.

The retained-payload floor also counts every copied history Stage/Error string
and result/owner/completion error string. A producer cannot report only its raw
output buffers while retaining larger diagnostic histories. An undercount marks
the inventory incomplete and stops later stages, retaining the original failure
and text instead of dropping diagnostics to fit. This floor is not an export
format: native producers still prove their full numeric/framing/raw/failed output
inventory against the unchanged 128 MiB ceiling.

These are internal policy checks under the adopted integration packet, not a new
native input producer or runtime entry. The native `Check`/`Validate` producer must
still prove installed signatures/current bytes, held dependency-file routes,
complete reads and compiler output closure. A syntactically valid list cannot prove
that the compiler read only those files, that no header was omitted, or that its
sources and binary are authorized. Complete native entry composition, authenticated
native ELF/loader/alias wiring and real native qualification remain unfinished.

The real host compiler regression enumerates/hashes its private source and headers
before compilation. On Darwin it also selects and hashes the host SDK metadata
before compilation using the existing bounded process owner. This fixture tests
actual host `-MD` output and owned cleanup only. Its SDK selection, compiler and
synthetic authority supply no OpenBSD installation or bootstrap acceptance.

## Deterministic project source assembly

The internal `bootstrap_sources.go` assembles the three fixed compiler source
names from eighteen registered project files. Supervisor order combines the
existing inert clock/metadata/wait/resource sources and owner; fixture and probe
use their existing fixed sources. Generated files contain literal project
`#include` directives, preserving originals and normal compiler include/guard
semantics. There is no textual preprocessing, extra compiler, caller-selected
entry/flag, filesystem reader, new CLI or substituted target header. All original
files must be staged at their exact registered private paths by the still-missing
trusted native producer. **The supervisor still lacks its complete qualified
entry/profile producer and cannot be linked or admitted as a complete image.**

Original project bytes must match independently expected sizes and SHA256s;
enumerating/hashing this checkout is only a host test premise. Missing, duplicate,
extra, foreign, changed or oversized inputs fail before any stage runs. The
preparation bounds are at most 32 registered files, 256 KiB/file and 4 MiB total;
current membership is exactly eighteen. Failed originals retain bounded prefixes,
declared count, original supplied-buffer lengths and explicit overflow/truncation
instead of disappearing. Buffer lengths are not fabricated native read results;
native I/O originals remain the trusted producer's duty. Truncated names own their
bounded storage instead of retaining an oversized input string. Each
generated unit retains exact bytes and an ordered composition map using the
existing canonical `name\tbytes\tSHA256\n` manifest rows. Ordinal names bind root
order. Input enumeration order cannot change either output.

Admission rebuilds this composition before `Run`, then requires every original
and generated file to match the already admitted compiler inventory. Each complete
source identity binds generated bytes, the composition map and the entire prior
project/installed compiler-input manifest. This conservative closure invalidates
every image source identity when any admitted input changes, including a header
not mentioned by a particular dependency file. It is distinct from the generated
file SHA256 used for FD10 source-byte checks; no capsule field or digest learned
from a compiler output supplies authority. The original source/include and fixed
vector bindings still govern the exact supervisor replay.

Source bytes, names, generated files and maps are copied before callbacks and
retained in the admission receipt; receipt snapshots own their buffers. Their
payload floor consumes the unchanged 128 MiB export allowance before the first
stage reservation. Native producers must additionally account for framing,
numeric/digest fields and complete installed-input evidence. Composition work
consumes the original entry/preparation window. There is no new job/process or
time allowance, and dependency output remains corroboration of prior authority.

Behavioral tests cover deterministic maps, independent file/closure identities,
changed original/header/installed inputs, missing prior rows, exact byte limits,
failed originals, callback/receipt isolation and byte reservation. An owned host
compiler builds the generated qualification fixture with the fixed recipe; its
dependency output names the original project source, and six fixture outcomes
retain actual host encoded exits with sole reap and PID/group absence. Supervisor
and probe are **native-uncompiled/unexecuted**. These checks do not authenticate
the installed input closure, supply a native entry or qualify full signed statuses.

## Held installed-tool and runtime routes

`bootstrap_installed.go` supplies the distinct installed-file guard required by
the adopted integration packet. The producer supplies an already authenticated
installation authority, content path/length/SHA256, read-only held anchor/file,
exact directory/file/symlink metadata and approved aliases. Native use requires
root UID and the authenticated filesystem root. Tests use private host roots and
synthetic provenance. Capturing current metadata or supplying a nonzero digest
cannot establish installation authority.

The guard freezes at most 256 graph nodes/aliases per held inode. Names are bounded
canonical anchor-relative paths; the anchor is explicit. Every graph node must
participate in an approved route, every regular route must identify the same inode
and exact metadata, and their number must equal its authenticated hard-link count.
It resolves directory and leaf symlinks against only this graph, with exact link
bytes, 32 symlink traversals and a bounded component inventory. Relative parent
components walk the resolved directories; lexical cleaning cannot hide a file or
symlink before `..`. Absolute targets remain inside the held anchor. Unknown
nodes, escape, cycles, unused nodes, foreign inodes and unlisted hard links fail.
No directory scan discovers new authority or claims to enumerate all symlinks in
the filesystem. The approved routes and hard-link closure come from the producer.

Current checks compare device/inode, owner/group, exact type/mode/link count,
length/mtime/change time, directory routes and link targets, then held read-only/CLOEXEC
anchor/file facts. File content is hashed through 128 KiB `ReadAt` chunks without
moving the caller's offset. Original guards bracket bounded metadata operations
and every read, with a complete metadata check before and after hashing. Short
reads, changed bytes, metadata/alias drift and original deadline/VM/cancellation
errors stop acceptance. These cooperative checks create no timeout goroutine,
fresh deadline or command. The native controller still provides write exclusion,
authenticated provenance and independent VM containment; this is not an atomic
snapshot against a hostile writer. It neither copies/chmods/executes a base tool
nor relaxes the private artifact/`bootstrapRoute` single-link rule.

The compiler input closure now retains exact rows as immutable values. Before any
stage runs, each independently expected ELF loader/direct-library row must match
that same closure, including its length and digest. A separately bound profile
cannot introduce conflicting bytes. `checkBootstrapInstalledRuntime` additionally
requires each such runtime row to have a matching held installed-file guard, then
checks the whole producer-supplied set against one prior authority and closure.
Missing/conflicting/unheld runtime rows fail before filesystem reads. This does
not discover or prove the complete transitive loader/tool/header runtime closure;
the trusted native producer still authenticates and declares all of it.

The coordinator enforces the profile/input consistency prerequisite. The new held
set operations are an internal building block for its still-unimplemented native
`Check` producer; no runtime entry or native installed-provenance adapter is wired.
Complete images/entry/profile/qualification work and every #177 native criterion
remain unfinished. The earlier failed native source audit is unchanged.

## Runtime input and compiler-artifact handoff

The read-only auditor and runtime input guards share a standard-library-only
metadata comparison. Actual Go syscall change-time fields join the original
inode/type/mode/owner/group/links/length/mtime facts; atime is excluded. Unknown
host layouts fail closed. Restoring mode or mtime does not erase a recorded change.
These observations supply neither installation authority nor write exclusion.

Before the first callback, the installed-set checker copies the bounded member
list and each frozen alias/entry/name map. A callback cannot replace a later member
or rewrite expected graph facts. After all content hashes, one final original
metadata/route pass covers the whole set. It adds no second content read, deadline,
worker, discovery or alias authority. Files remain caller-owned and read-only.

Quarantined compiler artifacts require original held/route metadata including
change time and group. The original guard brackets metadata operations, every
128 KiB digest read and both actual 32 KiB replay reads. Hashes are returned only
after final original metadata checks; replay compares actual bytes and rechecks
both originals. The entire built artifact set receives a final metadata pass after
later content reads. Borrowed descriptor offsets do not move. The same artifact
hash/check path verifies the sealed C-owner image, avoiding a second weaker reader.
Short/failed/full-count-error reads preserve their original error and simultaneous
deadline failure; ELF reads now retain both even when the read itself fails.

Admission charges metadata/hash/ELF/replay and independent producer checks to the
original cumulative preparation budget, excluding already charged compile time.
Producer revalidation is separate from route hashing so it cannot recursively
invoke that hashing. No fresh window is created. Native callbacks must still be
bounded/cooperative, independently authenticate installed inputs and establish
compiler-descendant absence/output closure before held artifacts are trusted.
The mutable compilation namespace cannot be compared to an initial directory
change time across intentional output creation. Private qualification-route hashes
and failure-only output snapshots remain distinct paths, with their existing
limits; these changes do not qualify them or wire a native producer.

Filesystem timestamp resolution, changes after the final observation and blocking
syscalls remain limitations. There is no atomic snapshot, writer lock or retained
execution capability. Independent VM enforcement, native entry/profile/clock,
issuer/transfer/replay prevention, transport/main/whole qualification and all
#177/#55–#57/#22 acceptance remain unfinished. No new native ABI/wire, base patch,
compiler attempt, job/process/export allowance, dependency or live-system change.
The completion transport proposal remains unadopted/unimplemented.

## Private qualification and completion input guards

The private path now shares original metadata and bounded guarded hash behavior
with installed/compiler inputs. Executable, empty stdin, validated capsule and
fixed namespace compare original inode/type/mode/UID/GID/links/length/mtime/change
time. Actual output/error/history writes remain allowed under their original
private inode/owner/group/mode/link/access/caps. Reading atime is excluded.

Qualification freezes launch routes, expected digest values, descriptors and
proof/authorization/reservation callbacks before external proof runs. Its bounded
four-file set, and the C handoff's six-file set, recheck original metadata after
later hashes. No callback may replace an earlier expectation during that pass.
The original preparation clock covers constructor reads and repeated trusted
proof/context checks during hashes. The existing owner still brackets transitions
with its own execution clock; this does not introduce a native clock producer.

Completion carries its original ten-/forty-second profile through constructor
canonicalization, opens, metadata and hashes. C handoff starts its enclosing clock
before reservation/provenance/controls, and the outer owner retains that earlier
cap. Full route revalidation and sealed per-read authority proof are separate, so
hashing cannot recursively rehash the C route inventory. Ordinary callers cannot
supply the sealed read-proof field. Original callback/I/O and deadline errors remain
joined; failed private hashes supply no digest. Owned descriptors opened just before
a late failure are closed; borrowed descriptors and offsets remain unchanged.

Capsule diagnostics retain bounded originals before byte validation. Only after
matching prior expected bytes does the capsule acquire immutable metadata/digest
checks. A subsequent restored-mtime change can now fail before another read; the
last actual capsule observation stays the earlier one rather than fabricated new
bytes. Failure-only stream snapshots remain held-inode reads after cleanup with
full observed before/after metadata; they do not require an expired ordinary guard
and never invoke the success checker or restore acceptance.

Separate positive cleanup reservations and the existing cleanup clocks remain
available after ordinary drift/expiry. No kill/reap rule, process/job/export/time
allowance, native wire, installed provenance or qualification authority changes.
Filesystem timestamp resolution, changes after a final observation and blocked
syscalls remain limits. No atomic snapshot, writer lock, installed/native support,
transport adoption or broader acceptance follows from host checks or cross-builds.

## Shared publication reads and failure collection

The [held publication reader](bootstrap-publication-read.md) now covers completion
stdout/stderr, C history/command streams and post-check comparisons under original
per-read guards. It preserves actual partial/empty/failed observations and original
I/O/deadline errors, with strict held-stream metadata and unchanged overflow bounds.
C failure collection records first attempts and skips already observed or refused
streams; independent safe streams remain collectable after ordinary context failure.
This is ordinary authorized I/O/evidence work, without adopting the proposed native
transport, wiring a producer or satisfying any native acceptance criterion.

## Sealed v2 C-owner command handoff

The Go command handoff now connects the reviewed capsule and held-image slots:
FD3 stays the fixed unused launch slot, FD4–10 retain the root/inner routes, FD11
receives the caller-owned read-only capsule, and FD12 the caller-owned read-only
supervisor image. Only a v2 command binding may use these controls; every v2
command requires them. Historical v1 host/model handoffs retain FD4–10 and reject
added bootstrap controls. These are fixed internal slots, not an operator FD API.

Before any reservation/provenance callback, the caller's expected capsule and
child-EUID value are copied. The expected record must be canonical COMMAND data
matching the actual Go parent PID, fixed job/ordinal/child EUID, outer image,
complete source closure, vector and original absolute execution deadline. Capsule
validation retains the existing job/phase and stage-deadline rules. The expected
input/namespace/ABI/VM identities must be present; the trusted provenance callback
still authenticates their actual native meaning and permission. Nothing is learned
from a child banner or a parsed file. Inert ABI/PROFILE operations are not enabled
by this command-only handoff.

V2 separates `SourceFile` (the actual held `supervisor.c` bytes) from
`Binding.Input`/capsule Source (the complete source/include/composition closure).
Checking the file digest can no longer substitute for that independent closure
identity. Historical v1 fixtures keep their original single-file meaning. This
change supplies neither a complete source composer nor a native closure producer.

The v2 history binding also enforces the registry's expected child credentials:
job 8 requires a nonzero EUID; all other fixed commands require zero. Parent/file
authority remains independent. Connected host cases retain synthetic distinct-UID
wait/history records, reject a root fallback and still prove actual outer cleanup.
They do not change a host account or observe a native child UID transition.

The fixed private `capsule` route must be canonical, single-link, owner-held 0600,
read-only and CLOEXEC before its bytes can become retained diagnostics. Capsule
and image descriptors cannot alias each other, stdio or inner files. FD12 must
identify the actual outer executable route, single-link private 0700 inode,
expected length/mtime and independently expected image digest. Original guards
bracket bounded capsule reads and each 128 KiB image read; offset-independent
reads preserve the caller's descriptor offsets. Route/hash checks repeat inside
the existing outer guards and before interpreting history. Changed controls stop
completion; independent positive-reservation cleanup still kills/reaps the owned
outer group and verifies absence, without adopting a reported inner PID.

Receipts retain the initial capsule, explicit oversized-prefix truncation and the
last guarded capsule read separately; a last read may precede a metadata failure.
Malformed/oversized originals are not replaced with expected bytes, and late drift
does not overwrite the first observation. Reserve 8,193 additional bytes before
launch for the initial 4,097-byte rejection prefix plus last 4,096-byte read,
inside the unchanged aggregate export ceiling. Native producers still account for
all framing/error/numeric data. No image contents are exported by these checks.
Controls remain caller-owned. Completion copies the two-slot transport before
launch; no new arbitrary descriptor, command, target or clock API is exposed.

Host tests re-execute an exclusively copied private Go test image, observe actual
FD11/12 contents/read-only access, set/observe their child-side CLOEXEC flags and
retain synthetic v2 history plus real independently owned outer cleanup. They do
not establish a native C entry's FD/thread inventory or prove command-child Exec
inheritance. The existing native C source still has no complete main/transport or
installed guard producers. Go runtime descriptors, native C entry/profile reads,
clock-domain qualification, current installed authority, complete deterministic C
images and compiler alias wiring remain separate unfinished prerequisites. No
OpenBSD image is executed or native bootstrap acceptance inferred here.

## C-side command control integration

The shared `bootstrap-controls.h` now supplies the C side of the reviewed COMMAND
handoff. Its once-only context copies independently expected capsule/source-file
facts and guard/digest callbacks before use. FD11/12 must arrive read-only with
inheritance flags zero; the entry sets and observes local CLOEXEC before any
queue, pipe or fork. Root FD4 and source/capsule/image FD10–12 are checked against
parent ownership, private modes, exact access/descriptor flags, single links,
nonaliasing and held metadata. Fixed `supervisor.c`/`capsule` routes use root-relative
`fstatat(..., AT_SYMLINK_NOFOLLOW)`. Root identity is stable while directory output
length/mtime may change; regular-file length/mtime must remain exact.

The bounded capsule read retains its original return/errno and bytes separately
from guard return/errno. Initial malformed/oversized prefixes, last read and
truncation remain explicit. The unchanged parser must agree with every copied
expected field and actual `getppid`; parsed values create no authority. Any failure
is sticky: verification/reinitialization cannot repair it or repeat operations.
Independent positive-reservation cleanup remains separate from failed ordinary
controls. This guard does not establish a complete process FD/thread inventory.

The OpenBSD-only C owner connects these checks before queue/pipe allocation and
fork, then repeats them inside ordinary guards. It separately receives the
expected actual source-file SHA256 and the capsule's complete source/include/
composition closure. The still-required trusted native producer must derive those
facts from authenticated source manifests; the capsule has no new field or
self-issued source-file authority. Expected image/source/vector facts must match
the typed owner binding. Actual root parent authority remains distinct from the
expected child EUID. The C engine now rejects invalid v2 expected EUIDs before
operations/history, matching Go: job 8 requires nonzero and other jobs require zero.

Native held source/image hashing uses OpenBSD base libc `SHA2_CTX` and
`SHA256Init/Update/End` from the previously reviewed release `sha2.h`, with fixed
128 KiB `pread` chunks, exact lengths, before/after original guards and checked
read/byte counters. No named hash tool, extra compiler, crypto implementation or
new dependency is added. The native guard observes the original monotonic start,
absolute execution/stage ends and rollback between reads; it creates no new
execution allowance. The mandatory qualified callback still authenticates actual
input/kernel/profile/ABI/VM authority, installed runtime/aliases and the running
text inode against FD12. Missing native producers cannot be replaced by a nil or
success callback. There is no complete main or connected native execution path.

A bounded typed control report preserves original/last capsule bytes, read/guard/
digest results, native last hash-read facts/counters and observed digests. It
contains no function/context pointers or raw kernel-layout exports. The C owner
returns it even on pre-fork failure, and the unwired completion wrapper carries
that same caller-owned output and rejects unattempted/failed control state. The
complete image must still implement bounded report publication before any
completion stop. This is an internal result, not a new wire
format or complete per-operation native profile receipt. A future qualified
producer must retain it and count both bounded prefixes and all numeric/framing
bytes within existing metadata/export reservations; the two C prefixes can each
reach 4,097 bytes. It must not assume the Go handoff's separate 8,193-byte capsule
reservation accounts for this C report. No export ceiling increased.

Actual host C tests exercise file/route/access/inheritance checks, copied
expectations/callbacks, bound-field mismatch, append/mtime/byte drift, sticky
failure, original-versus-guard failure separation and independent host ownership.
A successful self-Exec observes FD3–12 closed without spawning another child.
Host digest callbacks compare fixed model bytes and return synthetic digest facts;
they are not SHA256 or native authentication results. The real OpenBSD libc hash
wrapper/native owner remains uncompiled and unexecuted. Source/API review alone
cannot qualify it. Existing missing installed-source/ABI/profile/clock/entry and
complete-image requirements, original native audit failure and all gates remain.

The [OpenBSD stat reference](https://man.openbsd.org/stat.2) documents the target
`st_mtim` member and no-follow behavior. The installed Darwin SDK's POSIX branch
exposes scalar second/nanosecond names; shared host code uses those actual fields
without changing native recipes or supplying foreign target headers. These are
format/source references, not installed target ABI or behavior observations.

## Fixed C qualification comparison and handoff

The internal `c_owner_qualification.go` comparison follows the reviewed ten C
fixture entries: zero, 17, 256, -1, INT_MIN, INT_MAX, distinct effective UID,
SIGKILL, ordinary pending and compile-profile pending. It requires v2, the fixed
job/vector/profile, independently expected child EUID and separately supplied
qualified ABI, killed-code/signal and raw encodings. These value-only facts are
copied before callbacks. Unknown raw encodings fail before reservation/launch;
no expected value is learned from the history being checked. Host model constants
do not establish installed OpenBSD encodings or authentication.

The ordinary history checker and the qualification comparison share the full
original-history lifecycle validator. Both reparse original bytes, reject mutable
parsed fields, and check every earlier guard/clock/operation/queue/exec-channel/
waitid/kill/reap/absence witness and existing inventories. Qualification requires
the exact fixed full signed status/code/EUID and independently expected raw value
in both original event and sole reap. Its complete failed END and failed command
summary remain failed. Full 256/raw-zero, negative and signal cases can match
their expected behavior but can never pass ordinary full-zero command admission.

Pending requires a complete failed history, genuine exec and channel-EOF witnesses,
earlier no-event waitid observations, no terminal/exit witness, and exactly the
recorded before-call or after-call execution-deadline failure. Denied guards,
unexpected call failures, early poll exhaustion, invented zero/summaries, lost
ownership, failed cleanup or later repairs cannot substitute. Independent reserved
group kill precedes the sole SIGKILL reap and separate PID/group absence. Execution
100/3,000, reap 500 and combined absence 200 poll ceilings and the original v2 end
remain unchanged. The checker additionally rejects C history beyond its original
10/40-second outer completion envelope; cleanup retains its separate 5/2-second
ceilings. No timestamp, deadline or execution allowance is renewed.

The shared C engine now emits a command summary only after an actual terminal
observation; a pending waitid is retained in history and does not create a terminal
`NV_STOP_OWNER`. BEGIN/STEP/END and nineteen-column summary formats are unchanged.
The existing unwired native completion wrapper still needs its dedicated diagnostic
entry and bounded control-report publication before stop; this change does not
supply either or connect a native main.

`runCOwnerQualification` uses the same sealed FD11/12 transport, source/route/
provenance guards, pre-launch byte reservation, immutable originals and independent
outer owner as ordinary C completion. Only its two fixed pending jobs permit empty
outer output, and their checker requires a complete failed history without summary.
Generic completion and ordinary C entry reject an injected empty-output exception.
Post-check drift, cancellation, route-close or outer-cleanup failure clears the
comparison's Matched flag and retains first-read evidence. Nil error means only
expected behavior plus outer cleanup; CommandFailed and the original failed END
remain explicit. Go never signals or adopts the reported inner PID.

Shared C models emit all ten cases using synthetic inner calls/clocks/ABI facts;
an owned host Go self-child exercises all ten sealed handoffs and actual outer
SIGSTOP/SIGKILL/reap/PID-group absence. No simulated clock jump or nil-delay model
establishes a full-duration native observation. In particular, early poll-cap
exhaustion stays a rejection, and the Go diagnostic inventory remains diagnostic.
Native installed-input/profile/ABI/raw/clock authentication, actual 1/30-second
qualification, complete Go/C qualification inventories, entry/control metadata
publication, compiler/replay integration and broader acceptance remain unfinished.

## Validation boundary and remaining work

### Held ELF metadata admission

The coordinator now requires independently supplied supervisor, fixture and probe
ELF profiles before any stage runs. Supervisor quarantine and replay share the
same profile. Bounded copies and a role-ordered identity bind the expected ABI
identity, ELF type/OSABI/version/flags, explicit linkage, loader and direct-library
path/length/digest facts, ordered dynamic tags and dynamic flags. Missing, excessive
or changed profiles fail before compilation. No profile is learned from an image.

The program-header-only reader accepts the fixed ELF64/little-endian/amd64 target
shape and checks file-backed executable entry geometry, bounded segment ranges,
load alignment/nonoverlap, interpreter inventory and dynamic/string-table mappings.
Dynamic images require the exact NUL-terminated loader path, ordered direct
library names, tags and flag values in the prior profile. Search paths, audit/
config/auxiliary/filter loading, SONAME, text-relocation tags and unknown dynamic
tags fail closed. Explicit static profiles permit no interpreter/dynamic segment.
It opens no path found in the image and never executes a target or loads a library.

Limits are the existing 64 MiB held image, 128 program headers, 256 nonterminal
dynamic entries plus termination, 16 direct libraries, 1 MiB dynamic string table
and 1 KiB interpreter including NUL. Section tables are not parsed or allocated;
this is not a complete ELF/kernel/loader conformance check. Format references are
the [ELF program-header specification](https://gabi.xinuos.com/elf/07-pheader.html)
and [dynamic-linking specification](https://gabi.xinuos.com/elf/08-dynamic.html),
with standard-library ELF data types; they establish no installed OpenBSD facts.

Each actual metadata read is bracketed by the original context/monotonic/guest/VM
and preparation guards plus held inode/path/owner/mode/access/size/mtime checks.
Full-image hashes before/after parsing must agree before its digest is accepted.
A same-inode write with restored mtime therefore still fails the hash comparison.
Metadata/hash time consumes the original preparation allocation; no 120/188/1080/
1800-second or export limit is renewed or enlarged. Reads remain cooperative:
regular-file sampling and hashes cannot establish absence of a malicious concurrent
root writer or preempt blocked I/O. Native output closure and independent VM
containment remain separate requirements.

These profiles are internal policy inputs, not authentication. The future native
producer still proves installed signatures/current bytes, actual ABI/kernel/Go/C
agreement, held loader/library/alias resolution and the complete transitive runtime
closure. Matching names and nonzero digests supply none of that authority. Complete
native image composition, entry/profiles/permits/guards, ownership/qualification and
all broader acceptance remain unfinished.

The new host C fixture is built and owned by the existing bounded host harness.
Its capsule/registry/clock agreement and synthetic owner tests establish those
components only. They do not compile the OpenBSD-only adapter or establish actual
OpenBSD full signed status, credential/kernel/thread/FD observations, clock-domain
agreement, compiler containment or installed-source authentication.

Still required in this same batch: signed installed base/patch/reboot/kernel/source/
include/tool/Go/account closure; complete source composition, native dependency-file
holding/attestation, authenticated native ELF-profile producers and tool-alias
guards; consumed one-shot entry and independent VM permit;
complete image main, FD11/12 and source/image/inode sealing; real bounded thread/FD/
profile/queue/ABI guards and original deadline/cleanup reservations; Go pre-C compiler
caller and typed original-failure qualification; diagnostic completion without an
invented pending summary; connected native coordinator, replay/probe and all positive/
independent negative native campaigns. Missing facts must abort before compilation.
No placeholder successful callbacks or generalized native entry were added.

No VM was started, base software patched, SSH/key configuration changed or service
installed. No constructor/eight-arm/native DNS/stability or personal-use acceptance.
Prior [integration review evidence](native-bootstrap-integration.md), failed runs,
skips and other native limitations remain authoritative for their own candidates.

## Candidate receipt

Implementation candidate `062c2d7cfa997ecdbe1f77d3b6824f96bdd0cf1e`, tree
`e5af451bb34a4e4311a68b7bbea846a3594eac43`; resolved main base
`89a4e3ad92c68bd9ca3b6a511dd50fdb40f2d2fe`. Planned Draft PR title:
`feat(lab): connect native bootstrap runtime`. Host `Darwin 27.0.0 arm64`,
`go version go1.27.1 darwin/arm64`. The following original logs belong to that clean signed candidate.
A later receipt-only descendant must separately pass clean `make verify`, signature
and DCO checks with identical implementation file hashes before publication.

- Clean `make verify` passed: repository/license/link/pin checks, ShellCheck,
  Gitleaks, 318 Python tests, Go formatting/vet/tests and configured cross-builds.
- `sh tools/go.sh test -count=1 -json -run
  '^(TestCOwner|TestSupervisorCompletion|TestBootstrap|TestStoppedChild)'
  ./tools/unbound-build` passed 616 test/subtest entries, including115 admission,
  83 capsule and18 clock entries, with no failures or skips.
- The same focused selection with `-race` passed.
- `FuzzCOwnerHistory` passed with `-run ^$ -fuzz ^FuzzCOwnerHistory$
  -fuzztime 15s -parallel 2`: 31,652 executions, 16.162s total including overhead.
- `FuzzBootstrapCapsule` passed with `-run ^$ -fuzz ^FuzzBootstrapCapsule$
  -fuzztime 15s -parallel 2`: 899,288 executions, 15.696s total including overhead.
- `FuzzBootstrapClock` passed with `-run ^$ -fuzz ^FuzzBootstrapClock$
  -fuzztime 15s -parallel 2`: 769,005 executions, 15.135s total including overhead.
- `GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c`
  passed; test-image SHA256 `040ed694f79f25ebc9b00d791590c9f6cd82e55f98ac5584b8496044f42e9dbc`.
  This is a cross-build; the OpenBSD-only C adapter/credential fixture branch
  were not compiled, and no native VM or qualification was run.
- Contributor SSH signature and author DCO were verified independently. The
  canonical PR176 merge's GitHub GPG signature was independently checked with
  key `968479A1AFF927E37D1A566BB5690EEEBB952194`; the reviewed tree matches.
- GitHub audit verified all109 unique repository/Project issues (40open/69closed),
  exact status/priority labels and Project fields, no milestone dates, native
  parents/blockers, five view filters/groupings and private visibility. #175 is
  Done; #177 stays In progress with all five native acceptance criteria unchecked.
  Broader #55/#22 criteria/status and historical limitations remain unchanged.

The initial `.tools/runtime-working1.log` is failed: the default sandbox denied
`/bin/ps` in the existing host compiler ownership harness, reporting missing owned
child state. That original is retained. The later explicitly permitted host runs
in working2/3/4/5 pass; they do not repair the original failure or establish native
authority. No auto-review rejection occurred. Existing earlier native failed/skipped
receipts remain bound to their candidates.

Implementation file SHA256 values:

| File | SHA256 |
| --- | --- |
| `tools/native/bootstrap-capsule.h` | `aad4ec1a3e0a062fb9d1b0577ead27b49729d7a5d27dd7af3fcaefb1f1116d9c` |
| `tools/native/bootstrap-clock.h` | `a2f386ebb3aed4face3a59f66890e26e5a7e551a9448ba0985aaa7965e2ab858` |
| `tools/native/bootstrap-contract-test.c` | `636601e4168c24044263e2dc42620d6bfe93e2d54887eb095b7d1a66d88adacc` |
| `tools/native/bootstrap-registry.h` | `299b69a45464b1c546b7053ce4af86ccd36950e69c31932efb47f1471cb6fb84` |
| `tools/native/c-supervisor-fixture.c` | `188c1c556146d11eaad6a08d069aa6ef60808a88a7e100b4898b22267f16b70b` |
| `tools/native/c-supervisor-native.c` | `1352cb50d0efc62a95fc420047b1752fd1ca683ce446b54d78e24b99b3b9b719` |
| `tools/native/c-supervisor-owner-test.c` | `4711097535d9bbc63a897ef550a435dd3ff21fc3a03c36c5e9481ffb65d387a6` |
| `tools/native/c-supervisor-owner.h` | `98c2680dbebe2de9d9d354db3d3ea105d2e999defddf6e891f695cf70225f38e` |
| `tools/unbound-build/bootstrap_admission.go` | `97e499352385271154d031b70f8328baa8e95aad884e240aab5224ad9d2ea2cb` |
| `tools/unbound-build/bootstrap_admission_test.go` | `890771afc7f6e7e77f5ee889c3ff9f926437bfb476573737f3322537054baad3` |
| `tools/unbound-build/bootstrap_capsule.go` | `dbefb5f294d1c40ca50c3472b641dc09bc935e2a891fbedbe70ac812c449aceb` |
| `tools/unbound-build/bootstrap_capsule_test.go` | `38d769a81d1564796b687e0f132ece89c3c69a74b4634a35826a4d4e635f0c31` |
| `tools/unbound-build/c_owner_completion.go` | `d6f50a04f04ffb273576301a10d4baeeaed45af443fc30e53435d6f25ca95f91` |
| `tools/unbound-build/c_owner_history.go` | `0c878e31d742847e98f66aff687d869307b6b1bc8cfa639716dc5ea4b986488e` |
| `tools/unbound-build/c_owner_history_test.go` | `95bb270ec99792a2c396f25fb2090bd7215edf061feee36b39f1475796e20915` |

Original ignored candidate log identities (SHA256):

| Check/log | SHA256 |
| --- | --- |
| `signature-062c2d7cfa997ecdbe1f77d3b6824f96bdd0cf1e` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify` | `e26496f3b4f979a3a54ab748a32c5b65d9b3c526146ea83d2b31e20d320cd9bc` |
| `focused` | `0a9923e00a69961e41b121943ee3e389425b07b48587a71f10303c440a988c14` |
| `race` | `59a99dfaf595ec17253b543485ced3d49b2fbec364f004490d3c4e795249551e` |
| `fuzz-COwnerHistory` | `cfb5a0ae5c14b2642cda457aa45f5d308362afe0752b1cb2ebd9910bce0666ae` |
| `fuzz-BootstrapCapsule` | `8b55bd1d9207af189d66645613d2cf04c23ac5fe6b024f916dba7fae5b23ebff` |
| `fuzz-BootstrapClock` | `90984995c91a0b7ab21e7a40f4f00f1901dfce6a8cd702376b73f13681aeacce` |
| `openbsd-test-build` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `.tools/runtime-working1.log` | `f04d1261bab1558203d1133885e9d8b314d9559536625e282d07fc4f2a7e0036` |
| `.tools/runtime-working2.log` | `7acca514e980e814a7734bb00449d9533c321f08a4d2f54f8faeca3336dd61de` |
| `.tools/runtime-working3.log` | `5ca2b9fe6ac2c9a87683f711dd84af048106d49b661ee43d537c088fcc6a4cdd` |
| `.tools/runtime-working4.log` | `065cf970aeb166d14b073bec1c4b262fa0e87eace813294da9a6876ae50f8bcc` |
| `.tools/runtime-working5-verify.log` | `661d741b100aa5a3c4869e3e0875164a47b9feaba3024329d626924891c516b3` |

## Dependency admission host evidence

The initial dependency implementation candidate is
`910c84f56b16d560efdbb314a5279c61a705bd67`. It remains within #177 and the shared
native UDP capability branch. Later accounting changes have separate evidence below.
Host: Darwin/arm64, pinned Go 1.27.1. No native VM, OpenBSD compiler, installed
authority, factory or constructor was run. No issue acceptance criterion is closed.
The implementation is identified by these file hashes, independently of earlier
candidates and their retained native failures.

| Implementation input | SHA256 |
| --- | --- |
| `tools/unbound-build/bootstrap_dependencies.go` | `e0941bb9e1f161e442b0eab9909ca58fbded0115f4286092914fd6db3331f826` |
| `tools/unbound-build/bootstrap_dependencies_test.go` | `5a523358681996dd99b83877e3a03e7502121c2b90c0fed2150806125fd99c1c` |
| `tools/unbound-build/bootstrap_admission.go` | `3d1df881832e592ebc09c9e292ffe02c84c417dde1fb3f36c6e8c239d1a11be7` |
| `tools/unbound-build/bootstrap_admission_test.go` | `93f498059639d146f0f9649e08e60a48f859c8f9798dc12d9a0c26c6ae678030` |
| `tools/unbound-build/c_owner_history.go` | `2574c9c270f594ce52ed980924499ad967c47ab4808a8dc5741b90d6cc3bf596` |

The connected focused suite (`TestBootstrapDependencies`, `TestBootstrapAdmission`,
`TestBootstrapCapsule` and `TestCOwner`) passed 389 test/subtest entries with no
failure or skip. The same selection passed with `-race`. The dependency parser
fuzz campaign passed 15 seconds with two workers, 489,401 executions and two new
interesting inputs (15.253 seconds including setup/finish). Maximum 20,000-path
and exact 4 MiB cases, dependency-byte reservation/underreporting, callback snapshot
isolation and all four compiler-stage rejection boundaries are included.

The original working1 failed honestly: the actual Apple Clang rule listed SDK
metadata before the source, whereas the initial parser required source first and
the fixture had not enumerated the SDK input. Working2 passed after requiring
source presence rather than position and independently selecting/hashing the SDK
metadata before compilation. No dependency was admitted by discovering its path
from compiler output. Working3 adds the full connected tests above; it does not
rewrite working1. These observations concern the host parser/fixture only.

| Original ignored log under `.tools/native-udp-batch/` | SHA256 |
| --- | --- |
| `dependencies-working1.log` | `e3121d21da98d95252218671aca2c1156d333a9c4e0551e23abc9d8ba0343211` |
| `dependencies-working2.log` | `bd1bdcc48813c5d5835c0997dd65d46704b9d1a99dbcc99f71a7f2b2fc1c6ded` |
| `dependencies-working3.jsonl` | `afea557a7dda5dab525880f7b7195a2e3583f0b8e7e4ffc845f141d6555a51f0` |
| `dependencies-race.log` | `874c0aff606088d69eb9131f43bf4f0a88fe34663789be7eb9ef7ffd53e8a97c` |
| `dependencies-fuzz.log` | `d4818bbaf7af821e3f6164e475674eb4628a019e52481b191be9fef0c82fa9cb` |

Full repository verification is required on the signed candidate before review.
Its local result remains bound to that exact candidate; no host check establishes
native bootstrap, ELF/loader, input/ABI/profile/permit or DNS qualification.

## Diagnostic export accounting regression

The connected review found that the previous payload floor counted raw buffers
and dependency bytes but omitted retained owner-history and diagnostic text.
Synthetic stage results could retain more than their declared byte count without
being marked incomplete. The regression tests first reproduced all eight string/
history cases plus a one-byte boundary undercount in
`.tools/native-udp-batch/diagnostic-working1.log`. No native behavior or exploit is
inferred from this portable policy defect.

The corrected floor includes the bounded copied text before inventory acceptance.
Tests require rejection at that original stage, no later run or invented truncation,
incomplete inventory and retained originals; the exact 33-byte text boundary passes
while 32 bytes fails. All native producer/serialization/cleanup and execution
prerequisites remain independent. This correction and its tests stay in the same
capability PR as compiler dependency admission and the PR-delivery guidance.

Host follow-up checks passed 401 connected test/subtest entries with no failures
or skips, the same focused selection with `-race`, and 15 seconds/two-worker
`FuzzBootstrapDependencies` (475,341 executions; 15.926 seconds including setup/finish).
Original failed and corrected logs remain separate. The implementation inputs and
logs below identify this follow-up before clean signed-candidate repository checks.

| Follow-up implementation input | SHA256 |
| --- | --- |
| `tools/unbound-build/bootstrap_admission.go` | `9f4e06870b3ce59f3c573e16d0d1993a7939ff2e26dcd41798896dba1e58542d` |
| `tools/unbound-build/bootstrap_admission_test.go` | `1b880139c486407ef16c18acb8f981cb121538f424c3a13f6552693e66002345` |

| Original ignored log under `.tools/native-udp-batch/` | SHA256 |
| --- | --- |
| `diagnostic-working1.log` | `f97990891b1d33461519d6c923114897091c394a93762a9b0f5cdbfa10eadc56` |
| `delivery-focused.jsonl` | `607347bb635c5333dab702b1d656c7f076c121f86e011de31ebbdc877311cf31` |
| `delivery-race.log` | `f8b5ff0db8dc437afb50b6c917e236d68af32522298b1afdef9594b087766c8e` |
| `delivery-fuzz.log` | `5937c41ab6080b742fdda1efe844b1715c93b59d0e33d94c0195d39fac73e469` |

## Held-image admission host evidence

This follow-up starts from verified canonical PR186 merge
`a59238a67392aa4f74fccb42e734d50f750eeaa2`, tree
`31b16f07f9ad3b89da01e274c99efc07d4f49310`, matching reviewed signed/DCO head
`c83c6a74291d6a57e5af1be64e6b47dab1af198e`. The known-key GitHub signature and
matching author DCO were independently verified; merging that component did not
complete #177 or any broader gate. The follow-up remains in the same coordinating
#177 → #55 → #56 → #57 capability batch, with no new helper issue.

On Darwin/arm64 with pinned Go 1.27.1, 471 connected test/subtest entries passed
without failure/skip. The same selection with `-race` passed. `FuzzBootstrapELF`
passed a requested 15 seconds with two workers: 83,129 executions and seven new
interesting inputs (16.190 seconds including setup/finish). The raw log retains
the intervals with no new executions; no performance conclusion follows. Cases
cover every compiler stage, pre-run profile binding/copy limits, foreign target/
loader/library metadata, bounded malformed offsets/tags, short reads and original
guard errors, same-inode mtime drift, changed bytes with restored mtime, and the
unchanged preparation deadline.

Original working1 failed because the test assumed the actual pinned Go OpenBSD
cross-build was static: its retained dynamic-loader metadata correctly failed the
unadmitted static profile. Working2 and the broader focused suite now require that
exact rejection after valid target/load geometry. No expected loader or library
authority is learned from its output, and the image is never executed. Positive
static/dynamic admission fixtures remain synthetic; actual native C image/profile
qualification is absent. The host build process is independently owned and its
PID/group cleanup is checked. No OpenBSD VM, native C compile, service or network
change was performed. Earlier native source-audit failures remain unchanged.

| Implementation input | SHA256 |
| --- | --- |
| `tools/unbound-build/bootstrap_elf.go` | `125f3820ce3399724b72fcaac911f203b449180457f1921cf7c7234dc1f87136` |
| `tools/unbound-build/bootstrap_elf_test.go` | `784737c03885607816ecf6c99d7f6794c2572a3789dc74dfe388a9415c58b00b` |
| `tools/unbound-build/bootstrap_admission.go` | `880616349d529010f44d4e607eb564ca98e2a3448fac2628b8862ff2261b5bde` |
| `tools/unbound-build/bootstrap_admission_test.go` | `2c707e33f9275b04eb97e01750a420fa7cfd0ea68a0ffda5efd2da3960b78de4` |

| Original ignored log under `.tools/native-udp-batch/` | SHA256 |
| --- | --- |
| `image-working1.log` | `7c8b5c356565605124360bd6f11bc1caf85bff909f6449112968d0b688649970` |
| `image-working2.log` | `2c0c76e0a8c8e9ebb0484667a9737197f83cc99366a0ed6f4fe83604fe72c462` |
| `image-focused.jsonl` | `fda9edf29a0db6a865f368b52aeade0a79b46d3f9d934f33db3acf895bb51656` |
| `image-race.log` | `17bb62123a765efb3890c87a42470fdcb264ca02c5242dd8143ca41441de8dbd` |
| `image-fuzz.log` | `3caabb3dfab77cfd50038d4c1a9c5ae884c8810e5ea3515f797780b8bf088ac3` |

Clean signed implementation candidate `64ce44cc88aa5d7ebc850820af5ade24db3b2489`,
tree `c557de78f71bd23144a17d4f53a830cdf07c51f8`, passed `make verify`: 359 Python
tests, repository/license/link/pin checks, ShellCheck, Gitleaks, Go fmt/vet/all
tests, explicit-profile source-auditor tests, exact graph reproduction and
configured OpenBSD cross-builds. Full-log SHA256 `ec4daf43837a18e247ad1655ad9839e7b816c679f5277e74ed3fefdd4b478a6f`.
Contributor SSH signature and author DCO were independently checked. The
CGO-disabled OpenBSD/amd64 test-image cross-build passed, SHA256 `041edd1570a291cc4c06abbf5f32da51067584b42a5869832fb167bef8d24868`,
and was not executed. A documentation-only receipt descendant preserves all four
implementation hashes above and requires its own clean repository checks; neither
result supplies native ABI/loader/installed-profile or runtime qualification.

## Installed-route and runtime-closure host receipt (2026-10-15)

Clean signed implementation head `83137d64a7522d180a9883725d465231bde75e0c`,
tree `452945f688ff00cdfdc162d3a58963c7e890da53`, base `f1459db02a6cad01fe53b2ea9c65ee10f34b35ff`.
PR title: **feat(lab): guard installed tool aliases and runtime closure**.
The canonical base is merged PR187: its known-key GitHub GPG signature, author
DCO and exact reviewed tree `b90abda5637aa336d2bd110d24f9ef85449b51e1` were
independently verified. This receipt records a new candidate; earlier receipts
are unchanged and are not rebound to it.

`make verify` passed 359 Python tests, repository/link/license/pin checks,
ShellCheck, Gitleaks, Go fmt/vet/all tests, explicit-profile auditor tests, exact
graph reproduction and configured cross-builds. Implementation SSH signature and
author DCO independently passed. The connected installed-route/ELF/dependency/
admission/capsule/C-owner suite passed **564 test/subtest entries with race
checking**, no failures/skips. The OpenBSD/amd64 CGO-disabled test-image build
passed (SHA256 `83380c2d3e2ac7fb0df3ba27bdac8c8d854d26c415e8563366b1d727977fcad1`); it was never executed.

`FuzzBootstrapInstalledGraph`, requested 15 seconds/two workers, passed with
22,650 executions and 21 new interesting inputs (24 total), 16.204 seconds including
overhead. Intervals after the initial progress reported no new executions; this
is bounded robustness evidence, not a throughput or native performance claim.
Only synthetic expected graphs/names/links were supplied; no native tool ran.

Actual disposable host fixtures cover held hard links, leaf/directory/absolute
symlinks, resolved parent traversal, alias/size/mode/byte drift, extra hard links,
short reads, deadline errors, original descriptor offsets, read-only/CLOEXEC
requirements, frozen metadata and prior authority/runtime closure. They also
confirm private-file hard-link rejection is unchanged. The initial working1
failed because a nonroot host cannot mutate a 0555 fixture. Corrected synthetic
fixtures use owner-writable 0755; no base file permissions were changed. Working3
retains denied `/bin/ps` host-owner observations under the restricted sandbox; the
subsequent explicitly authorized focused/race/full checks passed with actual
owned-host cleanup. Originals remain separate from the corrected observations.

All installation provenance in these fixtures is synthetic. The held-set helper
is not wired into a native `Check` producer. No OpenBSD VM/compiler/bootstrap
campaign ran, no transitive runtime completeness or native admission was proven,
and the original 120-second native source-audit failure still blocks dependent
execution. Complete native images, entry/profile/ABI/clock/ownership qualification,
#177/#55/#56/#57 and broader DNS/stability/release acceptance remain unfinished.

| Implementation input | SHA256 |
| --- | --- |
| `tools/unbound-build/bootstrap_admission.go` | `4c9d9f9fa13d3109471b09086a8b9c2e728ee46ad989bf4dfd584ba3052544c2` |
| `tools/unbound-build/bootstrap_dependencies.go` | `53611968801ea30b7e19ce2b1134f5d4c6c90ca045de26e43fb4daff66963328` |
| `tools/unbound-build/bootstrap_elf.go` | `c2fc312dfc956bdc8bd4c52a2b5690e36b0b57ff883c32655b8066312e63455d` |
| `tools/unbound-build/bootstrap_elf_test.go` | `91390271977de22fa5d1b2909605fa21b80437817ec89b27b478ceabf1931be1` |
| `tools/unbound-build/bootstrap_installed.go` | `110c1c0431a58a127d7c9dee741b0b716016d9767821ca893396643ef3c82161` |
| `tools/unbound-build/bootstrap_installed_test.go` | `6d63f57583a47f1c8734348423ec50939e32124b7229326a933e7164b109e37f` |

| Original ignored log under `.tools/native-udp-batch/` | SHA256 |
| --- | --- |
| `installed-working1.log` | `a319119303da5e5ad02a9edf7e706a64585ab02313f5916b019be6a1ba6088e2` |
| `installed-working2.log` | `43f14aba019e59f7887bfd4d00a6590c4ce84c2744887ea03e0c3273add36a50` |
| `installed-working3.log` | `02a604d1289c3c80725dbab16b5e85f574e69d7d6dbab0307d0c178a606465a0` |
| `installed-working4.log` | `4ccc4724ab66aa0d049412deccd076ab938ebe83a1c80f5ea1ffb9cb976858db` |
| `installed-focused.jsonl` | `523087bfdab15f2bd1a1ed910876a8d8f79db5ec020692bfb24afb8df9642013` |
| `installed-race.log` | `51e6a6af336166cbfdee9a191ee3005dfd032920832877e615c0019a666b3b33` |
| `installed-final-race.jsonl` | `7627e40b81c52413afaff8f93ab17a5d3d781ae4935ce41ee60d26878253bd4a` |
| `installed-fuzz.log` | `e0d839745f8ecdc6b67cce700d1116fa2641d7b675dda5164cd520a858716382` |
| `installed-verify.log` | `6486a973aba74fe378105e2e4af3d8c344f588af7821e28bf1ed2b218165e4c5` |

A receipt-only descendant must preserve these implementation hashes and pass its
own clean repository checks before publication. Host/cross-build evidence does
not qualify native authentication, profiles, containment, ABI or runtime support.

## Sealed v2 command handoff host receipt (2026-10-15)

Clean signed implementation `7dd2caa8696bb0ebffb57c7f711066bbe755f047`, tree
`0d3b7ed2db519e20bacddc2a9197f764b1c8f2e9`, base `9a7e42e33a0449473484e4c575acb3d51eaee5d7`.
PR title: **feat(lab): seal v2 bootstrap command handoffs**. The base is merged PR188,
known-key canonical signature/author DCO verified and exact tree
`88fa7e9833718650025cc620a603fb804a47fea5` matching reviewed head
`8436f58868e070faaf14fc9984bddabbd4aa9072`. Earlier receipts retain their own
source/native boundaries; no observation is rebound to this candidate.

`make verify` passed 359 Python tests, repository/license/link/pin checks,
ShellCheck, Gitleaks, Go fmt/vet/all tests, explicit-profile auditor tests, exact
graph reproduction and configured cross-builds. Both implementation contributor
SSH signatures and author DCO independently passed. The connected C-owner/outer
completion/capsule/admission/installed-route/ELF/dependency suite passed **642
test/subtest entries with race checking**, no failures/skips. OpenBSD/amd64
CGO-disabled test-image cross-build passed (SHA256
`68785518969e59be0f874006b21fa1ff9c7cd4cf2d73c8e114f09d6ecc146d16`), never executed.

The existing `FuzzBootstrapCapsule` passed 358,157 executions, requested 15 seconds
and two workers, 16.209 seconds including overhead. Original intervals with no new
executions remain; no native or throughput claim follows. The fixed capsule
format is unchanged. New transport tests reject mismatched bindings, malformed/
oversized controls, extra inheritance, wrong descriptors/aliases, changed bytes,
append/mtime drift and original guard failures; late failures preserve both
initial and last-read facts and prove independent outer cleanup. Distinct expected
child EUID/root-fallback observations are synthetic; parent files retain actual
host owner authority, and no host credential transition occurs.

Original working failures remain separate: restricted `/bin/ps` ownership checks,
an unused test import, private-image 0700 rejection and an append regression whose
initial test setup failed to mutate its input. Corrected final host fixtures
exclusively copy the generated Go test image into a private 0700 route; no base
file or live service is changed. Working7 and the subsequent connected/full checks
passed. An initial DCO command used a mistyped nonexistent revision and established
no result; the separately retained corrected check resolved actual full IDs and
passed both contributor commits. No signing/DCO requirement was bypassed.

Actual host inherited FD11/12 access/content and child-side CLOEXEC setting were
observed. The child is a Go fixture with synthetic inner history, clocks, ABI,
UID/provenance/permit facts; it cannot qualify a native C FD/thread/Exec profile.
No OpenBSD VM/C campaign ran. Complete native C main/guards/images, installed
authentication/alias/runtime closure, profile/clock qualification and all broader
bootstrap/DNS/stability/release gates remain unfinished. The original native
source audit still failed its unchanged 120-second bound. No failed VM is reused
or deadline enlarged.

| Implementation input | SHA256 |
| --- | --- |
| `tools/unbound-build/bootstrap_capsule.go` | `1e7efd8ebd6bbb7fc047e2d5c900719607a6c8a232afb85fd5c60bf043f1a0bb` |
| `tools/unbound-build/c_owner_bootstrap.go` | `5c399b6f7d9454e4ac69cd4c2646b65700894ced6acc45a19b2969b8aba7d3b8` |
| `tools/unbound-build/c_owner_bootstrap_test.go` | `98f4b147e293a432fe5aef3382d9c415b6375cc6db66d1a4eca37e791192f842` |
| `tools/unbound-build/c_owner_completion.go` | `9eaec08d13642b01bf5b8cf811aeb5e8073006a6769a800b8a6199c642aa7e82` |
| `tools/unbound-build/c_owner_completion_test.go` | `78e4c503f74ddbc82d8c5442c423212a9b880f6df09e647e36181d97e4e515ff` |
| `tools/unbound-build/c_owner_history.go` | `ba227c76f8622ebd5def8e16ef07d0ce43d29eba1a5a23e333894d3f9662f500` |
| `tools/unbound-build/supervisor_completion.go` | `ea457e1705f0316c960c224fee03c7801cc7015bd1310670075ad6f3371608cf` |
| `tools/unbound-build/supervisor_completion_test.go` | `9fc286baf82029e7879877c4d04069d2b8cac3a180e485abc85bba8950b6c0f0` |

| Original ignored log under `.tools/native-udp-batch/` | SHA256 |
| --- | --- |
| `handoff-working1.log` | `ebd62c47d30a36def2c483804953fd8528ba8184639c80b64712530bae9ed0f9` |
| `handoff-working2.log` | `4207b885135c43463acfe97000a90b8507f87d8a8296f9a2d694d49b6a49d0f5` |
| `handoff-working3.log` | `b9a70f56821c8846454d2d3bbf9dfc5c9d7b4609719e5fc65d1367dc94f37b32` |
| `handoff-working4.log` | `dabe06265afc6d1dcb551cf06f0775f6a905fbd0ffd1fedf1178a6d9da83cbca` |
| `handoff-working5.log` | `0e9198eb7cf6ec377b6f56a2547003ff2f6413b59cf62ad83d8220cd272e1284` |
| `handoff-working6.log` | `2898d5b661843497a022a2f809e1d9846bd66b543a4e7f69e4a42bd1dc965926` |
| `handoff-working7.log` | `8aa997bad3b9f0a022498aeb5f57078d6d1dc4b26374f7fdcd52f1c43608dae5` |
| `handoff-uid-working.log` | `9809bd77e71bb6dc89085d98e5a910b4efb810b11c60d59a77bea3b189b54947` |
| `handoff-credential-race.jsonl` | `d24c01cca6f97ea40e606faeb201112d35d696e4d3c80873859426a07dbda36f` |
| `handoff-credential-fuzz.log` | `0a2481b06e9cf36934f3b76a43a298544ebc471d357e72e8b771899824cc5455` |
| `handoff-verify.log` | `8bc4029d81e7b5dbfe046139b91491e33910bf9fbf94537e4584f9301928cb8c` |
| `handoff-dco-invocation-error.json` | `ea048991938223a882c9edeb6753e318aaef397d1d933c53fa37ce5a89ced8d8` |
| `handoff-dco.log` | `a70e65e078c115c1c17c997b27eaab8bf7e6065b54926a05eaac0c91ccd81186` |

A receipt-only descendant must preserve these implementation hashes and pass its
own clean repository checks before publication. This source-bound host evidence
does not satisfy any native acceptance criterion.

## C-side control guard host receipt (2026-10-15)

Clean signed implementation `b7dde38a756d37521a75cc6c57f16ffaf929cc65`, tree
`4208dd15c2acccf791ebe1f2d38aa22e8a8ae9dc`, base `aa0710958b4ff3b658de22f0592dd73ae68522f9`.
PR title: **feat(lab): connect C bootstrap control guards**. The base is merged PR189,
known-key canonical signature/author DCO verified, tree
`f35e37329bb651b2f0ede431abbd67558a0fa561` matching reviewed head
`2d98406efa6c1374127f2efe588d631dbcda7d08`. Earlier source/native receipts remain
bound to their own candidates.

`make verify` passed 359 Python tests, repository/license/link/pin checks,
ShellCheck, Gitleaks, Go fmt/vet/all tests, explicit-profile auditor tests, exact
graph reproduction and configured cross-builds. Both implementation signatures
and matching author DCO independently passed. The connected C-controls/capsule/
owner/completion/admission/installed-file/ELF/dependency suite passed **675
test/subtest entries with race checking**, no failures/skips. The Go
OpenBSD/amd64 CGO-disabled test-image cross-build passed (SHA256
`81169d9b38fbf47fa6a6825566491677cd9a1640c40e0f5840b3082e387c52af`), never executed.

Existing `FuzzBootstrapCapsule` passed 617,620 executions, requested 15 seconds/two
workers, 16.194 seconds including overhead. Original zero-progress intervals
remain. This supplements the unchanged Go capsule codec; it is not fuzzing or
qualifying the OpenBSD libc hash wrapper or native lifecycle.

Actual host C cases cover fixed descriptor flags/access, root/route/inode/link
checks, canonical/malformed/oversized capsules, all copied expected identities,
callback/input snapshots, append/mtime/restored-byte drift, sticky failures,
original read versus guard errno, and failed expected-UID rejection before C
model operations/history. A real C self-Exec verifies FD3–12 closed with the same
owned PID/session; no observer/command child is spawned. The existing host owner
proves compiler/fixture sole reap and PID/group absence. Model digest callbacks
compare fixed private bytes and return synthetic digest facts. They establish no
SHA256, installed authentication, target ABI or native FD/thread/profile result.

Initial working1/working2 preserve failed host compiles from incorrect timestamp
member assumptions. Corrected code uses the actual Darwin SDK's POSIX field names
without changing native recipes or target headers. Working3 onward and the broad
checks passed. Source review then found the completion wrapper's old call shape;
the same batch corrected it to retain the caller-owned control report and reject
unattempted/failed controls. The first candidate verify remains separate from
the corrected candidate. Real bounded metadata publication before its completion
stop is still required. No fake OpenBSD headers or native success stubs were used.

The OpenBSD-only SHA2 wrapper and owner source were **not compiled or executed**.
The reviewed source reference `sha2.h` has SHA256
`533cc52fd2f35af94a46e80cbae6bc887c7e88e3eef5d11396d382f3da29306e`; it supports API/source
review only, not current installed provenance or native qualification. Complete
entry/metadata export, input/source/kernel/Go/ABI/profile/clock/permit authority,
complete C image composition, installed compiler alias/runtime closure and native
positive/negative campaigns remain unfinished. The original native source audit
still failed its unchanged 120-second limit; no new VM, failed-state reuse, bound
increase, base patch, service or live-system change occurred.

| Implementation input | SHA256 |
| --- | --- |
| `tools/native/bootstrap-controls-test.c` | `552dbf15044d34073ce649aec13c94759bbad08b83721b2605188aaeccf904dc` |
| `tools/native/bootstrap-controls.h` | `43c305d66875f236e0ba66bb353882e3bc834b49d041586deb41d42ce0263a55` |
| `tools/native/c-supervisor-native.c` | `66b74dcb19ff0384e1d18ed3f2e430448a23a84763833498828e3ff327239be0` |
| `tools/native/c-supervisor-owner-test.c` | `9ed76d99e6c4775ed4dabc5bbae21a156a017e7889e7bfdc728333e1a3f4b631` |
| `tools/native/c-supervisor-owner.h` | `64459cac87fdf2608d64509167ba5b67ab4b470a3276067d628933d38ac2cef6` |
| `tools/unbound-build/bootstrap_controls_test.go` | `140daee7ff6f496a79f504035cb7c2302e7fc983a07b2b4bf64add29df015c13` |

| Original ignored log under `.tools/native-udp-batch/` | SHA256 |
| --- | --- |
| `controls-working1.log` | `0059a3af9a804ccf8d2fd19ce6c56e4457c51be5991c4214b9b299bf3ebb9429` |
| `controls-working2.log` | `0418c8cda5b796922e868526cfd7c764394996a943da48eedfd20f40469bcc06` |
| `controls-working3.log` | `4e70ce80631b0b4873b6497cdedec7efcd3c19cb51bcdaec94001b22565fa99f` |
| `controls-working4.log` | `53fd252e628d220774ded48fa7818de95a5c4c9f13a62905b4c7af2748159842` |
| `controls-working5.log` | `266ff527c406040860eb9c50b74fb8ccf2709f37a9ada1c11cfa664c15bae8a9` |
| `controls-final-race.jsonl` | `a87da4a1850cffc94fdeb4b5b8b3fb0ef13f811097e4eca7bb83067437e6095c` |
| `controls-completion-race.jsonl` | `ce9617425e811e5d514f236abaa533523224b63c61d4654188811f00fb898f47` |
| `controls-completion-fuzz.log` | `9ab48a7aa299f839d60fdf2daaf1580e0b571ed4ebc2f13916bca5b8dacff667` |
| `controls-verify.log` | `e1e671a4661cc5c9a574d558fd252e1a370044dbe14b2bf09c3cd79f89440805` |
| `controls-completion-verify.log` | `06f6ac2149066288a70dbe0238120e389f3511008d9a8a03f19d6ed7e7b2829d` |

A receipt-only descendant must preserve these implementation hashes and pass its
own clean repository checks before publication. No native acceptance criterion
is satisfied by these host/model/cross-build observations.


## Source composition host receipt (2026-10-15)

Clean signed implementation `ae88b9354b8c0a01431ed158f5d2a12f6dee3158`, tree
`2b508d91e1d844cb593b543b8ab1a03e13e00132`, base `b2235bca10abb9bf50cef92c162383b0934cc045`.
PR title: **feat(lab): bind generated bootstrap source compositions**. [Draft PR191](https://github.com/gonz0w/nomvium/pull/191)
continues the incomplete #177 → #55 → #56 → #57 capability batch.
Merged PR190's canonical known-key signature and author DCO independently passed;
its tree `2b65e4df793018288cbe4e0cf0be9945733cb799` matches reviewed head
`6049360aaf367be0a36f74ae385c73eb474afa8e`. Earlier failed/native evidence keeps its
own candidate binding.

`make verify` passed 359 Python tests, repository/license/link/pin checks,
ShellCheck, Gitleaks, Go fmt/vet/all tests, explicit-profile auditor tests,
exact graph reproduction and configured cross-builds. Both contributor SSH
signatures and matching author DCO independently passed. The connected bootstrap,
C-owner and supervisor-completion suite passed **949 test/subtest
entries with race checking**, no failures/skips.

`FuzzBootstrapSourceIdentity` passed 330,433 executions
(15.251 s including overhead), and `FuzzBootstrapDependencies` passed
349,142 executions (15.552 s including overhead).
Each requested 15 seconds/two workers; original zero-progress intervals remain.
The Go OpenBSD/amd64 CGO-disabled test-image cross-build passed (SHA256
`51ffe7741fbb20a37600b6974096922bcc9d082b6ffe970681c2ce37b9935b4a`), never executed.

Tests bind exact generated bytes/maps and distinct source-file/full-closure
identities, reject unauthenticated/missing/duplicate/foreign/changed originals and
prior compiler rows before any stage, and cover callback/receipt isolation,
canonical manifest compatibility, exact file/aggregate bounds, retained failed
prefixes/counts/buffer lengths and source-payload reservation. The real project
qualification fixture is compiled through its generated source with the fixed
recipe by an owned host compiler. Actual dependency output names its original
project source; zero/17/256/-1/INT_MIN/INT_MAX have their actual host encoded exits,
sole reap and independently observed PID/group absence. This supplies no full
signed native status, installed-header provenance or native compiler qualification.

The first signed candidate `173bfdad63e4f4d276e4120c76389f07627176e6` passed its own full
checks and 949 race entries. Source review then hardened failed-input
retention: truncated names own bounded storage, and supplied-buffer lengths remain
separate from retained prefixes and future native I/O facts. Working1–working5
checks passed; the hardened candidate above has fresh full/race/fuzz evidence.
An initial tracking assertion incorrectly required closed historical blockers to
be absent; the corrected audit preserves them and checks the live open blockers.
No native relationship/status was changed. Project verification retains 109 unique
issues (40 open/69 closed), private visibility, five unchanged view filters and
matching single status/phase/priority/milestone fields. #177 stays In progress,
#53 stays Review/unfrozen and #55–#57 remain blocked Backlog.

The supervisor/probe C compositions remain **native-uncompiled/unexecuted**;
the supervisor still lacks its complete qualified entry/profile producer. Source
assembly supplies no native runtime caller or authentication. Installed source/
patch/kernel/include/tool/Go/account authority, entry/permit/profile/clock guards,
C report publication, installed alias/runtime wiring and positive/negative native
qualification remain unfinished. The original 120-second source-audit failure is
unchanged; no new VM, failed-state reuse, deadline/counter increase, base patch,
service, live-system change or broader DNS/stability/release acceptance occurred.

| Implementation input | SHA256 |
| --- | --- |
| `tools/unbound-build/bootstrap_admission.go` | `77a139ea91d0b15c54c4168c154ada2bb64dc49c627fb98f0c29f8e2747e987d` |
| `tools/unbound-build/bootstrap_admission_test.go` | `f71bd358429d3d2fa5f8a52965fee22a13b4d47c485cdf1c30eda0d82978cecc` |
| `tools/unbound-build/bootstrap_capsule.go` | `070cd74d179fb135c47de2c9b9c586934fa72a5bad30bd8fa9daa9083302e836` |
| `tools/unbound-build/bootstrap_dependencies.go` | `aa8da1a724ec71a8900019befdb48a90721330d9a2f760305d8919aa72f85fc4` |
| `tools/unbound-build/bootstrap_elf_test.go` | `7d7b8f5b2f515bcaf5adaeb4421e285a2be8f78314930c3dd1feae662e79f4a3` |
| `tools/unbound-build/bootstrap_sources.go` | `e1f1ecf17a761671ace7083e8246b02b1aa7beb9996d78a15a74c1d8b5f775e3` |
| `tools/unbound-build/bootstrap_sources_test.go` | `cf4279b04e288635c0dc13c4acea842b4a507abd39c38e456993fccfcede8e11` |

| Original ignored log under `.tools/native-udp-batch/` | SHA256 |
| --- | --- |
| `composition-base-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `composition-base-signature.log` | `1e94ccd56326fb77d4b62ee0c0ee7580b42ba77228d2cfed1996b4ec5bd5e37d` |
| `composition-dependency-fuzz.log` | `f3b18b2c8efbae9323617ef211ffee6da747b379e16b6e30e5e5f0fdeaf8fbfb` |
| `composition-hardened-dco.log` | `a70e65e078c115c1c17c997b27eaab8bf7e6065b54926a05eaac0c91ccd81186` |
| `composition-hardened-race.jsonl` | `d9d86cb0d0ee7e058aadd81da858a03dbe81271583522c46818d9d466645356f` |
| `composition-hardened-signatures.log` | `6c38bc54752946ec4aa138556f24ea051690d410feee17477fa386aa025b1980` |
| `composition-hardened-verify.log` | `fe52965795a157941a54c89f1dc2e57cbded8ead5f06c791d1d4b30842f60d50` |
| `composition-implementation-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `composition-implementation-signatures.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `composition-openbsd-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `composition-race.jsonl` | `c8bec0144f55010179eabf9de5e39ea6f24fd86d6849ed5631f22a6f776af892` |
| `composition-source-fuzz.log` | `67bd018f30c9ae5eea1f2056516856a5537f660a7a2bb86ae9e2efcd6ddaebc7` |
| `composition-verify.log` | `80bbe5ad281eff466366ec3c1e99a2b7bdc2b6a27ff05c7ac9da9ce13fb7d1b1` |
| `composition-working1.log` | `96ff588319b4e0105c91f948fe5bad6142479eb22fce6a15f2028e89e7550f6c` |
| `composition-working2.log` | `01dfd2c01fe9b2b59ed6f60e3b013da3666a25a371db88989d137e77ca1bbbe3` |
| `composition-working3.log` | `c9bbb9f285eed059a4d2ad441f5a44ae676691f4cd9c2b5589a8313774f3a306` |
| `composition-working4.log` | `4a1e8b2c6efd7ca09dc48630466a1358eadd15ab2e197e88ab00733ad7b643cd` |
| `composition-working5.log` | `6a88eb262ad2ccdb0592c447f873b37b47947a0e659202ca524461b594ee632a` |

A receipt-only descendant must preserve these implementation source hashes and
pass its own clean required repository checks before publication. Native gates
remain open; this host/model/cross-build receipt closes no acceptance criterion.


## C qualification comparison host receipt (2026-10-15)

Clean signed implementation `8c10428a7bea0f2496fa9c286545628eead04d14`, tree
`51a00c1c80d8a818a9d55a72249c8130f6b23546`, base `1255295cd7dd07bc6e66ea325983f1a7eda1678b`.
PR title: **feat(lab): preserve expected C qualification failures**. Work remains in the consolidated
#177 → #55 → #56 → #57 capability batch, with all native acceptance criteria open.
Merged PR191's canonical known-key signature and author DCO independently passed;
its tree `f8e8c73551a542e12f2f12bdbcafa4a8d6a44388` matches reviewed head
`2a1c4c2d25e2592aebc448def151baa95dc3ec8b`. Earlier source/native receipts retain
their own candidate bindings.

`make verify` passed 359 Python tests, repository/license/link/pin checks,
ShellCheck, Gitleaks, Go fmt/vet/all tests, explicit-profile auditor tests,
exact graph reproduction and configured cross-builds. Contributor signature and
matching author DCO independently passed. The connected bootstrap/C-owner/
supervisor-completion suite passed **1116 test/subtest entries with race
checking**, no failures/skips. The Go OpenBSD/amd64 CGO-disabled test-image
cross-build passed (SHA256 `e72985f8ec8c2428fc9627c2c630538c8d35f625c1ecb304b3a3b2a61dd9c5b6`),
never executed.

`FuzzCOwnerQualification` passed 1,562 executions across the
fixed ten-job selector/seed inventory, 16.304 seconds including overhead.
`FuzzCOwnerHistory` passed 126,417 executions,
16.234 seconds including overhead. Each requested 15 seconds/two workers;
original long zero-progress intervals remain recorded. These are bounded fuzz
observations, not throughput, native execution or full-duration qualification.

The actual owned host C compiler builds the shared C model. All ten cases emit
real shared-engine histories over synthetic inner operations, ABI/raw expectations
and clocks. Zero/distinct-UID cases remain successful model commands; 17/256/-1/
INT_MIN/INT_MAX/SIGKILL and both pending cases retain failed END/status facts.
The C model's early poll-cap case remains rejected by qualification; pending
waitid does not manufacture a terminal command summary. The independent Go seed
also exercises before-call/after-call deadline failures, wrong causes, changed
status/EUID/raw/queue/guard/clock/order/END and parsed-field repairs.

Actual private Go self-children exercise all ten sealed FD11/12 handoffs with
modeled inner histories, real outer stop/kill/reap and PID/group absence. Facts
are frozen before callbacks; unknown expectations/compiler jobs/ABI mismatch and
injected empty-output exceptions reject before child birth. Ordinary admission
rejects failed and empty-summary qualification results. Late cancellation and
same-size held-history mutation clear Matched while retaining originals and
proving separate outer cleanup. No reported inner PID is adopted or signalled.

Working1 preserves the failed Go test compile from an unused import; working2–4
and fresh candidate checks passed after correction. No such host/model result
establishes current installed source/kernel/header/tool/Go/account provenance,
native raw/code/clock/profile agreement, a real 1/30-second failed observation,
a complete Go/C native qualification inventory or artifact/replay admission.
The native adapter remains **uncompiled/unexecuted** and lacks its dedicated
qualification completion entry, bounded control-report publication and complete
main/profile/permit wiring. The original 120-second native source-audit failure
is unchanged. No new VM, failed-state reuse, bounds increase, base patch, service,
live-system change or native/DNS/stability/release/personal-use acceptance occurred.

| Implementation input | SHA256 |
| --- | --- |
| `tools/native/c-supervisor-owner-test.c` | `05cfc31ce349140d17b2ac676ca79111fe106c83b42f5aab3953492664137ffe` |
| `tools/native/c-supervisor-owner.h` | `97b80e7480f69d92aca11cddd9f7dc7081f21680ad921ce3dbec7dfc25ed0746` |
| `tools/unbound-build/c_owner_bootstrap_test.go` | `28b46684e9c367a0675a7cb17495891f0e120243bc09289b4ee0893364f1bf2d` |
| `tools/unbound-build/c_owner_completion.go` | `b2acf16f119ef7d90fde7790df4611395c9ec59a2163b51a223b2917edf90793` |
| `tools/unbound-build/c_owner_completion_test.go` | `4ff4cbae766428676c42ff6161d9376f7539ce8afa21bae9847c470b752404c9` |
| `tools/unbound-build/c_owner_history.go` | `112b49068b6c8865d60702914c7153e116742fb134a3a343d09855d16098f86e` |
| `tools/unbound-build/c_owner_qualification.go` | `8007093e4a040044eb7b9cae6d9a03185f624a9c44f11a2a948ce12d3cec6537` |
| `tools/unbound-build/c_owner_qualification_test.go` | `08adf8942320376c1cce05d5546d4d486658c0fb82de7af9cfd73c3381a5a861` |
| `tools/unbound-build/supervisor_completion.go` | `1b1dde490a844d9a6ab6700368cd31e77a9165cdc5fd73c0d07dbe8775373c7d` |
| `tools/unbound-build/supervisor_completion_test.go` | `dd27b810b15920b5aef3247ef6e2f9b89cc4de6ea7a89bcdba85d188ed46be1d` |

| Original ignored log under `.tools/native-udp-batch/` | SHA256 |
| --- | --- |
| `qualification-base-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `qualification-base-signature.log` | `7d11cd065c0038966392ccb51298bb268c8bffd09c13e6151d0116ef2df108d6` |
| `qualification-fuzz.log` | `19d7f8e46f4f6d87d9ae2df158df3f07f749106f9c3f07151a22054886fbdc43` |
| `qualification-history-fuzz.log` | `dd2d8319f93add4f311737e363bf15017b0d8f3fe554d0a3dde81ab5cf942122` |
| `qualification-implementation-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `qualification-implementation-signature.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `qualification-openbsd-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `qualification-race.jsonl` | `ad7b4d5cd815fabc75cb64a8b8592eca346bf544223180dedfa5e5c3b500d323` |
| `qualification-verify.log` | `ce7c9fed2d1d1d21f8f2eb9363074edcabfe5c0f79291f6df58482ccaedd60d4` |
| `qualification-working1.log` | `8a40cbf54d7714f58d52ce0a581a3a6c16854e08a6aca8d96c49f41a5e3d0e52` |
| `qualification-working2.log` | `c677ea2c52d61de7b08f47886ba45dfbf1ed1b7afd413c6706f61899fde74885` |
| `qualification-working3.log` | `f6dfacc15e9b7844bedd7e598af59e13806315f048423b0536ae8107f543dafa` |
| `qualification-working4.log` | `b24465c12f70ff2224619bfc9c449ab2d02e0ca9aa19eefe9057f2e7b438b384` |

A receipt-only descendant must preserve these implementation source hashes and
pass its own clean required repository checks. The PR records that final source/
tree/base/title and separate signature/DCO result. Expected failed comparison is
not a successful command, authenticated native qualification or phase acceptance.


## Fixed C qualification inventory

The internal `completionRunner.inventoryCOwner` connects the sealed v2 handoff
for exactly jobs 1, 2, 3, 5, 6, 7, 8, 9, 10 and 11, in that order. The runner
lock remains held through the whole sequence; another completion or inventory
cannot interleave. This is a diagnostic implementation, not native admission.
Inert ABI/clock/profile reads and all compiler jobs remain separate prerequisites
with their own honest job/process accounting.

Before any handoff, the inventory copies all argument slices, capsule expectations
and child-EUID values and checks every fixed job/vector/profile, consecutive
ordinal, independent ABI/raw expectation and capsule binding. All items must bind
the same supervisor/fixture/source identities and input/namespace/ABI/VM facts.
Callbacks receive another copy; they cannot rewrite the frozen comparison inputs.
Held descriptors remain caller-owned and every handoff still verifies their real
routes, permissions, flags, bytes and provenance. Preliminary shape comparison
does not authenticate those facts or replace per-operation guards.

Each attempted handoff retains an independent snapshot before another callback
can reuse its buffers. The inventory reparses the original history and rechecks
the complete qualification comparison, capsule and last capsule read, command
output/stderr, separate outer stop/kill/reap/absence and original errors. A copied
`Matched` flag or nil callback error cannot advance it. Intentional command
failures remain failed in their histories and comparison results; pending still
has no terminal summary. An unexpected failure, cancellation, truncation, drift
or uncertain cleanup stops immediately, preserves the failed item and leaves
later fixed items explicitly unattempted. There is no retry or resume.

Existing per-file/history/text bounds apply to snapshots, with one overflow byte
or row retained and truncation flagged. Text prefixes own their storage. The
retained-payload counter includes all copied byte buffers, diagnostic text and
outer history strings, including failures. It is a floor, not a serialized
export total; native integration must also count scalar/framing bytes, other
stages and failed exports. Attempts count handoff calls, not actual process
births. `Complete` reports ten successful diagnostic comparisons only.

No deadline is projected or renewed here: all per-job absolute ends are the
original caller inputs. The native producer must reserve the entire declared
time/process/export inventory before entry, inside the existing preparation and
128 MiB export ceiling, and enforce each finer bound through its guards and
reservations. The inventory does not supply that still-missing authority.
Installed authentication, Go native qualification, C inert/profile/clock producers,
dedicated native diagnostic entry/report publication, complete main/permit and
coordinator wiring, actual 1/30-second native qualification and artifact/replay
admission remain unfinished. The original failed source audit and all earlier
failed/skipped evidence remain unchanged.


## C qualification inventory host receipt (2026-10-15)

Clean signed implementation `1f90f273f07df13da2e2560018f2caeddfa7a6e8`, tree
`ef094b76656b4b7dd474d84989fba20bc82eb682`, base `4ca0060ef1186000e2f5c3963918e6e5a5d39d5e`.
PR title: **feat(lab): connect fixed C qualification inventory**. The #177 → #55 → #56 → #57 capability remains
incomplete; keep the review artifact Draft and continue related approved work.
The maintainer's PR192 canonical merge has the exact reviewed tree
`098e12444da6994e7945c925c4da2802d023abfd`; known-key canonical signature and
matching author DCO were independently verified.

The clean implementation passed `make verify`: 359 Python tests, repository
content/configuration/license/link/pin checks, ShellCheck, Gitleaks, Go fmt/vet/
all tests, explicit-profile auditor tests, exact graph reproduction and configured
cross-builds. The contributor SSH signature and matching author DCO separately
passed. The connected bootstrap/C-owner/completion suite passed **1170
test/subtest entries with race checking**, no failures or skips.

`FuzzCOwnerQualification` passed **14 executions** with 15 seconds
requested and two workers (16.206 seconds including overhead).
Original long zero-progress intervals remain in the log. This is a small bounded
mutation sample, not broad fuzz coverage, a throughput result or native evidence.
The Go OpenBSD/amd64 CGO-disabled test-image cross-build passed, SHA256
`1370d08cf4b00471e7fa50afabba7b295794e44c690ab2f04d6acf1a8011ca17`; it was not executed and did not compile
the OpenBSD-only native C adapter.

Behavioral checks cover the complete fixed order, every failure cutoff, missing/
mixed later bindings before any callback, mutation of caller/callback facts,
independent receipt buffers, original-error retention, raw/history/capsule/summary
repairs, bounded overflow prefixes, payload-floor accounting and late cancellation.
Two actual host sequences exercise ten successfully compared handoffs and a later
pre-birth provenance rejection; both reject interleaving or further work after
failure as applicable, release the lock, and verify every born outer process's
stop, kill, sole reap and independently observed PID/group absence. All inner C
histories/status/clock/ABI/profile/authority in these inventory tests are models.

The first working check failed because the existing Go history fixture hardcoded
END ordinal 1. The second handoff correctly rejected that original mismatch; the
failed log remains. The fixture now serializes the bound ordinal without changing
production framing/validation. Corrected working2 and working3 passed. No failure
was repaired into admission, and no native campaign or failed VM was reused.

Shared private Project verification retained 109 unique issues (40 open/69 closed),
five unchanged view filters and matching single status/phase/priority/milestone
fields with native parent/blocker links. #177 remains In progress with all five
criteria unchecked; #55–#57 remain blocked Backlog, #53 Review/unfrozen and
#22 Validation. No new issue, closed gate, paid synchronization or Actions workflow.

The inventory is **not** a complete native qualification/coordinator capability.
The whole reservation, installed authority, native Go qualification, C entry/
permit/profile/clock and report publication, actual 1/30-second behavior and
artifact/replay admission remain open. The original 120-second source-audit
failure and all historical failed/skipped limitations are unchanged. No increased
bound, service/live-system change, public publication, base daemon patch or
DNS/stability/release/personal-use acceptance occurred.

| Implementation input | SHA256 |
| --- | --- |
| `docs/compatibility/matrix.md` | `be343ea34fe5f95d6e87e460c36899340972e3f028c1bf356a6d305003a746a3` |
| `docs/testing/native-bootstrap-runtime.md` | `f764870a45ee56bb3085b0b4b496186049a870004075807fc118b24c784504c4` |
| `tools/unbound-build/c_owner_completion.go` | `315d277a045e09b3edde38e825916c0ab6288630cfac21c04a49de6671e7ca98` |
| `tools/unbound-build/c_owner_inventory.go` | `7892e43661054c1b9b36c2655b3624033d2c76a46ef1784e861bdb0f5b038bef` |
| `tools/unbound-build/c_owner_inventory_test.go` | `e1e86beee8389fec3b5407544a523b46be819332dec645372c0c18e7b19dbe48` |
| `tools/unbound-build/c_owner_qualification_test.go` | `a5814cd88a2fc4f8baf7f9f999ef40286f67c7da10000ffa15191269d04f266a` |

| Retained local log | SHA256 |
| --- | --- |
| `inventory-base-signature.log` | `e75f5bc91d28c6cd1425a6da1f72f99390e1bb1527ea4dcb9c996e8e0c1c68ed` |
| `inventory-fuzz.log` | `902d2cbc3c827d0a2be2abd6978f25a56b1ef6d7905a96404883fa755ddea08c` |
| `inventory-implementation-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `inventory-implementation-signature.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-openbsd-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `inventory-verify.log` | `7d76944f4bceb775d2f8ac649bed82ef997e5dba47c54a1aca0ddb2103276437` |
| `inventory-working1.log` | `4a429ca80a048fb00b118e304c86d1cc4fc94ac6371e1d2192836cf4dfb37116` |
| `inventory-working2.log` | `e4c14e1b9e7c75f5cdf9ab154e5d076c4b7a42ed66e85d51df5f5ff05de75f9b` |
| `inventory-working3.log` | `ec4a431f063208b1fd1f578bd55b7ca67e56add8f7a38f20d5769142b38ba2c0` |
| `inventory-race.jsonl` | `dae0896e644cb63dd2905bfbcd35b02a927300986249d629b365e4c8fc62da59` |

A receipt-only descendant must retain the implementation/test bytes identified
above and pass its own clean required checks before publication. Its updated
documentation does not rebind any earlier native receipt.


## Typed Go qualification comparison and inventory

The fixed Go caller now has an internal `qualifyNative` path distinct from its
original diagnostic inventory. It runs the same seven fixed self-child modes
under the same caller lock, fresh preparation, sealed argv, provenance/route/
context guards and positive reservation. No compiler or operator-selected command
is introduced. Independent value-only queue and per-mode raw expectations are
required before any queue allocation; a trusted installed/native producer for
those facts is still missing.

The owner captures its original start/deadline, finished clock, shared poll count
and exact observation-bound cause/point/time. Only observation's own execution
deadline or shared poll exhaustion can mark a pending rejection clean; a guard
error with the same text cannot. Any later owner failure revokes the mark while
retaining the original cause/history/error. Normalized expired clock samples
advance the last-seen clock, so cleanup cannot roll back behind the failed sample.
Queue close and actual process-handle release outcomes remain in the history.

The comparison checks every retained operation in order: narrow stop, private
identities, exact registration receipt, authorized resume, bounded pending or
terminal observations, original raw status, group kill before sole reap, paired
PID/group absence and successful queue close/release where attempted. Queue
flags/filter/token, extra events, counters, copied booleans and timestamps must
agree. The original 30-second execution window, 3000 shared execution polls,
500 reap polls, 200 paired absence iterations and seven-second cleanup envelope
remain unchanged. A poll-cap comparison reports its actual duration; it does not
pretend to be a full-duration deadline test.

A successful pending comparison retains its original nonempty Error, typed bound
and failed history and has no terminal observation or EncodedZero. The existing
diagnostic inventory and ordinary status checker still reject it. The typed
inventory keeps that original failure in its final item while separately reporting
comparison completion. Each item is copied and rechecked before advancement; a
nil adapter error or copied Matched flag cannot repair inconsistent evidence.
Unexpected failure, cancellation or truncation stops with later modes unattempted,
without retry/resume. Existing history/text limits retain one overflow prefix and
explicit truncation. Payload floors count failed/copied text and the new execution
point in both Go and shared C/stage snapshots; native scalar/framing/whole-export
accounting remains separate within the unchanged 128 MiB ceiling.

These are ownership/encoded-status comparisons, not native admission or full
signed exit status: zero and exit 256 can still alias in Go's raw wait encoding.
Copied receipts cannot authenticate a caller, source, live ownership, clock domain
or installed input/profile. Complete stage reservation, native source/Go/kernel/
queue/ABI agreement, C diagnostic entry/control-report publication, complete
main/profile/clock/permit and coordinator/replay admission remain unfinished.
Native 1/30-second C qualification and all broader gates remain open. No original
failed source audit or historical limitation is retired by this implementation.


## Failure publication retention and proposed native transport

The [completion owner](supervisor-completion.md#failed-publication-originals) now
retains original held stdout/stderr on failure before stop/read, after independent
outer cleanup. It rejects unsafe evidence, follows no changed path, records each
attempt, retains bounded overflow prefixes and preserves first bytes/errors
without checker invocation or retry. C handoff preflight also reserves every
stream/history/capsule overflow sentinel inside existing caps.

The [proposed transport Test Design](../milestones/M1/NATIVE-COMPLETION-TRANSPORT-TDD.md)
reviews the complete remaining wire/reader/comparison/accounting/native boundary;
its fixed grammar is not adopted or implemented. In particular the shared typed
publisher and test marker still do not supply native transport. Real profile,
installed authority, clock/permit, complete main and coordinator/replay remain
unfinished. No native campaign or acceptance is inferred from host failure tests.

## Go qualification host receipt (2026-10-15)

Clean signed implementation `9174ef99eb3295bb17a5bdd084284ccf2af34322`, tree
`a7d4826bdeb6c79cd5522391b2fecb7b282feb72`, base `ff44c24d55c1cf48a0852cb96532a071ac843c0a`.
PR title: **feat(lab): compare fixed Go qualification outcomes**. This continues the incomplete
#177 → #55 → #56 → #57 capability batch; keep its review artifact Draft.
PR193's canonical merge matches reviewed tree
`e6656c6e351eddd09f0dbdfb43239fc294bd5132`; known-key canonical signature and
matching author DCO independently verified.

The clean implementation passed `make verify`: repository content/configuration/
license/link/pin checks, ShellCheck, Gitleaks, **359 Python tests**, Go fmt/vet/all
tests, explicit-profile auditor tests, exact graph reproduction and configured
cross-builds. Contributor SSH signature and author DCO separately passed. The
connected bootstrap/C-owner/completion suite passed **1253 test/subtest
entries with race checking**, no test failures/skips. A passing regression that
checks failed diagnostic retention does not turn that underlying diagnostic green.

`FuzzBootstrapGoQualification` passed 274,704 executions, 15 seconds
requested/two workers (15.261 seconds including overhead).
Original observations remain in its log; no performance/native claim. The Go
OpenBSD/amd64 CGO-disabled test-image cross-build passed, SHA256
`ce4ce146a9aa57ad716a61f130136f3e181cb78cdba93dea575d097ae6213928`; never executed. It did not compile
the OpenBSD-only C adapter.

The signed race candidate's actual Darwin pending case retained
`elapsed=30.020307042s`, `polls=944`, original Error
`bootstrap monotonic deadline`, clean group kill/sole reap and independently
observed PID/group absence. No terminal event or EncodedZero was invented. Its
separate actual host inventory **failed at zero with SIGKILL EPERM**, kept
comparison incomplete and left all later modes unattempted; the regression verifies
that failure, not a host/native qualification exception. The earlier working host
case retained 30.022173416 seconds/1386 polls and the same failed inventory.
These distinct observations remain host evidence only; neither is OpenBSD native
qualification, compiled/source agreement or complete inventory acceptance.

Models cover all seven modes, both observation deadline points and the independent
shared poll-cap rejection. The zero-time model poll-cap case retains elapsed zero
and cannot masquerade as real thirty-second behavior. Regressions reject
guard-text spoofing, earlier/extra/reordered operations, wrong identities/queue/
raw/counters/cause/time, context cancellation, lost ownership, cleanup denial,
clock rollback behind an expired sample, malformed/truncated/copied receipts,
changed comparison flags and later work after failure. Full model inventories,
every failure cutoff, alias isolation and shared stage/C payload bounds are
checked. All four preliminary working checks passed; their underlying host EPERM
failure remains explicitly retained.

The shared Project audit retains private visibility, 109 unique issues (40 open/
69 closed), five unchanged view filters and matching single workflow status/
phase/priority/milestone fields and native parent/blocker links. #177 remains
In progress with all five criteria unchecked; #55–#57 blocked Backlog, #53
Review/unfrozen, #22 Validation. No new helper issue or accepted broader gate.

This code supplies a typed comparison path, not installed/native authentication
or compiler authority. The original Go diagnostic pending remains failed; raw
zero still aliases exit 256 and supplies no full signed C status. Whole native
reservation and complete scalar/framing/export accounting, installed source/Go/
kernel/queue/ABI/profile/clock facts, dedicated C diagnostic entry/report
publication, complete main/permit and coordinator/replay admission remain missing.
No native VM campaign, native C build/execution or repeated failed VM was used.
The original 120-second source-audit failure and historical failed/skipped gates
remain unchanged. No raised limit, runtime dependency, Actions workflow, paid sync,
base daemon patch, live-system/service change or native/DNS/stability/release/
personal-use acceptance occurred.

| Implementation input | SHA256 |
| --- | --- |
| `docs/compatibility/matrix.md` | `7d6a95806ade773f9a81cc740b7f8dccd56bfc4fd63c8933a3d6e6d362acc5ad` |
| `docs/testing/bootstrap-fixed-caller.md` | `0a0df4fbeb45e57519514880c11f634399ca0f1958bd54422412cf8c2b54d0cf` |
| `docs/testing/native-bootstrap-runtime.md` | `cb0c5270e3b28a1f3bc3f2a214961f718fbbc58937af9cb014f0cc0f60f954e1` |
| `tools/unbound-build/bootstrap_admission.go` | `dd54dcbf38392db2a136a152c420dd1eb021420179318b4c1716363061a19bd2` |
| `tools/unbound-build/bootstrap_caller.go` | `dc54dc1bbf402ac2309dd216939059fe7a4b0ffa3e01103dd177790563a3c0e1` |
| `tools/unbound-build/bootstrap_caller_darwin_test.go` | `22bdf86801c20b09125dadb2af50ec10646b44c172c7e1194ba2d5217c0b1c1a` |
| `tools/unbound-build/bootstrap_event.go` | `9704b0cec7fe8ed79347c4a99e89a746ebaec1147348b756a9fd9c35eb520f3d` |
| `tools/unbound-build/bootstrap_go_qualification.go` | `5869ac08951bcbf8fd4512479510dd0d51a797aadcb2f953e14d5fc8a483425f` |
| `tools/unbound-build/bootstrap_go_qualification_test.go` | `42be8b502dd9f83fb6c106d20ad77899791a0267a220c4e1d802ea7fe6ad3322` |
| `tools/unbound-build/c_owner_inventory.go` | `b334a20cde36404c5a8a26ca198280f6b67aec7590670195ddb7d5d1572b7447` |

| Retained local log | SHA256 |
| --- | --- |
| `goqual-base-signature.log` | `1923b20d8c96945abc50e2c64754eaede012a83a85d0568e4797b36ff8d5db60` |
| `goqual-fuzz.log` | `6be326efc642072688bd9f1d85b562f7ed512671ef32876cf54365ba9fe185c4` |
| `goqual-implementation-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `goqual-implementation-signature.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `goqual-openbsd-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `goqual-project-check.log` | `f22a0f3a42c173e4414229bdca580f45eb44848677fe9842c7a986f0da478081` |
| `goqual-verify.log` | `898b3553a147fea09a9a63b51acf5eb731d5e451255aeecf5528d66120e3ad9f` |
| `goqual-working1.log` | `563bc7bf63f92e1a416c93f2f9cd4142d8cea96042eee2f0eb58d42377edc3d0` |
| `goqual-working2.log` | `c350972ce16e5c7ff31905fd3f3495e7a74e4ea0e460e50a375926967b58e6cf` |
| `goqual-working3.log` | `e1bda784373f34ca392f3b1f7c55aa28ed76ea37a7f4fe0222ca3fce03b0d9f1` |
| `goqual-working4.log` | `b036c7107a4a7a1e2588251c5eeac6eb2ce4d920861876897e1739db1e07e194` |
| `goqual-race.jsonl` | `68fe099938b3b1f03c3f7c89d53f7529ea3aaf67c73090c49ea4f8d5971788bd` |

A receipt-only descendant must preserve these implementation/test bytes and pass
its own clean required repository checks before publication. Updated documentation
does not rebind earlier native observations to this candidate.


## Guarded C completion and diagnostic publication policy

The shared `c-supervisor-completion.h` now connects ordinary and dedicated
diagnostic completion after the owner returns. OpenBSD-only source adapters use
the same policy through `nv_c_supervisor_complete` and
`nv_c_supervisor_diagnostic_complete`. These remain **native-uncompiled and
unqualified**: complete main/profile/permit/clock/input authority and a reviewed
metadata encoder/transport are still missing. No control-report wire format or
new inherited descriptor mapping is introduced. The supervisor source closure
now registers this eighteenth original header under unchanged 32-file/256 KiB/
4 MiB source limits; it still cannot be linked/admitted as a complete native image.

Completion copies the input binding, capsule, owner/control reports and callbacks
before invoking producers. The bounded pointer-free publication record preserves
original full status, failure flags, typed capsule bytes/digests and safe prefix
lengths. The control snapshot keeps original declared lengths and bounded retained
prefixes, including a 4097-byte overflow, instead of copying an invalid length
past its buffers. Fixed-size data is never raw-structure/padding wire output.
Publication consumers must use the bounded prefixes while retaining declared
lengths/failure facts in their reviewed encoding.

The completion allowance is the smaller of the original capsule stage end and
original C start plus 10/40 seconds. It is not measured afresh after cleanup.
Zero/backward/expired samples stop work; a normalized expiry remains the last-seen
clock. At most five fixed guard steps retain attempted before/after clock samples
and raw errno, qualification result/errno and fixed operation point. A separate
mandatory completion-phase producer must check real held routes, source/image,
root/parent identity, profile, instance, phase/VM and export authority; it cannot
reuse or waive an expired execution guard. Native adapters themselves additionally
check actual self PID, Go parent PID and root real/effective UID. No stub producer
is installed, and missing callbacks fail before a native command is started.

Bounded typed publication precedes summary and self-stop, even when the original
record will be rejected for completion. Its producer must compute the complete
encoded size before writing, enforce the remaining 64 KiB metadata/output cap
including the unchanged summary, and retain actual attempt/result/errno. The
policy freezes the original acknowledgment before later guards and rejects
changes to its retained buffer. It requires a positive exact complete write:
zero, positive short, EINTR,
error, oversize, late or mutated publication cannot be repaired/retried. Later
input/buffer mutation, failed guard, short/failed summary write or unknown cleanup
forbids stop. The encoding and truthful operation reporting remain the trusted
producer's duty; a typed acknowledgment does not authenticate native bytes.

Ordinary completion additionally requires successful full zero/clean history and
a genuine terminal summary. Diagnostic completion permits the fixed qualification
jobs' original failed outcomes after complete retained history and proven cleanup;
compiler jobs cannot use that route. Pending may omit the summary; inconsistent
nonterminal facts cannot manufacture one. A diagnostic stop is not a matched
qualification: Go must still check every original history row and expected
cause/status/raw fact, rejecting unexpected failures/early terminal results.
The only native stop binding is `kill(getpid(), SIGSTOP)`. The independent Go
outer owner kills and reaps it; any return/resume stays failed. Completion is
once-only, with no second publication, signal or job after a failed attempt.

Host tests compile the shared policy and existing owner model with real host C
headers. Inner operations, ABI, hashes, clocks and typed publication remain models.
Separate fixed model images exercise actual C self-stop, summary/empty-summary
behavior and Go outer kill/reap/independent absence for zero, alias and both pending
profiles. Their `PUBLICATION_MODEL` marker is test-only and does not encode the
control report or qualify native transport. No target headers/layouts or native
profile facts are fabricated. All existing 1/30-second C execution/poll, cleanup,
preparation/compiler/guest/VM and export limits, original failed source audit and
broader acceptance gates remain unchanged.


## C completion policy host receipt (2026-10-15)

Clean signed hardened implementation `7a99fc40aef0115e41f7b05199de6d01e4639f05`, tree
`cb66cd7a1f2b004838d6579730eba823e7756927`, base `603ccad90885c838e7731252f676adea6d6e0b13`.
PR title: **feat(lab): guard C diagnostic completion publication**. Continue the incomplete
#177 → #55 → #56 → #57 capability in the same Draft. PR194's canonical merge
matches reviewed tree `3c65942c9879a05d574487e901a024f513988040`; known-key signature
and author DCO independently verified.

The clean hardened implementation passed `make verify`: repository content/
configuration/license/link/pin checks, ShellCheck, Gitleaks, **359 Python tests**,
Go fmt/vet/all tests, explicit-profile auditor tests, exact graph reproduction and
configured cross-builds. Both contributor SSH signatures and matching author DCO
separately passed. The connected bootstrap/C-owner/completion suite passed
**1318 test/subtest entries with race checking**, no failures/skips.

`FuzzBootstrapSourceIdentity` passed 368,761 executions, 15 seconds
requested/two workers (15.257 seconds including overhead).
Its original progress observations remain; this is no performance claim. Go
OpenBSD/amd64 CGO-disabled test-image cross-build passed, SHA256
`43aa4315982b7e5592b8deca99c7abfc7dfa1939569d119dbbd6a6d432217ef9`; it was never executed and did not
compile the OpenBSD-only native C adapter.

Shared C policy/owner models cover all twelve job keys at ordinary/diagnostic
boundaries, signed/nonzero/alias/signal/pending facts, once-only completion and
failed publication/guard/clock/summary/cleanup. Faults include zero/positive-short/
EINTR/oversize output, callback/input/buffer/result mutation, backward/expired/
zero clocks, invalid counter/profile/digest/capsule facts, unsafe declared buffer
lengths and unexpected stop return. Guard tests retain actual attempted raw
samples/errno and points; fixed arrays never grow. The eighteen-input source
closure remains bound to every original and the exact 4 MiB/per-file limits.

Four fresh model images exercise **actual host C self-stop** and the independent
Go owner's kill, sole reap and observed PID/group absence: zero, alias and both
pending profiles. Their inner operations, ABI/full status, hashes, clocks and
publication values are synthetic. The marker `PUBLICATION_MODEL` is test-only; it
does not encode controls, exercise native FD11 transport, qualify OpenBSD or
measure real 1/30-second C pending behavior. Existing actual Darwin pending/error
regressions were rerun; a passing failed-inventory regression does not promote its
underlying SIGKILL EPERM to successful qualification.

Working2 failed a test-only output-field count and nested-main macro embedding;
working3 then exposed the reused compiler-key12 model's pending classification.
Working4 passed after correcting that model. Working5 exposed the source-boundary
fixture's old seventeen-file arithmetic; working6 preserves the same 4 MiB/256 KiB
caps with positive bytes for all eighteen originals. Working7 passed with exact
positive-short-write checks. All initial logs remain, including actual failed
compiler exit/cleanup observations. No runtime limit was enlarged to pass a test.

Initial signed `becb234cbf0f64f021fad5c5ae1e9591942af648` passed its own full/race/
source-fuzz checks. Review then found that a producer's retained acknowledgment
pointer could be changed during a later guard. The hardened candidate freezes
the original result immediately, checks the retained buffer at later boundaries,
rejects short-write repair and preserves expected=2/result=1 in its regression.
Working8 and fresh hardened full/race/fuzz checks passed; the earlier candidate's
original successful logs remain separately identified and are not rebound.

Project verification retains private visibility, 109 unique issues (40 open/69
closed), five unchanged views and matching status/phase/priority/milestone fields
and native parent/blocker links. #177 stays In progress with all five criteria
unchecked; #55–#57 blocked Backlog, #53 Review/unfrozen, #22 Validation. No new
helper/replacement issue or broader accepted gate.

**Native publication is not implemented by the model acknowledgment.** A reviewed
encoder/transport, real completion-phase profile/route/source/image/instance/VM
authority, complete main/permit and installed input/Go/kernel/ABI/clock agreement
remain required. The policy's bounded typed values are not a raw-structure wire
format or authorization token. Go must still check the complete original history
and expected qualification result after observing the actual outer stop.
No native C build/run, VM campaign, failed-VM reuse, repeated source-audit run,
raised bound, base daemon patch, service/live-system change, dependency/Action/paid
sync or DNS/stability/release/personal-use acceptance occurred. The original
120-second source-audit failure and all earlier failed/skipped limits remain.

| Hardened implementation input | SHA256 |
| --- | --- |
| `docs/compatibility/matrix.md` | `5ce4267a3bd404896e131afd3b1de9d603e15469db39b587bc74a6cd0bd398a0` |
| `docs/testing/c-supervisor-capability.md` | `b12ca0778b406fe5cce5cdaca352b36484ec344f46aa902c6b0dcf441d8d0d8b` |
| `docs/testing/native-bootstrap-runtime.md` | `36ea9fa571ab81aa9cd2f8ac508e28fd7b03fe4ed2961d96f25d372f93795dd7` |
| `tools/native/bootstrap-controls.h` | `c9d1e3b29a59a7b3b337b12f6ca8aa0b3be033fd1001c6e5000f79b8157c8c71` |
| `tools/native/c-supervisor-completion-test.c` | `986c04ba8364611a4a6f5f3949b42ddfb6a137c1ab68bdbeade5d8cc50512abe` |
| `tools/native/c-supervisor-completion.h` | `0104595957cc9ea5bb16cc7e8c12bc4a532b1ca1e17e2a954795a62cefd0a61c` |
| `tools/native/c-supervisor-native.c` | `073a043ecee6c2df5ac746823d15ca81c032b240bc40d1114396d4a0e23a454b` |
| `tools/unbound-build/bootstrap_sources.go` | `9705c56211401b81b89a5ddfd764b904c8224812ffb9af633df2feef99076f45` |
| `tools/unbound-build/bootstrap_sources_test.go` | `a912d93489e744d00952071b28b705463f99ae947ec89bd2f3c7888d520e72a3` |
| `tools/unbound-build/c_completion_policy_test.go` | `0a7adefed52c6a8f056896a8cb6a67902d960e8522550f1511a5da3c06202df7` |

| Retained local log | SHA256 |
| --- | --- |
| `diagnostic-base-signature.log` | `35963621164005b0d3fcb75e9e081f1b432f0c57d6f06fe8aeaaa31650f760eb` |
| `diagnostic-implementation-dco.log` | `a70e65e078c115c1c17c997b27eaab8bf7e6065b54926a05eaac0c91ccd81186` |
| `diagnostic-implementation-signature.log` | `99f7288869d1e8725683201c0a8d874528b584e928a76c895553a8956570f0aa` |
| `diagnostic-initial-openbsd-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `diagnostic-initial-source-fuzz.log` | `09dc047fffd91213016acaeb80415b272b98881504820daa3323cc8c32955018` |
| `diagnostic-initial-verify.log` | `51d6d395a08dbd6a01d398da9b5f522b2a1dd1053982f2d38907d9c8443b6103` |
| `diagnostic-openbsd-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `diagnostic-project-check.log` | `f22a0f3a42c173e4414229bdca580f45eb44848677fe9842c7a986f0da478081` |
| `diagnostic-source-fuzz.log` | `c017e2e9170b4ee0052d36b580fa616ce9db1d445fe5b7a035cb73258b4dcb2d` |
| `diagnostic-verify.log` | `11b883e856532df0ef179e109cc0fcbfc8c4ffd43f63987757da11420331742b` |
| `diagnostic-working1.log` | `361e551a9c7f23c5b464e725f016c50c859251fb9f6d2b93207e4ea044e9a79b` |
| `diagnostic-working2.log` | `6ec3fd100a069edfdc1192438aa432b3e3830a2a730c6b2b6999b82d6ba6ae1d` |
| `diagnostic-working3.log` | `e84e740bb5d21743a93b2ba66ea372c0f6d18a54526796a4da49a79173975f0e` |
| `diagnostic-working4.log` | `c4997de1735151988023ea2988bad4244e2feb928524827906a9e31ea6bf5904` |
| `diagnostic-working5.log` | `09c22267c6c4bdddb581b6713a63416b04543c7336ca5b6e3bee1f87d43e8c63` |
| `diagnostic-working6.log` | `1a3fadccafc66cf734d7c078ab199cd84b0087caa3e4aeba86d1e109be1b90bb` |
| `diagnostic-working7.log` | `6d4a811064111a0e22d7eafd85a7cc3d3fb64713fd870f7f8d72a75d3afb6d65` |
| `diagnostic-working8.log` | `11403126f40e59758a11b38548edd22c2f25be6bb2cb12957f70d205a5b072a7` |
| `diagnostic-race.jsonl` | `754e0eb0700ec296b512f10bc706fe0e83a3f1c32dbcbd08e1c746ddbeceb399` |
| `diagnostic-initial-race.jsonl` | `8c10b9e4aaab8431bc76cb4c3254598ec6d8a44fe6a94915f42a989af9d9367d` |

A receipt-only descendant must preserve the hardened implementation/test bytes
and pass its own clean required repository checks before publication. Updating
documentation does not rebind earlier native observations to the new candidate.


## Complete job, process and export reservation

The unwired [admission coordinator](bootstrap-artifact-admission.md#reservations-and-failed-evidence)
now freezes a complete seven-stage value-only plan before any execution callback.
It checks the whole job/process/export inventory, including source/composition
payload already retained, against the existing 32/64 and strict sub-128-MiB bounds.
Each stage receives its fixed upper allowance; reports exceeding it fail at that
stage without borrowing future allowances. Original failed declarations/results
and complete actual reported counts remain visible; unknown censuses stay unknown.
Negative/overflowed plans and oversubscribed later stages reject before any job.

This corrects the prior portable inclusive 128-MiB edge without increasing a cap.
One-owner stream/history/capsule overflow floors and compiler dependency reserves
are not a complete native multi-job inventory or transport/framing estimate.
Trusted native planning, enforcement, process/profile/descendant observations and
whole export validation remain required. No runtime wire or native authority is
implemented, and all preparation/compiler/guest/VM/cleanup time limits remain.
The transport Test Design is still proposed; no adoption is inferred from a
component merge or continued independent approved inventory work.

## Failure publication host receipt (2026-10-16)

Clean signed implementation `a5d7dba9beca594cde2f106642af312201dd4aa7`, tree
`800d5fa6ff7d6ee04c9dee89aa14d6005d4ae8ca`, base `224bdae1ad01abeec5528d9f3ef7d73847fc5aff`.
Actual PR title: **fix(lab): retain failed completion publication evidence**. This advances
#177 → #55 → #56 → #57 in one connected Draft. PR195's canonical merge
matches reviewed tree `808554a30fbf1077190f824d7227e6664ca5d21b`;
known-key canonical signature and author DCO independently verified.

Clean `make verify` passed repository/configuration/license/link/pin checks,
ShellCheck, Gitleaks, **359 Python tests**, Go fmt/vet/all tests, explicit-profile
auditor tests, exact graph reproduction and configured cross-builds. Contributor
SSH signature and matching author DCO passed separately. The connected suite
passed **1333 test/subtest entries with race checking**, no failures/skips. The
Go OpenBSD/amd64 CGO-disabled test cross-build passed, SHA256
`25ac8a7b4efe3889bcc8f908f8e27bea6ef5746f2e7c5c6ff4f09c724c8c6b5c`; never executed. No parser
implementation changed, so no new parser-fuzz result is claimed. The native-only
C adapter remains uncompiled/unexecuted.

Actual host outer fixtures retain stdout/stderr after early terminal exit or
pre-read guard/context failure, refuse unsafe/closed/linked output independently
of safe stderr, follow the original held inode after namespace replacement,
retain both 64 KiB overflow prefixes and keep first bytes after a later attempted
repair. Offset preservation and insufficient prelaunch export reservation are
checked. These tests exercise failure export/cleanup, not a new native wire or
inner C/ABI behavior. Attempted-empty reads stay distinct from unattempted ones.
History/four stream/two v2 capsule overflow sentinels are all reserved before
provenance or child birth, without changing any existing per-file/aggregate cap.

The first working fixture run **failed**: a fast overflow-then-exit case hit the
existing pre-identity ownership/cleanup uncertainty (unproven reap/absence), and
an overflow-repair fixture incorrectly expected ordinary reading before the
route-size guard. That raw log remains failed; no clean-teardown exception or
retry was introduced. Corrected fixtures separate overflowing stopped owners
from narrow early terminal exits and independently exercise later attempted
repair after the normal read. Working2 and the broader working3 passed. An
initial ignored design-audit script failed to recognize the existing symbolic
capsule array bound; the corrected source field inventory passed. Those audit
results are source review, not compiled layout or wire conformance.

The independently rerun actual Darwin pending race retained
elapsed=30.012967333s, polls=1296, original Error
`bootstrap monotonic deadline`. Its separate actual host inventory **failed at
zero with SIGKILL EPERM**, leaving later jobs unattempted. Passing regressions
preserve that failure; they do not supply native qualification or retire it.
The original failed 120-second native source audit, unsealed disk and all
historical failed/skipped cases likewise remain authoritative. No native VM
campaign, failed-VM reuse, cap increase or repeated failed source audit occurred.

The [complete transport amendment](../milestones/M1/NATIVE-COMPLETION-TRANSPORT-TDD.md)
remains **Proposed, not adopted or implemented**. A source field/type inventory
checks its binding/capsule/owner/control rows against current C declarations:
232 numeric tokens, thirteen 65-byte arrays and five 29-token value rows.
Conservative body ceiling23989 bytes and complete packet36927 fit the existing
65536-byte cap. This audit neither encodes bytes nor authenticates native widths.
The amendment explicitly separates pre-publication snapshots from future
write/guard/stop results, which cannot certify themselves in that snapshot.
Explicit maintainer adoption precedes dependent wire encoding/reader work;
other already-approved related work may continue in the same Draft.

Real installed authority, native input/profile/clock/permit producers, complete
main, adopted wire implementation, whole qualification/coordinator/replay and all
broader gates remain open. No new dependency/Action/paid sync, daemon patch,
installed service, public publication or live DNS/DHCP/network change. #177's five
criteria stay unchecked/In progress; #55–#57 blocked Backlog, #53 Review/unfrozen,
#22 Validation. Repository design/evidence and GitHub live state remain separate.

| Implementation input | SHA256 |
| --- | --- |
| `docs/compatibility/matrix.md` | `1e828be270bde740e0775eddffe4e73660d4be69ad3d935d8042850bc20afc1c` |
| `docs/milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md` | `a6001e57c8904742fa57963f0e4abb2be368718072273ca980c6417a82cff1eb` |
| `docs/milestones/M1/NATIVE-COMPLETION-TRANSPORT-TDD.md` | `9f1f4bc3b9075ff8645a4f994d27716a3d2abb6e8d3a624d2e3539873f756fb6` |
| `docs/milestones/M1/README.md` | `2b1d1fac8e62d47c2308e46e542db9a3cd64f96ec95d430e6a2f10f7773f31e5` |
| `docs/testing/native-bootstrap-runtime.md` | `44f20ec3b2b0a63542ef60b0297ffb22242e262382b27561b569bedbfc6d32b3` |
| `docs/testing/supervisor-completion.md` | `306de6ac8d38990bf777534d7cabc7e75ace4a1638558364af8c132fcc41391a` |
| `tools/unbound-build/c_owner_bootstrap_test.go` | `cd82a0e8f757e247d342b99573ebb282ebfd5d141f38c1e0be67cdf58b1ba454` |
| `tools/unbound-build/c_owner_completion.go` | `46f291e194596ec899f82881184150c8b8dc4f2084d58c36646d8a1f5d3a5dc3` |
| `tools/unbound-build/c_owner_completion_test.go` | `6dbe18656362f4489899c944add21e226e9a8e110de1f410c426d4125be7a0ff` |
| `tools/unbound-build/supervisor_completion.go` | `b17e4ed5e285484f7b4bb683502a5964fbcb857608ca22c03423ac0237ba042c` |
| `tools/unbound-build/supervisor_completion_test.go` | `829e0f7503763e35968aedf3898f9952b0f58195819be3d38b7872356dcd6f0d` |

| Retained local log | SHA256 |
| --- | --- |
| `publication-project-before.log` | `f22a0f3a42c173e4414229bdca580f45eb44848677fe9842c7a986f0da478081` |
| `publication-design-audit.log` | `d0e4cdfced33709d97830161c2e9754f455dfc27ed33e68e67c47b3ba98e776b` |
| `publication-design-audit-final.log` | `9242aba1aa5b142e48c8c45e6bd79e7ecb748190033621ab8ed270597f7fbb03` |
| `publication-implementation-signature.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `publication-implementation-verify.log` | `8ce62f11cd181acd839c97e62c897636cac252ddfaed73d0e10054fbb887edd6` |
| `publication-openbsd-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `publication-doc-check.log` | `d3c69c297fb2975af5e35b596d45f28f43028ff0adbc9c467fbd02ca729c39d5` |
| `publication-implementation-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `publication-design-audit-fixed.log` | `9242aba1aa5b142e48c8c45e6bd79e7ecb748190033621ab8ed270597f7fbb03` |
| `publication-working3.log` | `e1d27fa3eaa63ddb0d5b37781613b7526eaf81270a35b4fc856773c6c576bd3d` |
| `publication-verify.log` | `8ce62f11cd181acd839c97e62c897636cac252ddfaed73d0e10054fbb887edd6` |
| `publication-working2.log` | `de49961893c3b62533d3251b9a677225b354b55483896ce0e1e215e961bfb697` |
| `publication-working1.log` | `e90ba0f03f8f4e7d6dfd94c76fa6a75e845925b762fa2e42126db4dbb5d74cfe` |
| `publication-race.jsonl` | `89afbe2426d093cf0e286f95fc5433ea5be79015028eacfa2ef801532f1debf0` |

A receipt-only descendant preserves these implementation/test bytes and must
pass fresh final clean checks/signatures/DCO. It does not rebind earlier native
receipts or promote the proposed transport design.


## Consumed permit and original guest epoch

The unwired coordinator now requires the [single-use permit consumer](bootstrap-artifact-admission.md#single-use-permit-and-conservative-clock-projection)
in place of its raw deadline argument. Independently expected VM/permit and
controller-image identities, complete binding and stage plan are copied/bound
before callbacks. An attempted run consumes its object even when input validation
fails; another coordinator cannot reuse it. A conservative guest-domain guard
subtracts the complete transfer/entry and host-teardown allowances before
projecting from the original guest entry. At least 1080 seconds must remain at
issuance. Preflight time and clock-domain/epoch changes cannot create a new window.

This policy cannot issue/authenticate a native run permit or stop a paused guest's
independent host clock. Real host measurement/control, bounded transfer proof,
fixed one-shot entry, durable anti-replay and actual installed/native authority
remain missing. New private-object construction from copied facts is not durable
replay prevention; the native issuer must prevent it. No wire/FD mapping, runtime
default allowance, service or native campaign is supplied. The transport proposal
remains unadopted/unimplemented and all native/broader gates stay open.

## Inventory reservation host receipt (2026-10-16)

Clean corrected signed candidate `5ebc008ca94c42f51a2c5b1cf0c3a0f191b935d0`, tree
`65ea982771220561d714dfdc001e2e806598ff1c`, base `ac624330ebb8a97d3a1b7a0212388be70f4c0ee8`.
Actual PR title: **feat(lab): reserve complete bootstrap stage inventories**. This continues
#177 → #55 → #56 → #57 in one connected Draft. PR196's canonical merge matches
reviewed tree `170ab638e495a649d5da6a650b1b2d65f3126ff9`; known-key canonical
signature and author DCO independently verified. Its component merge does not
adopt the still-proposed transport contract or close any native criterion.

Clean `make verify` passed repository/configuration/license/link/pin checks,
ShellCheck, Gitleaks, **359 Python tests**, Go fmt/vet/all tests, explicit-profile
auditor tests, exact graph reproduction and configured cross-builds. Both
contributor SSH signatures and author DCOs passed separately. The connected
bootstrap/C-owner/completion suite passed **1362 test/subtest entries with race
checking**, no failures/skips. Go OpenBSD/amd64 CGO-disabled test cross-build
passed, SHA256 `b197da057a988bf9f3f8ba358cf1fb169d0d86d692e657d42407297c92af8669`;
never executed. No native-only C source compiled/executed and no parser changed;
no new parser-fuzz result is claimed.

The internal policy now freezes a seven-stage value-only job/process/export plan
before any stage callback, checks the entire declaration with retained source/
composition payload, and passes each request its fixed stage allowance. Tests
reject missing/later/aggregate oversubscription and negative/maximum-width claims
before callbacks, accept the exact model 32-job/64-process/134217727-byte boundary,
and reject exactly 128 MiB under the reviewed strict ceiling. Attempts to borrow
future allowances fail at the offending stage. Known complete failed counts and
both producer/overrun errors survive; unknown censuses remain incomplete. Callback
changes cannot rewrite the copied plan/request; prior source/artifact/input and
clock/recovery regressions remain required.

These reservation tests use real disposable held files with **synthetic** stage,
count, timing and authority observations, launching no compiler/qualification
child. One-owner history/stream/capsule overflow and dependency byte floors are
not a complete native ten-case qualification/framing inventory. Trusted native
planning, per-operation enforcement, source/profile/descendant/containment and
whole export validation still must establish actual larger counts and fit. No
new native planner, budget authority, permit, wire codec or acceptance is supplied.
Existing 120/188/1080/1700/1800 time bounds, 32/64 counts, per-file/source/history/
poll/cleanup limits remain; the inclusive portable 128-MiB edge is corrected to
the unchanged reviewed strict sub-128-MiB requirement.

The initial working coordinator check **failed** because older regressions
expected a later stage to reject already-overspent allowances. Working2 and
working3 passed after asserting rejection at the earlier offending stage.
The initial signed candidate `aef7012807838a8a222bdbe410d03bfa4c904d56`, tree
`3596e1d909cae189c057a5837ef388f5038bfa41`, then **failed full/race verification**:
three source-budget subtests retained the old inclusive BytesLeft assertion and
later-rejection expectation (1358 race passes, three subtests plus their parent
failed). Their original logs remain distinct. Working4 and the corrected signed
candidate above passed with explicit strict-edge/earlier-rejection assertions;
no acceptance criterion was weakened or failed result rebound to a later source.

The separately rerun actual Darwin pending race retained
elapsed=30.023270333s, polls=1296, original Error
`bootstrap monotonic deadline`. Its separate actual host inventory **failed at
zero with SIGKILL EPERM** and left later modes unattempted. Passing failure-
retention regressions do not turn that diagnostic into qualification. Historical
unproven host identity/cleanup, failed 120-second native source audit, unsealed disk
and all other failed/skipped limits remain. No native campaign, failed-VM reuse,
identical failed-source rerun or cap increase occurred.

The full native installed input/profile/clock/permit/main producers, adopted
metadata transport, whole qualification/coordinator/replay, constructor/eight-arm/
DNS/security/stability/load/release/personal-use gates remain open. No new helper
issue, dependency/Action/paid synchronization, daemon patch, installed service,
public publication or live DNS/DHCP/network change. #177's five criteria stay
unchecked/In progress; #55–#57 blocked Backlog, #53 Review/unfrozen, #22 Validation.
Git retains authoritative design/evidence; GitHub tracks live status/dependencies.

| Corrected candidate input | SHA256 |
| --- | --- |
| `docs/compatibility/matrix.md` | `be10506eba7d588fcea91bda75ffa759aa9772c0fa21f2ffdaa812795e690d69` |
| `docs/testing/bootstrap-artifact-admission.md` | `1d9d01b52b43178a07aba27ac6f1353f1a5558c2fba14e0b931811201b72baa9` |
| `docs/testing/native-bootstrap-runtime.md` | `378b82af4a756bbf2d7ca6fde38c33fd4661177e58f22acbd94c5387742ee26a` |
| `tools/unbound-build/bootstrap_admission.go` | `bb9d12c4d01e9ddf4d51cc2ef95df375bb7cc5372330670787cbb8b9bd9d94e3` |
| `tools/unbound-build/bootstrap_admission_test.go` | `3fcbe38b3427566849178abd260c873469005820a6783ed8cd199e1ab779bb91` |
| `tools/unbound-build/bootstrap_dependencies_test.go` | `d3b96586b3fde02787926573380f15a52a20c90baf63b4a6f8137c18980fcadc` |
| `tools/unbound-build/bootstrap_reservation_test.go` | `bddd7de17eec7b5558e3eac265a850b4a1d247f888c325c79926a3922aa4a3a2` |
| `tools/unbound-build/bootstrap_sources_test.go` | `1dbf1e3f753e6083a6b6571f763ac2d3109af8fe3ab4232a2d1ba43beef7de9a` |

| Retained local log | SHA256 |
| --- | --- |
| `reservation-working4.log` | `219c469ec9474248a26262f15af08c4b4d5e52cdb9dce6bdd726460226378e61` |
| `reservation-implementation-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `reservation-working1.log` | `ac4f6fb024f97f56947d081aef5d152a0a09972322699adb016abd69b9d8b396` |
| `reservation-fixed-verify.log` | `03a5b2cde355a8f50e9de18ec3e172aff8c012856f55330eb1e62f8eb6b05167` |
| `reservation-working3.log` | `a0da5aaf55ee2467ea3853ce0686dd89b230ca02219f4ab48c3a847f8f39d3f7` |
| `reservation-fixed-race.jsonl` | `1e8716319ebdeb9d07cfd931f1884085ce828fdf4d02ecffabbca618170ca4e9` |
| `reservation-working2.log` | `2bf52323d072d98d598fcbf39211434b2093d7ac07d4736a85ae659948317298` |
| `reservation-fixed-signatures.log` | `99f7288869d1e8725683201c0a8d874528b584e928a76c895553a8956570f0aa` |
| `reservation-project-before.log` | `f22a0f3a42c173e4414229bdca580f45eb44848677fe9842c7a986f0da478081` |
| `reservation-fixed-dco.log` | `a70e65e078c115c1c17c997b27eaab8bf7e6065b54926a05eaac0c91ccd81186` |
| `reservation-doc-check.log` | `d3c69c297fb2975af5e35b596d45f28f43028ff0adbc9c467fbd02ca729c39d5` |
| `reservation-openbsd-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `reservation-verify.log` | `2322b90567d98dd274434b6162ffc49192510587fecf2ee680a4a15c1c0dbe17` |
| `reservation-race.jsonl` | `f7da1a25ac2c97a675b65dea0dddc7f313a2579c7ca03afb285e3dd07fa369b5` |
| `reservation-implementation-signature.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |

A receipt-only descendant retains these implementation/test bytes and requires
fresh final clean repository checks, signatures and author DCO. It supplies no
new native execution or adoption of the proposed transport contract.


## Permit projection host receipt (2026-10-16)

Clean signed implementation `b8b72c369f9652a0656a082d1ada0d5462929e27`, tree
`60019b7f032d8123bb5ed633c90b6260e574b1fd`, base `1cc9a057cbcdfdf6f7e3932bbe750e1aa06af2c9`.
Actual PR title: **feat(lab): consume instance-bound bootstrap run permits**. This continues
#177 → #55 → #56 → #57 in the connected Draft. PR197's canonical merge matches
reviewed tree `a3a185ebce644ec1ba6da376db1cb8c22d4b2377`; known-key canonical
signature and author DCO independently verified. Component merge supplies no
native acceptance or adoption of the proposed metadata transport contract.

Clean `make verify` passed repository/configuration/license/link/pin checks,
ShellCheck, Gitleaks, **359 Python tests**, Go fmt/vet/all tests, explicit-profile
auditor tests, exact graph reproduction and configured cross-builds. Contributor
SSH signature and author DCO passed separately. The connected bootstrap/C-owner/
completion suite passed **1399 test/subtest entries with race checking**, no
failures/skips. Go OpenBSD/amd64 CGO-disabled test cross-build passed, SHA256
`6635e458af338bd86cc889a647090c16cecfedf0fcc849ae58a1e540f841c3e7`; never executed.
No OpenBSD-only C source compiled/executed and no parser changed, so no new
parser-fuzz result is claimed. All four preliminary working checks and focused
Go vet passed; their original logs remain distinct.

The coordinator no longer accepts an absolute host deadline parameter. It
requires a private object-local consumable permit, independently expected
nonzero VM/permit and controller image identities, full admission binding,
fixed stage plan and exact original guest entry Time value. Consumption precedes
input/source validation and callbacks. Failed/nil/cancelled-context, malformed
source, mismatched binding and later failures cannot reuse that same object in
another coordinator; simultaneous consumption has one winner. Receipts retain
acquired original facts and attempted/consumed/projected state as diagnostic
values, not a transferable run capability.

Projection checks positive signed/capped durations before subtracting complete
transfer/entry and host teardown from original remaining host allowance, then
adds only the result to the original guest entry. At least 1080 seconds must
remain. Tests reject zero/negative/maximum-width/exhausted/over-cap and one-nanosecond-
short allowances before callbacks, check exact 1080-second and larger projections,
charge 30 seconds of preflight against the same 1080-second entry window, reject
stripping its actual host monotonic Time component and keep caller/receipt copies
from extending or changing the frozen projection. No absolute host timestamp
crosses into the guest clock domain. Existing four compiles, phase/guest/VM,
32/64/source/history/poll/cleanup/strict sub-128-MiB bounds remain unchanged.

These tests use real disposable held files with **synthetic** host budgets,
VM/controller/source/authority and stage observations. They launch no native
compiler or qualification child. The 100-second transfer/entry and 20-second
teardown deductions are model values, not adopted native defaults. An actual
host monotonic Time test establishes only local value preservation. A new private
constructor can create another object from copied facts; the native issuer/fixed
entry must durably prohibit duplicate issuance/reconstruction. The policy supplies
no native authentication, measured remaining/transfer proof, cross-domain clock
qualification or independent host VM enforcement. Those producers remain missing;
Projected means only local arithmetic/binding, not authority or native support.

The independently rerun actual Darwin pending race retained
elapsed=30.011937375s, polls=1282, original Error
`bootstrap monotonic deadline`. Its separate actual host inventory **failed at
zero with SIGKILL EPERM**, leaving later modes unattempted. Passing diagnostic-
retention regressions do not qualify that inventory. Historical unproven host
identity/cleanup, failed 120-second native source audit/unsealed disk and every
other original failed/skipped gate remain authoritative. No new native campaign,
failed-VM reuse, identical failed-source rerun or cap increase occurred.

Real installed authority, authenticated one-shot entry/host permit issuance,
bounded transfer and durable replay prevention, native profile/clock producers,
adopted metadata wire, complete main/qualification/coordinator/replay and all
broader constructor/eight-arm/DNS/security/load/stability/release/personal-use gates
remain open. No new helper issue, dependency/Action/paid synchronization, daemon
patch, installed service, public publication or live DNS/DHCP/network change.
#177's five criteria stay unchecked/In progress; #55–#57 blocked Backlog,
#53 Review/unfrozen, #22 Validation. Git retains design/evidence; GitHub live status.

| Implementation input | SHA256 |
| --- | --- |
| `docs/compatibility/matrix.md` | `7b3c2cd52e592f20bca54b0e365fa14632b2f96d0c61ee14293c1aa9d5ecfaab` |
| `docs/testing/bootstrap-artifact-admission.md` | `03cecd1616167fe0ca4da3f32ee853ec9b842eab2fcb095a68fbb985a88e1e61` |
| `docs/testing/native-bootstrap-runtime.md` | `acb38cc48c2263f0264e7edb32fe64b826547a5e0c7ac8c6947a64d83d1c262a` |
| `tools/unbound-build/bootstrap_admission.go` | `de8104f3ba362bdd9c70354309674a67e24727cc681760292645d19adfa167b1` |
| `tools/unbound-build/bootstrap_admission_test.go` | `6ee7f23ed4e65382a0a3dcc4cc014b4a604f2b22e1cf291bae38ceaecb1fdca0` |
| `tools/unbound-build/bootstrap_permit.go` | `6b6a9ef08ca1684a028d1488d6bea21acf1a0f7fddd42a01216f6cc29fee43e6` |
| `tools/unbound-build/bootstrap_permit_test.go` | `be6de821ca98eb2da6902eb32f93d3c695b8de629e4876f981ccab4aa793651a` |

| Retained local log | SHA256 |
| --- | --- |
| `permit-project-before.log` | `f22a0f3a42c173e4414229bdca580f45eb44848677fe9842c7a986f0da478081` |
| `permit-implementation-signature.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `permit-openbsd-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `permit-working4.log` | `abe40ea23a7ee079c412c48c458fdaff9fd8b46c4e62cf7fc69b1ca1fc80fb87` |
| `permit-implementation-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `permit-working1.log` | `a333fc4ebc56e0f685d3ecddcaf2e580300ed3e7154afada7732b2a583884137` |
| `permit-working3.log` | `1787ff03e0b06dccde52cfa05ebe918747f30fdcd97a1c0880ae4dd149b64d8a` |
| `permit-working2.log` | `24e2414f227c9faf51e7b2fbb2d8aecf990ab8cc00fbb6d349c295e14c5144b5` |
| `permit-working-vet.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `permit-race.jsonl` | `4e528159e9694058615b7292691d69360c13c6d83180f0060cc0273ca25e6c0e` |
| `permit-verify.log` | `5823d772a7b26fd4211a9319d14077d36a3ec1c3b3f9dda21278022d90bb800a` |
| `permit-doc-check.log` | `d3c69c297fb2975af5e35b596d45f28f43028ff0adbc9c467fbd02ca729c39d5` |

A receipt-only descendant retains these implementation/test bytes and must pass
fresh final clean repository checks, signatures and author DCO. It does not
rebind earlier native receipts or adopt the proposed transport design.

## Host envelope receipt 2026-10-16

Source-bound implementation `d605f7d2d58e782ee112acb559fcfe8c7a367aac`, tree
`777390b8bd83d3fe942b0817d38caf96e491ace4`, base
`19cb89a4c4cd53c0aa41ce3ce6ac24afb54d5c22`; title
`fix(lab): enforce original bootstrap host cleanup envelope`. Signed contributor
commit and matching author DCO verified independently. The evidence-only descendant
retains this implementation identity; it adds no native execution result.

Clean implementation `make verify` passed repository/config/license/link/pin
checks, ShellCheck/Gitleaks, **371 Python tests**, Go fmt/vet/all tests, the explicit
profile auditor, exact profile-graph reproduction and configured cross-builds.
Verify-log SHA256:
`2c46b025b0dce36a9f5ac04083c66bdc65c776820727ec837fc7f935f716d337`.
Connected working bootstrap regressions: **65 tests passed**. Existing actual
Darwin child/EOF/early-exit/SIGCHLD/receipt-failure/selector-failure tests and new
actual child cleanup with injected rollback/nonfinite/read-error/late setup/final
samples passed. Separate models verify original-deadline clipping, exhausted and
maximum-width/invalid receipt values, unknown reap/absence, 200-probe termination,
late publication invalidating owner status and all three controllers rejecting
missing/contradictory current evidence. The current positive actual-host receipt
also passes the shared check. Failed-model originals are tested failures, not
successful native timing. No elapsed 1800-second VM or native clock proof is claimed.

The changed implementation is development Python supervision/controller admission;
Go synchronization, byte parsers and native C sources are unchanged. No new race or
parser-fuzz result is claimed. Configured OpenBSD cross-builds and shared host C
fixtures do not establish native OpenBSD C compilation/execution or support.
No native campaign or failed VM reuse/identical failed source-audit rerun occurred.
The original 120-second source verification failure, unsealed disk, host Darwin
EPERM/ownership failures and historical failed/skipped gates remain authoritative.
The original 120/188/1080/1700/1800, 32/64, source/poll and strict sub-128-MiB bounds
remain. Native issuance/entry/transfer/durable replay, installed/profile/clock/main,
qualification/coordinator/replay, broader #55–#57/#22 and stability/personal-use
acceptance remain unfinished. The proposed completion transport is unadopted and
unimplemented. No dependency, Actions/paid synchronization, base patch, service
installation, live system/network, deployment or public hosting change.

## Owner lineage receipt 2026-10-16

Implementation `317a65a593caabef8f4c00734cf26fb314a43f03`, tree
`16109e40aaf2b3135cddcf35438fa2d45fe3c983`, base
`4553708ec243938855797a7f2f1ac6c238078eb7`; title
`fix(lab): bind bootstrap receipts to original owner launch`. Contributor signature
and matching author DCO separately verified. An evidence-only descendant retains
this implementation identity and adds no native execution result.

Clean implementation `make verify` passed repository/config/license/link/pin,
ShellCheck/Gitleaks, **384 Python tests**, Go fmt/vet/all, explicit-profile auditor,
exact profile-graph reproduction and configured cross-builds. Verify-log SHA256:
`2f847989cc2f782d6157809d0b0609e164f39d9a9f27a3aeddf22f4fecd21ebf`.
Connected working regressions: **78 passes**, including actual disposable Darwin
owner/child launch and original SIGKILL/reap/absence, immutable captured start
facts despite later path replacement and cleanup after rejected binding. Separate
models reject renewed but self-consistent final epochs, foreign/missing/misordered/
type-invalid lineage, dead/late/rollback startup, exhausted 600-poll startup and
uncertain communication/receipt reads. All three controllers require the original
snapshot and actual observed owner success. Filesystem tests reject FIFO/symlink/
hardlink, wrong owner/mode, same-length content drift, route replacement/loss,
short/empty/oversized and duplicate/nonfinite/malformed records without repair.

The deterministic bounded JSON mutation smoke test exercises **512 inputs** at
seed **177200**, preserving each original file's bytes. It is not coverage-guided
or native fuzz qualification. No Go/C source or synchronization changed, and no
new Go race result is claimed. Shared host C fixtures and configured OpenBSD
cross-builds are not native OpenBSD C compilation/execution or qualification.
The new record fields/read bounds apply to development host supervision, not the
unadopted native completion transport or a native permit wire protocol.

These host observations/consistency tests do not authenticate VM/installed/issuer
facts from copied JSON. Private exclusive fixture namespace is required; file
rename is not crash-durable storage. Python I/O/scheduling are not hard real-time.
Uncertain communication/owner lifetime remains failed; no copied PID triggers a
signal or retry. Historical schemas/candidates/admission remain unchanged. No
native campaign/failed VM reuse/identical failed-source rerun occurred. Original
failed 120-second source audit/unsealed disk, Darwin EPERM/ownership failures and
historical failed/skipped gates remain. All 120/188/1080/1700/1800,32/64,source/poll/
strict sub-128-MiB limits remain; native issuer/entry/transfer/durable replay,
installed/profile/clock/source/main and complete qualification/coordinator/replay,
#55–#57/#22, #53 adoption and stability/personal-use acceptance remain open. No
new dependency, Action/paid sync, base patch, service installation, live system/
network, deployment or public hosting change.

### Audit boot-window review amendment

Review of the complete launch flow tightened the audit boot deadline to the
original controller launch plus 300 seconds, including handoff/import/child birth.
The original 317a65a implementation receipt above remains bound to that exact
candidate; its evidence-only descendant retained it before this additional source
change. Final PR verification identifies and checks the later corrected candidate
separately. No native run or additional time allocation is supplied by this change.

### Preserved randomized signature-fixture failure

The final full check of candidate `bfed8e88dce124f9e738aa69b2f017c3d727c427`
passed 384 Python tests, ordinary Go tests and the host ownership suite, but FAILED
`TestBootstrapSignifyAuthentication/signature` in the explicit-profile auditor
suite: `tampered signed input accepted`. The original log and source identity are
retained; this is not a passing candidate or a native signature/admission result.
Source inspection found that the existing randomized fixture replaced a base64
character with literal `A`, which can already be present. An unchanged valid signed
input should authenticate, so that mutation did not always establish its premise.

The corrected regression decodes the original signature header, flips one actual
Ed25519 signature bit after the unchanged algorithm/key ID, and re-encodes it
canonically. Every tamper case additionally requires its bytes to differ from the
original before checking rejection. Key generation remains ephemeral; no credential
is persisted. The verifier/parser/runtime policy is unchanged. Earlier passing
receipts remain source-bound; this correction does not erase the failed run or
supply native installed-key/source/permit authority.

## Installed drift receipt 2026-10-18

Implementation `46e5612c8e39bd6a4f444c53ae7eb3c2cfe0d447`, tree
`049a3a9d43ac06d7a8485680f7a71e84acacc754`, base
`6bcb04686b3ebb4539e87d0f1da51f3c046679b2`; title
`fix(lab): reject late installed-input and metadata drift`. Contributor signature
and matching author DCO independently verified. The evidence-only descendant adds
no native execution; its documentation also clarifies timestamp-resolution limits.

Clean implementation `make verify` passed repository/config/license/link/pin,
ShellCheck/Gitleaks, **384 Python tests**, Go fmt/vet/all tests, explicit-profile
auditor, exact profile-graph reproduction and configured cross-builds. Log SHA256:
`8aeacab0c88e762e7c2fe5bf46525e630f6b7729c30f26e81b5dab3e84dcc5f9`.
The entire bootstrap-authority package passed **102 race-checked test/subtest
cases**, with zero failures/skips. Actual private host files exercise late byte,
inode, mode and link changes; restored modification time; harmless access-time
changes; directory/symlink/deletion/FIFO replacement; simultaneous drift/original
deadline errors; missing/oversized observations; all three generated candidates;
and held authenticated synthetic-bundle drift despite restored modification time.
The synthetic signature authority is not installed/native authority.

Existing bounded `FuzzInstalledArchive` passed **411006 executions**, 10 seconds,
two workers. OpenBSD/amd64 and Linux/amd64 test images cross-built with CGO disabled,
never executed. OpenBSD SHA256:
`d1301c5f781012cfb252abf2cc6239aee4ea18dc860a0e752268aa901b419e68`;
Linux SHA256:
`e688d19e85462884ae6af951183d5124e5ca26656abaf55ea0320615e3cc3265`.
No OpenBSD-only C adapter was compiled/executed and no native support/qualification
is established. The native Go change-time field spelling was checked in the pinned
Go syscall source and cross-built; that does not authenticate running kernel/C ABI
or installed-source agreement.

Original regression at merged PR200 source failed five late-mutation cases and
the restored-mtime metadata case, demonstrating acceptance gaps. The first expanded
generated-candidate regression then failed three fixture setups because temporary
0444 files were rewritten before making them writable. Setup now chmods only those
private synthetic files; production comparison remains read-only and strict.
Original red/working failure logs are retained separately, not promoted to passes.

This final pass compares original observations under the unchanged context and
20000-node bound. No second content read, new worker or time/export allowance was
added. It is not an atomic snapshot, a lock or retained launch capability; metadata
resolution and mutations after each route's last check remain limitations. All
120/188/1080/1700/1800, 32/64, source/poll/strict sub-128-MiB limits remain. The failed
120-second native source audit, unsealed disk, Darwin EPERM/ownership and historical
failed/skipped gates remain. No native campaign, failed-VM reuse or identical
failed-source rerun occurred. Native installed/issuer/entry/permit/transfer/profile/
clock/source/main/qualification/coordinator/replay, #55–#57/#22, #53 adoption and
stability/personal-use acceptance remain open. The completion transport proposal
is unadopted/unimplemented. No dependency, Action/paid sync, base/daemon patch,
service installation, live system/network, deployment or public hosting change.

## Bundle closure receipt 2026-10-18

Implementation `d28d7e5fcc926222bdc8e31779e764ba1a693dcf`, tree
`885f4ffea47e64507e6715948cce46d6eae13f49`, base
`4794668641713dbbba281e2eea91ab11d8997c06`; title
`fix(lab): close bundle namespace and reader failures`. Contributor signature and
matching author DCO independently verified. This receipt describes actual host
checks and target cross-builds; it supplies no native qualification.

Clean implementation `make verify` passed repository/config/license/link/pin,
ShellCheck/Gitleaks, **384 Python tests**, Go fmt/vet/all tests, explicit-profile
auditor, exact profile-graph reproduction and configured cross-builds. Log SHA256:
`903232cd377f883328b0b3ad81705a867abf7a4fb6bef2fdb768f0e465be4025`.
The complete bootstrap-authority package passed **113 race-checked test/subtest
cases**, zero failures/skips. Actual private host files exercise restored directory
mode/membership, late namespace members and root-route replacement, simultaneous
original directory/census/file/deadline failures, each concurrent failure actually
observed, and media/index preflight rejection without output creation. The tests
use synthetic signing authority, never installed/native authority.

OpenBSD/amd64 and Linux/amd64 test images cross-built with CGO disabled, never
executed. OpenBSD SHA256:
`4bedfd4faf2da2318057bf01022f06dc8de089b8bde77e425f5afd65fca1e8e0`;
Linux SHA256:
`1c0a4735dac9a42dad97b0432aa0a6cfb2d4af3feeb7a60a676a89ee08d47adc`.
No OpenBSD-only C source was compiled/executed. There is no new parser or wire
format and no new fuzz run; prior parser-fuzz receipts retain their original source.

The original regressions against merged PR201 failed four directory cases, two
original read/deadline cases and concurrent error retention. The first corrected
working check rejected the late member correctly, but failed the test's overly
specific error-string assertion. The assertion now accepts the namespace-error
family. The original red/working failure logs remain retained separately; no
production rejection was relaxed to make that test pass.

The directory closure compares original authentication metadata before/after the
sorted bounded asset pass. It retains observed errors and the original guard after
joining the existing two readers; queued work may remain unattempted. The active
inventory documentation now reflects the existing 79-asset pins, without altering
historical 76-asset receipts. No input pins, workers, retry, original 120-second context or
other 120/188/1080/1700/1800, 32/64, source/poll/strict sub-128-MiB limits changed.
Filesystem metadata resolution and changes after the final observation remain
limits; there is no atomic snapshot, privileged-writer lock or retained execution
capability. Native installed/kernel/source/issuer/entry/profile/clock/transfer/
replay/main/qualification/coordinator, #55–#57/#22, #53 adoption and stability/
personal-use acceptance remain unfinished. The completion transport is still
proposed/unadopted/unimplemented. Failed native source audit/unsealed disk and
historical Darwin ownership/EPERM/failed/skipped receipts remain limiting. No
native campaign, failed-VM reuse, dependency, Action/paid sync, base/daemon patch,
service installation, live system/network, deployment or publication change.

## Audit handoff receipt 2026-10-18

Implementation `419962341df790026f294568814fefd1afcb8aca`, tree
`45d2610dadba8daf501a7e0fa850dbd6b5d9134c`, base
`7bbeefa9443a008a6a0e4fdf22515972afe7f013`; title
`fix(lab): guard complete audit input and media handoffs`. Contributor signature
and matching author DCO independently verified. Key-pair, shared I/O, media/source
completion, CLI epoch checks, regressions and evidence form one consolidated
#177 → #55 → #56 → #57 batch; none is a separate helper issue or merge boundary.

Clean implementation `make verify` passed repository/config/license/link/pin,
ShellCheck/Gitleaks, **384 Python tests**, Go fmt/vet/all tests, explicit-profile
auditor, exact profile-graph reproduction and configured cross-builds. Log SHA256:
`c3fb36c9ec397bc803218a06e16d36d0723254ffcc6e31f30e57f7211c92a00e`.
Race checks passed **176 test/subtest cases**: 168 bootstrap-authority and eight
CLI epoch cases, zero failures/skips. Real private host files cover fixed upstream
public-key pins, bounds/special files, final pair metadata and cleared partial
results; original media/output/source metadata, I/O/deadline errors and preserved
failed files; and expired CLI entry before I/O/output-directory creation. Public
upstream verification-key fixtures are pinned public bytes, not generated secrets
or native installed authority. Synthetic bundle signing remains separate.

The new bounded `FuzzAuthorityCopy` passed **391460 executions**, and existing
`FuzzInstalledArchive` passed **336036 executions**, each 10 seconds/two workers.
Copy fuzz inputs are at most 4096 bytes, with a 128-check guard, invalid counts,
short/EOF/error/no-progress cases and successful-output equality. Archive fuzz
keeps its existing input/guard bounds. No parser syntax or native wire is added.
OpenBSD/amd64 and Linux/amd64 test images cross-built with CGO disabled, never
executed. OpenBSD SHA256:
`b490debde7410512f34fe39d8a82de86b3c3bb33ee14f9e976bdc89efa0acc59`;
Linux SHA256:
`f59d92d86f580987a4c98f77d596052b321ea76b2145b83a9afbd1452da39665`.
No OpenBSD-only C source was compiled/executed.

Additional focused staticcheck was attempted but **did not run**: configured
`.tools/bin/staticcheck` is absent (exit 1). No tool pin/install/dependency was added,
and this attempt is not passing analysis. Its original log is retained; Go vet and
the required repository checks passed separately. Original regressions against
merged PR202 failed seven leaves: three read/deadline cases, short-read continuation,
two write/deadline cases and negative copy allowance. Original logs remain retained.
Subsequent integrated working checks passed; later review additionally covered
full-chunk read errors suppressed by `ReadFull`. Those failures stay sticky through
the required final drain without retrying the underlying source.

The original context now spans key reads, each actual bounded read/write, final
output/source observations and owned descriptor closing. Either key's failure
returns neither key; failed media supplies no digest/report, while a created private
partial file remains failed evidence. There is no input repair, retry, extra archive
worker or allowance. Cooperative checks cannot interrupt blocked syscalls; independent
owner/VM enforcement remains required. Metadata resolution and changes after the
last observation remain limits. No atomic snapshot, directory lock, retained launch
capability or native installed/kernel/source/issuer/entry/profile/clock/transfer/
replay/main/qualification/coordinator acceptance follows. All existing
120/188/1080/1700/1800, 32/64, source/poll/strict sub-128-MiB bounds remain. The completion
transport remains proposed/unadopted/unimplemented. Original failed native source
audit, unsealed disk, Darwin EPERM/ownership and historical failed/skipped receipts
remain limiting. No native campaign, failed-VM reuse, base/daemon patch, dependency,
Action/paid sync, service installation, live system/network, deployment or publication.
#53 adoption, #55–#57/#22 and stability/personal-use acceptance remain open.

## Runtime input handoff receipt 2026-10-18

Implementation `f56a93426c1b4da170a4d11c9fdc7a1d5a2830fa`, tree
`3d081be034eb9f91e21f0397f14558eb3baf7eec`, base
`99e287d79faf291e7717e3d95903d1dad2efa82f`; title
`fix(lab): guard installed inputs and compiler artifacts`. Contributor signature
and author DCO verified independently. This is one consolidated installed-set →
compiler-artifact hash/ELF/replay → sealed C image batch under #177/#55–#57.
GitHub owns its live Draft/branch and remaining task status; no issue closes.

Clean implementation `make verify` passed repository/config/license/link/pin,
ShellCheck/Gitleaks, **384 Python tests**, Go fmt/vet/all tests, explicit-profile
auditor, exact profile-graph reproduction and configured cross-builds. Log SHA256:
`bf19d6093fa2b62a7eecc068ec46d4cb12ed70fdb11011abc829769f9b438edd`.
Relevant race checks passed **557 test/subtest cases**: one shared metadata,
168 bootstrap-authority and 388 installed/artifact/admission/ELF/C-bootstrap cases;
zero failures/skips. Race log SHA256:
`2ea8405ac99676d15b9267f8724abfe2a55a3b49abdb415e8f8c9d724b5e6256`.
Bounded `FuzzBootstrapELF` passed **162105 executions**, ten seconds/two
workers, with its existing input-size and eleven-guard bound. No parser syntax,
native ABI/wire or C source changed. Fuzz log SHA256:
`2a5f147e03b1faa719aa35f7b91440bca373c181d85aff84d735c4e04c6fe96a`.

The OpenBSD/amd64 unbound-build test image cross-built with CGO disabled, never
executed; SHA256 `45f1079d433d01e8a1afa55c9a8ee957ba08887df83f51eda341a2a5b7bee139`.
Shared metadata test images also cross-built, never executed: OpenBSD/amd64
`5d51b2bf19dac2b26ba127450e98a3e7a20cdc41e492ca5415026a00589551be`;
Linux/amd64 `d89e98500bc95bb4653ac56beda688fcb2efe84f8ce3c55dec524fed856d9933`.
The extra **Linux unbound-build cross-build failed**, exit 1: unchanged completion
code uses `syscall.Getsid`, absent from Linux's syscall package. An isolated copy
of merged base failed at the same line; this is an existing unsupported-platform
limitation, not a passing Linux build or native qualification. Both failure logs
remain retained. Additional staticcheck is unavailable: configured binary absent,
no reviewed tool pin/install added or passing claim. Required Go vet passed.

Six behavioral leaves failed against merged main: earlier installed-file drift,
replacement of a later member, rewriting later expected graph metadata, restored
root/file permissions and lost simultaneous ELF read/deadline. Original logs
remain. Initial integrated tests additionally failed two old/incorrect assertions:
metadata now rejects restored-mtime byte mutation before digest comparison, and
artifact hashing begins in the third admission stage. Those assertions were
corrected; rejection policy was not weakened. Subsequent integrated checks passed.
Actual private host fixtures cover these failures, restored artifact mode/mtime,
late hash/replay drift/deadlines, held offsets, invalid/short/full-count-error reads,
withheld failed digests and cumulative original preparation accounting.

Metadata comparisons detect observed drift, subject to timestamp resolution and
changes after the last observation. Callbacks cannot replace the frozen member/
graph set; no atomic snapshot, writer lock or retained execution capability follows.
Cooperative guards cannot preempt blocked syscalls; independent owner/VM bounds
remain required. Private qualification-route hashing is a distinct remaining path.
Native installed/kernel/source/issuer/entry/profile/clock/transfer/replay prevention,
transport/main/whole qualification/coordinator, #55–#57/#22 and personal-use stability
acceptance remain unfinished. Completion transport remains proposed/unadopted/
unimplemented. Original failed native source audit/unsealed disk, Darwin EPERM/
ownership and historical failed/skipped receipts remain limiting. All existing
120/188/1080/1700/1800, 32/64, source/poll and strict sub-128-MiB bounds remain.
No native campaign, failed-VM reuse, base/daemon patch, dependency, Action/paid sync,
service installation, live-system/network change, deployment or publication.

## Private route receipt 2026-10-18

Implementation `8d02a9ab0df962e0d428a68a1f058e8dc1cb7c15`, tree
`7ee3d7180260b881d862c26470031da7fc4af474`, base
`17983957caf51c21f9e03cb6b67bc1e30b57fd3b`; title
`fix(lab): guard private qualification and completion inputs`. Contributor signature and
matching author DCO verified separately. One consolidated #177/#55–#57 batch joins
private metadata/hash guards, frozen qualification inputs, completion/C controls,
original preflight budgets, failure observations, tests and evidence. No issue closes;
GitHub owns the live Draft/branch and remaining acceptance.

Clean implementation `make verify` passed repository/config/license/link/pin,
ShellCheck/Gitleaks, **384 Python tests**, Go fmt/vet/all tests, explicit-profile
auditor, exact profile-graph reproduction and configured cross-builds. Log SHA256:
`1143d7b9da5f260d9184f96682386d918545ef3fcbc48da8da8348673a21c6b7`.
Focused private qualification/completion/C-handoff race checks passed
**259 test/subtest cases**, zero failures/skips; log SHA256:
`eaf7c22a5592ce67feab532fe3209792431b90ff480f17585f8cf717833e62ab`.
OpenBSD/amd64 test image cross-built with CGO disabled, never executed:
`796fb67faad91f02b560b0d657a7949fb23488318757111d0d07ee1b8ea20fde`.
No OpenBSD C source changed, compiled or executed. No parser/wire syntax change
or new fuzz run; prior parser-fuzz receipts retain their original source identity.
Configured staticcheck is absent; no reviewed tool pin/install or passing claim.
The unchanged `syscall.Getsid` Linux build limitation remains as recorded by PR204;
no new Linux build/run/support claim is made here.

Three baseline regression leaves failed for restored root/executable/stdin
permissions. Originals remain retained. Early working failures also remain:
first propagation missed the six-file C-owner route consumer; an initial integrated
prototype recursively repeated full C-route hashes per outer hash chunk and
exhausted unchanged completion deadlines; one capsule-observation assertion expected
a new byte read where stronger metadata now rejects before it; and a new preflight
regression found canonicalization replacing the original deadline error. The fixes
propagate actual original guards, separate sealed read proof from full revalidation,
retain the earlier actual capsule observation, and join original canonicalization/
deadline errors. No deadline, cleanup rule or failed native admission was weakened.
Subsequent complete runtime tests and clean candidate checks passed.

Actual private host files exercise immutable restored metadata, bounded hash
cancellation with no digest, unchanged borrowed offsets, normal output growth/caps,
frozen invocation inputs, original preparation expiry during construction,
late preflight with borrowed files retained, and I/O/deadline error preservation.
Existing real host outer and model C inner tests retain cleanup and failed originals.
The sealed read-proof field is rejected at ordinary entry. Separate positive
cleanup reservation still operates after ordinary expiry/cancellation. Metadata
sampling is limited by filesystem resolution and later changes; cooperative guards
cannot preempt blocked syscalls or establish an atomic snapshot/writer lock.

Native installed/kernel/source/issuer/entry/profile/clock/transfer/replay prevention,
transport/main/complete qualification/coordinator and actual collector/UDP acceptance
remain unfinished. The completion transport is proposed/unadopted/unimplemented.
Original native source-audit failure/unsealed disk, Darwin EPERM/ownership and
historical failed/skipped receipts remain limiting. All original preparation120,
compile188, guest1080, construction1700, VM1800, job32/process64, source/poll and
strict sub-128-MiB bounds remain; ordinary/compile completion10/40 and separate
cleanup7 are unchanged. No native campaign, failed-VM reuse, base/daemon patch,
dependency, Action/paid sync, service installation, live-system/network change,
deployment, publication or personal-use/stability acceptance.
