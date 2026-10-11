# First serviced-query probe placement Test Design

This is a bounded implementation slice of the authorized isolated M1 research
spike, under [the probe EDD](UDP-PROBE-EDD.md) and
[complete probe Test Design](UDP-PROBE-TDD.md). Requirements PROBE-03,
PROBE-06–PROBE-08 are addressed only for service lifetimes, interested-callback
snapshots, worker outcomes and startup/shutdown wiring. It does not qualify the
complete six-target diagnostic, native resolver compilation or matched serving.

## Source boundary and behavior

Use the EDD's six exact OpenBSD 7.9 plus official patch 023 preimages. Store the
actual partial patch and independently reviewed pre/post/patch digests in Git.
The exact checker must admit all six outputs together without offset or fuzz.
Build files, event-library wrappers, stock executables and installed sources are
outside this slice. Embed the existing emitter in `util/netevent.c`, placing its
value types and research-only declarations in `util/netevent.h`; add no native
source file or build-rule dependency.

Latch `NOMVIUM_UDP_PROBE` after normal argument processing and before
`run_daemon`/privilege drop. Absent or `off` disables identity/clock/emission work;
`on` enables it; other values reject normal startup. Informational option exits
precede the latch. Explicitly zero serviced-query metadata immediately after
allocation. After all fallible allocations, classify only the four fixed A/IN
wire questions named in the EDD; never retain names or addresses in records.
Malformed/compressed names, wrong types/classes and other questions remain
untagged. The startup configuration is still the separately reviewed single
worker/thread fixture; this patch does not enforce a production configuration.

Create a service identity before its initial timer is armed. End it in
`serviced_node_del`, covering ordinary deletion, shutdown tree traversal and
unsent-query cancellation. Save interested-callback identities before invocation;
always invoke the original whitelisted callback once and ignore its result as
before. Return emission uses the copied ticket only, even if native callback
storage has been retired/reused. Worker probes precede each original mesh branch,
distinguishing input errors, bad-header conversion and a successful reply.

After `run_daemon` has completed daemon cleanup/deletion, attempt one bounded
stderr summary containing only mode, sequence, successful-emission, sticky-fault
and live-object counters. Disabled normal startup emits the zero-counter summary
as designed. A missing/short/error write is incomplete evidence; it never changes
the original resolver exit status. No per-record allocation or formatted/file I/O
is introduced. All research helpers preserve `errno`.

## Portable acceptance

- Compile the actual added type/core/wrapper fragments with injected clock/trace
  hooks and strict C99 warnings; check original-core correspondence.
- Independently check fixed-question classification, malformed/truncated inputs,
  disabled zero-work paths, allocation-stage zeroing and destructor placement.
- Exercise copied callback returns after storage retirement, nested callbacks,
  input-error versus bad-header outcomes, errno and sticky emission failures.
- Independently decode emitted bytes and inspect post-retirement counters; test
  the actual summary writer's complete, failed and interrupted/short writes.
- Apply the actual patch in memory to all six hash-pinned source preimages and
  verify the reviewed postimages; do not mutate the original source tree.
- Run clean signed-candidate `make verify`, relevant checker race/fuzz tests,
  update compatibility documentation and leave the signed/DCO PR for review.

## Remaining gates

The partial patch deliberately lacks pending, timer, socket, reply-match and
service-action placements. Its successful-delivery records omit pending ancestry;
the complete lifetime checker cannot admit that sequence as full coverage. Do not
use this candidate for the native matrix or claim a complete probe receipt.
Issue #55 retains complete placement review, authenticated original/candidate
copying, native unchanged/diagnostic compilation and matched enabled/disabled
controls. Collector authentication and the forty-trial/108-case matrix remain
separate. Earlier failed/skipped runs, M1 qualification and personal use remain
unaccepted. Portable source/fragment checks establish no native support.
