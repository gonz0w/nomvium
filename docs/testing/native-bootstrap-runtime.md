# Connected native bootstrap implementation

One consolidated research outcome [#177](https://github.com/gonz0w/nomvium/issues/177)
and branch `codex/native-bootstrap-runtime`, under #55/#22. The
[reviewed integration contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
is authorized by maintainer merge of PR176 and continuation. Requirements:
LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01/M1-09.

This batch is incomplete. Keep its issue In progress and its eventual PR Draft
until actual installed authority, connected ownership/profile checks and the
reviewed native qualification evidence exist. Continue the same branch/PR; codecs,
fixtures, adapters and receipts do not each get a PR. No acceptance checkbox is
satisfied merely by the portable work described here.

## Implemented connected changes

The C and Go capsule codecs use the exact ordered seventeen-line, 4 KiB ASCII
contract. They reject extra, duplicated, reordered, ambiguous, overflowed or
role/phase/credential-inconsistent fields. Canonical sorted file-manifest identity
composition binds file names, byte counts and hashes without changing input order.
These operations transport already authenticated facts; they supply no authority,
process reservation or proof that a target is still owned. FD11/12 transport and
instance sealing are still missing.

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

## Validation boundary and remaining work

The new host C fixture is built and owned by the existing bounded host harness.
Its capsule/registry/clock agreement and synthetic owner tests establish those
components only. They do not compile the OpenBSD-only adapter or establish actual
OpenBSD full signed status, credential/kernel/thread/FD observations, clock-domain
agreement, compiler containment or installed-source authentication.

Still required in this same batch: signed installed base/patch/reboot/kernel/source/
include/tool/Go/account closure; complete source composition and dependency/ELF/
authenticated tool-alias guards; consumed one-shot entry and independent VM permit;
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

Implementation and final source-bound checks are recorded below before publication.
