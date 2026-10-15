# Connected native bootstrap implementation

One consolidated research outcome [#177](https://github.com/gonz0w/nomvium/issues/177)
under #55/#22. Ongoing work uses `codex/native-udp-capability` in the shared
#177 → #55 → #56 → #57 review batch; original receipts retain their historical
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
sources and binary are authorized. Complete source composition, native ELF/loader
admission, alias guards and real native qualification remain unfinished.

The real host compiler regression enumerates/hashes its private source and headers
before compilation. On Darwin it also selects and hashes the host SDK metadata
before compilation using the existing bounded process owner. This fixture tests
actual host `-MD` output and owned cleanup only. Its SDK selection, compiler and
synthetic authority supply no OpenBSD installation or bootstrap acceptance.

## Validation boundary and remaining work

The new host C fixture is built and owned by the existing bounded host harness.
Its capsule/registry/clock agreement and synthetic owner tests establish those
components only. They do not compile the OpenBSD-only adapter or establish actual
OpenBSD full signed status, credential/kernel/thread/FD observations, clock-domain
agreement, compiler containment or installed-source authentication.

Still required in this same batch: signed installed base/patch/reboot/kernel/source/
include/tool/Go/account closure; complete source composition, native dependency-file
holding/attestation and ELF/authenticated tool-alias guards; consumed one-shot entry and independent VM permit;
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
