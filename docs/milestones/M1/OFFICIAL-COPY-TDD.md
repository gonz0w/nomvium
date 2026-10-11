# Authenticated official source-copy integration

Status: scoped M1 research Test Design with [candidate-specific native evidence](../../testing/official-source-copy.md). Refs
[Nomvium #54](https://github.com/gonz0w/nomvium/issues/54), parent
[probe acceptance #22](https://github.com/gonz0w/nomvium/issues/22).
Requirements: PROBE-01 and PROBE-08 in the
[Test Design](UDP-PROBE-TDD.md#required-observations), with the
[probe EDD](UDP-PROBE-EDD.md) as design authority. The existing isolated M1 research authorization
applies; production mechanisms and performance budgets require separate adoption.

## Admission and scope

Run `tools/dns-lab.py --official-source-copy` from a clean committed candidate.
The disposable patched OpenBSD 7.9 AMD64 guest must first pass the independent
27 stock protocol/security cases. Then reuse every installed-key authentication,
tampered-signature rejection, bounded full-source reconstruction and private
uninstrumented compilation check from the existing source/build capabilities.
Source preparation inventories all 658 selected files and modes; private compilation
builds all five binaries using unchanged base tooling and wrapper configuration.
This mode adds no stock/rebuilt serving comparison; the separately recorded serving
control remains authoritative for that coverage.

The adapter copies the authenticated `usr.sbin/unbound` subtree into a separate
owned candidate. Its reviewed [public fixture identities](../../../tools/official-copy-fixture.json)
come from independent checksum-pinned release extraction and exact official patch
023 application. Full sorted relative-path/file-content and path/type/mode hashes
are mandatory, alongside six independent pre/post file hashes and a patch digest.
The original has 413 regular files and 9,589,459 bytes. The candidate has the same
files/modes and 9,589,843 bytes. Every one of the six designed targets receives
only the same 64-byte C comment. This exercises the six-target checker and private
copy contract; there are no actual probe placements or executable semantics, and
the comment candidate is neither compiled nor run.

The outer capability remains mode `0700`. Its extracted `patched` and
`patched/usr.sbin` ancestors are set to `0755`, as required by the reviewed path contract;
authenticated source file/subdirectory modes are unchanged. Copier admission
requires native OpenBSD AMD64, root ownership and the exact fresh capability
namespace. Normal portable Go verification explicitly skips native admission.

## Observable cases

The native Go test has one parent and eleven subtests (12 required passing nodes):

| Case | Observation required |
| --- | --- |
| accepted | Complete separate candidate matches the independent full-content/mode oracle; original remains unchanged and a target inode is distinct. |
| patch-tamper | Digest rejection before candidate creation; full original postcheck succeeds. |
| link / mode / drift | Each independent clone fails source admission; no output is created and unchanged state for that rejected clone is unproven. |
| entry / file / tree budgets | Each independent clone exceeds the intended adapter bound and fails before creation. |
| before-create | Declared interruption after validation creates no output; original postcheck succeeds. |
| after-four-writes | Declared interruption before the fifth write retains exactly four independently inventoried files/bytes, reports incomplete/zero accepted tree and passes original postcheck. |
| candidate-drift | A post-copy mutation is independently observed and rejected, with full progress retained but no accepted tree; original postcheck succeeds. |

All rejection inputs are independent owned clones; no test mutates the authenticated
original, release control or unchanged private-build control. The protected original
is independently inventoried after every rejection and again at the end. Partial
output remains available to the in-process oracle until owned fixture cleanup;
the host retains progress receipts and failed logs, not a publishable partial tree.
The host parser requires exact case/test coverage, typed complete receipts, one
native process identity, matching parent/root IDs and observed reaping. Failed,
skipped, duplicate, missing, unexpected or forged records cannot qualify the chain.

## Bounds, postconditions and teardown

Existing adapter bounds remain 2,000 members, 16 MiB per file and 32 MiB per tree.
The native copy test has a 180-second Go timeout and the existing 300-second direct
child watchdog. Its per-file native limit is 32 MiB (65,536 512-byte blocks),
observed directly with `getrlimit` before testing, so fixtures can exceed the
adapter's 16-MiB file budget. Other bounded commands retain their 2-MiB file limit.
The copy log is separately checked below 2 MiB and complete transport below 32 MiB.
No subprocess children are created by the copy test. The fixture exports bounded
partial logs on rejection, reaps the copier and removes its owned source/input
namespace, including accepted, rejected and partial candidates. Existing builder
process-group checks and independent QEMU PID/group teardown remain required.

After copying, full release/patched source inventories and all five private built
artifact size/hash receipts must equal their pre-copy receipts. Before/after hashes
must match for copier, extractor, builder, signify, patch, three stock programs
and all eleven base build tools. Compiler headers/static libraries are checked by
the existing builder before/after compilation; they are not separately inventoried
after copying. The host verifies source-input and base-image retention too.

Portable host parser regressions test provenance, cleanup, original/build drift,
partial/unproven-state promotion, identity/mode/type/count forgery, test/framing
coverage and transport bounds. The Go suite, race checks and bounded patch-parser
fuzzing remain separate from native execution. Native evidence must name the exact
committed candidate, input hashes, raw artifacts and independent teardown result.

This outcome does not qualify six actual placements, native emitter/default hooks,
collector authentication, packet correlation, matched interventions, historical
EOF/SERVFAIL causes, backend adoption, load/soak, M1 or personal-use stability.
The next placement slice remains [#55](https://github.com/gonz0w/nomvium/issues/55)
and is blocked until #54 is reviewed and merged.
