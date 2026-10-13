# Native stopped-profile meaning review packet

Scope: [#153](https://github.com/gonz0w/nomvium/issues/153), under
[#55](https://github.com/gonz0w/nomvium/issues/55), broader
[#22](https://github.com/gonz0w/nomvium/issues/22). This is an authorized isolated
M1 source/design review, dated 2026-10-12, before implementation. Requirements:
LIMIT-02/LIMIT-04–LIMIT-05 / CONTROL-03 / PROBE-08 / M1-01 / M1-09.
The [constructor packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md),
[capability design](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md) and
[resource-profile design](../milestones/M1/NATIVE-RESOURCE-PROFILE-TDD.md) remain
parents. [GitHub](../milestones/github-roadmap-index.md) owns live status.

Merged [resource ABI PR #152](https://github.com/gonz0w/nomvium/pull/152), canonical
`c6cb927dc739d43d89dae4d983b45a2d3164f37b`, supplies unwired resource facts and
synthetic portable checks. [Metadata layout](../testing/metadata-abi-producer.md)
and [wait/signal facts](../testing/wait-abi-producer.md) also remain unwired,
native-uncompiled prerequisites. Layouts and numeric facts alone do not establish
flag meanings, a stopped profile, native ownership or safe trace attachment.

## Source identity and authority

Read-only inspection retained ten official kernel/header reference files at commit
[`21612d574e55a35b18163a15163dd95c2f2db152`](https://github.com/openbsd/src/commit/21612d574e55a35b18163a15163dd95c2f2db152), whose
reference commit date is `2026-10-12T19:35:00Z`. This is a later reference tree,
**not the installed OpenBSD 7.9 release/patch tree**. HTTPS retrieval and exact
hashes identify reviewed bytes; neither authenticates installed kernel semantics,
release keys, an include closure, compiler artifacts or native execution.

The four userland files were streamed from the previously reviewed OpenBSD 7.9
`src.tar.gz`: 204,451,355 bytes, SHA-256
`fb305c553059b48e8ee64539f392b783cb38a67865823f6f6a94f3b220a1268b`.
The print.c/ktrace.c digests reproduce the constructor packet's existing review;
subr.c and ktrace.h extend this review to the actual facility selector. The archive's metadata
was checked unchanged. Userland and reference kernel files have distinct provenance;
do not combine them into an installed release claim. No files were patched.

Each selected source is <=262,144 bytes; no archive member was extracted to a
runtime tree or executed. The retained ignored audit script has SHA-256
`d4636c8f1c4a1cb2c4a02157920556ed1b1f890e18a0ec0e56590c6ab0e2ee3d`.
It checks all fourteen local reference digests and re-streams the four userland members
against the original archive. Source snapshots, manifest and audit logs stay in the
ignored operation journal; only source identity, paraphrased findings and design
are committed. The exact audit candidate/log identity is recorded below after
clean signed verification. No borrowed installed/native receipt is produced.

| Reviewed file | Bytes | SHA-256 |
| --- | --- | --- |
| [sys/sys/proc.h](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/proc.h) | 25679 | `585439bacd8157fcc856c6b9f01450b9057976e409d8f932bf2dcff9a22d792d` |
| [sys/sys/sysctl.h](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/sysctl.h) | 41206 | `f7b6e6f36cf847837cd415a6b7ac8a241cc53eb4dfd0ec5620dde6fa6783fbe2` |
| [sys/sys/ktrace.h](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/ktrace.h) | 7917 | `0d99b9545eb80a63f5fb6f4e91ffd9ae59a7c4587257d4a5c9bb30864a682aaf` |
| [sys/sys/pledge.h](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/pledge.h) | 5879 | `57eda7ef5c79c2e1f7afa822110dc6b9ab5b877461e42668c2d534fc4775bde3` |
| [sys/kern/kern_sysctl.c](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_sysctl.c) | 74336 | `9742d0a908ee870e1cb67fd795bce18c61766b747648ea4482c66a24e55c80f2` |
| [sys/kern/kern_sig.c](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_sig.c) | 61903 | `38ae5d00a01ef82df86e7aeeb0abc7e3290a246106c579bbb24f82a43775679b` |
| [sys/kern/kern_exit.c](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_exit.c) | 23222 | `77159e412a9a679b4cb9d2d718e2178e9202416a464372f6487f1d63397c9a6c` |
| [sys/kern/kern_pledge.c](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_pledge.c) | 41924 | `0d73ac5f2e792968f94ebd8de0c3e465c5711072c4cbb0ba9cfec2d07060583d` |
| [sys/kern/kern_ktrace.c](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_ktrace.c) | 17187 | `555102331ccedb1ab386f1b5fd6df834888c62e7ab176ef63b3136edd119e8f0` |
| `bin/ps/print.c` (pinned userland) | 17243 | `1ca17e9d92fb04ff7185af1a7827535fcb5f236ea0c19c68283e4f50f40fc770` |
| `usr.bin/ktrace/ktrace.c` (pinned userland) | 6375 | `8cbf83c48f2976161b261e0508e551bf7d5fa753e711eceadfe359e8fe176529` |
| [sys/kern/kern_prot.c](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_prot.c) | 27952 | `a80ddeb503cd62d9148ac660fcfca15f373f729e8974fb62fdaecf5a0b63f10f` |
| `usr.bin/ktrace/ktrace.h` (pinned userland) | 2060 | `becc21de62e2f3a86d349dc430ec8c916e4030b358de4494473356fa7f7c56fd` |
| `usr.bin/ktrace/subr.c` (pinned userland) | 2666 | `2a1078c8da7c2de21ab060f005ca40a6dc5370904e16c91817e89d91228dfc3c` |

## Independent domains and chronology

Keep the metadata reader's separate unsigned domains:

| Field | Meaning source | Required interpretation |
| --- | --- | --- |
| `p_stat` | proc.h S* states; kernel process/thread selection | Numeric state, independent of ps presentation. Require compiled SSTOP plus actual owned raw SIGSTOP and exactly one independently observed thread. Process state aggregates threads; it cannot prove a single-thread profile. |
| `p_flag` | proc.h P_* | Thread flags. Signal suspension, scheduler state, tracing recursion and thread identity are different meanings. Never apply PS_* masks here. |
| `p_psflags` | proc.h PS_* | Process flags. Chroot/pledge, credential history, stop/wait bookkeeping and ptrace are separate meanings. Preserve all 32 bits. |
| `p_eflag` | sysctl.h EPROC_* plus actual filling path | Exported metadata flags; declarations alone do not prove which are filled. Do not substitute PS_CHROOT for an extra flag or infer flags from a suffix. |
| `p_pledge` | pledge.h and kern_pledge.c | Complete unsigned64 promises, checked against compiled stdio and independently observed names. Named output can omit unknown bits. |
| `p_traceflag` | ktrace.h and kern_ktrace.c | Full unsigned32 collection/root/inheritance flags; independent of PS_TRACED. Negative signed displays never mean zero or absence. |

The inspected [stop path](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_sig.c) sets the stopped
process flag and clears transitional stopping/waited/continued flags when the
whole process finishes suspending. Its stop event wakes the parent. The
[wait path](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_exit.c) marks a consumed ordinary stop
as waited when WNOWAIT is absent. Consequently the snapshot phase follows the
Go owner's actual stop wait; it must not use a pre-wait flag profile. Subsequent
SIGCONT clears stop/wait bookkeeping. These are reference findings, not proof
of actual installed status agreement, settled scheduling or a native event.

The native packet must establish the exact installed stopped profile after the
sole Go stop owner consumes SIGSTOP. Require independent compiled state/flag
constants, raw C/Go agreement, installed source-path review and actual metadata
observations from the owned object. Transient scheduler flags cannot be silently
added to an allowed mask to make a failed observation pass. Repeated observations
still do not establish continuous root-actor protection or process atomicity.

## Source findings that constrain admission

The [credential-changing source](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_prot.c) sets PS_SUGID
while updating setresuid/setresgid credentials. The probe intentionally drops all
real/effective/saved IDs. PS_SUGID therefore cannot by itself diagnose retained
root authority; PS_SUGIDEXEC describes a different history. Require all six
independently read IDs to equal the admitted nonzero account and zero supplementary
groups. Do not permit changed credentials merely because a historical flag is allowed.
No detailed installed allow-mask is adopted by this reference review.

The [metadata filling macro](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/sysctl.h) sets EPROC_LKUNVEIL
when pledge is active and the unveil promise is absent, even without any unveil
paths. Its ps formatter emits `u`/`U` only when EPROC_UNVEIL is also set. Thus an
unveil-lock bit can be present while neither suffix appears. Reject actual unveil
settings for this empty-root probe, but do not treat the lock bit alone as proof of
unveil paths or infer zero extra flags from a missing suffix. This is a reference
relationship to qualify on the installed inputs, not an observed 7.9 result.

EPROC_SLEADER is declared in the inspected reference header, and the pinned
formatter would emit `s` if that bit is set. The inspected FILL_KPROC/fill_kproc
path does not set it; fill_kproc separately obtains p_sid from the session leader.
This finding is limited to that reviewed path, not all kernel/userland producers.
A declared macro or PID==SID cannot fabricate an exported bit. The installed
source/read gate must settle its behavior before selecting the expected state
string or extra mask. Missing session-leader presentation cannot waive exact
owned SID/PGID/PID identity. No base ps/kernel patch is proposed.

The [kernel metadata path](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_sysctl.c) aggregates a
process state across threads. SSTOP and a matching PID are insufficient alone;
retain the separate ps -H one-thread job and the owned stop event. Likewise the
p_flag of the selected thread does not replace a complete thread census.

## ps state presentation

The pinned printstate routine first selects `T` for SSTOP. Suffixes are appended
in the following order; none is an unordered set or a substring match:

| Order | Suffix | Source predicate |
| --- | --- | --- |
| 1 | `<` or `N` | Nice value below or above NZERO. |
| 2 | `X` | PS_TRACED (ptrace). |
| 3 | `E` | PS_EXITING set with PS_ZOMBIE clear. Absence does not exclude a zombie. |
| 4 | `V` | PS_ISPWAIT. |
| 5 | `K` | P_SYSTEM. |
| 6 | `>` | Non-system RSS exceeds the displayed soft RSS limit comparison. |
| 7 | `s` | EPROC_SLEADER. |
| 8 | `+` | PS_CONTROLT and process group equals terminal foreground group. |
| 9 | `p` | PS_PLEDGE. |
| 10 | `u` or `U` | EPROC_UNVEIL, with locked variant selected by EPROC_LKUNVEIL. |
| 11 | `c` | PS_CHROOT. |

The runnable CPU suffix is appended only for the runnable presentation, so it
cannot qualify this stopped fixture. Neither literal `T` nor arbitrary `T...`
acceptance is sufficient. An installed, reviewed profile must fix the complete
expected string: `p` and `c` are required, and `s` is conditional on the actually
qualified exported flag path. This review does **not** admit either `Tpc` or
`Tspc` as an installed result. Unknown, duplicated, missing, reordered or contradicted
suffixes reject future admission. Nice/RSS/terminal suffixes reject this fixed
profile; they must not be ignored or attributed to harmless whitespace.

Only outer ps column alignment whitespace may be handled by the fixed row parser;
embedded tokens, extra rows and diagnostics fail. The constructor's unchanged
fixed identity/state vector remains sufficient for that observable suffix rule;
do not add new helpers or exceed the reviewed budgets. It does not expose all
predicate operands, so no general-purpose ps state reconstruction is claimed.
Kernel flags separately exclude ptrace, system, exiting, zombie, embryo, trapped,
continued, thread-only and incomplete stop states even when ps omits a warning.
The installed implementation packet must define precise required/allowed masks
with a source explanation for every allowed bit and reject every unexplained bit.

## Pledge and trace boundaries

The fixed producer requests `pledge("stdio", NULL)`. Require PS_PLEDGE and exact
compiled stdio promises, with the separately owned names job reporting only stdio.
Do not normalize the kernel value to a named subset or silently mask unknown high
bits with PLEDGE_USERSET. The reference header discusses internal bits outside that
mask; installed changes need explicit reviewed treatment, not a broadened default.
Pledge/read results never prove all syscall behavior or a production privilege boundary.

The pinned ktrace utility delegates `-t` selection to the reviewed subr.c getpoints
routine: `c` selects syscall and return, `u` USER, and `i` general I/O. Its installed
binary/include/source closure must still be reviewed in the native gate.
The existing fixed `-a -t cui -f RAW -p PID` contract means syscall **and return**
collection, USER and general I/O. Expected post-attach flags therefore comprise
KTRFAC_SYSCALL, KTRFAC_SYSRET, KTRFAC_USER, KTRFAC_GENIO and KTRFAC_ROOT, using
compiled installed constants. These are distinct single-bit facts within the trace
domain; no guessed numeric mask is recorded here. Before attachment and after
owned-file clear require zero trace flags.

The inspected [kernel trace setter](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_ktrace.c) strips
caller-supplied root authority and adds KTRFAC_ROOT when the setting caller is
privileged. Its root bit describes the setter; it does not prove the target remained
root. No inheritance, descendant, group or extra collection bits are permitted.
KTRFAC_INHERIT, KTRFAC_MASK and the other selected facilities are independently
compiled meaning facts, not authority from a banner. All p_traceflag bits must
match exactly. PS_TRACED is ptrace and remains forbidden while this ktrace
collection is active. USER capability being enabled does not permit any USER record
from this producer: admission still rejects such a record. File clearing and trace-zero
checks remain owned, bounded operations, not success inferred from a mask alone.

## Next implementation and qualification slices

1. A bounded inert meaning exporter/shared codec issue fixes its private grammar
   before coding. Export compiled S* states; named P_*/PS_*/EPROC_* flags needed
   to explain allowed and forbidden profiles; stdio/user-set pledge facts; and
   selected trace facility/root/inheritance/mask facts. Use separate domains,
   canonical unsigned values, full-width pledge bits, unique ordered keys and
   fixed line/batch caps. Single-bit values are distinct within their own family;
   equal values across unrelated families are legitimate. Aggregate masks are
   checked as masks, not falsely required to be single bits. State values are
   distinct and fit the metadata state width. Original-bound parsing and full
   independently authenticated expected-fact comparison precede any conversion.
   The source must remain inert: no PID, live read, signal, wait or caller authority.
2. Separately implement/qualify independent native command and completion owners,
   including the bootstrap compiler path, within the constructor's existing bounds.
   No new native helper may run under unqualified ownership. Existing host ownership
   tests and prior compiler receipts cannot qualify a new native owner.
3. In a fresh restricted disposable guest, authenticate actual installed source,
   release/patch/include/tool/compiler/artifact/kernel identities and record the
   exporter constants. Review installed filling/stop/wait/privilege/pledge/trace and
   ps/ktrace support paths against this packet. State the required/allowed masks,
   source rationale for every bit, actual ps string and Go raw-status agreement.
   Incompatible meanings, missing flags, unexpected transitions or unclear provenance
   fail preparation; preserve originals and review a changed candidate separately.
4. Only after those prerequisites, implement the original-bound profile adapter
   and constructor/snapshot/FD/trace guards. Use the existing seven jobs before/after
   attachment and finite budgets. No exporter-to-profile adapter or admission API is
   approved merely by producing constants. Collector/envelope/export/failure admission
   and the fresh eight-arm native sequence remain further bounded outcomes.

Future behavioral cases include swapped field families despite equal numeric bits;
unknown/reserved/high bits; narrowed signed trace/pledge values; pre-wait versus
consumed-stop profiles; zombie without `E`; ktrace with ptrace absent/present; root-set
tracing with nonroot target; unveil-lock without unveil paths; declared-but-unfilled
session flag; credential-history bits with saved-root/changed IDs; process SSTOP with
multiple threads; all missing/extra/reordered suffixes; all trace facilities plus
inheritance/root disagreement; and altered original/expected facts. Parser fuzzing,
race checks and actual native agreement remain implementation/qualification gates,
not tests executed by this documentation-only packet.

## Limits and retained history

Existing codecs, classifiers, helper sources, validators, owners and callers are
unchanged. The source findings are review constraints, not adopted runtime masks or
OpenBSD native results. Full installed ABI/resource/process/FD/trace/ownership,
bootstrap/constructor, collector/envelope/admission/export/failure, fresh eight-arm,
#55/#22/#53/#56/#57, historical EOF/25/460 SERVFAIL, security/recovery/load/soak,
backend/stability and explicit personal-use acceptance remain open. No base/resolver
patch, dependency, Actions, native fixture, service or live-system change is made.
Removing this packet requires no runtime migration. Previous failed/skipped originals
and portable receipts remain bound to their original candidates.

## Clean source-review candidate receipt

- Executed clean signed packet: `c9f67064804fe53a543bfaee0dd877644b485b8e`.
- Executed tree: `60275d03f2806ee5c250d1f17cf7a029f8b428a9`.
- Resolved main base: `c6cb927dc739d43d89dae4d983b45a2d3164f37b` (merged resource ABI PR #152).
- Actual PR title: `docs(lab): review native stopped-profile meanings`.
- Host: `Darwin 27.0.0 arm64`; `go version go1.27.1 darwin/arm64`.
- Check window: `2026-10-13T00:26:47.901968+00:00` through `2026-10-13T00:28:12.728084+00:00` UTC.
- Native execution, installed-profile/ABI/ownership/constructor qualification: **not run**.

The retained source audit
`.tools/venv/bin/python3 .tools/source-audit.py` passed all fourteen bounded
reference-file digests and the unchanged pinned userland archive, including the
four streamed userland members. This reproduces reviewed source identity only;
reference files are not installed release/patch/header/kernel authentication.
No native helper, capability child, compiler artifact or new runtime was executed.

Clean `make verify` passed repository content/configuration/license/links, pinned
Actions checks, ShellCheck/Gitleaks, 305 Python behavioral/regression tests, Go
fmt/vet/tests and configured OpenBSD/amd64 Go cross-builds. The existing host tests
retain their own portable scope. No new behavioral/race/fuzz test is claimed for
this documentation-only packet. Prior receipts remain bound to their original
candidates; cross-builds do not establish native support or execute the C sources.
Every contributor SSH signature and matching author DCO passed independently.
The canonical prerequisite is GitHub-verified with matching author DCO; separate
local GPG verification passed using the previously inspected official GitHub public
key in an isolated ignored keyring. Its fingerprint is
`968479A1AFF927E37D1A566BB5690EEEBB952194`, public-key-file SHA-256
`6e8af687f60cf3f403151c8fb1b26e95e6f9e424ca60cc8f3787bd4466a3ef84`.
The initial sandboxed public-key import exited 2 before local verification; the
separate corrected import/verification passed with required execution permissions.
The initial observed exception remains in tool history and an ignored summary;
original captured import stderr was not retained, so that summary is not raw output.
This was not a candidate test failure or native result. GPG's unknown web-of-trust
warning is retained; cryptographic verification is distinct from identity policy.

Executed audit inputs:

| Input | SHA-256 |
| --- | --- |
| `.tools/source-audit.py` | `d4636c8f1c4a1cb2c4a02157920556ed1b1f890e18a0ec0e56590c6ab0e2ee3d` |
| `.tools/source-review/manifest.json` | `667ca48d1ab0cf5e64b964bf9afffec3532da3ea299929f5cd9363a3b5383e4f` |

Private retained check-log SHA-256:

| Check | SHA-256 |
| --- | --- |
| `signature-c9f67064804fe53a543bfaee0dd877644b485b8e` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `source-audit` | `6a7382d2c7480f12c6db905138e2a1071282f9b7c715cd1f644dbcb025140386` |
| `repository` | `1917c1af882852ffa7dc1a6635c9b2ce2ad33642bfae42008b2c724b7b37d54f` |
| `canonical-merge-verify` | `516c07138d204f8ec8fbb46a3e19e38cdb186a7e0cc0f227d8a2c9e42f465557` |

Only six documentation files changed from the merged prerequisite. A later signed
receipt-only descendant changes this document; final clean-head make verify,
full-range contributor signatures/DCO, unchanged audit-input hashes and exact final
head/tree/base/title are separately retained in the review PR. No source byte,
validator, process owner, helper/caller or original native artifact was changed.
Product staticcheck/govulncheck, installed/native security/process/FD/trace/resource,
load/soak/browser/recovery/release/personal acceptance remain unrun or incomplete.
No patch, dependency, service, deployment or live-system change is supplied.
