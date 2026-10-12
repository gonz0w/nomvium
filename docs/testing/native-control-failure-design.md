# Native startup failure design review evidence

Scope: [design #121](https://github.com/gonz0w/nomvium/issues/121) and the proposed
[interruption/guard Test Design](../milestones/M1/NATIVE-CONTROL-FAILURE-TDD.md).
Requirements: CONTROL-03 / PROBE-08 / M1-09. This receipt covers documentation and
repository verification; implementation and native execution remain pending.

## Verified review candidate

Clean signed source `652dd8ce1e91caed503bef038059a1149d4b6023`, tree
`e8b5c57501987e551108050914cd00100b453d74`, resolved base
`7a3ffaf6937c6632a4d284009647e0dab8edc272`; actual PR title
`docs(dns): specify native startup failure qualification`. Verification ran
`2026-10-12T02:59:06.262735+00:00` through `2026-10-12T03:00:15.958161+00:00` UTC.
Only the Test Design and its milestone/roadmap/native-guide/compatibility links
changed. No Go, native shell, resolver source patch, build flag, dependency, Action,
service or live-system behavior changed. The later documentation-only receipt
commit preserves that reviewed design and every implementation input; the PR
records its final head/tree and fresh clean verification separately.

`make verify` passed 295 Python regressions, Go tests/vet, ShellCheck,
repository/link/license/configuration checks, secret scanning and OpenBSD AMD64
cross-builds. Trusted SSH signature and matching author DCO were verified separately.
No additional race/fuzz or native run is claimed for this documentation-only packet.
Cross-builds do not qualify OpenBSD runtime behavior.

| Check | Retained original log SHA-256 |
|---|---|
| signature | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| dco | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| verify | `e92b4a2400368476827652c7e67f1503b3283719047b8cf81b37cd294d0add29` |

## Review and remaining work

The packet defines post-attachment owned SIGKILL interruption, fixed 64-byte sampled
raw-guard rejection, separate original failed reports, independent failure/cleanup
admission and a subsequent fresh clean ten-control repeat. It remains proposed for
fixture review. A merged design issue does not qualify those native experiments.

Merged [PR #120](https://github.com/gonz0w/nomvium/pull/120) and its
[original traced-control receipt](traced-startup-controls.md) remain authoritative
for normal controls, including both original accidental failures. This review adds
no new native result and does not relabel those failures as intended injections.
Complete post-start resource limits remain #55; packet/emission/capability #56/#57,
profile/budget #53, historical EOF/25/460 SERVFAIL, recovery, backend adoption,
production confinement, load/soak and explicit personal-use acceptance remain open.
