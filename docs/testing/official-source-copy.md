# Authenticated official source-copy evidence

This scoped M1 research outcome implements
[issue #54](https://github.com/gonz0w/nomvium/issues/54), within PROBE-01/PROBE-08.
The [Test Design](../milestones/M1/OFFICIAL-COPY-TDD.md) defines admission, bounds,
rejections, failure receipts and cleanup. Actual placements remain
[#55](https://github.com/gonz0w/nomvium/issues/55); the broader
[probe gate #22](https://github.com/gonz0w/nomvium/issues/22) remains open.

## Candidate and independent controls

On 2026-10-10, fresh disposable native run
`af66078b-8f00-4858-9bb7-3479c1698f56` executed clean signed candidate
`7c5b93816682c40595051162c3b2f6ea7d3e4d53`, tree
`953ff408184954a6150243039ba64c28c2918c77`, based on
`8d85a7405c04bf2cf45369f8631aec1cd0fd3b9f`.
Native command: `.tools/venv/bin/python3 tools/dns-lab.py --official-source-copy`.
The runtime was patched OpenBSD 7.9 AMD64 in the restricted QEMU fixture, using
2 virtual CPUs, 2 GiB RAM and TCG. Official patches 001–034 were authenticated
and installed offline before a verified new boot; stock Unbound was 1.26.1.

All 27 stock protocol/security cases passed. Native installed-key signify checks
verified the release manifest/archive and official source patch 023. Both altered
signature controls were rejected. Private extraction and exact native patching
reconstructed the complete 658-file source selection with full content/mode
inventories. Base clang/LLD 19.1.7 and the unchanged shipped wrapper/configuration
built all five private binaries. Existing source/build input, feature/library and
owned command-group checks passed before the separate copy stage.

The original 413-file Unbound subtree contained 9,589,459 bytes, sorted content
SHA-256 `5c578ca91b18994d2793b2acb5c310d01ff28cdd5b3a7b36c0b0500d7f7b0d47`
and mode SHA-256 `86ca781737925af899ad530cc724c31d6a932097623ea3715f5e730a5650c0b7`.
A separate owned candidate preserved every file/mode and added the same 64-byte
comment to each of the six designed targets: 413 files, 9,589,843 bytes, content
SHA-256 `b1c97169c21aaff11ca3f1dc8369b25c560c3071438ad2ea90da135b719e7d79`.
Mode identity stayed unchanged and a target inode was independently distinct.
Patch digest `5914d89afd24d137ea2531f2b98d567332b70560de1efbb07d5524724b8ee660`
and six pre/post identities are pinned in the
[reviewed fixture](../../tools/official-copy-fixture.json). There are no runtime
probe placements; this comment-only candidate was not compiled or run.

## Rejections and retained uncertainty

All 12 required native parent/subtest nodes passed, with no skips. Ten independent
rejection clones exercised patch tamper, link, mode, content drift, member/file/tree
bounds, interruption before creation, interruption after four writes and post-copy
candidate drift. The authenticated original and unchanged build were not mutation
inputs. Native full original checks passed after every rejection and at the end.

Early link/mode/drift/budget rejection receipts report no candidate creation and
`OriginalUnchanged=false`: unchanged state for those rejected clones was not
established. Patch tamper and the declared before-create interruption had full
original postchecks and no output. The four-write interruption retained exactly
four independently inventoried files/bytes before cleanup. Post-copy drift retained
all write progress but rejected the independently changed candidate. Every rejection
reported incomplete state and a zero accepted tree; no partial candidate was promoted.

Full release/patched inventories and all five private artifact hashes/sizes were
unchanged after copying. Before/after hashes matched for copier, extractor, builder,
signify, patch, three stock programs and all eleven recorded base build tools.
Compiler headers/static libraries were checked around compilation, without an
additional after-copy inventory. The copier's native PID/parent/root identity and
reaping were checked. Owned source/input/candidate paths were removed, all source
inputs/base image remained unchanged, and independent VM teardown passed.

## First failed attempt remains failed

Run `9aca0d15-be20-497f-a8bb-bea9247c783c` executed signed candidate
`2b738dcbf4acd56419bfeda120c659e4430b7edf`, tree
`d1ed0e4e1ee26b13175128e466d23bbe04940f54`. Authentication, reconstruction and
private compilation reached native PASS markers, but the overall copy gate failed.
The admitted source's intermediate `usr.sbin` ancestor retained private mode `0700`;
the adapter correctly rejected it. The inherited 2-MiB per-file limit also prevented
creating the oversized file/tree rejection inputs. The original failed report has
SHA-256 `c6a3b6b6a14f0d559f1e9fed9589e24385eef56d104855c566d6fd235d484082`;
full capability log `78382b49c2db723928f8d7d1e540baf231fcc726dcc8896a9c66050c1b67eb29`;
copy test log `1c077cbb0b3bae9d3f01c336646eca8ba24db2e9fd70844ce8bc5cafeaa965ad`.
Owned paths were removed; host input/base retention and supervisor teardown passed.
PID/process group 86988 were independently absent. Raw files and the overall failed
report remain unchanged in that ignored run directory. Its supplemental receipt has
SHA-256 `782e0e49fa6e17e6a24d7606eb0246b1cc29d93cfb79aca3941f5eb37055b7c5`.

The signed correction sets both non-selected ancestors to the reviewed mode,
separately supervises the 2-MiB log cap, and admits a 32-MiB fixture file limit.
The repeat measures that actual limit with `getrlimit`; original selected modes
and all adapter bounds remain unchanged. This fix does not turn the first failure
into a pass or alter earlier DNSSEC, continuity or serving findings.

## Retained artifacts and portable verification

The ignored run directory is
`.tools/dns-lab-runs/af66078b-8f00-4858-9bb7-3479c1698f56` in the isolated
`official-source-copy` worktree. It retains full raw source/build/copy logs,
extracted evidence blocks, helper binaries, bounded failure/progress receipts and
the overall report. Fixture credentials remain ignored and are not shared.

| Artifact | SHA-256 |
| --- | --- |
| `report.json` | `cc829a6fce61f96ad00e51ee8179cb923f29aac9586ade2d222fa501bf74f139` |
| `teardown.json` | `82af90c9441421b8ee6257061240b7907ca9ce79603c7ed188901ef132413095` |
| `official-source-copy.log` | `4d1574715e3fd84c849909a5de9251dcd337bb535722aab0e385ae2838603337` |
| `official-source-copy-tests` | `e7d211da8053e78f1a9f751b6e82b10cb0edda66ec98eafd582b019c1992481e` |
| `official-source-copy-evidence/official-copy.log` | `b5df2dc0fbef51b98206cf61ff07090700170b197046e9d797a1a5c3bbb35d39` |
| `official-source-copy-evidence/official-copy-profile.tsv` | `f5433633daa66a0620eb138b569f8d693c174742ae60a2138468b60ad897846c` |
| `official-source-copy-evidence/copy-patched-after.log` | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| `official-source-copy-evidence/copy-release-after.log` | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `official-source-copy-evidence/copy-build-after.tsv` | `397dad28b12fa70e6c6705979c849e1d0b96dcf86244985dffa25c1b3c4fa5cd` |
| Supplemental native receipt index | `ce30f9c0335fd2d81812ba252d82adcf9ea2d123258bdbc7973e69e7023175fd` |

PID/process group 92347 were independently absent after teardown. The native
process measured a 33,554,432-byte per-file limit; the interrupted four-write
candidate contained 1,480 bytes, independently inventoried before removal.


Clean-candidate `make verify` passed 186 Python regressions, Go behavioral tests/vet,
repository/link/configuration checks, ShellCheck, Gitleaks and OpenBSD cross-builds.
The package race check passed. Three-second bounded `FuzzPatch` testing completed
198,851 executions without failure. Portable native admission was explicitly skipped;
those checks do not establish OpenBSD support. The first portable verification
attempt was blocked by sandbox loopback restrictions; the full permitted repeat
passed and both logs remain retained. The ignored portable evidence index has
SHA-256 `4187d019dbb778608f87a51172a3d280c773c1e7e0fbc2ac019fd6caffb06527`.

A subsequent documentation-only commit records these receipts without rerunning
or rebinding the native candidate/tree. Checked implementation inputs stay identical.
This outcome does not qualify actual placements, candidate execution, native default
hooks/emitter, collector authentication, packet correlation or matched interventions.
The separate stock/rebuilt serving evidence and all prior failed/skipped reports
remain authoritative. Historical EOF/SERVFAIL causes, production patch adoption,
backend decisions, load/soak, M1 and personal-use stability remain unresolved.
