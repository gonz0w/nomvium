# Diagnostic resolver build-readiness source audit

Scope: [#109](https://github.com/gonz0w/nomvium/issues/109), preparation for
[#55](https://github.com/gonz0w/nomvium/issues/55), PROBE-01/PROBE-07/PROBE-08
design observations. Related: [native build/control Test Design](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md).
Date: 2026-10-11. This is a read-only host audit, not a native build or run.

## Frozen source identity

The audit read the existing public OpenBSD 7.9/official-patch-023 Unbound tree
against main `dffb9b0f1edc453eb8c725a5ad57ecf9b6699f2c`, PR #108's merge.
It reproduced the committed callback patch, manifest and normalized context exactly.
A separate exact unified-hunk applicator constructed complete candidate bytes in
memory, checking every context/deletion line and old/new count/position, then
comparing each full postimage to independent pins and generator output.
No fuzzy/offset application, output tree, native compiler or daemon was used.

| Identity | Original | Candidate |
|---|---|---|
| Regular files | 413 | 413 |
| Total bytes | 9,589,459 | 9,624,821 |
| Full content SHA-256 | `5c578ca91b18994d2793b2acb5c310d01ff28cdd5b3a7b36c0b0500d7f7b0d47` | `21b9da8163bfb88e9c45d553727b9863b83adea05bf24f8e5276073cc51041b2` |
| Full mode SHA-256 | `86ca781737925af899ad530cc724c31d6a932097623ea3715f5e730a5650c0b7` | Same |

Content identity hashes UTF-8 lines `relative-path\tfile-sha256\n`, sorted by path.
Mode identity hashes sorted `relative-path\tf-or-d\tfour-digit-octal-mode\n` lines
for every descendant file/directory, excluding root. All paths/modes and 407
untargeted files are identical. The diagnostic delta is 35,362 bytes. These
identities exclude inode/directory-root names; they are not native authentication.

The unchanged patch is 54,398 bytes, 35 hunks, 1,235 added/seven removed lines.
SHA-256: `cd8e4c8ca568b927b686fe4f5a7f84e6f4cfd2d070d5211b14674b758b2e886a`.
Embedded core: `8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`.
The [committed manifest](../../tools/research-patch/fixtures/udp-callback.json)
records all six preimages. Complete postimages:

| Target | Postimage SHA-256 |
|---|---|
| `services/outside_network.c` | `c050c957d157f3e39bb60e868aa7c324b8c4e90051c8309d6980237c9f482b9b` |
| `services/outside_network.h` | `5f47aebcbf8e8bd16dc418ecd7ef4685b148a8edb4f54eb1aa83c4d66378aaf3` |
| `util/netevent.c` | `f5a973e5360dd56ef0d53f5d897e1a9d2581d59381a703ce7218ae29d287563b` |
| `util/netevent.h` | `554bbda444e650231da6a0f6eeade091024d67f13eced612ccf026d7e1d955a6` |
| `daemon/worker.c` | `ebe2d2330c27992dcd382c229541ffe450dafb534f310570e894217294dbfe57` |
| `daemon/unbound.c` | `544653cbb02e566bc3204460dfe87d51a195dcd21efce07d42b4ec34e048ce24` |

Before/after reads retained identical content, modes, device/inode, size and
modification time for every original member. The ignored one-shot `.tools/audit.py`
has SHA-256 `c651136398c1b5c18506a470c236f0dd2c6b72379acc91ad81c081222330388f`;
`.tools/source-audit.json` retains base, identities and counts. No full public
source tree or generated build artifact is committed.

## Build and control findings

[Native build lineage](unbound-build-lineage.md) pins the unchanged BSD wrapper
and shipped configure. The existing builder uses one fixed original-source path
and one object root; it does not admit/compile this diagnostic candidate. Extend
typed admission explicitly while preserving session supervision, guards and the
base-tool profile. Replacing the original or borrowing earlier binary receipts
would invalidate the matched comparison.

The core/wrappers are embedded in already compiled `util/netevent.c`, with
declarations in `util/netevent.h`. No file/make rule is added. OpenBSD defaults use
`sys/ktrace.h`, `CLOCK_MONOTONIC` and `utrace("nv_udp", ..., 128)`. Portable contexts
and clock/trace substitutions do not prove complete resolver compilation or execution.

Patched `main` validates mode before `run_daemon`. Unset latches off; literal
`off`/`on` latch their modes; present-empty, `ON` and `invalid` must fail.
The summary writer follows `run_daemon`, before final `log_init`. Original
`run_daemon` executes per-iteration `daemon_cleanup`/configuration deletion,
pidfile cleanup and `daemon_delete` before returning. Fatal exits/forced kills
can bypass the writer; missing summaries remain failures. The writer preserves
errno and makes one stderr write attempt, whose return the caller ignores.
Process exit therefore cannot substitute for observed complete summary bytes
and a successful native write.

[Official-copy evidence](../testing/official-source-copy.md) qualified a
comment-only candidate never compiled. [Native emitter evidence](../testing/native-emitter.md)
used a standalone driver. [Portable composition](../testing/probe-composition.md)
used selected actual-body flows with injected surroundings. Each remains valid
within its candidate/scope; none qualifies this complete diagnostic resolver.

Prior stock/rebuilt direct-launch research observed reduced IDs/groups without
daemon chroot/pledge. The standalone driver's stronger confinement is separate.
New controls must match/report actual research confinement without implying
production policy. The [Test Design](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md)
specifies two native builds and ten bounded no-query controls; DNS serving,
collector and complete capability qualification remain separate gates.

## Limits

Host equality is not installed-key authentication. In-memory full-tree identity is
not native adapter admission, compilation, syscall evidence or DNS behavior.
No patch/core/decoder/ledger/native runner/runtime dependency changes here.
#55/#56/#57 and M1 remain open; historical EOF/SERVFAIL, backend adoption,
performance/soak and personal-use acceptance remain unresolved.
