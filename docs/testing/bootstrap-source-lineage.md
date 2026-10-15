# Signed source reconstruction for the installed-input audit

Scoped disposable research for [#177](https://github.com/gonz0w/nomvium/issues/177),
Refs [#55](https://github.com/gonz0w/nomvium/issues/55) and
[#22](https://github.com/gonz0w/nomvium/issues/22). Requirements LIMIT-02,
LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01 and M1-09. Authority remains the
[adopted provenance amendment](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md),
[ADR0002](../adr/0002-native-bootstrap-input-provenance.md) and
[complete integration contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md).
PR182 merged at `753e0b1ec76c844a29f63e087de5bb4d699eb746`; its known-key canonical
signature, author DCO and reviewed tree were independently verified.

## Outcome and boundary

The earlier [installed-input audit](bootstrap-installed-inputs.md) authenticated
signed source archives and patch bodies but did not interpret their combined
contents. The new source profile reconstructs the complete non-X errata footprint
and the 18 source files selected by the earlier release-source review, in memory.
It then compares eight reconstructed source headers against the independently
authenticated binary-set header inventory. Native installed comparisons follow
in the same diagnostic window. It never modifies installed OpenBSD software,
extracts source archives, invokes patch(1) or runs a guest project C compiler.

This is selected source lineage, not complete source/build dependency closure,
running-kernel/source/ABI agreement, generated-runtime provenance, writer/account
approval, installed Go authority, retained native factory or compiler admission.
All native_admission and writer_approved fields remain false. Descriptors close
after observation. The complete #177 criteria and broader gates remain open.

## Interpretation and limits

The existing two joined readers retain complete compressed SHA256, gzip trailer,
archive framing, route and original deadline checks. The source profile additionally
interprets src.tar.gz and sys.tar.gz during those same reads; the legacy
VerifyBundle and strict CheckInstalled behavior is unchanged. No cached index or
earlier serialized report substitutes for current authentication.

All 34 signed source patch bodies are parsed. Exactly 001_xserver, 020_xserver
and 032_xserver are excluded from reconstruction because this base/comp profile
installs no X sets and has no authenticated xenocara source archive. Their X-server
and libXfont2 paths remain explicit exclusions, never a successful reconstruction.
The other 31 patches apply in frozen lexical/numeric order. The resulting selection
contains 490 files and 5,171 hunks, including the affected kernel, libc, LibreSSL,
Unbound and NSD sources. It does not imply adoption of any project resolver patch.

The inert unified-diff interpreter requires canonical Index paths, identical old/new
header routes, bounded ordered nonoverlapping line ranges, exact old and new line
coordinates and every context/removal byte. It performs no search, offset, fuzz,
reverse, already-applied fallback, rename, creation/deletion or no-newline extension.
Unexpected syntax, ambiguous duplicate paths, unsupported patches or mismatch stop
the profile. Signed human instructions are data and are never executed.

Source bounds: compressed assets retain their fixed pins and 512 MiB ceiling;
expanded archive 2 GiB, 200,000 members, selected route 512 bytes, selected count
1,024, individual file 4 MiB, selected bytes 128 MiB per archive and reconstructed
aggregate 128 MiB. Each patch retains the existing 16 MiB signed-input ceiling,
200,000 lines, 1,024 file deltas and 10,000 hunks. Reads stay at most 128 KiB and
all readers join before failure returns. No parser output supplies a filesystem
target, shell argument, executable or observer PID.

A versioned ordered SHA256 transcript binds both signed source-archive digests,
all 31 signed patch digests and each selected route's source family, original hash,
final length/hash and ordered patch chain. The report exports only the aggregate
digest/counts, three exclusions and final hashes for the 18 reviewed files.
It exports no account contents or host inventory. Eight source headers (sha2.h
and sys/{event,proc,siginfo,sysctl,types,ucred,wait}.h) must match the authenticated
binary-set contents. Complete installed include/resource-header and alias checks
remain independently required by the installed audit.

The fixed host --review-sources profile permits read-only review without a VM.
The existing --prepare-audit-media profile includes the fresh source reconstruction
in its expected observation data. The no-argument native construction audit must
independently reproduce the exact typed counts, exclusions, reviewed hashes and
transcript before its direct installed comparison can pass. Missing, additional,
promoted or different data rejects the host diagnostic; equality supplies data
corroboration only. Its actual VM/owner and construction provenance remain separate.

## Test Design and evidence

The same implementation batch tests:

- Exact insertion/deletion and multiple hunks; changed context/old/new coordinates,
  offsets, already-applied input, truncation, overlap, overflow, malformed framing,
  duplicate routes, traversal, unsupported rows and expiration all reject.
- Source archive duplicate/traversal/family routes, selected links/special files,
  unsafe selected modes, missing files, compressed corruption/trailer and deadline
  failure reject before a usable lineage is returned.
- Signed synthetic full-bundle reconstruction, deterministic repeated results,
  ordered dependent patches, missing footprint, report-map independence, held asset
  drift and source/binary header mismatch. Fixture signatures use ephemeral keys;
  they establish synthetic behavior, not installed native authentication.
- Host report validation rejects changed counts, Boolean/float integer aliases,
  missing/additional fields, foreign reviewed paths, exclusions, digest differences
  and promoted native authority in either expected or guest data.
- Bounded source-patch fuzz, relevant race tests, complete repository checks and
  OpenBSD cross-build. Those gates establish their respective host/build behavior.

The initial host working attempt rejected patch-family classification: signed
020_xserver includes libXfont2 as well as xserver. The correction recognizes both
fixed xenocara families without excluding any non-X patch. The original failure
is retained in ignored source-host-working1.json/.stderr. Subsequent fresh host
working reconstruction passed 490 files, 31 patches, 5,171 hunks and 19,229,322
final selected bytes; all eight signed source/binary headers agreed. Transcript:
`52d93608b771cb80b14b2344090fef28fb8ced5f2c4f47fcb81e91aefeb3e92d`.

An independent host scratch-tree comparison used /usr/bin/patch
2.0-12u11-Apple, all 31 authenticated official diffs and fuzz level zero. Every
hunk applied without offset or fuzz, and all 490 final file results reproduced
the exact ordered transcript above. Only ignored scratch source files changed;
no installed base software or runtime was patched. This is a host reference
comparison, not native OpenBSD authentication or a tracking/runtime dependency.
Raw output remains in ignored source-reference-patch.log, with the comparison
summary in source-reference-result.json.

Candidate-specific final and native evidence follows after execution. No new
native success is claimed by these working host results. Earlier failed native
receipts, including the three 120-second machine-default audit failures and stock
firmware/startup limitations, remain preserved in their original documents.

Use the existing `make lab-bootstrap-installed-inputs` runner for the next fresh
candidate. Keep preparation 120 s, four compiler invocations/188 s, guest 1080 s,
host VM 1800 s and complete construction cutoff 1700 s unchanged. A standalone
source/installed audit does not establish remaining qualification fit. A deadline
failure stays failed and cannot resume, borrow time or authorize compilation.
