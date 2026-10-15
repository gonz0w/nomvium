# Official input root for generated native-bootstrap images

Status: Accepted for scoped disposable research by maintainer merge of
[PR179](https://github.com/gonz0w/nomvium/pull/179), canonical commit
`5aab126efe7622bbbca062b1ba16dbef2100c432` (reviewed tree unchanged).
Date: 2026-10-14. Decision owner: Cam.
Scope: disposable M1 research under
[#177](https://github.com/gonz0w/nomvium/issues/177).
Evidence: [authenticated input audit and exact failed native receipts](../testing/bootstrap-input-authority.md).
Implementation/Test Design: [generated-input provenance amendment](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md)
and the [reviewed complete bootstrap contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md).

## Context

OpenBSD's stock boot scripts randomize loader, libc, libcrypto and kernel images.
The read-only audit authenticated the signed release/patch assets, then rejected
installed generated objects. The precise libc receipt shows stable held-file and
route metadata with same-length different content. Neither that difference nor a
matching candidate digest establishes how generation happened.

The original general experimental VM comes from the pinned anyvm builder image. Its checked
image digest identifies the fixture; the current harness does not establish the
complete official installation and generation lineage needed for compiler/runtime
admission. PR179 reviewed and adopted the official input-root decision below.

## Accepted research decision

Use official signed installer media and selected sets as the input root for the
cold-bootstrap qualification fixture. Preserve independently owned construction,
fixed boot/configuration, complete signed patch/source/tool/object lineage and
verified teardown. Treat the resulting disk as an input artifact with provenance.

Each fresh qualification VM must independently establish its actual boot and
running-kernel binding, stock relink completion, candidate-specific held runtime
images, current source/ABI/input agreement, accounts/writers and restricted
once-only entry. Authority comes from that controlled chain and actual VM/owner
instance. Observed hashes identify the final candidates and detect subsequent
drift; they do not become upstream signatures or transferable execution permits.

Keep strict release-byte comparison for directly installed inputs. Only fixed
paths with a complete generation chain may use that additional admission path.
Missing, changed or uncertain facts stop the bootstrap before project compilation.
The same signed UID 21/writable-directory facts require independent writer/account
qualification; do not normalize the installed metadata to make it pass.

The associated Test Design specifies the exact boundary and observable negative
and positive gates. The selected installer digest is traced to the independently
verified amd64 release manifest. The subsequent construction evidence records
measured pins and an actual stock installation artifact; the complete fresh
patch/boot/generated-runtime admission chain remains unimplemented. Existing time, ownership, job/process, four
compiler, cleanup and privacy limits stay unchanged.

## Consequences

PR179 merged the read-only verifier, reproducible acquisition, precise refusal
diagnostics, owner guards and this research decision/Test Design. Maintainer
adoption authorizes scoped implementation and qualification of the new input
chain; it does not accept a generated image or close #177. The subsequent
[official installation construction](../testing/bootstrap-input-construction.md)
supplies candidate-specific input-artifact evidence only.

The existing general DNS lab image remains unchanged for historical experiments.
The construction receipt supplies no native input factory, compiler permission, complete
bootstrap, constructor/eight-arm or broader DNS/stability/release acceptance.
Base software patches, ASLR disabling, copied/chmodded base tools and successful
placeholder guards remain prohibited. No runtime dependency, external service,
paid automation or Actions workflow is introduced.
