# Supply chain and repository security

Require reviewed dependencies, signed canonical commits/tags, author DCO,
secret scanning, maintainer review and sanitized acceptance evidence. Preserve
licenses/provenance. Protect remote history/tags and verify remote settings before
claiming enforcement; see the [verified GitHub setup](../engineering/github.md).

Tool bootstraps use pinned URLs/digests and hash-locked Python wheels. Development
tools/caches stay ignored. Never fetch a script and pipe it into a shell. Configure
trusted signing identities deliberately; never disable signing to work around
setup. Dependency updates follow ordinary review and relevant native qualification.

Product milestones adopt focused Go correctness/security tools and parser fuzzing.
Public binary releases require tested source identity, pinned inputs, checksums,
SBOM and build provenance. Private reporting and coordinated disclosure must be
configured before publication. Base-system updates need requalification of the
affected native behavior, with retained recovery evidence.
