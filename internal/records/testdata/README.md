# Independent literal vectors

`independent.json` was produced by an independent design reviewer on 2026-10-20
using the retained BSD-licensed `oracle.py` and Python standard library. Product
tests read its literal expected bytes, digests and decisions; they never invoke
the oracle or derive expected values through the Go implementation. The retained
oracle covers three independently scoped suite models and regenerates JSON in
its own directory only if explicitly run; it is not part of runtime or tests.

All values are synthetic unbound intent. Matching bytes grant no native, caller,
namespace, peer, freshness, permission or readiness authority.
# Manual-change review vectors

`manual-preview-oracle.py` is independently authored Python, using synthetic
standard-library data without the Go product or existing fixture outputs.
`manual-preview-independent.json` retains 20 accepted previews and 16 explicitly
refused ownership transitions, both draft revisions, literal canonical output,
output SHA-256 evidence and independent counts/byte bounds. Its maximum disjoint
catalog pair produces 512 changes; a separate no-op retains 256 external records.
These are supplied-draft component facts, not current state or publication proof.

Run the oracle with `--check` to verify reproducibility without rewriting fixtures.
Product tests read the retained literals directly. The earlier R-M01 fixtures
below remain unchanged.
