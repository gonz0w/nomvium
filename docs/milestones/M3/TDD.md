# M3 focused failure and native acceptance tests

Freeze independent literal expectations before implementation:

| Input/transition | Expected result |
| --- | --- |
| Hosts sink+mixed-case name, duplicate feed names | canonical unique name with merged source provenance |
| Complete plain feed, blank/comment lines | accepted; raw byte hash includes all input |
| Adblock, redirect hosts, wildcard, IP, bad labels, overlong line, truncated I/O | whole candidate rejected |
| Exact exception on alias name | only that exact trigger removed; target trigger retained |
| Protected private suffix or infrastructure name | no RPZ trigger, including manual block |
| Unsorted, duplicate, wrong-source, oversize or short-write run | rejected; no publication |
| Source failure after earlier runs | no accepted result; existing native policy untouched |
| Input/canonical/RPZ/record/run limit+1 | reject without unbounded allocation |
| F retired but P sees a forged override digest | no authority; P reads/enforces actual trusted rules |
| Candidate failure before Pending | last-good state retained; no native call |
| Pending commit uncertain | no native call; owner requires recovery |
| Native failure or settlement/cleanup unknown | Pending retained; next normal update refused |
| Known clean success | exact candidate/generation acknowledgement only after durable completion |
| Rollback | new generation, same validation/settlement/cleanup gates |
| Remove exact exception with a retained feed entry | restore that feed trigger without downloading feeds |
| Remove manual-only block | remove it, never turn it into feed provenance |
| Legacy effective-only/wrong-hash/unsorted retained catalog | refuse manual recompilation; current files unchanged |
| Wrong current revision/manual drift/new-manual readback failure | no sealed candidate or native publication |
| Sealed artifact handoff | consume actual still-owned readers, reject after close; no digest-selected input |

Use synthetic readers, bounded retained files and intercepted OS boundaries;
do not download feeds or execute DNS in portable tests. Include natural-scale
synthetic streaming input, multi-run merge, provenance, negative/error and race
tests. Cross-build amd64 and arm64 without running target binaries.

Native acceptance remains unrun: actual OpenBSD8.0 stock RPZ grammar/alias/warm
cache/DNSSEC/DO/CD/no-stale behavior; all-worker/in-flight old-query settlement;
full selected licensed feed plus500k/1M workloads; old/new generations and P/F/
helper overlap, FD/kernel/storage/full-disk limits; crash/recovery/continuity,
known original-child cleanup and immutable installation lifetime. No source
test or independent query substitutes for these gates.
