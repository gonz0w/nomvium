# M1 reference workload

The [reference corpus](../../tools/fixtures/m1-reference/corpus.csv) fixes the
128 questions and healthy resolver answers for LOAD-01 and SOAK-01.
Its SHA-256 is `fa2d409e6660406efc2283236a79595d09cb5915704bdcb34ad9c945946a8347`.
Use these literals as an independent oracle when preparing and checking the
zone fixtures. Compare the returned owner, type and data for the full answer
chain. For an alias, expect a CNAME at the question name and the A at its
canonical target. NXDOMAIN requires an empty answer and the correct zone's
denial. Check authenticated denial on the signed island. With validation
enabled, request DNSSEC data (DO set, CD clear). The AD column applies to
the validating resolver response. Check authoritative provenance separately.

Rows within each class define the rotation order. The signed cache class under
`secure.test.` uses 3600-second TTLs, including the SOA TTL and negative-cache
minimum for denials. The unsigned private forward and reverse zones use zero
TTLs, including for negative caching. Verify effective cache settings and actual
upstream observations. Matching an answer alone cannot distinguish a hit from
a fresh lookup. The historical functional signer has different records, TTLs
and signature lifetimes. Run admission needs actual signed zone and anchor
hashes, signatures covering warm-up through final drain, and verified
forward/reverse authority. Keep run-specific keys out of this corpus.

## Inspect the offered schedule

From the repository root:

```sh
python3 tools/m1_reference.py arm --count 8
python3 tools/m1_reference.py soak --start 43199992 --count 8
```

The offline preview emits up to 512 slots. Each arm or soak begins at slot
zero. Offsets are relative to the start of measurement on a monotonic clock.
Every 2 ms the schedule selects one question. In order, IPv4 UDP, IPv6 UDP,
IPv4 TCP and IPv6 TCP each alternate cached and private questions. Every
stream gets one slot per 16 ms. Start the four transports at class row offsets
0, 16, 32 and 48 respectively and advance one row per stream visit, wrapping
at 64. A full 512-slot cycle uses every question on every transport. End at
the interval boundary even if the last cycle is partial. Reuse the profile's
established TCP connections and one attempt per slot.

Each 30-minute arm has 900,000 slots (112,500 per stream). Three pairs account
for 5,400,000 slots. The separate 24-hour soak has 43,200,000 slots (5,400,000
per stream). A two-second deadline spans 1,000 aggregate slots. A collector
pilot must also bound queued output, deadline/drain handling and raw evidence:
even 64 bytes per soak outcome alone would occupy 2,764,800,000 bytes before
answers, samples, indexes or reserve. Previewing the final slot requires no
full-run allocation. The [frozen profile](../milestones/M1/QUALIFICATION-PROFILE.md)
governs clock, lateness, paired comparisons, fault windows and admission.
