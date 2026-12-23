# Home protection test design v1

[Issue #330](https://github.com/gonz0w/nomvium/issues/330) supplies the
offline controls for [M3](../milestones/M3/TDD.md). The same permitted signed
and private names occur in the [M1 lab](openbsd80-scope.md). This lets us
compare intended filtering policy with an independent resolver baseline.
The M1 guests serve no enrolled ad list.

## Repeat the offline test

From a clean checkout with the pinned Go toolchain, run

```sh
sh tools/go.sh test -count=1 -v ./tools/home-protection
```

The [case table](../../tools/home-protection/cases.csv) and synthetic
[domain list](../../tools/home-protection/domains.txt) use reserved names
only. The [test](../../tools/home-protection/home_test.go) pins SHA-256 of
the table bytes, one zero byte and list bytes, in that order. Review changes
as a new corpus revision before updating the pin. The test never contacts
a provider or uses household traffic.

The production feed parser and compiler produce the catalog and RPZ. The
test compares exact trigger owners with the catalog's source mask and
decision flags, then evaluates the supplied names in order. An exception
on the first name cannot authorize a blocked target. A permitted result
means no active block on that path. It promises neither a DNS answer nor
a successful connection. Alias discovery, cache invalidation, signed
response validation and on-device behavior require independent wire tests.

| Stage | Pinned scenario and expected behavior |
| --- | --- |
| initial | The update service is excepted. The gateway, private namespace and reverse zone remain protected even when listed. Other blocks match only exact normalized owners. |
| refresh | Replace download.example with later.example. An earlier permitted AAAA owner becomes blocked and a removed owner becomes permitted. |
| rejected | Append unsupported Adblock syntax to the refresh. Require complete rejection. The fixture explicitly retains the previous compiled policy for scoring. |
| exception, resume | Temporarily except pixel.example, then remove the exception. Compile each revision and require the block to return. This does not exercise a pause scheduler. |

## Score and failure criteria

Use every case ID exactly once. Duplicate or extra observations fail. For
each category report missed expected blocks divided by Blocks, false
blocks divided by Allows, and skipped, unexplained and mismatched cases
each divided by Total. A zero denominator means inapplicable. Missing or
skipped blocks still count as misses. A reported decision with an absent
or wrong reason is unexplained. Diagnostic counts can overlap.
The five explicit limits count only as limitations and in the overall
completeness check. They must match their recorded reason. Do not count
them as successful protection.

The v1 gate requires all 31 decisions and reasons, including 13 blocks,
13 allows and five recorded limits. Require zero misses, false blocks,
unexplained results, omissions or unexpected cases, including zero
blocked protected names. Regression tests alter the reason, decision,
protected result, membership, input bytes and expected table. A planted
corpus measures deterministic application, never worldwide coverage.

### Native handoff

- **#58** supplies the signed A control load01.secure.test., private A
  and AAAA load01.home.arpa. and PTR 1.100.51.198.in-addr.arpa.
  Compare these four with the same allowed cases on the filtered candidate.
  Keep reachable-listener REFUSED distinct from local-policy NXDOMAIN.
- **#71** must actually enroll, refresh, reject the bad update, retain the
  acknowledged generation and restart. Compare input receipts and published
  generation with observed results. Do not substitute the fixture's retained map.
- **#72** must show the operator the exact reason, source, alias and
  generation, then demonstrate exception removal, pause expiry and resumption.
- **#73** must run the reviewed corpus on isolated authoritative fixtures
  through both address families and transports with cold and warm caches.
  Prime cache-fill before refresh. Retest without a client cache. Record
  DNSSEC validation on allowed signed data and NXDOMAIN with AD clear on
  policy blocks. Correlate independent replies, policy receipts and explanations.
  Exercise the CNAME chains on wire. HTTPS/SVCB owner triggers are distinct
  from alias targets and address hints, whose protection remains unqualified.
  DNS cannot selectively remove ads served from an allowed content hostname.
  Record these limits for #331. Preserve all failures and skipped results.

## Proposed source baseline for separate #70 review

Start with one licensed, actively maintained plain-domain or supported hosts
source for ads and trackers, and one independently maintained threat source
covering phishing, malware and command-and-control. Enroll neither by default.
Before enrollment require an owner, license and redistribution decision,
maintainer and correction channel, supported syntax, endpoint and transport
review, update cadence, maximum age and removal procedure. Snapshot the
exact bytes, digest, timestamp and parser version privately. Reject mixed
unsupported syntax, partial input and budget overruns. Keep last-good
policy visible, including its age and failed refresh. Check exact overlap,
unique contributions, attribution and removal with the other source still
enabled. Test correction and rollback through a new acknowledged generation.
Send no per-client identifiers or query samples to a provider.

Before seeing candidate decisions, have a separate reviewer label and
freeze a dated holdout independently of the enrolled lists. Deduplicate
related domain families across development and holdout sets. Include
representative benign lookalikes, household services and each threat
category. Record provenance, labeling confidence, disputed exclusions,
sample sizes and digest. Evaluate offline without resolving harmful names.
Report per-category coverage and benign false positives with counts,
denominators and uncertainty intervals, plus freshness, overlap and unknowns.
Do not tune on the holdout. Replace it after tuning or material source changes.

Before native qualification #70 must sign off the sampling plan, numeric
coverage floors by category, benign false-positive ceiling, freshness limits,
correction deadline and residual gaps. Freeze them against the candidate
before scoring. Missing thresholds, incomplete samples or unresolved
protected-name failures block qualification. The deterministic zero-error
requirements above remain mandatory irrespective of those thresholds.
