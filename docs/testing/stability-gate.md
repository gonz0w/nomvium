# Stability gate for personal use

Status: Required release boundary; proposed profile/budgets need milestone review.
Cam explicitly requires proven stability before personal deployment. Development,
lab qualification and personal-use acceptance are distinct.

## Required combined evidence

| Gate | Required result |
|---|---|
| Native protocol/security | Correct IPv4/IPv6 UDP/TCP, validation, private namespaces, recursion ACLs and native/management authority denials. |
| Continuity | Query stream survives browser/management/controller crashes, restarts and diagnostic stalls without attributable failures. |
| Apply/recovery | Bad candidates preserve working DNS; publication cuts, failed reload/rollback and reboot yield verified recovery or visible uncertainty. |
| Filtering | Signed names/aliases/cache and scoped precedence behave correctly; malformed/unavailable feeds retain last valid policy; exceptions/pauses recover. |
| DHCP | Renewal/release/expiry/reuse/collisions, missed/replayed snapshots, source outage and worker restart preserve ownership and bounded expiry. |
| Resource pressure | Full logs/disk, slow sources, floods and declared record/rule limits cannot silently starve healthy DNS. |
| Backup/upgrade | Export/restore to a replacement disposable host and upgrade/rollback preserve configuration, ownership and protected trust material. |
| Combined soak | At least seven continuous days at the declared reference load with feeds/DHCP churn and scheduled failures; retain latency/error/resource samples. |
| Usability | Keyboard/no-JS/light-dark/reduced-motion, status freshness, diagnostics, recovery and manual accessibility acceptance. |
| Candidate acceptance | One identified signed source/release candidate, exact target receipts, complete traceability and explicit maintainer decision. |

Proposed release load uses the [M1 qualification profile](../milestones/M1/QUALIFICATION-PROFILE.md)
plus 100,000 domain rules and
10,000 private records with declared DHCP churn. Measure actual RAM/CPU limits
before freezing the M5 budget. No unexplained attributable query failures, record
takeovers, expired-name retention beyond the accepted bound or unbounded resource
growth is acceptable. Fault windows retain expected versus unexpected outcomes.
Changing the candidate after a failure requires affected requalification; reset
the soak when behavior changes invalidate the previous interval.

## Recovery and resilience

Controller continuity does not eliminate single-host or resolver outages. Evaluate
two resolvers with equivalent policy/local data before recommending a redundancy
profile. Do not use public unfiltered DNS as an automatic fallback for private
namespace or filtering requirements. Client selection behavior and source freshness
need end-to-end tests. A two-server profile is not a claim of clustered HA.

Show outstanding gates visibly. Cross-builds, successful tool checks, skipped tests
and stale historical evidence cannot establish release readiness. Actual production
DNS addresses/DHCP advertisement and migration need a separate reviewed cutover
and rollback plan after acceptance; this foundation changes no live network.
