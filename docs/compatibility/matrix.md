# Compatibility and evidence

No DNS product behavior is qualified. Keep documentation, build checks, synthetic
tests and actual native evidence distinct.

| Capability | Target or candidate | Status |
|---|---|---|
| Foundation development | macOS ARM64, Python 3.14.7 / Go 1.27.1 | Verification tracked in M0 status. |
| Development toolchain smoke | OpenBSD AMD64 cross-build | Build gate only; no DNS runtime behavior. |
| Native functional lab | OpenBSD 7.9 AMD64 / Unbound 1.26.1, TCG, patches 001-034 pinned 2026-10-08 | Authenticated offline patching, reboot and local protocol/reload subset exercised; full qualification pending. |
| Native qualification baseline | Refreshed patched OpenBSD 7.9 AMD64 | 11 protocol and 16 security/failure cases exercised; representative load and full M1 gates pending. |
| Private validation island / DNSSEC | Unbound 1.26.1 with NSD 4.15.2 synthetic authority | Valid/bogus/time/unsigned/denial/trust/TCP/cache/failure subset exercised; root/public chain and full gates pending. |
| Native service / fixture publisher continuity | OpenBSD rc.d and matching service/daemon-user class, 6144 launch FDs | Nine native postcondition checks exercised. The expanded clean repeat retained one TCP EOF during ordinary reload among 706 continuous queries and failed its continuity gate despite an unchanged resolver PID. Uninterrupted publication, product recovery, pressure, load and soak remain unqualified. |
| Runtime record updates / cache-preserving reload | Unbound 1.26.1, same service class, fixed cache/thread sizing | Thirteen further native postconditions passed, including additive/exact-RR/name updates, runtime/published reconciliation, retained signed positive/NXDOMAIN/NODATA during authority loss, ordinary-reload cache loss and validation recovery. Overall clean repeat failed continuity during ordinary reload. Cache preservation does not establish uninterrupted service; expiry, changed sizing/anchors and atomic RRset publication remain unqualified. |
| Held TCP queries during native operations | Unbound 1.26.1, matching service/user class, controlled unsigned loopback peer | Clean signed-source characterization completed 64 trials. Both reload methods interrupted all eight held queries per IPv4/IPv6 TCP transport (32 EOF errors total); baseline and record additions had zero errors. Overall continuity failed. Resolver PID stayed unchanged and recovery/cleanup passed. No uninterrupted publication mechanism adopted. |
| Private primary-zone publication / cache reconciliation | NSD 4.15.2 with fixed Unbound 1.26.1 stub | Clean native evidence demonstrates candidate rejection, published/served drift, lost-ack recovery and positive/NXDOMAIN/NODATA cache reconciliation. Bypassing validation unloads the malformed zone. A subsequent clean repeat verified repair, then retained 25 unexpected resolver SERVFAIL replies during a later valid update while direct NSD queries had zero errors. All 19 phases did not complete; continuity failed and the cause remains unresolved. Backend/apply model remains unadopted. |
| Encrypted forwarding / diagnostics | Target build capabilities | Native build/options and failure behavior pending. |
| Private stub SERVFAIL diagnosis | Matched native fresh and fault/repair arms, query/algorithm logs and bounded IPv4 UDP capture | Clean verbosity-3 comparison completed both 17-phase arms: fresh 1,943 queries/zero errors; repaired 1,923 queries/126 deliberate-outage SERVFAIL replies and zero later errors. Earlier verbosity-4 fresh run retained 460 resolver SERVFAIL replies despite matched NSD packet exchanges and failed its log-volume bound. Error caching amplified three timeout decisions; timing/retry cause remains unresolved. Overall continuity failed, earlier failures retained and backend unadopted. |
| Private forward/reverse authority | NSD / reviewed alternative | Backend and M2 record/update contract pending. |
| Controlled retry / upstream timing | Four fresh native retry/timeout profiles with fixed delay/loss peer | All 224 trials and 192 cold resets retained. Separate host analysis preserves 108 SERVFAIL and eight UDP timeouts; original pipeline failure remains. Combined 5 retries/2000 ms maximum RTT recovered first-request loss but timed out UDP delayed/silent queries; TCP completed. Subsequent discard comparison supports deadline behavior for this split; no production timeout or earlier private-authority failure resolution claim. |
| Client UDP discard diagnosis | Matched native default/5000 ms deadline arms, exact initial-timeout receipts, IPv4/IPv6 client UDP capture | Both 56-trial arms and 96 cold resets complete. Actual default 1900 ms deadline reproduced eight UDP timeouts with no captured replies; bounded 5000 ms arm answered every delay/loss trial and returned SERVFAIL for every silent-peer trial, with all 28 UDP replies captured. Expected silent/cache errors and the overall failed report remain. No production deadline, earlier private-authority root cause, rate/load or M1 acceptance. |
| Private authority / timing profiles | Four fresh short/bounded and fresh/repaired NSD/Unbound states | All 68 phases and 5,638 queries complete with exact timer receipts and four verified initial cold resets. Short and bounded profiles had zero errors during valid updates or after repair; 184 injected-outage SERVFAIL replies remain in the overall failed report. All 2,236 capture pairs matched with zero native drops. No longer-profile advantage, earlier-failure resolution, production timer or backend/M1 adoption claim. |
| Accepted NSD TCP connections / publication recovery | NSD 4.15.2, fixed Unbound stub, held partial second request | All 96 trials and 192 observations complete in separate host analysis. Every reload-bearing trial returned EOF (64); status/rejection trials had zero errors (32). All 96 fresh recovery connections passed; 48 publisher cuts and 16 rejections retained. Original host layout-check failure remains; host-only correction has regression coverage. Partial-request connection continuity failed; admitted full-query, XFR, durable/concurrent recovery and backend adoption remain unqualified. |
| Filtering / RPZ / scoped policy | Unbound target build | M3 design and native evidence pending. |
| EdgeWall DHCP synchronization | Versioned source/consumer contract | M4 contract and provider evidence pending. |
| OpenBSD dhcpd export | Adapter candidate | Not implemented or qualified. |
| Other DHCP providers / DHCPv6 facts | Per-adapter capability | Deferred qualification; no generic support claim. |
| Personal deployment | Identified release candidate | Prohibited until stability acceptance. |
| Public authoritative hosting | Later independent scope | Deferred. |

Every native result records actual OS/patch/architecture, daemon build/digest,
candidate source, fixture profile, test IDs, command results, resource measurements,
teardown and limitations. A newer release or another architecture requires affected
requalification before support is claimed. Refresh the release target at M1 entry.
See the [native lab](../testing/native-lab.md) for fixture boundaries and the
required patch refresh. Local functional results do not qualify recursive DNSSEC,
filtering, management, DHCP integration or personal deployment.
