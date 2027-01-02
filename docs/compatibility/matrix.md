# Compatibility and evidence

## Installer and recovery boundaries

An earlier fixture for the [Bootweave adapter](../../packaging/openbsd/bootweave.py) was checked
with the pinned 304b6dc builder, an OpenBSD amd64 setup command in a
synthetic archive and a synthetic public key. The builder accepted the
measured member and rejected a different digest. This establishes no
signature or native package installation. The [unattended lab](../testing/filter80.md)
uses test-only media and separate chroots for interrupted and acknowledged
state. Its host pin applies only to the synthetic run. The installed kernel
and virtio disk differ from Bootweave's installer ramdisk and wd0.
The [binding experiment](../milestones/M2/bootweave-commissioning.md#consumer-binding-experiment-for-71)
uses a one-attempt host signer and an independently measured test launcher.
The [package and media admission checks](../testing/filter80.md#stock-package-phase-and-media-admission)
intercept the native verifier and ramdisk builder in portable tests.
A signed lab package can exercise stock preparation, checksum and local
package installation independently of the actual release pair.
The [stock setup test](../testing/filter80.md#native-package-and-stock-setup-function-test)
uses a signed test package and a bounded tty00 exchange across the stock
hook's output redirections. Testing the pinned functions separately does
not verify the running installer ramdisk, supervisor or target acquisition. Production admission stays
closed. The fixed test helper sequence checks real
control replies without qualifying installed child ownership or resources.

## OpenBSD 8.0 filter component

The [NIC-free diagnostic](../testing/filter80.md#native-diagnostic-evidence)
confirmed installed refusal and exercised real stock DNS on two cold boots.
The failed standby remained expired. The product correctly rejects that
observation. Fresh installation authority, unattended startup, recovery of
uncertain product state and resource qualification remain open.

## Guarded VM filter startup

macOS tests exercised the [protected consumer](../milestones/M3/stock-startup.md)
with synthetic files and intercepted process calls. They observed refusal on
partial placement and ledger replacement, a Prepared to Loading to Clean
transition, and a new owner reloading the same generation without a refresh.
The C entry fixture checks fixed roles and arguments. These intercepted tests alone provide no guest or live DNS evidence.

## Offline VM filter seed

The [OpenBSD updater data mode](../milestones/M3/OFFLINE-SEED.md) cross-builds
for amd64 and arm64. A macOS fixture exercised the shared file handling with
local synthetic lists, exact manual bytes, protected names, bad inputs,
readback mismatch and refusal of a replaced file or existing destination.
Only the tagged OpenBSD updater exposes the command. Native operation, trusted
placement, package installation and guarded resolver startup remain unverified.

## Foreground filtered resolver

The [serve command](../../tools/filter-preview/README.md#serve-dns) ran on
macOS arm64 with a private Unbound 1.26.3 build. Loopback UDP and TCP
returned NXDOMAIN for blocked names, an AAAA address for an allowed name
and an A address for an exception. Public recursion returned an authenticated
example.org answer and NXDOMAIN without AD for an explicit example.net block.
The original local authority bypassed alias checks for bundled answers.
With network CNAME scrubbing and a separate loopback demo authority,
a target-only rule blocked one and two hops over UDP and TCP, including
an exception on the alias. An allowed alias returned its address.
Five-second local-file refresh reversed warm answers, rejected a malformed
list without losing the previous policy, then applied a valid replacement.
HTTPS checks used intercepted inputs. No third-party feed or elapsed daily
interval was exercised. OpenBSD cross-builds of the Go
launcher establish compilation only. Native serving, complete alias coverage,
installed activation, updates and household use remain unqualified.

## Offline filter preview

The [terminal preview](../../tools/filter-preview/README.md) uses the feed
compiler on supplied local files. Focused tests cover overlapping sources,
protection, manual edits, alias paths and rejection of invalid input.
Results describe an in-memory candidate. Installed policy, cache behavior,
native resource limits and live DNS remain unqualified.

## Private client access and TLS forwarding

The [patched OpenBSD 8.0 lab](../testing/openbsd80-scope.md#client-prefixes-and-encrypted-forwarding)
exercises four source prefixes, Unix control and authenticated forwarding
to one fixed IPv4 endpoint. The [24-case pilot](../testing/openbsd80-scope.md#patched-access-pilot-2026-12-24)
showed explicit guest and WAN refusals and signed LAN recovery after
wrong name, issuer, expiry and peer outage. Keep the
[failed receipts](../testing/openbsd80-scope.md#development-evidence).
[Offline replay](../testing/openbsd80-scope.md#offline-replay-of-the-access-pilot)
reproduced all 24 observations with per-window stream checks, matched
outage resets and ordered peer logs. The same captures passed
[paired directional replay](../testing/openbsd80-scope.md#paired-observations-and-access-deadlines),
control reset acknowledgement checks and host command deadlines.
[Server reply replay](../testing/openbsd80-scope.md#tls-server-reply-windows)
also matched all 24 retained windows, including 38 server handshakes
and the separate offline reset case.
[Fault diagnostics](../testing/openbsd80-scope.md#resolver-and-peer-fault-diagnostics)
matched 1,108 resolver records to 12 local process IDs and 30 peer
alerts to the certificate faults. Replay used simulated time bounds,
certificate selections and successful handshake metadata.
[Upstream TCP replay](../testing/openbsd80-scope.md#upstream-tcp-connection-checks)
matched 680 transport frames at each endpoint, including simultaneous
closes. It rejected all 5,440 single-frame mutations in offline replay.
[Peer endpoint replay](../testing/openbsd80-scope.md#accepted-tls-sockets)
matched the TCP opening order at both endpoints for all 38 online
connections. The historical peer log lacks socket addresses. New accept
records have in-memory and synthetic coverage only.
[Server name replay](../testing/openbsd80-scope.md#requested-tls-server-name)
found the fixed name in all 38 ClientHellos at each endpoint. Peer
callback classifications have in-memory and simulated coverage only.
[TLS handshake replay](../testing/openbsd80-scope.md#matching-tls-handshakes)
paired 38 distinct session IDs at both endpoints and rejected 304
changes to the server response across the two captures. Fresh peer
observations and native qualification remain open.
[Client link replay](../testing/openbsd80-scope.md#paired-access-client-links)
matched 24 control refusals and 12 UDP and 12 TCP exchanges at both
ends of the client links. [Console replay](../testing/openbsd80-scope.md#access-console-and-local-control-evidence)
matched the corresponding client messages and 12 local control status
blocks. Console digests were computed retrospectively for this pilot.
[Warm refusal replay](../testing/openbsd80-scope.md#vpn-cache-and-guest-refusal)
confirmed the signed VPN answer lifetime through each guest refusal.
[Cold fault and recovery controls](../testing/openbsd80-scope.md#cold-fault-and-recovery-controls)
require empty caches on all 12 starts and correlate status, dumps and
query boundaries. The access pilot has no cache dumps. The full sampling
sequence has synthetic coverage only.
[Warm cache inventory](../testing/openbsd80-scope.md#warm-access-cache-inventory)
checks matched 48 warm dumps from four separate forwarding runs and
rejected 1,440 changes. The access inventory itself still needs fresh
OpenBSD collection.
[Stage log replay](../testing/openbsd80-scope.md#tls-stage-logs-and-upstream-clocks)
matched 12 resolver and 11 peer logs to the pilot consoles. Ordering
against upstream clock brackets and resolver file readings has only
synthetic coverage.
This covers the selected fixture addresses only.
The [new plaintext controls](../testing/openbsd80-scope.md#plaintext-observation-controls)
have synthetic coverage for UDP and TCP over both IP families. The retained
pilot lacks these eight controls.
[Plaintext console replay](../testing/openbsd80-scope.md#plaintext-control-files-and-console)
compares all 16 saved messages and eight timed command blocks with the
fixture and captured endpoints. This has synthetic coverage only.
[Direct TCP replay](../testing/openbsd80-scope.md#tcp-completeness-for-plaintext-controls)
also requires a complete connection at each guest and link endpoint.
All 108 single-frame mutations failed on synthetic controls. The pinned
nine-frame layout still needs native confirmation against NSD.
[Guest capture checks](../testing/openbsd80-scope.md#guest-captures-for-plaintext-controls)
also require port 53 evidence from both guests, zero reported kernel
drops and agreement with each link window. These have synthetic coverage
only. [Capture job and export checks](../testing/openbsd80-scope.md#capture-jobs-and-serial-exports)
matched two saved exports from a separate run with synthetic job markers.
Access collection still needs fresh native evidence.
[Clock and drain checks](../testing/openbsd80-scope.md#access-clock-brackets-and-drains)
require 64 serial samples and host drain timings across the 32 exchanges.
The pilot lacks these measurements. Its six public certificates passed
[trust replay](../testing/openbsd80-scope.md#resolver-trust-across-restarts).
Resolver file checks across all 12 stages have synthetic coverage only.
[Peer selection and session checks](../testing/openbsd80-scope.md#per-connection-certificate-selection)
passed in-memory Go and synthetic replay tests. The pilot has no
per-connection leaf or resumption readings. Fresh native observation is pending.
Product management reachability, tunnel policy, bootstrap and complete
plaintext fallback coverage remain unqualified.

## Signed upstream answer evidence

[Upstream replay](../testing/openbsd80-scope.md#signed-upstream-answers)
verified 18 groups of signed address and DS responses from six retained
pilots. The NSEC check covers the pinned private filtering case only.
Fresh native qualification and trust management remain open.

## DNSKEY signature evidence

[DNSKEY replay](../testing/openbsd80-scope.md#dnskey-signature-replay)
verified eight groups of captured responses across six retained pilots
using their original run intervals. Automatic trust management and
fresh native qualification remain open.

## Authority record evidence

[Standalone replay](../testing/openbsd80-scope.md#standalone-authority-records)
matched 36 authority responses across three retained pilots, including
20 signed responses. Capture provenance and fresh native qualification
remain separate requirements.

## Unsigned client record evidence

[Client record replay](../testing/openbsd80-scope.md#unsigned-client-records)
matched the local and filtering controls from three fixed pilots and
one private-address pilot. The exact compression and SOA fields apply
only to these fixtures. Fresh native qualification remains open.

## Client DNS section evidence

[Scope replay](../testing/openbsd80-scope.md#client-dns-sections-and-edns)
matched 312 exchanges from seven patched pilots across all four matrices.
The pinned client and resolver layouts constrain the scope analyzer only.
Preserve other EDNS layouts for review. Fresh native qualification remains
open.

## Access command evidence

[Access command replay](../testing/openbsd80-scope.md#access-command-replay)
matched 156 resolver commands in a composite transcript. The retained
pilot predates the timed controls and capture jobs. The combined sequence
and both capture command tests have synthetic coverage only. Fresh native
qualification remains open.

## TLS resolver path evidence

[Offline replay](../testing/openbsd80-scope.md#tls-resolver-query-paths)
matched all 12 retained Unbound 1.26.1 access logs, including forwarding,
DNSSEC priming, certificate faults, offline failure and recovery. Timing
bounds were simulated. Fresh clock, cache and encrypted forwarding
qualification remain open.

## TLS trust handoff evidence

[Access replay](../testing/openbsd80-scope.md#tls-trust-handoff) matched
the six public certificates, resolver PEM installation and 11 online
peer launches in the retained pilot. The combined clock and control
sequence has synthetic coverage only. Preserve unexpected job output
and certificate layouts for review. Fresh TLS qualification remains open.

## Recursive service log evidence

[Recursive replay](../testing/openbsd80-scope.md#recursive-service-logs)
matched Unbound 1.26.1 service intervals, command echoes and shutdown
statistics for 64 trust stages across two retained patched pilots.
Preserve different log formats and unexpected entries for review. Fresh
native qualification and production retention remain open.

## Upstream capture evidence

[Offline replay](../testing/openbsd80-scope.md#upstream-authority-evidence)
matched both guest captures to the ordered upstream request frames in six
patched runs, including checksums. The NSD console sequence also matched
the peer clock readings and recursive zone changes. Preserve other capture
layouts for review. This does not qualify a new image or establish uptime.

## Client connection evidence

[Complete connection replay](../testing/openbsd80-scope.md#complete-client-connections)
matched 1,584 frames at the resolver listener and both ends of the client
links in six retained patched runs. This covers one TCP layout and one
UDP exchange per case. Fresh native transport qualification remains open.

## Forwarding authority responses

[Authority reply replay](../testing/openbsd80-scope.md#forwarding-authority-replies)
matched 464 pairs across both ends of four retained patched runs,
including local PTR answers, negative SOAs and signed private-address
retries. This covers the synthetic NSD format. Fresh native qualification
and broader containment acceptance remain open.

## Patched forwarding resolver evidence

[Resolver replay](../testing/openbsd80-scope.md#patched-forwarding-resolver-replay)
matched 148 logged questions and 64 cache samples across 16 resolver
jobs in three retained fixed runs and one private-address run. Logging
was explicitly enabled. Production defaults, continuous cache residency
and fresh native qualification remain open.

## Patched guest identity and setup

[Guest setup replay](../testing/openbsd80-scope.md#patched-guest-setup-replay)
matched the roles, runtime readings and configuration hashes of 24 guests
in six retained patched runs. Two older encrypted-access runs lack the
port 53 control reading. Only synthetic additions exercised that check.
Fresh native validation of the current setup remains open.

## Scope console evidence

[Offline console replay](../testing/openbsd80-scope.md#client-and-capture-console-replay)
matched 288 client exchanges and 18 capture exports across six retained
patched OpenBSD 8.0 runs covering the fixed, private-address and recursive
matrices. Console hashes were calculated retrospectively. Fresh native
collection and continuous capture assurance remain open.

## Recursive privacy and trust — 2026-12-24

The [patched OpenBSD 8.0 pilot](../testing/openbsd80-scope.md#recursive-privacy-and-trust-recovery)
observed minimized questions at a synthetic parent, no forwarded client
subnet and authenticated recovery after a stale static anchor and a
validator date fault. All four transports passed. This covers one
delegation, two local trust anchors and process log checks.
[Recursive reply replay](../testing/openbsd80-scope.md#recursive-reply-and-rotation-checks)
matched 200 pairs at each end of two retained runs and rejected 416
cross-generation substitutions.
[Trust transition replay](../testing/openbsd80-scope.md#trust-transitions-on-the-consoles)
matched 32 active readings, 28 reloads and four process logs per run
using retrospective console digests.
[Recursive cache replay](../testing/openbsd80-scope.md#recursive-cache-replay)
matched eight cold and 24 warm dumps across the two runs, including
delegation data and negative messages. Fresh native checks remain open.
Public root
operation, automated trust maintenance, system clock recovery, encrypted
forwarders and deployment retention remain open.

## Private address profile — 2026-12-24

The [patched 8.0 fixture](../testing/openbsd80-scope.md#private-address-filtering)
checks A and AAAA filtering, a CNAME, signed private data and exceptions,
and private routing for a synthetic lease name. The initial client pass
failed the single-request upstream expectation. Retain the observed
retry counts for this build.
[Offline authority replay](../testing/openbsd80-scope.md#private-authority-reply-checks)
matched 124 pairs at each end, including eight direct alias target
answers, and rejected 2,320 changes across both captures. Fresh native
observation remains open. No HTTPS/SVCB hint, dynamic lease,
production policy or full SCOPE-01 acceptance follows from this pilot.

## Patched scope pilot — 2026-12-23

The [8.0 amd64 clone](../testing/openbsd80-scope.md#patched-pilot-evidence-2026-12-23)
applied 35 applicable patches through 038. Four fresh boots on GENERIC.MP
#25 passed the fixed matrix. Independent authority brackets bound the
same 36 requests to resolver case windows. All 16 refusal windows were
quiet. TCG leaves accelerated qualification open. The brackets do not
establish UTC accuracy, continuous clock stability or network latency.

## Home DNS controls — 2026-12-23

The [unfiltered 8.0 client pilot](../testing/openbsd80-scope.md#client-path-and-ttl-checks)
matched 48 exchanges at the resolver and checked opening A/RRSIG lifetime
against host elapsed time. The separate [offline compiler fixture](../testing/home-protection.md)
matched 13 block and 13 allow decisions and recorded five limits.
The [resolver replay](../testing/openbsd80-scope.md#resolver-timing-and-cache-checks)
matched listener and egress timing on one guest and verified signed
cache entries around refusals in all four lanes. Continuous cache
residency, enrolled source quality and
native filtering effectiveness remain open.

## Native upstream capture pilot — 2026-12-23

The [8.0 lab](../testing/openbsd80-scope.md#native-upstream-observations)
now checks stock tcpdump at both ends of the IPv4 authority path against
QEMU file offsets around every client case. Each sensor saw the same
36 requests with zero reported kernel drops. The 16 denied windows
were quiet. File offsets do not establish synchronized clock accuracy,
warm-cache lifetime, coverage of other paths or SCOPE-01 acceptance.

## Stock OpenBSD 8.0 scope pilot — 2026-12-18

The [four-guest QEMU lab](../testing/openbsd80-scope.md) ran Unbound 1.26.1
and NSD 4.15.2 on the unpatched amd64 release under TCG. The existing replay
checked 48 exchanges over UDP and TCP on both address families, including
16 reachable-listener refusals with extended DNS errors enabled. Earlier
timeouts and header-only refusals remain failed. Paired QEMU captures
matched across all three links. Per-case upstream silence, full native
qualification, deployment and performance remain open.

## Filter worker reservations — 2026-12-17

The [intercepted factory](../../internal/adminauth/filter_factory_darwin_test.go)
previously opened compiler inputs in all eight feed and manual cases with
changed reservations. It now stops before workspace creation, launch,
request or input handoff according to when the change is observed. Four
cancellation and delayed deadline cases preserved the unused attempt.
The [transaction tests](../../internal/adminauth/filter_refresh_test.go)
also stopped all 24 combinations of reservation changes and handoff or
rejection boundaries. See [worker ownership](../milestones/M3/UPDATER-OWNERSHIP.md).
These macOS arm64 tests used synthetic files and intercepted process and
channel operations. OpenBSD custody, resource accounting, recovery and
resolver settlement remain unqualified.

## Filter publication completion — 2026-12-16

Before the [completion checks](../milestones/M3/EDD.md#publication-completion),
both feed and manual [factory jobs](../../internal/adminauth/filter_factory_darwin_test.go)
lost staging when the simulated ledger changed on resolver return.
Both now retain the workspace. Sixteen [transaction cases](../../internal/adminauth/filter_refresh_test.go)
cover file and directory changes, cancellation and delayed deadline delivery
before resolver handoff and before cleanup. The [ledger tests](../../internal/adminauth/filter_health_test.go)
reject twelve unrelated transitions that previously passed and still
accept the exact completion. These macOS arm64 fixtures used synthetic
inputs and intercepted effects. Native OpenBSD custody, durability,
recovery and resolver settlement remain unqualified.

## Feed manifest handoff — 2026-12-15

In the [intercepted factory](../../internal/adminauth/filter_factory_darwin_test.go),
two changed digests reached simulated publication after sealing. A changed
manual job receipt left the workspace behind. With [separate receipt copies](../milestones/M3/EDD.md#feed-receipts-in-durable-state),
all three jobs rejected the changes before Pending and disposed of the
verified workspace. Fifteen [transaction cases](../../internal/adminauth/filter_refresh_test.go)
also checked changes during retirement, compilation, Pending commit,
resolver return and cleanup. Late changes left the original Pending
manifest available for recovery. These macOS arm64 fixtures used synthetic
data and intercepted process and resolver calls. Native custody, settlement,
cleanup and recovery still need OpenBSD evidence.

## Durable feed health — 2026-12-15

The [store fixtures](../../internal/adminauth/filter_health_test.go)
previously admitted eight contradictory timestamp records and twelve
manual writes that changed feed health or provenance. The
[ledger checks](../milestones/M3/EDD.md#feed-health-across-generations)
now refuse those records without writing. A simulated daily cycle reopened
the store between calls, kept generation 8 after rejection and acknowledged
generation 10 exactly one day after that attempt. Backward and early calls
started no work. These macOS arm64 tests used in-memory files and intercepted
resolver calls. Ledger encoding is unchanged. Native clock behavior, durable
storage, scheduling and installed recovery remain unverified.

## Capacity for later feeds — 2026-12-15

With 24 bytes left and three later feeds needing 12 bytes, the
[intercepted updater](../../internal/feedfetch/completion_test.go)
previously made seven requests before rejecting the fifth feed's
13-byte declaration. It now stops at the fifth response headers.
For an unknown length, application reads fell from 25 bytes to 13.
The [reservation checks](../milestones/M3/EDD.md#https-feed-completion)
still admit eight mixed feeds totaling exactly 64 MiB.

With two feeds remaining, a shortage of one row or byte in the final
sort chunk stopped the next request. Exact fits compiled through the
publisher with all source bits intact. These macOS arm64 fixtures used
synthetic bodies. Transport buffering, native resource use and installed
updates remain unverified.

## Filter ledger read buffers — 2026-12-14

On macOS arm64 the [synthetic store tests](../../internal/adminauth/record_store_read_test.go)
measured the sum of requested buffer lengths from startup through the
final [ledger replacement](../milestones/M3/EDD.md#filter-ledger-replacement).
A successful refresh went from 2,955,284 to 25,526 bytes across 36 reads.
A rejected source went from 2,034,580 to 14,936 bytes across 26 reads
and kept the previous acknowledgment. Both passes still check for growth,
short reads, errors and changed content. The shared management and publisher
reader uses the same sizing rule with each caller's own limit. Native peak
memory, filesystem behavior and crash recovery remain unverified.

## Filter publisher directories — 2026-12-14

Before [directory identity checks](../milestones/M3/EDD.md#filter-ledger-replacement),
the [ledger fixture](../../internal/adminauth/filter_refresh_test.go)
accepted 24 changes to parent directories or their protections.
The [resolver fixture](../../internal/adminauth/filter_resolver_darwin_test.go)
also acknowledged four updates after a directory changed, including a
replacement manual directory with the same rule bytes. All 28 cases now
stop before the next transition. Ordinary workspace size, timestamp and
link count changes still allow completion. These macOS arm64 checks used
synthetic ledger observations and disposable resolver files. OpenBSD
directory behavior, continuous custody and recovery remain unverified.

## Filter publication completion — 2026-12-13

In twelve [transaction](../../internal/adminauth/filter_refresh_test.go)
and [factory](../../internal/adminauth/filter_factory_darwin_test.go) cases,
the publisher previously acknowledged success when cancellation or expiry
occurred on resolver return or during cleanup. The [completion checks](../milestones/M3/EDD.md#publication-completion)
kept Pending and the writer in all twelve. Both feed and manual jobs kept
the workspace on late return and finished disposal if already started.
Two controls confirmed that cancellation or expiry during the Clean rename
still allowed successful sync and readback. The macOS arm64 tests used
intercepted settlement and sync operations, disposable files and a controlled
clock. Native OpenBSD settlement, durability and recovery remain unverified.

## Hosts preamble provenance — 2026-12-13

The [refresh fixture](../../internal/adminauth/filter_refresh_test.go)
previously reached simulated apply with a run crediting a reserved alias
to a hosts source. With [per-source validation](../milestones/M3/EDD.md#hosts-preamble-provenance),
it recorded source rejection and kept the prior acknowledgment.
The [manual edit fixture](../../internal/adminauth/filter_manual_darwin_test.go)
also refused to seal a candidate from matching catalog and RPZ digests
with that attribution. [Compiler tests](../../internal/filtering/feed_lines_test.go)
preserved domain-list attribution, descendants and manual-only rules.
These macOS arm64 checks used synthetic sources and disposable files.
Installed OpenBSD publication and recovery remain unverified.

## HTTPS feed response lengths — 2026-12-13

With 12 bytes left after four feeds, the [intercepted reader](../../internal/feedfetch/completion_test.go)
previously read all 13 bytes of a fifth response declaring 13 bytes.
[Checking the declaration](../milestones/M3/EDD.md#https-feed-completion)
reduced this to zero body reads. When the reader received an 18-byte
body declaring three bytes, it stopped after four bytes, including when
the first read returned exactly three. Both formats still preserved their
final receipts at exactly 64 MiB. These measurements cover application
reads on macOS arm64. Transport buffering and native resource use remain
unmeasured.

## Feed line storage — 2026-12-13

With [one reusable list of names](../milestones/M3/EDD.md#feed-line-storage)
and fewer address parsing attempts, [the ingestion fixture](../../internal/filtering/feed_lines_test.go)
measured 3,093 allocations per 1,024 names, down from 6,164 for both
plain domains and single-alias hosts lines. A full 255-alias line retained
the expected raw receipt, duplicate count and sorted output. A malformed
final alias left a full sort chunk unwritten. These macOS arm64 fixtures
measure synthetic inputs. OpenBSD peak memory and full-feed capacity still
require native qualification.

## Filter job deadlines — 2026-12-13

With the clock at the deadline and the timer callback delayed, the old
[worker](../../internal/feedfetch/deadline_test.go) wrote all three run
blocks and returned a manifest after expiry during the first block. The
[publisher fixture](../../internal/adminauth/filter_refresh_test.go) also
reached its simulated native adapter after expiry during Pending.
[Checking the deadline directly](../milestones/M3/EDD.md#job-deadlines)
stopped the next block, withheld the reply and preserved Pending without
that handoff. Intercepted feed and manual exchanges stopped after the
12-byte reply header. These tests use a controlled clock and disposable
files. Native interruption, retirement, durability and settlement remain
unqualified.

## Streaming policy rows — 2026-12-13

The [eight-source fixture](../../internal/filtering/policy_rows_test.go)
checks all 256 provenance masks against expected catalog and RPZ bytes,
then replays the catalog. [Writing fields directly](../milestones/M3/EDD.md#streaming-policy-rows)
and parsing the two mask digits in place reduced allocations for 1,024
synthetic rows on macOS arm64 from 6,189 to 2,093 for fresh compilation
and from 8,235 to 2,091 for retained replay. The catalog format and output
limits are unchanged. OpenBSD peak memory and resource fit remain unverified.

## Protected name lookups — 2026-12-13

With 128 private suffixes and 128 exact names, the [1,024-row fixture](../../internal/filtering/protection_test.go)
measured 140,082 allocations before [indexing the policy](../milestones/M3/EDD.md#protected-name-lookups)
and iterating labels directly, and 6,451 afterwards. For 4,096 nonmatching
rows on macOS arm64, fresh compilation allocated about 26.3 MB per operation
before and 0.85 MB after. Retained compilation went from 26.6 MB to 1.08 MB.
These synthetic totals measure cumulative allocation. Peak memory and
OpenBSD resource qualification still need native measurements.

## Bounded filter file reads — 2026-12-13

With [local file buffering](../milestones/M3/EDD.md#local-file-reads),
the [500,000-name fixture](../../internal/filtering/filtering_test.go)
made 354 reads across two sorted runs, down from 11,366. The run, catalog
and RPZ digests were unchanged. The [readback tests](../../internal/adminauth/filter_artifacts_test.go)
and [resolver fixtures](../../internal/adminauth/filter_resolver_darwin_test.go)
reject excess data after reading one extra byte. No excess bytes reach the
staged catalog, manual rules or RPZ. These measurements count reader calls
on synthetic input. OpenBSD memory use, system calls, throughput, durability
and recovery still require native evidence.

## Filter staging writes — 2026-12-13

The [500,000-name fixture](../../internal/filtering/filtering_test.go)
measured 1,500,002 calls to the output writers before
[bounded staging writes](../milestones/M3/EDD.md#staging-writes) and 1,225
afterwards. The two sorted runs took 176 calls each, the catalog 444 and
the RPZ 429. All four byte counts and SHA-256 digests matched the original
outputs. [Write failure tests](../../internal/filtering/staging_test.go)
cover the same streams and manual edits, including errors on the final
flush. These are portable writer counts. OpenBSD system calls, elapsed
time, memory use, durability and recovery still need native measurement.

## HTTPS feed deadlines — 2026-12-13

The [worker and transport tests](../../internal/feedfetch/deadline_test.go)
exercise the [per-source deadline](../milestones/M3/EDD.md#source-deadlines)
with the Go test clock, intercepted lookup and dial functions, in-memory
connections and synthetic responses. Late headers, final bytes and body
closure all prevent a second request and a compiled result. Two successive
45-second sources succeed within a longer job. The worker protocol and
publication rules are unchanged. These tests use no live DNS or feed.
Native resolver cancellation, resource use, process retirement and
settlement remain unqualified.

## Hosts feed receipt bounds — 2026-12-13

The [compiler tests](../../internal/filtering/hosts_capacity_test.go) and
[publisher fixtures](../../internal/adminauth/filter_refresh_test.go) check
[hosts line capacity](../milestones/M3/EDD.md#hosts-line-capacity) and
the raw input required by declared run rows. Exact fits preserve the source
receipts. Impossible sizes stop before simulated apply, including when the
shortest alias belongs to a full sort chunk. Startup refuses inconsistent
acknowledged and Pending declarations. The data formats are unchanged.
These local tests cannot establish remote content, actual line breaks,
OpenBSD resource costs, durability or resolver settlement.

## Filter workspace handoff — 2026-12-13

The [publisher fixtures](../../internal/adminauth/filter_factory_darwin_test.go)
exercise [workspace checks](../milestones/M3/EDD.md#workspace-handoff) on
disposable macOS files. They cover changed and replaced runs, unexpected
entries in feed and manual jobs and loss of the directory reader. The
publisher checks the directory repeatedly and retains the run metadata
through resolver handoff. Formats and role grants are unchanged. OpenBSD
directory rewind, file custody, resource costs, durability and recovery
remain unqualified. The fixtures intercept child and resolver operations.

## Shared feed run capacity — 2026-12-13

The [compiler tests](../../internal/filtering/capacity_test.go) and
[publisher fixtures](../../internal/adminauth/filter_refresh_test.go)
check [duplicate counts across shared runs](../milestones/M3/EDD.md#sort-capacity-and-duplicate-counts).
They cover eight sources, mixed row lengths, exact row and byte limits and
a short name whose run is full. Inconsistent claims stop before sealing and
preserve the last acknowledged policy. The publisher uses bounded summaries
of the existing run reads. Formats and retained catalog handling are unchanged.
Synthetic results do not verify remote content or qualify OpenBSD resources,
durability or resolver settlement.

## Filter ledger replacement — 2026-12-13

The [transaction fixtures](../../internal/adminauth/filter_refresh_test.go)
exercise [filter ledger replacement](../milestones/M3/EDD.md#filter-ledger-replacement)
under input drift, interrupted updates and staged readback failures. A changed
destination or stage stops the rename. Reopening an unfinished reservation
cannot authorize cleanup. The filter writer reuses the ledger descriptor
slot for two bounded reads before rename. Ledger formats, enrollment behavior
and other writers are unchanged. Intercepted file operations do not establish
OpenBSD file custody, resource fit, durability or post-exit recovery.

## Resolver file rotation — 2026-12-13

The [resolver fixtures](../../internal/adminauth/filter_resolver_darwin_test.go)
exercise [publication checks](../milestones/M3/EDD.md) across the catalog,
manual rules and RPZ. They cover a byte-identical replacement, timestamp drift,
changed staging and rollback files, unexpected names and two successive
updates. Observed drift stops further rotation and leaves Pending with the
original writer. The checks add bounded metadata lookups without changing file
formats or adding artifact reads or copies. The fixtures intercept sync and
settlement on macOS. Native custody, durability, recovery and resolver
settlement still need OpenBSD evidence.

## Manual edits against retained feeds — 2026-12-13

The [publisher fixtures](../../internal/adminauth/filter_factory_darwin_test.go)
and [held-file tests](../../internal/adminauth/filter_manual_darwin_test.go)
exercise [replay of the acknowledged generation](../milestones/M3/EDD.md#retained-policy-and-manual-rules).
They cover mismatched catalog reasons, missing and extra manual rows,
unexpected RPZ triggers or serials and a staged rule substitution. Valid
edits preserve feed health and receipts. The formats are unchanged. Manual
edits now require one extra bounded pass over the existing catalog and rules.
These checks use synthetic inputs and intercepted resolver calls. Native
resource costs, file custody, installed recovery and settlement remain open.

## Feed sort capacity — 2026-12-13

The [HTTPS fixtures](../../internal/feedfetch/completion_test.go) exercise
two million duplicate names, exact completion and refusal before an extra
request. The [compiler tests](../../internal/filtering/capacity_test.go) check
the [sort limits](../milestones/M3/EDD.md#sort-capacity-and-duplicate-counts)
against declared and observed rows and retained source bits.
The [publisher tests](../../internal/adminauth/filter_refresh_test.go)
cover startup refusal and rejection before and during compilation.
The receipt format and limits are unchanged. Earlier inconsistent counts
can now fail validation. Synthetic fixtures do not qualify feed providers,
OpenBSD resource usage, resolver settlement or installed recovery.

## Feed and manual operation validation — 2026-12-13

The [ledger tests](../../internal/adminauth/filter_refresh_test.go) check that
feed updates preserve manual rules and that manual changes require their own
enrollment. Only the writer that confirmed the reservation can advance it.
The [resolver fixtures](../../internal/adminauth/filter_resolver_darwin_test.go)
cover reopened records, byte-identical file replacements, an unexpected
staging file and a changed receipt across settlement. Affected operations
stop before further publication or acknowledgement at the next check.
The [M3 contract](../milestones/M3/EDD.md#feed-receipts-in-durable-state)
keeps the ledger format. Inconsistent records now require investigation
without automatic repair. Intercepted tests cannot qualify native file
identity, continuous custody, resolver settlement or post-exit recovery.

## Filter ledger ownership — 2026-12-13

The [refresh fixtures](../../internal/adminauth/filter_refresh_test.go) inject
five storage failures at each of five ledger transitions. They check the
original lock descriptor, competing opens after rename, the last confirmed
generation and the boundary for native calls. Policy drift during cleanup
also prevents release. The [manual publisher fixtures](../../internal/adminauth/filter_factory_darwin_test.go)
cover lost directory sync after rejection and settlement. The
[ledger contract](../milestones/M3/EDD.md) keeps the existing file format.
The intercepted tests cover a live owner only. They cannot establish OpenBSD
lock behavior, power-loss durability, recovery after process exit or resolver
settlement.

## Filter channel completion — 2026-12-13

The [shared reader tests](../../internal/filtering/worker_protocol_test.go)
cover fragmented reads and errors at header and payload boundaries. The
[worker](../../internal/feedfetch/worker_test.go), [raw management channel](../../internal/adminauth/filter_management_darwin_test.go)
and [publisher fixtures](../../internal/adminauth/filter_factory_darwin_test.go)
exercise the [private channel contract](../milestones/M3/UPDATER-OWNERSHIP.md).
An incomplete read that returns no bytes now fails immediately. A final
read error invalidates an otherwise complete frame. The wire format is
unchanged. These intercepted cases do not qualify native descriptors,
physical timeouts, child retirement or installed recovery.

## Retained feed provenance — 2026-12-13

The [compiler cases](../../internal/filtering/manual_test.go) compare fresh
and retained policy for all eight source bits. The
[publisher fixture](../../internal/adminauth/filter_factory_darwin_test.go)
exercises [manual edits](../milestones/M3/EDD.md#retained-policy-and-manual-rules)
against catalogs whose digests match but whose names exceed an acknowledged
source's count or bytes. The publisher rejects the edit before sealing and
leaves the current files and feed health unchanged. Existing file formats
remain unchanged. The checks establish consistency bounds only. Actual
provider data, native file custody and installed recovery remain unqualified.

## Feed receipt validation — 2026-12-13

The [compiler](../../internal/filtering/filtering_test.go) and
[publisher fixtures](../../internal/adminauth/filter_refresh_test.go)
exercise shared [receipt checks](../milestones/M3/EDD.md#feed-receipts-in-durable-state).
The on-disk format is unchanged. Startup now refuses inconsistent declarations
previously accepted by the state reader. Preserve such evidence for recovery.
A newly returned invalid manifest after known retirement is rejected before
compiler staging. Tests cover the prior acknowledged policy, failure record
and lock release with simulated storage. Installed recovery, real worker
retirement and native resolver settlement remain unqualified.

## Feed syntax — 2026-12-13

The [feed parser](../../internal/filtering/filtering_test.go) rejects ambiguous
hash markers, bare carriage returns and non-ASCII fields before normalization.
Feeds using `## heading` must use an ordinary `# heading` comment instead.
Hash-only dividers, attached single-hash comments, UTF-8 comment text, tabs
and CRLF retain their raw provenance. See the
[field and comment rules](../milestones/M3/EDD.md#feed-fields-and-comments).
The [worker](../../internal/feedfetch/completion_test.go) and
[refresh fixtures](../../internal/adminauth/filter_refresh_test.go) check
rejection before another request or a policy change. Actual provider syntax,
installed update behavior and native recovery remain unqualified.

## Feed read limits — 2026-12-13

[Synthetic HTTPS bodies](../../internal/feedfetch/completion_test.go)
exercise the 16 MiB source and 64 MiB aggregate limits, exact final receipts,
overflow and refusal before another request. The
[compiler tests](../../internal/filtering/filtering_test.go) measure reads
past a declared run or retained catalog length. Only one excess byte reaches
the parser on overflow. Accepted sizes and formats are unchanged. These tests
do not measure wire traffic, transport buffering or installed OpenBSD resources.

## Feed destinations — 2026-12-13

[Intercepted destination checks](../../internal/feedfetch/destination_test.go)
cover absolute lookup names, mixed address sets, cancellation and redirect
refusal. A memory pipe checks the TLS client hello without provisioning keys.
The [stricter lookup policy](../milestones/M3/EDD.md#https-feed-destinations)
may reject updates behind resolvers that fail one address family temporarily.
Native resolver behavior, egress routing, trust roots and live feed access
remain unqualified.

## Feed completion — 2026-12-13

The [in-memory HTTP tests](../../internal/feedfetch/completion_test.go)
use Go's chunked response parser and a synthetic worker channel. They cover
conflicting trailers, failed final reads, body closure and refusal before
the next request. The [compiler](../../internal/filtering/filtering_test.go)
and [refresh tests](../../internal/adminauth/filter_refresh_test.go) check
that a terminal read error invalidates otherwise complete inputs and preserves
the prior acknowledged policy. Live HTTPS, native child retirement, resolver
settlement and installed recovery remain unqualified.

## Commissioning toolchain — 2026-12-13

The [Go 1.27.5 review](../engineering/go-1.27.5-security-review.md) covers
six SDK pins and the Darwin arm64 profile capture. Package preflight fixtures
accept the selected SDK for the matching OpenBSD architecture and reject
1.27.4. Native package and installed qualification remain open.

## Runtime resource policy rebaseline —2026-10-22

The [adopted runtime contract](../milestones/M2/publisher-runtime-rebaseline.md)
sets the complete planning ceiling below768MiB with distinct P/M/helper, resolver,
authority-generation and owner/setup caps. The maximum allocated groups sum to
704MiB; remaining bytes are unallocated. This supersedes earlier128MiB runtime
statements, while historical evidence and logical/export ceilings remain intact.
No positive numeric native profile, native memory/continuity/cleanup acceptance
or activation is established. Installed entrypoints keep refusing.

## Publisher concrete role ownership source — 2026-10-21

The [fixed reservation and cleanup contract](../milestones/M2/publisher-role-reservations.md)
is connected to the installed factory, actual entry process backend, exact
Wait4/Release receipt and once-only parent channel/capture cleanup. Synthetic
OS-boundary tests preserve real stores/authentication/protocol. Checked aggregate
arithmetic charges inherited P fork memory fully per child. This implements
runtime accounting without issuing numeric native bounds or qualification.
Native leaf/loader/kernel/complete-memory, crash/update cleanup and NSD/DNS
acceptance remain open. Disabled installed entrypoints and134217727-byte cap
remain unchanged; previous full checks cover their historical heads only.

## Explicit enrollment and operator review source — 2026-10-21

[O-OPERATOR/1](../testing/operator-review.md) adds root-held canonical manual-only
initial input, explicit enrollment, fixed startup/application source, offline
management-role CLI and authenticated browser/CLI current/review routes. Requests
borrow one existing Manager reservation through output and add one owner worker.
The full developer flow uses real retained Mac file operations with explicitly
projected root/directory-link metadata. The original APFS link-count refusal
occurred after rename. The [enrollment checks](../testing/operator-review.md)
now refuse that change before rename and retain the staged file. No
production checker was weakened. Native filesystem/RSS/browser/activation and
management endpoint identity stay unqualified. No default network CLI, listener,
TLS/key custody, publisher authority or DNS apply/query effect is added.

## Connected intended-state review source — 2026-10-21

The [private file-backed owner integration](../testing/owner-review.md) connects
protected policy/checkpoint binding, permanent flock lifetime, atomic startup
generation persistence and shared-Manager authenticated current/candidate review.
Mac retained synthetic-file checks exercise actual file operations with projected
root-role metadata; OpenBSD compile is separate. No positive public production
constructor, service/CLI wiring, seed provenance, native durability/RSS proof or
publisher/backend authority is supplied. Native qualification and complete DNS
apply/query/recovery/stability acceptance remain open; Draft219 remains draft.

## Go 1.27.3 source repair — 2026-10-21

The [security repair](../engineering/go-1.27.3-security-review.md) updates the
development compiler pins and current source profile for GO-2026-6809. Nomvium
authenticates its own official archive/signatures and source-check results in an
isolated worktree SDK; shared tools and historical evidence stay unchanged.
Current-source qualification and all native/product acceptance remain separate.

## Pure owner-checkpoint source — 2026-10-21

The [O-CP/1 codec and staged-startup slice](../testing/owner-checkpoint.md)
preserves immutable unbound intended/pending/historical data under the adopted
checkpoint/cold-recovery direction. Its independent80-case contract/literals
were signed before Go. Portable tests and OpenBSD compile-only checks remain
distinct from actual storage/lifetime, joint authentication/owner admission,
restore, native publication and strict134217727-byte qualification. No real
store/current-owner provider or native effect is introduced. Unannounced VM
rollback/live cloning remain unsupported; Draft219 stays draft.

## Adopted COMMAND/v2 transport — implementation in progress

The maintainer explicitly adopted the bounded completion transport for disposable
research on 2026-10-18 against document blob
`e310cad1b05bd71cae8e7e36eee154040dbedc1d`. The
[current implementation boundary](../testing/c-completion-transport.md) records
encoder/parser/comparison work in existing Draft PR #206. Focused host C/Go
codec/comparator and completion-policy regressions pass ordinarily and under the
race detector; bounded parser fuzzing passes. The later portable handoff/inventory
integration binds the envelope to the frozen v2 contract, preserves original raw
failures, rechecks retained decoded evidence, and reserves decode/snapshot copies
before launch. Its bounded Go check is separate from those historical codec
receipts. Conservative worst-case copy reservation does not fit all ten jobs in
the unchanged aggregate; native admission remains blocked pending a reviewed
complete reservation. Portable foundation verification remains a per-candidate
gate. Native qualification remains pending.
Profile #53 remains unfrozen and no AMD64 fixture is identified. Historical failed
source-audit, missing authority and broader native/stability/personal-use gates
remain open. No runtime support, dependency, descriptor, host setting, service or
deployment is added by adoption.

## Advisory standards reference — 2026-10-18

[Shared development guidance](../standards/README.md) is pinned to `7a99fb2e6855d9f73752b182118637d9e79dc03c`
with exact adopted prose hashes. This documentation-only reference changes no
runtime, dependency, UI asset, CI execution, review/merge policy or support
claim. Existing native/manual/stability/security gates remain separate.

The [owned startup trace collector prerequisite](../testing/startup-trace-collector.md)
supplies fixed PID-only attachment/file-scoped clear/full decode, owned helper
supervision and portable rejection tests. The later [native traced component](../testing/traced-startup-controls.md) supplies
a scoped research caller and separate candidate evidence. Synthetic adapter tests
alone do not qualify native descriptor/raw/decoder authentication or broader gates.

The [portable child cleanup repair](../testing/portable-child-cleanup.md) separates
callback unwind from owned kill/sole-wait cleanup, replaces busy fixtures with
bounded helpers, and adds retained child ledgers plus independent PID/group
audits. Test-only same-group guardians bound stopped fixtures. These portable
mechanisms do not qualify native reservation, memory, runtime or deployment.
Earlier launcher-group absence receipts remain insufficient for detached-child
containment; original failed runs and the separate orphan cleanup are preserved.

The [untraced startup driver](../testing/untraced-startup-controls.md) implements
eight bounded no-query controls using fresh matched builds. The candidate-specific
receipt records all eight OpenBSD 7.9 AMD64 arms passing; traced collection, native injected failures,
actual probe/serving coverage and all broader stability gates remain separate.

The [portable no-query summary/write checker](../testing/startup-summary-checker.md)
checks canonical zero activity and one completed stderr write in supplied decoded
text. Synthetic envelopes and portable C writer fixtures do not establish native
startup, complete capture, descriptor routing, collector authentication or cleanup.
The existing enabled probe-corpus gate still rejects empty coverage.

The [matched native diagnostic build fixture](../testing/diagnostic-native-build.md)
implements separate-source BUILD-01/BUILD-02 admission and compilation checks.
The clean signed 2026-10-11 native repeat built all five executables in each fresh
object root, with matched inputs/configuration/features/libraries and independent
owned cleanup. All 27 stock cases passed. This qualifies compilation only;
diagnostic startup, summary writes, emission and serving remain unqualified.

The [native diagnostic build/control review packet](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md)
and [full-tree source audit](../research/unbound-probe-build-readiness.md) record
the cumulative candidate's identities and planned controls. BUILD-01/BUILD-02
receipts are now recorded separately; CONTROL-01–CONTROL-03 and runtime support
remain pending.

No Nomvium product behavior is qualified. Keep documentation, build checks, synthetic
tests and actual native evidence distinct.

The project and Go module are renamed to `nomvium` / `github.com/gonz0w/nomvium`.
This identity change requires fresh portable foundation verification; it does not
add native evidence or change the qualification status below. Historical fixture
paths, requirement IDs and source identities retain their recorded names.

| Capability | Target or candidate | Status |
|---|---|---|
| Portable startup failure collector prerequisite | Research component [#123](https://github.com/gonz0w/nomvium/issues/123); [contract/portable receipt](../testing/native-failure-collector.md) | Fixed owned post-attachment triggers, actual WaitStatus signal identity and failure-only clear/raw/stderr/full decoder capture. Host children are real; native metadata/helpers are synthetic. No native failure qualification, public caller/export/analyzer or runtime support claim. |
| Native startup failure caller / separate admission | Research component [#125](https://github.com/gonz0w/nomvium/issues/125); [contract/portable receipt](../testing/native-failure-integration.md) | Fixed nine-arm callers preserve failed originals and export complete/partial evidence; separate strict analysis retains normal validators. Host lifecycle and synthetic admission/export checks only. No native failure execution or qualification. |
| Bootstrap public-input / installed-file audit | In-progress research under [#177](https://github.com/gonz0w/nomvium/issues/177); [scope and evidence](../testing/bootstrap-input-authority.md) | Fixed pinned release/source/binary-patch signatures and selected installed-file/alias/header comparison, with a bounded independent VM owner. Final native candidate 92e77f2 verified 76 assets/37 signatures and 5,052 indexed objects in 100.60s; stable same-length libc content mismatch rejected (whole 117.45s). Owner returned 0, verified SIGKILL/reap/absence and unchanged source/image. Earlier failures retained. Reproducible acquisition, precise diagnostics and proposed [input-root ADR](../adr/0002-native-bootstrap-input-provenance.md)/Test Design await review; complete native authority remains absent. Current host owner/controller checks now retain one original epoch through birth/setup/cleanup, sticky clock failures, bounded original-deadline waits, explicit reap/absence and post-publication exit failure. Three bootstrap controllers require complete current receipt fields and zero owner status; historical receipts retain their original schema/admission. Actual host cleanup and injected clock/model regressions do not qualify OpenBSD timing or native issuance. Current controllers also bind final cleanup to the original controller-held owner/VM/clock launch snapshot and use bounded stable private record reads, complete publication and shared failed/uncertain cleanup collection. Actual host lineage and bounded JSON mutations are development evidence; captured records do not confer native authority. The installed audit additionally closes comparisons against original regular/alias/directory/symlink/generated metadata and kernel change time, rejecting late drift and restored modification times; unknown host metadata layouts fail closed. This is a bounded observational pass, not an atomic filesystem snapshot or launch capability. No native bootstrap/kernel/profile/permit or DNS acceptance. Bundle directory metadata/route closure now brackets the sorted asset pass against original authentication facts; restored access/membership and late namespace changes fail. Directory/census/file and concurrent observed reader failures retain original errors/deadlines. Host filesystem regressions only; no atomic snapshot or native authority. Key-pair reads now retain original held metadata and fixed hashes under the original context; failure returns neither key. Hash/archive/copy reads and writes preserve original I/O/deadline errors, reject invalid/no-progress counts and guard short reads. Final media/output/source and descriptor-cleanup checks withhold failed digests/reports while retaining partial files. Host regressions only; native gates and independent hard owner/VM bounds remain. |
| Connected native-bootstrap implementation | Incomplete research [#177](https://github.com/gonz0w/nomvium/issues/177); [current evidence and remaining work](../testing/native-bootstrap-runtime.md) | Shared C/Go capsule and fixed registry, inert clock record/projection, inherited entry epoch, v2 absolute history deadlines and credential separation have portable/host regressions. Internal compiler admission additionally requires a pre-bound input closure, bounded original dependency rules, fixed compiler vectors, exact dependency replay and honest byte reservations, including retained diagnostic/history text. The next internal gate binds independent ELF profiles and validates bounded held target/loader/direct-library metadata with time, file-drift and digest guards. Held installed-file policy additionally freezes approved alias/directory graphs, checks exact hard-link and held descriptor/byte facts, and requires expected loader/library rows to match the prior input closure and held runtime set. Runtime handoff additionally snapshots the complete bounded installed set before callbacks, compares original change time/group and rechecks all original metadata after later reads. Compiler-artifact hashes, ELF reads and byte replay retain original I/O/deadline errors and consume original preparation guards; sealed C image verification shares that guarded artifact path. These remain host/synthetic checks without native producer/qualification authority. Private qualification/completion paths now use original immutable change-time metadata, bounded guarded hashes, frozen invocation inputs and final whole-set metadata; mutable outputs retain growth/caps. Preflight and C controls consume original completion windows, with sealed nonrecursive per-read proof and independent cleanup reservation. Failure snapshots retain actual earlier observations. Native qualification remains absent. Shared 32-KiB held publication reads now span completion/C streams, preserve original I/O/deadline errors and overflow prefixes, and enforce private held metadata. C failure collection skips earlier observations/refusals without repair while retaining independent safe streams. No new transport or native acceptance. V2 Go command handoff now requires a sealed FD11 capsule and FD12 held image, with distinct source-file/complete-closure identities, guarded transport and retained failed originals plus actual host outer cleanup. Shared C controls now enforce the matching fixed FD/source/capsule checks and v2 credential rule; host C self-Exec verifies descriptor closure with model digests. OpenBSD source connects guarded base-libc SHA256 and typed original failure reports but remains native-uncompiled/unexecuted. Deterministic source assembly now binds fixed project originals, generated bytes and ordered maps to the complete prior compiler inventory, charging retained source payload before stages. An owned host compiler exercises the generated qualification fixture; supervisor assembly still lacks its complete native entry/profile producer. Host/synthetic checks and target cross-build rejection do not authenticate native inputs or qualify a native C image. Fixed v2 C qualification comparison now checks all ten fixture outcomes while retaining failed END/full status and rejecting them at ordinary zero-only admission; pending deadline failures have no terminal summary. Shared C models and actual sealed host outer handoffs cover evidence/cleanup and late invalidation. The fixed ten-case diagnostic inventory now freezes all bindings, holds the runner across the sequence, rechecks original evidence, retains bounded failure snapshots and stops without retry; whole native reservation, authority and admission remain separate. Typed Go qualification now separately compares all seven modes and the exact pending rejection, preserves original failed evidence and checks complete operation ordering/queue/raw/cleanup with bounded inventory snapshots. Actual Darwin pending time and failed host inventory are host evidence only; installed/native facts and whole reservation remain missing. Shared C completion policy now gates bounded typed publication, unchanged terminal summaries and self-stop under the original stage envelope, with a separate diagnostic route, exact write accounting and preserved guard/clock originals. Failure-only outer snapshots now retain safe held publication prefixes after cleanup without retry or interpretation; all stream/history/capsule overflow sentinels are reserved before birth. The [adopted transport contract](../milestones/M1/NATIVE-COMPLETION-TRANSPORT-TDD.md) now has portable codec/comparison and Go handoff/inventory wiring, as scoped above. Native adapters remain source-only; real completion-profile authority, complete native reservation and complete main remain missing. The unwired coordinator now freezes the full seven-stage job/process/export plan before callbacks, prevents borrowing future allowances and rejects exact-128-MiB export at the reviewed strict ceiling. Planned minimums are not complete native inventory proof; actual native planning/enforcement remain missing. The coordinator additionally requires object-local permit consumption, matching VM/controller/source/plan bindings and conservative original-entry clock projection instead of a raw host timestamp. Native issuance/transfer proof/durable replay prevention and independent host enforcement are still missing. Complete installed authority, native entry/FD/profile wiring, qualification and artifact admission remain unfinished. No OpenBSD execution or bootstrap/native/DNS acceptance. |
| Complete native-bootstrap integration contract | Reviewed [#175](https://github.com/gonz0w/nomvium/issues/175); [packet](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md) and [source/correction evidence](../testing/native-bootstrap-integration.md) | One review covers missing installed source/tool aliases, image/fixed entries/capsule, pre-C profile trust premise, credential/absolute-clock/v2 and native qualification. Host public release digest/source review only; portable logical job/process correction implemented. No installed-key authentication, native wiring/compile/execution/qualification, constructor or broader acceptance. |
| Compiler bootstrap artifact admission coordinator | Research [#173](https://github.com/gonz0w/nomvium/issues/173); [contract/evidence](../testing/bootstrap-artifact-admission.md) | Complete internal ordered quarantine/replay/probe policy with held artifact equality, immutable bindings, cumulative reservations and preserved failure/skip inventories. Real disposable host files; authentication/process/status/clock facts synthetic. No runtime caller, native installed authentication, compiler/owner/ABI/profile/containment qualification, genuine native artifact admission or constructor. |
| Fixed C supervisor research capability | Research [#171](https://github.com/gonz0w/nomvium/issues/171); [contract/evidence](../testing/c-supervisor-capability.md) | One bounded owner, fixed native registry/adapter source, private history/summary and held Go handoff; synthetic C inner and actual Darwin outer evidence only. Native C is unwired/uncompiled; no installed authentication, bootstrap qualification/replay/artifact admission, constructor or broader runtime support. |
| C supervisor lifecycle/evidence contract | Proposed [#169](https://github.com/gonz0w/nomvium/issues/169); [packet](../milestones/M1/C-SUPERVISOR-TDD.md) | Reference effective-UID finding, registration-before-exec, bounded lifecycle/cleanup and proposed private history framing/capacity. Review only; no owner/codec implementation, new runtime allowance, C/native execution or broader admission. |
| Supervisor completion owner | Research [#167](https://github.com/gonz0w/nomvium/issues/167); [contract/evidence](../testing/supervisor-completion.md) | Internal fixed ten/forty-second completion profiles, held bounded output/checker and strict separate outer cleanup; actual Darwin outer and synthetic inner/reservation evidence only. No native C helper, installed authentication/profile, compiler/bootstrap/artifact admission or constructor. |
| Fixed bootstrap qualification caller | Research [#163](https://github.com/gonz0w/nomvium/issues/163); [contract/evidence](../testing/bootstrap-fixed-caller.md) | Fixed native self-child source/internal caller joins held route guards, preparation reservation and event ownership. Research [#165](https://github.com/gonz0w/nomvium/issues/165) adds preflight before queue allocation and an ordered diagnostic inventory stopping at first failure with copied attempted/skipped histories, without retry or admission. Copied owner phases/identity/token/stop/raw width/provisional-zero facts must agree; retained owner failure cannot disappear behind a nil adapter error. Portable/actual Darwin evidence and native Go cross-build only; no OpenBSD execution, installed authentication/profile, compiler Exec/quarantine/artifact admission or constructor. |
| Bootstrap event ownership primitive | Research [#161](https://github.com/gonz0w/nomvium/issues/161); [contract/evidence](../testing/bootstrap-event-owner.md) | Unwired separate Go pre-exec stop/event owner, native queue source and typed evidence; model/strict profile tests and actual Darwin child ordering/cleanup. Failed signal remains failed; encoded zero is provisional. No OpenBSD execution/installed authentication, fixed native self-child/Exec caller, compiler/artifact admission or constructor qualification. |
| Compiler bootstrap ownership design | Research [#159](https://github.com/gonz0w/nomvium/issues/159); [source/Test Design](../milestones/M1/NATIVE-COMPILER-BOOTSTRAP-TDD.md) | Later immutable kernel references and pinned Go bindings scope pre-exec registration, provisional raw event status, quarantine and full-status replay. Proposed bootstrap exception is explicit; native owners/compile/qualification/admission are unimplemented and unrun. |
| Fixed command terminal adapters | Research [#157](https://github.com/gonz0w/nomvium/issues/157); [source/shared mapping](../testing/command-terminal-adapters.md) | Native-only fixed waitid/kill/waitpid source plus synthetic shared argument/result mapping. Unsafe numeric/binding shapes rejected before callbacks; source remains unwired, native-uncompiled/unexecuted. Actual reservation/authority/clock guards, full owners/bootstrap/constructor and broader acceptance remain open. |
| Command terminal cleanup step | Research [#155](https://github.com/gonz0w/nomvium/issues/155); [shared engine/portable scope](../testing/command-terminal-engine.md) | Fixed guarded callback sequencing preserves terminal/cleanup failures and actual reported errno. Inner syscall/guard facts are synthetic; actual host compiler/fixture cleanup belongs to the existing harness. No native adapter, reservation/clock/deadline, supervisor/bootstrap/constructor or native result. |
| Native stopped-profile meaning review | Research [#153](https://github.com/gonz0w/nomvium/issues/153); [source/design packet](../research/native-stopped-profile-meanings.md) | Read-only pinned userland/immutable later kernel references; separate flag domains, stop/wait bookkeeping, credential history, pledge/unveil and ps/trace semantics. No installed masks/state-string adoption, implementation, native execution or acceptance. |
| Inert resource ABI producer prerequisite | Research [#151](https://github.com/gonz0w/nomvium/issues/151); [source/portable contract](../testing/resource-abi-producer.md) | Unwired native-only rlim_t/NOFILE/struct/sentinel source with shared lossless uint64 C/Go checks; portable facts synthetic. Native source uncompiled/unexecuted; installed/kernel/read agreement, state/profile meanings, owners/bootstrap/constructor and broader acceptance remain open. |
| Inert wait/signal ABI producer prerequisite | Research [#149](https://github.com/gonz0w/nomvium/issues/149); [source/portable contract](../testing/wait-abi-producer.md) | Unwired native-only typedef/siginfo/constants/local raw/decoded macro source with shared C/Go codec; portable facts synthetic. Native source uncompiled/unexecuted, installed/kernel/actual Go agreement, resource ABI/sentinels, owners/bootstrap/constructor and broader acceptance remain open. |
| Inert metadata ABI producer prerequisite | Research [#147](https://github.com/gonz0w/nomvium/issues/147); [source/portable contract](../testing/metadata-abi-producer.md) | Unwired native-only compiled layout/typedef/selector source with shared C formatter and pure Go value checks; portable facts are synthetic. Native source uncompiled/unexecuted, no installed/full wait/resource ABI, helper ownership/bootstrap/constructor or acceptance. |
| Command-child ownership receipt prerequisite | Research [#145](https://github.com/gonz0w/nomvium/issues/145); [contract/portable evidence](../testing/command-ownership-records.md) | Pure internal syntax retains actual reported wait/signal/probe returns, full signed siginfo status and raw unsigned wait bits; separate completed-command value agreement uses synthetic ABI/identity only. No native operation, ownership/ABI/helper/bootstrap/constructor qualification or acceptance. |
| Fixed native metadata producer prerequisite | Research [#143](https://github.com/gonz0w/nomvium/issues/143); [source/portable contract](../testing/native-metadata-producer.md) | Unwired OpenBSD-only read source and shared C engine preserve actual reported returns/errno/bytes, exact metadata and failed/partial originals. Host fixtures use synthetic kernel facts. No native C compile/read/ABI/ownership/process/FD/constructor qualification or acceptance. |
| Native stopped-child metadata record prerequisite | Research [#141](https://github.com/gonz0w/nomvium/issues/141); [contract/portable evidence](../testing/native-stop-metadata.md) | Bounded pure-Go private syntax and separate profile-value checks preserve IDs, explicit count/list, unsigned flag families, actual reported errno and originals. Synthetic expected facts only; no native sysctl/ABI/helper ownership/process/FD/constructor qualification or acceptance. |
| Native stopped-child constructor/guard design | Research [#139](https://github.com/gonz0w/nomvium/issues/139); [implementation packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md) | Pinned userland source finding prevents ps empty-group authentication; reviews fixed read-only metadata, separate native helper ownership, installed ABI/input/namespace/process/FD guards and finite watchdog bounds. No constructor/helper implementation, native C compilation/execution or capability acceptance. |
| Synthetic stopped-child C producer prerequisite | Research [#137](https://github.com/gonz0w/nomvium/issues/137); [contract/portable evidence](../testing/native-stop-producer.md) | Fixed native-only confinement source and shared C stop/write/read engine; real owned host C lifecycle with synthetic confinement/ABI/read callbacks. Native C source not compiled/executed; constructor/input/FD/process/trace/eight-arm qualification and broad gates remain open. |
| Synthetic stopped-child record prerequisite | Research [#135](https://github.com/gonz0w/nomvium/issues/135); [contract/portable evidence](../testing/native-stop-records.md) | Pure internal bounded begin/read syntax, identity and lossless numeric/sentinel/read-error handling; distinct known-value checks. No native header/process/FD/syscall/write authentication, producer/constructor, trace admission or OpenBSD result. Broad gates remain open. |
| Native stopped-child capability design | Research [#133](https://github.com/gonz0w/nomvium/issues/133); [Test Design](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md) | Reviews fixed single-owner synthetic OpenBSD stop/attach/read, native input/FD/process authentication, original failure admission and pre-reap cleanup. Source review/documentation only; no fixture implementation, native run, resolver resource snapshot or runtime support result. |
| Owned stopped-child lifecycle prerequisite | Research [#131](https://github.com/gonz0w/nomvium/issues/131); [contract/portable evidence](../testing/owned-stop-supervisor.md) | Internal single-owner actual SIGSTOP/SIGCONT, guarded authorization, raw/terminal status and pre-reap cleanup. Real disposable host children only; no native syscall/confinement, tracing, resource snapshot, CLI/caller or runtime support qualification. Complete resource-profile/CONTROL-03 and broader gates stay open. |
| Native post-start complete resource-profile design | Design [#129](https://github.com/gonz0w/nomvium/issues/129); [scoped Test Design](../milestones/M1/NATIVE-RESOURCE-PROFILE-TDD.md) | Read-only pinned source audit and proposed matched in-process observer snapshots only. No new patch, implementation, native resource measurement, pressure/budget or runtime support evidence. Full resource-profile/CONTROL-03 and broader acceptance stay open. |
| Native startup interruption / sampled guard qualification | Research [#127](https://github.com/gonz0w/nomvium/issues/127); [frozen sequence/native receipts](../testing/native-failure-qualification.md), following the [Test Design](../milestones/M1/NATIVE-CONTROL-FAILURE-TDD.md) | Same clean signed implementation qualified separate fresh interruption/off and actual fixed raw rejection/on, then a third fresh ten-arm/two-full-trace normal repeat. Every guest passed both fresh matched builds, authenticated source/tamper checks and 27 stock cases; actual signal/cause/byte/helper/path/process/VM postconditions were independently admitted. Original failure reports remain failed and normal validators remain strict. Complete post-start resource limits, broader CONTROL-03/M1, confinement, performance, historical failures and personal-use acceptance stay open. |
| Native traced no-query startup controls | Research component [#119](https://github.com/gonz0w/nomvium/issues/119); [contract/receipt](../testing/traced-startup-controls.md). Owned lifecycle, raw/decoder/stderr authentication and two traced off/on controls; clean signed OpenBSD 7.9 AMD64 run `d45bde76-ab15-4966-8b59-4984702b35e5` passed fresh matched builds, 27 stock cases, all ten controls, raw/decoder/summary authentication and independently verified owned path/VM cleanup. Original failures remain separate. | Does not close native injected-failure/resource-profile, packet/emission/serving/capability, historical stability or personal-use gates. |
| Foundation development | macOS ARM64, Python 3.14.7 / Go 1.27.1 | Verification tracked in M0 status. |
| Development toolchain smoke | OpenBSD AMD64 cross-build | Build gate only; no DNS runtime behavior. |
| Matched diagnostic compilation | Authenticated OpenBSD 7.9 source/patch 023 plus the unchanged cumulative callback research patch | [Candidate-specific native receipt](../testing/diagnostic-native-build.md) passed both five-binary builds, default-hook/header admission, full original/candidate identities, 4,667 matched input entries, configuration/features/library comparison and owned command/path/VM teardown. Stock cases passed independently. Version/linker metadata commands ran; no diagnostic DNS server started. Startup/summary/emission/serving, collector/matrix, production patch adoption and broader gates remain open. |
| Private uninstrumented Unbound compilation | Authenticated OpenBSD 7.9 source plus patch 023, base wrapper and clang/LLD 19.1.7 | Clean signed native repeat passed private compilation of all five binaries, bounded command/group cleanup, unchanged source/stock executables and 4,667 supplied input identities. Built features and resolved resolver/tool library hashes matched stock; all 27 stock baseline cases passed. Original failed/interrupted reports remain retained. A later independent comparison collected rebuilt serving/active-module/confinement observations, verified by corrected host analysis. Byte reproducibility, production confinement and stability remain unqualified. |
| Stock/rebuilt serving comparison | Fresh direct-launch OpenBSD protocol/security fixtures with the same public corpus | Clean signed repeat collected all 54 comparison cases and 58 retained independent answers; separate host analysis verifies DNS header flags and the ordered [protocol, reload and rollback answers](../testing/native-lab.md#private-stockrebuilt-serving-comparison). Host replay matched eight signed positive answers per arm against the retained fixture zone. The same replay checks the large TXT client retry and bidirectional TCP payload observations on the loopback authority path per arm. Native IDs/groups, active modules, configuration modes/corpus and libraries matched; command/path/VM cleanup verified. Original failed rollback and host-parser reports remain unchanged. Empty chroot/pledge are explicit fixture observations; no production confinement, instrumentation, historical-failure resolution or stability acceptance. |
| Unsigned-child DNSSEC characterization | [Two fresh native guests / six fresh resolver states](../testing/native-lab.md#unsigned-child-dnssec-characterization) | All 24 target observations and both separate 27-case baselines passed with source/image/owned-path/VM cleanup verified. Original SERVFAIL remains unchanged and unexplained. Serial cache hits and sampling alter observations; no causal diagnosis, failure-rate, full DNSSEC or M1/stability acceptance. |
| Native functional lab | OpenBSD 7.9 AMD64 / Unbound 1.26.1, TCG, patches 001-034 pinned 2026-10-08 | Authenticated offline patching, reboot and local protocol/reload subset exercised; full qualification pending. |
| Native qualification profile | [OpenBSD 8.0/amd64 accelerated VM and independent peers](../milestones/M1/QUALIFICATION-PROFILE.md) | Cam froze the specification for #53 on 2026-11-29. Concrete target, bounded runner, matched 500 QPS measurements and 24-hour soak are pending under #61. The 7.9 TCG receipts cover functional observations. |
| Recursive and conditional upstream failures | [UPSTREAM-01 controls](../milestones/M1/TDD.md#upstream-01-cache-and-routing-controls) | The design covers slow and unavailable peers, positive and negative cache expiry, route selection and recovery. Full native observations on the qualification target are pending. |
| Authenticated encrypted forwarding | [TLS-01 test design](../milestones/M1/TLS-FORWARDING-TDD.md) | Offline fixture checks cover the trusted peer and isolated name, issuer and expiry errors. Native TLS support, bounded failures, bootstrap behavior and plaintext fallback observations remain unqualified. |
| Private namespace and recursion ACL | [SCOPE-01 matrix](../milestones/M1/NAMESPACE-ACL-TDD.md) | The offline fixture checks 12 ordered cases for use on each of four transports. The [offline client replay](../milestones/M1/NAMESPACE-ACL-TDD.md#replay-the-client-messages-offline) checks 48 labeled DNS exchanges, including signed A controls, REFUSED replies and reverse NXDOMAIN. Its [timing check](../milestones/M1/NAMESPACE-ACL-TDD.md#check-the-timing-of-the-warm-refusal) binds captured message hashes to case windows and checks that the advertised TTLs cover the denied repeat. The [UDP upstream replay](../milestones/M1/NAMESPACE-ACL-TDD.md#compare-udp-observations-at-the-default-upstream) compares resolver and peer captures against the 12 case windows on one path. Separate-client refusal and observed private namespace containment on OpenBSD await native evidence. |
| M1 reference workload | [Public corpus and offline schedule](../testing/m1-reference-corpus.md) | 128 healthy query definitions, checked across eight streams with first/last interval bounds. Offline reference mode prepares the signed cache island, anchor, and unsigned private forward/reverse zones. The [offline collector sizing pilot](../testing/m1-collector-pilot.md) measures bounded synthetic capture and readback, including [offline latency and outcome accounting](../testing/m1-collector-pilot.md#timing-in-the-offline-receipt) for each stream and scheduled minute. The [bounded campaign analyzer](../testing/m1-collector-pilot.md#offline-campaign-analysis) exercises the full slot count using generated input and can [check captured requests against the reference schedule](../testing/m1-collector-pilot.md#check-the-captured-requests) and [compare recorded successes with the healthy answer corpus](../testing/m1-collector-pilot.md#compare-successful-replies-with-the-healthy-corpus). [Signed positive answers](../testing/m1-collector-pilot.md#verify-signed-positive-answers-offline) can also be verified against the reviewed public anchor and time window. The analyzer also [checks signed NXDOMAIN replies](../testing/m1-collector-pilot.md#verify-signed-nxdomain-replies-offline) against the fixed apex SOA and NSEC covering the queried name and wildcard. The [capture manifest check](../testing/m1-collector-pilot.md#bind-each-capture-to-its-interval) compares observed bytes with independently recorded hashes for each acquisition role. The healthy reply check enforces zero private TTLs and the signed island’s 3,600-second limit, including the negative SOA TTL and configured MINIMUM. The [six-arm replay](../testing/m1-collector-pilot.md#compare-the-baseline-pairs-before-the-soak) reports paired latency, recorded send timing and outcomes before the soak is available. The [offline capacity planner](../testing/m1-collector-pilot.md#storage-for-a-candidate-run) totals per-interval capture reservations and explicit byte and file allowances. The [OpenBSD collector preflight](../testing/m1-collector-pilot.md#openbsd-collector-preflight) provides a filesystem snapshot and clock probe. Native validation, actual collector capacity and OpenBSD load/soak measurements remain open. |
| Native qualification baseline | Refreshed patched OpenBSD 7.9 AMD64 | 11 protocol and 16 security/failure cases exercised; representative load and full M1 gates pending. |
| Private validation island / DNSSEC | Unbound 1.26.1 with NSD 4.15.2 synthetic authority | Valid/bogus/time/unsigned/denial/trust/TCP/cache/failure subset exercised; root/public chain and full gates pending. |
| Native service / fixture publisher continuity | OpenBSD rc.d and matching service/daemon-user class, 6144 launch FDs | Nine native postcondition checks exercised. [Offline replay of fresh queries](../testing/native-lab.md#replay-served-addresses-across-publisher-operations) checked the expected served states across seven publisher phases and four transports in three retained runs. The expanded clean repeat retained one TCP EOF during ordinary reload among 706 continuous queries and failed its continuity gate despite an unchanged resolver PID. Uninterrupted publication, product recovery, pressure, load and soak remain unqualified. |
| Runtime record updates / cache-preserving reload | Unbound 1.26.1, same service class, fixed cache/thread sizing | Thirteen further native postconditions passed, including additive/exact-RR/name updates, runtime/published reconciliation, retained signed positive/NXDOMAIN/NODATA during authority loss, ordinary-reload cache loss and validation recovery. Separate [offline replay](../testing/native-lab.md#replay-the-recorded-negative-cache-answers) matched all 18 signed NXDOMAIN/NODATA responses to their fixture zones across three retained runs. Overall clean repeat failed continuity during ordinary reload. Cache preservation does not establish uninterrupted service; expiry, changed sizing/anchors and atomic RRset publication remain unqualified. |
| Held TCP queries during native operations | Unbound 1.26.1, matching service/user class, controlled unsigned loopback peer | Clean signed-source characterization completed 64 trials. Both reload methods interrupted all eight held queries per IPv4/IPv6 TCP transport (32 EOF errors total); baseline and record additions had zero errors. Offline comparison found all 32 EOFs recorded before the held peer released its reply, with one matching upstream request in each of the 64 trials. Overall continuity failed. Resolver PID stayed unchanged and recovery/cleanup passed. No uninterrupted publication mechanism adopted. |
| Private primary-zone publication / cache reconciliation | NSD 4.15.2 with fixed Unbound 1.26.1 stub | Clean native evidence demonstrates candidate rejection, published/served drift, lost-ack recovery and positive/NXDOMAIN/NODATA cache reconciliation. Bypassing validation unloads the malformed zone. A subsequent clean repeat verified repair, then retained 25 unexpected resolver SERVFAIL replies during a later valid update while direct NSD queries had zero errors. All 19 phases did not complete; continuity failed and the cause remains unresolved. Backend/apply model remains unadopted. |
| Encrypted forwarding / diagnostics | Target build capabilities | Native build/options and failure behavior pending. |
| Private stub SERVFAIL diagnosis | Matched native fresh and fault/repair arms, query/algorithm logs and bounded IPv4 UDP capture | Clean verbosity-3 comparison completed both 17-phase arms: fresh 1,943 queries/zero errors; repaired 1,923 queries/126 deliberate-outage SERVFAIL replies and zero later errors. Earlier verbosity-4 fresh run retained 460 resolver SERVFAIL replies despite matched NSD packet exchanges and failed its log-volume bound. Error caching amplified three timeout decisions; timing/retry cause remains unresolved. Overall continuity failed, earlier failures retained and backend unadopted. |
| Private forward/reverse authority | NSD / reviewed alternative | Backend and M2 record/update contract pending. |
| Controlled retry / upstream timing | Four fresh native retry/timeout profiles with fixed delay/loss peer | All 224 trials and 192 cold resets retained. Separate host analysis preserves 108 SERVFAIL and eight UDP timeouts; original pipeline failure remains. Combined 5 retries/2000 ms maximum RTT recovered first-request loss but timed out UDP delayed/silent queries; TCP completed. Subsequent discard comparison supports deadline behavior for this split; no production timeout or earlier private-authority failure resolution claim. |
| Client UDP discard diagnosis | Matched native default/5000 ms deadline arms, exact initial-timeout receipts, IPv4/IPv6 client UDP capture | Both 56-trial arms and 96 cold resets complete. Actual default 1900 ms deadline reproduced eight UDP timeouts with no captured replies; bounded 5000 ms arm answered every delay/loss trial and returned SERVFAIL for every silent-peer trial, with all 28 UDP replies captured. Expected silent/cache errors and the overall failed report remain. No production deadline, earlier private-authority root cause, rate/load or M1 acceptance. |
| Private authority / timing profiles | Four fresh short/bounded and fresh/repaired NSD/Unbound states | All 68 phases and 5,638 queries complete with exact timer receipts and four verified initial cold resets. Short and bounded profiles had zero errors during valid updates or after repair; 184 injected-outage SERVFAIL replies remain in the overall failed report. All 2,236 capture pairs matched with zero native drops. No longer-profile advantage, earlier-failure resolution, production timer or backend/M1 adoption claim. |
| Resolver logging / timeout comparison | Four fresh verbosity 3/4/4/3 states with matched retry/timers and cold initial infrastructure | All 68 phases, 12,362 queries, 272 snapshots and 5,107 capture pairs completed with zero errors or logged upstream timeouts. Higher verbosity coincided with higher resolver median exchange times and more log bytes per query; differing observation windows/direct timing prevent causal or performance acceptance. Original 25/460 SERVFAIL remains unresolved; no logging policy, backend or M1 adoption. |
| Owned resolver syscall / reply-read correlation | OpenBSD base ktrace/kdump, bounded PID-only syscall/I/O trace | Corrected native repeat completed 17 phases, 3,081 queries/zero errors and 68 snapshots. Thirty-three unique captured replies matched completed reads, alongside timer logs and stderr writes; no timeout reproduced. Later host-only analysis matched all 33 sends/replies within observed closed UDP socket lifetimes across descriptor reuse; original artifacts/analysis unchanged. Host regressions now retain GIO before unsuccessful returns without promoting failed bytes to completed reads, writes, timers or exchanges; no new native reproduction. First custom-file clear failure and partial binary retained. Trace overhead and the opening window prevent timer identity, callback, blocked-write, earlier-failure or performance acceptance; no backend/M1 adoption. |
| UDP reply / timer callback diagnosis | [Pinned source review](../research/unbound-udp-timeouts.md) and [scoped probe design](../milestones/M1/UDP-PROBE-EDD.md) | Research only. Historical timeout/callback/error-cache windows lack unique pending/timer/socket identities. Subsequent authenticated source/build and stock/rebuilt serving controls have retained evidence. Draft probe EDD/Test Design defines library-return, reply-match and worker-conversion records with bounded matched interventions; portable record/lifetime and scoped full-kdump envelope checks are implemented with rejection/concurrency tests and bounded fuzz targets. Envelope checks preserve failed I/O and incomplete packet displays. An in-memory six-target patch checker adds exact reviewed hash/hunk/budget/immutability checks; the owned-copy adapter now has portable full-tree/link/mode/budget/drift/failure regressions and separate inode/postcondition checks. The bounded disposable OpenBSD 7.9 AMD64 runner passed 106 synthetic filesystem nodes under two creation masks, the 27 stock DNS cases, unchanged-binary/input checks and teardown. Both earlier failed reports remain failed: one unsigned-DNSSEC baseline failure has unresolved cause; the collector-padding rejection was fixed and independently rerun. Authenticated source-copy integration passed its [scoped native repeat](../testing/official-source-copy.md): official authentication, unchanged private compilation, a separate comment-only candidate, 12 copy test nodes and full original/tool/cleanup postconditions. The first fixture ancestor/file-limit attempt remains failed. Actual probe placements and candidate execution are excluded. An isolated C emitter core has injected host encoding/errno/fault/callback tests; a [scoped native default-hook driver](../milestones/M1/EMITTER-NATIVE-TDD.md) now separates core qualification (#89) from actual resolver placement. The [fresh native default-hook run](../testing/native-emitter.md) passed all five standalone controls, exact four-record syscall pairing, 27 stock DNS cases, input/tool/stock integrity and teardown; a [first partial six-target source patch](../testing/service-probe-placement.md) now supplies serviced-query lifetimes, saved callback returns, worker outcomes and startup/post-cleanup summary wiring with portable fragment and exact source-application checks. Pending/timer/socket/reply/action placement, native diagnostic compilation, collector/raw-trace/resolver-summary authentication, packet correlation and the matched matrix remain pending; the partial graph cannot establish full coverage and no native resolver probe coverage is claimed. Iterator/error-cache/publication diagnosis requires later scope. No cause, runtime fix, production retry profile or M1/backend/personal-use acceptance. |
| Standalone confined USER tracing | [Patched OpenBSD 7.9 base cc/ktrace/kdump capability](../testing/native-lab.md#standalone-confined-user-trace-capability), fixed C fixture chrooted as `_unbound` with `stdio` pledge | Clean signed native run passed: three ordered exact marker/syscall pairs, successful pledge reassertion and complete handshake/output I/O; 34 records, 12 completed syscalls, one owned PID/thread. Pre/post markers excluded, trace flags zero, post-clear binary unchanged, child reaped and VM teardown independently verified. No Unbound instrumentation, matched binary/source lineage, historical failure cause, tracing-overhead estimate or full stability acceptance. |
| Unbound source / private build lineage | [Pinned OpenBSD 7.9 release and source patch 023](../research/unbound-build-lineage.md), associated with tested binary syspatch | Host signature/tamper and zero-fuzz/offset reconstruction checks passed; ten timeout files plus daemon entrypoint, embedded patch and three stock binaries match prior receipts. Subsequent native source preparation, private compilation and stock/rebuilt serving controls are recorded separately, including observed active modules/confinement and resolved libraries. Byte reproducibility, production confinement, probe coverage, failure cause and stability remain unqualified. |
| Native Unbound source preparation | [Pinned inputs and bounded native capability](../testing/native-lab.md#native-unbound-source-preparation-capability) | Clean signed isolated native repeat passed installed-base-key authentication, signatures/checksum/tamper rejection, 658-file release/patched extraction, all 256 zero-fuzz/offset patch targets and exact source/mode digests. Release tree/stock resolver and host source/image unchanged; 27 stock protocol/security cases and owned-directory/VM teardown passed. Shared-checkout interruption remains failed with separate partial evidence. No reconstructed source execution, native compilation, rebuilt behavior or stability acceptance. |
| Accepted NSD TCP connections / publication recovery | NSD 4.15.2, fixed Unbound stub, held partial second request | All 96 trials and 192 observations complete in separate host analysis. Every reload-bearing trial returned EOF (64); status/rejection trials had zero errors (32). All 96 fresh recovery connections passed; 48 publisher cuts and 16 rejections retained. Original host layout-check failure remains; host-only correction has regression coverage. Partial-request connection continuity failed; admitted full-query, XFR, durable/concurrent recovery and backend adoption remain unqualified. |
| NSD processed queries / unfinished TCP answers | [Release-pinned upstream 4.15.2 source review](../research/nsd-tcp-drain.md) and [status-only owned-worker evidence](../testing/native-lab.md#owned-nsd-tcp-capability-findings) | Two native TCP trials completed both 2,000-record answers. Separate host-only analysis verifies complete request reads with 32,744/56,034 response bytes written before each barrier, then completed answers. Four original failed reports remain; unsupported TCP sysctls stay unavailable, server buffers unobserved. Narrow instrumentation/admission coverage only; held-answer publication continuity remains unqualified and prior failures unchanged. Version match does not establish binary/source equivalence; no backend/M1 or personal-use acceptance. |
| NSD processed-query publication / draining | [48-trial native matrix and separate host analysis](../testing/native-lab.md#nsd-publication-and-drain-research), prompt/five-second delayed reads | All 48 complete queries have unfinished response progress at the control barrier; zero held/fresh query errors, complete old-generation answers and correct new-generation publication recovery. Original overall report remains FAILED for rejected-zone diagnostic wording; signed host-only correction and separate source-bound analysis validate the collected evidence. All eight delayed publication responses finish server writes 2.387–2.619 seconds before read release: no sustained blocked-write/drain-deadline claim. Fresh owned NSD per trial, 15-second configured timeout, sequential loopback scope; server buffers unobserved. Prior failures, load/soak, backend/M1/personal-use acceptance remain pending. |
| Native record collisions / replacement recovery | NSD 4.15.2, fixed Unbound stub and explicit namespace flush | All 21 phases, 3,851 continuous queries/zero errors and 432 typed observations passed. Three publisher cuts reconciled disk/served drift and address/CNAME/wildcard transitions. Native checker rejected nine candidates and accepted duplicates, mixed TTLs with warning and a CNAME cycle without warning; none were published. Semantic policy, concurrency/durable recovery and backend adoption remain pending; earlier EOF/SERVFAIL evidence remains. |
| Filtering / RPZ / scoped policy | [M3 filtering contract](../milestones/M3/EDD.md) and portable filtering fixtures | Synthetic HTTPS tests reject inconsistent response lengths, range metadata and multiple coding fields. Intercepted F cancellation tests stop subsequent body reads/run writes, close acquired bodies once, withhold late manifests and suppress preparation or responses at the worker request/result boundaries. Authenticated manual-child fixtures carry cancellation through secret, login, edit, admission and reply boundaries, retain logout attempts and report uncertain cleanup. Offline CLI fixtures stop canceled secret reads before authentication or owner startup. The feed compiler rejects impossible source and run byte declarations before reading staged input. The publisher also checks retired endpoint sizes, emptiness of unused endpoints, and held and named metadata before opening manual rules. During merge it reconciles canonical name lengths with each source receipt, including repeated rows across runs and a minimum allowance for deduplicated names. Feed merge and manual recompilation validate enrolled-source coverage, including suppressed and protected provenance. Intercepted manual updates preserve the durable feed attempt, success and rejection fields across successful, rejected and uncertain outcomes. Portable fault tests reject changed staged files and acknowledged inputs during final sync and after sealing. Workspace cleanup tests preserve staged files when the configured base is detached or the inventory contains a missing, replaced or unexpected member. Manual workspaces omit feed endpoints, and prelaunch cancellation tests show verified disposal without starting a child for either role. Private channels honor earlier caller deadlines. Cancellation during channel setup suppresses launch and retains the owner if endpoint closure is uncertain. After launch, cancellation tests check request suppression and interruption of blocked reads and writes before original-child retirement. Retirement fixtures verify that canceled or expired output is discarded, staging is reclaimed after proved retirement, and uncertain cleanup retains the owner. Feed and manual compilation fixtures verify that cancellation stops further staged file writes and sync work before Pending. Resolver fixtures exercise cancellation during copy, sync and readback after Pending and verify the owned stage stays available for recovery. The owner rechecks observations before Pending and at reader handoff. Intercepted cancellation tests verify that the updater skips work at the Updating, worker retirement and Pending boundaries and retains ownership on an uncertain restore. Intercepted settlement tests cover installed artifact, rollback copy and config drift across rotation and settlement. Pre-rotation fixtures refuse a changed stage, a changed superseded backup, and an unexpected backup at the destination. Intercepted staging, rotation and settlement tests reject installed directory replacements even when the file contents match. Config drift tests stop later staging and prevent installing the next file when the enrolled config changes during rotation. The rotation midpoint fixtures preserve the staged file on cancellation or drift and protect an unexpected current file from replacement. Native OpenBSD resolver settlement, cache behavior, and installed recovery remain pending. |
| OpenBSD package SDK | [Package source recipe](../../packaging/openbsd/README.md) | Official SDK pins cover amd64 and arm64. Portable preflight tests cover host and SDK mismatches before staging, and both Go package targets cross-build. The eight Go images per target passed ELF header and embedded role checks. On macOS, a temporary amd64 tree passed intact and failed when either the feed updater or the private publisher replaced the filter publisher. Both staged package inventories are checked against their packing lists in portable fixtures. Native package construction and installation remain pending. |
| Bootweave commissioning inputs | [Consumer design and tests](../milestones/M2/bootweave-commissioning.md) | Portable staging rejects a changed role, truncation, empty content or appended data in the public commissioning contract. Separate protected media selected for design. Actual media access, trusted binding, role transition, target custody, setup and restart remain unqualified. |
| Offline enrollment | [Commission and publication](../../packaging/openbsd/README.md#initial-publication-ledger-source-6580) | Synthetic Mac fixtures cover staged readback, changed input identity, uncertain reader close and management drift after ledger rename. Both status writers reject incomplete output. Installed commands still refuse. |
| Offline record review | [Operator review](../testing/operator-review.md) | Portable fixtures cover bounded regular candidate files, terminal secret-frame input errors and unknown cleanup after a refused startup. Native credential, storage and runtime acceptance remain open. |
| Browser record review | [Operator review](../testing/operator-review.md) | In-memory tests cover no-JavaScript intended-record and before/after tables, exact JSON editor and review export, both revisions, unchanged external provenance, wrap points, escaped-output refusal, and no durable record changes. Native listener and browser accessibility acceptance remain open. |
| EdgeWall DHCP synchronization | Versioned source/consumer contract | M4 contract and provider evidence pending. |
| OpenBSD dhcpd export | Adapter candidate | Not implemented or qualified. |
| Portable owner and filter fixtures | macOS Go tests for owner review, manual edits, factory and resolver staging | Each test uses a private temporary tree. Retention and uncertainty checks run before harness cleanup. Removing synthetic files supplies no native cleanup, durability or release evidence. |
| Other DHCP providers / DHCPv6 facts | Per-adapter capability | Deferred qualification; no generic support claim. |
| Management observations | Authorized Go management consumers | No qualified dashboard data contracts. Native fixture statistics, traces and query/publication observations remain research evidence. |
| BSD Classic dashboards / uPlot | [Dashboard roadmap](../ui/dashboard-roadmap.md) | Draft planning only. No assets or collectors added. M2 status contracts precede the HTML attention view. Qualified aggregate and history contracts precede charts. Proposed budgets and DASH-T01–DASH-T16 remain untested. |
| Personal deployment | Identified release candidate | Prohibited until stability acceptance. |
| Public authoritative hosting | Later independent scope | Deferred. |
| Initial serviced-query timer probes | [Cumulative six-target research patch](../testing/initial-timer-placement.md) | Portable actual-source fixtures verify initial timer tagging, real library-return capture, generation/re-arm/cancellation, saved dispatch/initial callbacks and retirement/reuse/fault paths. The core and earlier service-only artifact remain unchanged. Response/delay/pending/socket/reply/action placement, native diagnostic compilation/emission, collector and complete matrix remain pending. No native support, runtime fix or broader acceptance. |

The [pending-lifetime cumulative research patch](../testing/pending-lifetime-placement.md)
adds portable actual-source constructor/destructor checks for fresh pending IDs,
attempts, queued failures, retirement after service free, reuse and faults. Pending
response/delay timers and complete native resolver/graph/collector/matrix remain
unqualified. It does not establish native support or a runtime fix.

The [response/delay timer research patch](../testing/response-timer-placement.md)
adds portable actual-source checks of pending timer ancestry, bounded duration,
role/re-arm, expiry/delay callback returns and cleanup after retirement/reuse. Actual
event timing, send/socket/reply/action/full graph/native resolver and collector/
matrix gates remain unqualified. No runtime fix or native support is established.

The [socket binding research patch](../testing/socket-binding-placement.md) adds
portable actual-source port-selection/last-use/shutdown checks, shared bindings,
FD reuse and ambiguous-ancestry faults. Native open/close/event registration,
send/reply/action/full graph and complete native gates remain unqualified.
No runtime fix or native support is established.

The [send boundary research patch](../testing/send-boundary-placement.md) adds
portable call entry/return placement with selected ID, remaining length and saved
socket/pending values. Strict fixtures cover original selection/send/queue/counter/
timer behavior in both port modes. These are no native ABI, successful syscall,
packet/reply, full graph or stability qualification; prior failures remain.

The [reply lookup research patch](../testing/reply-lookup-placement.md) adds
portable receive identity and actual branch observations with original drop/cancel/
callback/retry behavior in both port modes. Modeled tree/address/library interfaces
establish no native ABI, read/packet, full graph or stability qualification. Original
failed native reports and broader gates remain unchanged.

The [service callback/action research patch](../testing/service-callback-placement.md)
adds portable actual-body retry/fallback and saved callback/worker observations.
Multiple deliveries, error conversion, buffer restoration and service retirement
are checked with modeled dependencies. Native ABI/event/syscall/packet timing, full
composition, collector/matrix and M1 acceptance remain unqualified; earlier failed
and skipped evidence remains unchanged.

The [portable probe composition](../testing/probe-composition.md) joins four
actual-body fixture emission/summary flows to the unchanged decoder/lifetime
checker. Independent full payloads, counter expectations, fault/disabled paths
and rejection mutations establish portable selected-flow consistency only. Native
build/ABI/event/syscall/packet/client/collector/matrix and M1 acceptance remain open.

Every native result records actual OS/patch/architecture, daemon build/digest,
candidate source, fixture profile, test IDs, command results, resource measurements,
teardown and limitations. A newer release or another architecture requires affected
requalification before support is claimed. Refresh the release target at M1 entry.
See the [native lab](../testing/native-lab.md) for fixture boundaries and the
required patch refresh. Local functional results do not qualify recursive DNSSEC,
filtering, management, DHCP integration or personal deployment.

[Official-rooted installation construction](../testing/bootstrap-input-construction.md)
passed on signed candidate `2514e0c51120fbb49d5cb09558b46bba8aae564e`: official
miniroot plus signed sets, fixed seven-file CD, stock native verification/install/
unique-kernel relink/halt, independent SIGKILL/sole reap/absence in 416.777s, all
source/tool/media drift checks and subsequent artifact seal. All 79 assets were
host authenticated before VM birth. Three original failed native runs and an
interrupted preflight remain recorded. The resulting unpatched disk was not
booted; fresh boot/patch/runtime/kernel/account/entry and complete #177 admission
remain unqualified. This is one construction result, not stability, performance,
DNS or personal-use acceptance; the general DNS image is unchanged.

The [official image patch/reboot chain](../testing/bootstrap-image-boot-chain.md)
passed its fresh scoped OpenBSD 7.9/amd64 run: new official construction, all 34
patch payloads authenticated, 31 applicable patches installed, stock relinking,
reboot/booted-file observations, halt and both independent teardowns. Two original
failed patch chains remain preserved; the repeated linker failure exposed a
single-user data limit, corrected only for disposable image construction. Stock
firmware retrieval failed without network access; halt during rc.firsttime retained
init's abnormal-rc/single-user messages. Startup completion and background KARL
were not exercised. Exact candidate evidence grants no complete bootstrap,
kernel/source/ABI, process/profile/clock, stability or personal-use acceptance.

The [official installed-input construction audit](../testing/bootstrap-installed-inputs.md)
connects fixed offline audit media and strict selected compiler/header/alias/relink
comparisons with separately unqualified generated-file observations. Portable
regressions and a fresh explicit-max-CPU OpenBSD 7.9/amd64 run passed: all 79 assets,
5,052 selected objects, 4,760 direct regular files and namespace/alias checks in
95.282191 seconds, with both VM teardowns and drift checks verified. Three original
machine-default-CPU audit timeouts remain failed; a new functional emulation profile
does not qualify the earlier profile or establish causal/performance claims. All
three generated runtime files remain unqualified; installed_compared, writer approval
and native_admission remain false. Stock firmware lookup failed, and halt during
rc.firsttime retained abnormal-rc/single-user messages. Complete input/writer/kernel/
Go/entry closure, full preparation/qualification fit, native compiler admission and
stability/personal-use acceptance remain unfinished.

The [signed source-lineage diagnostic](../testing/bootstrap-source-lineage.md)
adds in-memory reconstruction of 31 non-X official errata over authenticated
release sources and compares eight source headers with the signed binary inventory.
Host working evidence covers 490 selected files/5,171 exact hunks; three xenocara
patches remain explicit exclusions. Two fresh IDE-media stock installations
panicked before the new auditor ran; both failures and verified cleanups remain
preserved. A separate fixed virtio-SCSI read-only profile completed installation, patching
and reboot, but its expanded native source audit FAILED at the unchanged 120-second
limit while processing sys.tar.gz. Only 42 asset digests completed; no native source
reconstruction, source-header comparison or installed comparison ran. Both VM
teardowns and drift checks passed. This preparation-time blocker remains open;
the SCSI run does not qualify IDE, diagnose its cause or admit a compiler.
This supplies no complete source/Go/writer/kernel/ABI/factory or compiler admission.

The same source-lineage review batch reduces owned scanner/source/output
allocations and adds bounded per-asset diagnostic work rows while preserving
complete authentication, the two joined readers and all original limits. Synthetic
resource/failure regressions, race/three bounded parser fuzz checks and real-bundle
host review retain identical source results. A fresh signed-candidate native run
again FAILED at the original 120-second audit limit: 73 complete asset digests,
78 attempted diagnostic rows, incomplete sys.tar.gz/uidrange, no source-lineage or
installed comparison. Both VM cleanups and drift checks passed. Host allocation
savings and a larger partial count supply no performance or native-acceptance
claim; all earlier failures and complete bootstrap gates remain open.

The source-auditor cost follow-up retains a repeatable fixed-public-corpus host
benchmark and a provenance-bound, explicit PGO experiment. Default compilation
is unchanged; repository checks reject silent automatic profile selection. Both
compiler modes exercise existing authentication/parser behavior and hostile cases,
with graph reproduction, race and bounded fuzz evidence. Mixed host timings
establish no performance gain. The exact signed automatic-PGO native experiment
FAILED at the 1700-second construction/console cutoff after patching and before
reboot observations/audit, with verified cleanup under the 1800-second ceiling.
It supplies no native assessment of the optimization or 120-second audit fit.
The default was removed pending evidence. Prior failures and all #177/#53/native/
factory/compiler/DNS/stability/release/personal-use gates remain open; no runtime
library, base/Go source patch or relaxed authentication/time/worker bound is added.

The [construction stage accounting follow-up](../testing/bootstrap-source-lineage.md#construction-stage-accounting-and-terminal-deadline-failures)
adds bounded host timing/progress diagnostics and distinguishes local stage expiry
from the unchanged original controller cutoff. Final disk-seal deadline/I/O failures
remain reportable; success requires the completed seal and complete elapsed time
strictly below 1700 seconds, separately from the 1800-second cleanup ceiling.
Host socket/fragmentation/clock/file regressions exercise these boundaries only.
A fresh exact-candidate native campaign exercised the trace and all eight progress
markers: setup/reboot passed, input copying took 209.095954 seconds, and the source
auditor FAILED its own 120-second context on src.tar.gz with only 41 complete
assets. Both VMs were destroyed with verified teardown/drift checks; aggregate
1644.202733416 seconds fits both original controller/owner ceilings but grants no
admission. Final artifact sealing was correctly skipped; terminal-seal boundary
cases remain host evidence. Original failures and all native/bootstrap/performance/
release gates remain open.

### COMMAND/v2 whole-inventory refusal (portable source)

The concrete ten-job C inventory entry preflights its fixed additive reservation
floor and refuses the current impossible schedule before callbacks, per-job debits
or child creation. Strict <128 MiB and all existing caps remain unchanged. Checked
arithmetic/base-failure-frame and no-bypass regressions cover this conservative
refusal; component host fixtures are not whole-plan admission. Complete parser,
lifetime/outer-stage accounting and a reviewed ownership or enforced-cap decision
remain required before positive admission. No native qualification follows; see
[completion transport accounting](../testing/c-completion-transport.md).

### C history scratch bounds (portable source)

History parsing now uses exact row capacity, fixed token arrays and checked line
iteration without a transient line-header slice. Independent immutable field
backing and mutable original storage remain separate. Cursor differential,
boundary and allocation regressions require candidate-specific execution receipts. Mutation
checking compares row bytes directly to retained originals, avoiding whole-history
concatenation even for oversized modeled fields. Independent original reparse and
all existing byte/row/field/authority checks remain. This reduces specific scratch
allocations; it does not complete the ten-job reservation, establish a Go RSS bound
or authorize native qualification. See the [lifetime analysis](../testing/c-history-lifetimes.md).


### Scoped in-memory model (2026-10-20)

[R-M01/1](../milestones/M2/README.md) implements only private A/AAAA/PTR draft
validation, canonical export and supplied-draft manual-change constraints.
R-M02/1 adds deterministic bounded manual-change review with complete record
snapshots, unchanged external provenance and both supplied-draft revisions.
R-M03/1 adds an immutable fixed-snapshot manual-admission policy for one separately
authenticated administrator and explicit zone assignments. Exact authority stamp,
current/candidate revisions and both sides of changed records are compared before
returning the unchanged complete R-M02 review. Independent design and 31
construction/36 accepted/53 refused literal cases were frozen before Go;
candidate-specific clean verify/race/fuzz/static/advisory evidence is required
for source acceptance. This does not verify credentials, prove live freshness,
serialize or persist publication, allocate generations, or grant an apply token.
No serving, publication, live namespace authority or lease lifecycle is qualified.
Native ownership/lifetime/memory gates retain their original bounds.

### Administrator verifier/session core (portable source)

[A-CORE/1](../milestones/M2/admin-core-contract.md) implements selected model A:
a fixed configured verifier/principal, epoch/class-bound browser/CLI sessions,
64-row capacity, global per-instance login budget, exact-row final admission and
logout/replacement/clock invalidation. Manager copies share one private state.
The original independent3-verifier/24-derivation/59-scenario/505-transition
literal vectors were signed before Go. A later independently authored10-step
precedence regression extends coverage to60scenarios/515transitions after source
implementation; it does not reclassify the original pre-Go freeze. Candidate-specific verify/race/bounded-fuzz/static/advisory
and independent source/evidence review are reported in PR219; old failed secret
scans remain retained, with public fixture bytes represented without weakening
controls. Every valid fixture uses deterministic private entropy.

The core alone has no credential-file/HTTP/browser/native adapter, provisioning,
listener or active-owner/publication authority. The default OS RNG fatal/block
behavior and actual restart recovery are unqualified. Future trusted bootstrap
must share one state across adapters and actually stop the old management process
for replacement. Strict134217727bytes and M1 ownership/lifetime/positive-admission
proof remain unchanged; portable source caps are not native RSS acceptance.

### Protected administrator verifier bootstrap (portable source)

[A-BOOT/1](../milestones/M2/admin-bootstrap-contract.md) implements a fixed
OpenBSD-path verifier loader under explicit root-protected ancestry assumptions,
two capped held-FD reads, before/after metadata comparisons and one reverse close
attempt per acquired descriptor. A sticky process-global startup publishes one
shared Manager and opaque policy label; concurrent getters refuse during blocked
startup, and failed startup cannot reset/retry. Later file changes do not reload it.
The51configuration/205loader/9script58transition independent expectations were
signed before bootstrap Go. Candidate-specific verify, explicit OpenBSD/amd64
package/test compile, race, static/advisory and bounded bootstrap fuzz results
belong to the new exact-candidate evidence in PR219, separate from old5f checks.

Darwin public-pattern temporary files exercise only backend reads/metadata and
final symlink refusal. Full-path O_NOFOLLOW relies on the protected ancestry;
there is no descriptor-relative, malicious sameUID/root atomic snapshot, ACL,
filesystem deadline, native closure/RSS or default entropy recovery guarantee.
The later authentication-only A-HTTP handlers are scoped separately below. There
is still no real provisioning, service entrypoint/listener, CLI executable,
active-owner bridge, durable publisher or native publication qualification.
The strict134217727-byte maximum and M1 positive-admission/ownership/lifetime
gates remain unchanged. The old5f source and failed/successful evidence remain
historical; new checked source does not retroactively change those receipts.


### Authentication protocol handlers (portable in-memory source)

[A-HTTP/1](../milestones/M2/admin-http-contract.md) implements six fixed paths
and seven browser/CLI-class authentication operations on the same bootstrap
Manager. One numeric authority binding, shared two-login/sixteen-authenticated
prebody slots, exact parsed envelopes and closed body grammars, bounded stateless
prelogin MAC/CSRF, same-row nonrenewing final admission and failed-delivery cleanup
are source behavior. Full literal response bytes/provider/I/O counts and state
are replayed against the signed pre-Go26/12/219/8script52step freeze. Model phase,
slot and absent-owner labels are not production telemetry; separate public
concurrency/copy tests and source review establish actual shared ownership.
Later ASCII-header and clock-panic regressions preserve the original literals.

Candidate-specific verify, OpenBSD/amd64 package/test compile without execution,
race, static/advisory and bounded HTTP fuzz evidence belongs to this exact source
candidate in PR219. Earlier successful/failed receipts remain historical.
No production entropy is invoked by valid fixtures; all patterns are public and
non-authorizing. In-memory Handler Read/Close counts do not qualify net/http's
own drain/close behavior, raw framing, actual I/O deadlines, listener admission,
service startup or remote delivery. No current-owner provider, policy resolution,
record/publication bridge, durable generation architecture or native authority is
introduced. Strict134217727bytes and native M1 ownership/lifetime/RSS/positive
admission and real provisioning/publication gates remain unqualified.

## Connected publisher transaction source

Completion-output fixtures enforce one shared delivery attempt across aliases,
value copies and concurrent callers. Nil, short, invalid-count, errored, panicking
or stalled output cannot refund that attempt. Actual Applied and verified NoApply
coordinator branches retain their canonical output and refuse duplicate delivery.
This in-process bound does not supply native qualification or terminal proof.

Paired-command cancellation fixtures stop subsequent preparation, Hello and
credential/candidate input before transaction handoff, preserve once-only channel
closure and retain unknown cleanup. Connected Pending/native cancellation cases
verify that the handed-off transaction still completes and retires through its
existing protocol. These are intercepted source checks, not native qualification.

The [P-SOURCE/1 transaction core](../testing/publisher-source.md) uses real retained
synthetic Mac files and explicitly projected root UID/target link metadata.
Authentication, intent/journal replacement, private protocol, renderer, raw query
checks and completion sealing are portable source evidence only. The compiled
`nomvium-publisher` entrypoint refuses before effects. Fixed inherited launch, zone installation and owned command/query adapter source
now compile; tests execute only retained synthetic file kernels and fake process/
socket I/O. Positive installed parent/resource/profile qualification and NSD
settlement remain unavailable, as do memory, crash, continuity and cleanup
acceptance. The terminal controller now serializes exact-child nonblocking
reaping with one stop escalation, retaining ownership on timeout/uncertainty;
its syscall/signal/release tests are synthetic and do not qualify native timing.
Stock NSD settlement requires a separate backend decision described in the
[retained-source review](../milestones/M2/publisher-settlement-and-wait.md).
No DNS serving or
OpenBSD runtime support follows from source tests/cross-builds.

The [publisher-only linkage build](../milestones/M2/publisher-linkage.md) excludes
management HTTP/authentication initialization from P, preserving the same private
transaction/store source and default M behavior. OpenBSD analysis-only artifacts
retain operational bodies but always abort before product operations; none ran.
Retained mapped-image accounting still exceeds the unchanged aggregate cap. No
native memory/resource, publication, cleanup or runtime acceptance is established.

## Native package and companion boundary

The [build and installation packet](../testing/filter80.md#native-packages-and-lab-companion)
separates native build results, lab-signed artifacts and installed command
observations. A successfully verified site measures the setup member and
supplied default-name closure. The signed supervisor must still run under
RAMDISK_CD and acquire the authorized target before actual commissioning.
A guarded refusal from an installed role is a negative check only.

The [858dda8 native result](../testing/filter80.md#native-build-evidence-at-858dda8)
covers a built static supervisor, two installed amd64 packages and a
verified lab companion. Both media-free boots exercised the installed
refusals and separate recovery fixtures. All 19 DNS checks used base
daemons. Positive installed startup and end-to-end recovery remain open.

The [stock installer tests](../testing/filter80.md#stock-installer-custody-on-openbsd-80-amd64)
booted the signed lab supervisor under RAMDISK_CD on two separately
confirmed blank targets. Stock extraction passed. The automatic layout
ran out of /usr space during kernel relinking. With
[more space for /usr](../testing/filter80.md#fresh-target-with-a-larger-usr)
the second guest completed relinking and verified /bsd. Both runs matched
the package registrations, archived package digests and installed setup
digest. Bootweave reported incomplete installation or commissioning both
times. Consumer custody, target release and unattended recovery remain
unqualified.

The [one-use launch experiment](../testing/filter80.md#one-use-launch-proof)
requires a cooperating test parent and a host key pinned before boot.
The default stock supervisor lacks this preamble. The installed setup, account
transition, unattended service and recovery gates stay closed.

The [0190160 native experiment](../testing/filter80.md#launch-proof-result-at-0190160)
passed launch and controller verification, synthetic placement, target
acknowledgement and the stock hook postcheck under the test parent.
Two media-free boots preserved both fixture ledgers and passed the
scheduled DNS checks. No installed commissioning or serving claim follows.

The [626ac62 stock relay result](../testing/filter80.md#stock-relay-result-at-626ac62)
passed the C commissioning exchange with a held clone root and a signed
test consumer. Two media-free lab boots preserved both fixture ledgers.
The [original installer experiment](../testing/filter80.md#original-installer-experiment-at-f6ec0d5)
records a profile-specific native Bootweave verification pass and 54
signal fixture failures on another profile. The real installer reached
the held target after the original proof. Ramdisk space ran out and site
observation was unconfirmed. The [fresh 0c772cd run](../testing/filter80.md#interactive-site-verification-at-0c772cd)
verified ramdisk space, console settings, the existing optical device and
the synthetic site under the held grant. The interactive lab image lacks
upgrade and autoinstall. Enrollment, unattended product startup and recovery
remain open.

On OpenBSD 8.0 amd64 the [protected management attempt](../testing/filter80.md#protected-management-attempt-at-67a16a7)
reached the held target, then cd2 timed out twice and RAMDISK_CD panicked.
No management enrollment was observed in that attempt. The cause remains
unknown.

The management lab source now checks the public sector before reading
the private sector. Injected reads cover a mismatched fixture, failed
console output and lost custody between sectors. A [fresh OpenBSD 8.0 amd64 installation](../testing/filter80.md#management-enrollment-at-caa9061)
observed the public match, both sector reads and a verified generation-one
management checkpoint. This single interactive lab run withheld completion.
Installed admission, filtering, unattended startup and recovery remain open.

The [99bf92d guarded startup run](../testing/filter80.md#guarded-filter-startup-at-99bf92d)
verified protected seed preparation, first load and two media-free restarts
on a separate OpenBSD 8.0 amd64 clone. All 19 loopback DNS checks passed,
including guard refusal during failed standby reloads. The installed
commands still refused. Original installer handoff and deployed service
startup remain unqualified.

The [continuous handoff lab profile](../milestones/M2/bootweave-commissioning.md#continuous-disposable-handoff-experiment)
adds a separately tagged setup and a manually invoked guarded boot driver.
Portable checks cover the optical inputs, fixed controls and observation
order. A successful supervisor exit and a fresh media-free boot on that
exact disk are required before claiming a continuous native result.

[266b7a1 on OpenBSD 8.0 amd64](../testing/filter80.md#continuous-handoff-at-266b7a1)
met that lab requirement. The original installer exited zero after
management enrollment and filter preparation. Two media-free boots of
the same wd0 passed all ten loopback observations, including refusal
before each load. Clean persisted across restart. Startup was manual
in single-user mode. Installed service and network qualification remain held.

[Automatic lab startup at f8135f4](../testing/filter80.md#automatic-startup-at-f8135f4)
passed on a new OpenBSD 8.0 amd64 installation. The initial default
multi-user boot and two cold restarts passed 18 loopback DNS checks
without media or console input. Both restarts preserved Clean and
matched the preceding kernel relink. The isolated observer stopped
the service and halted after each run. Deployed startup, availability,
connected bootstrap and LAN/VPN qualification remain held.

[Persistent lab service at 90200b9](../testing/filter80.md#persistent-service-recovery-at-90200b9)
passed on a fresh OpenBSD 8.0 amd64 target. Three unattended boots
produced 255 correct three-query groups across six sampling windows.
A controlled resolver exit on each boot led to guarded replacement
and correct answers within 2, 2 and 1 guest seconds respectively.
Clean persisted across both cold restarts. Crash recovery, interrupted
publication, connected operation and long-duration stability remain open.

[Guarded resolver crash recovery at 3f7dd5d](../testing/filter80.md#resolver-crash-recovery-at-3f7dd5d)
passed on a new OpenBSD 8.0 amd64 lab installation. The initial
boot and two cold restarts each confirmed SIGKILL and loss of the
loopback resolver. Correct three-query groups resumed in 3, 3 and
2 guest seconds after the requests. All 251 sampled groups passed
across six windows. Clean persisted. These observations cover bounded
recovery with an outage. Deployed supervision, interrupted publication,
connected operation and long-duration stability remain open.

[Repeated crash recovery at f5248f4](../testing/filter80.md#repeated-resolver-crashes-at-f5248f4)
passed on a fresh OpenBSD 8.0 amd64 lab installation. Two confirmed
Unbound crashes per boot caused six observed loopback outages. The
first complete correct groups returned within 2–4 guest seconds of
each request. All 342 groups passed across 730 sampled seconds.
Clean held across both cold restarts and all six replacements.
The experiment ends after the second replacement on each boot.
Continuous availability and deployment qualification remain open.

[Continuing guarded recovery at baa2259](../testing/filter80.md#sustained-recovery-at-baa2259)
passed four confirmed resolver crashes on each of three unattended
boots of a fresh OpenBSD 8.0 amd64 target. Correct groups resumed
in 4–11 guest seconds including backoff. All 517 sampled groups passed
over 1,095 seconds and Clean survived both cold restarts. Native
evidence covers the observed lab profile with 12 measured outages.
Connected bootstrap, deployed supervision and soak acceptance remain open.

[Guarded failover at 5725a08](../testing/filter80.md#guarded-failover-at-5725a08)
passed on a fresh OpenBSD 8.0 amd64 lab installation. All 2,895
single-attempt queries to one loopback UDP endpoint succeeded across
12 primary resolver crashes on three boots. The standby served 1,327
answers. Evidence covers three synthetic A questions, with a complete
standby group during every confirmed primary outage. Reboot downtime,
dual failure, general DNS and deployed availability remain unqualified.

[Bidirectional failover at 17adbfc](../testing/filter80.md#bidirectional-failover-at-17adbfc)
passed on a fresh OpenBSD 8.0 amd64 installation. All 3,087 single-attempt
loopback UDP queries succeeded through 12 alternating resolver crashes on
three boots, including 945 queries during confirmed outages. Each survivor
retained traffic after its peer rejoined. This covers sampled service for
three fixture questions on each boot. Service during host reboot, dual
failure and deployed availability remain unqualified.

[Cross-host attempt at e9fa4de](../testing/filter80.md#cross-host-attempt-at-e9fa4de)
**failed** on OpenBSD 8.0 amd64. Two independent guests covered both
initial resolver crashes and the first guest's cold outage. Query 5,063
timed out during second-guest shutdown. Rolling continuity, later rounds
and the subsequent readiness and endpoint changes remain unqualified.

[Cross-host attempt at 7036604](../testing/filter80.md#cross-host-attempt-at-7036604)
**failed** on two fresh OpenBSD 8.0 amd64 installations. Four of six
crash recoveries and four cold returns preceded the paired deadline.
The last post-relink observation and third round were incomplete.
Query 21,061 timed out during cleanup.

[Cross-host run at 9077ba8](../testing/filter80.md#cross-host-result-at-9077ba8)
**passed the bounded lab procedure** on two fresh OpenBSD 8.0 amd64
guests. All 22,083 single-attempt UDP queries and 78 direct checks passed
across six resolver crashes and four rolling reboots. Both guests shared
one Mac and one front end. The earlier timeout on query 5,063 remains
unexplained. Connected bootstrap and deployed availability remain open.

The [first refresh after guarded startup](../milestones/M3/TDD.md)
has an intercepted regression in `TestResolverSeedFirstRefresh`. After a
malformed feed and an early retry, restart still loads the local seed with
no successful feed timestamp. At the daily boundary, generation three
loads from slot B and the seed remains in A. The test uses temporary
policy files, a simulated ledger and clock inputs, and intercepted process,
sync and settlement calls. It exercises no live download, scheduler or
native resolver.

`TestResolverInterruptedSeedRefresh` covers four interruptions after
Pending in the same fixture. Even when slot B has been installed, the
ledger still acknowledges the seed in A. After simulated publisher exit,
cold startup refuses and restart leaves the original child alone. The
test checks the retained RPZ and ledger bytes. It does not establish
which policy answers DNS queries or prove durability across a power loss.

`TestStockRefreshControl` connects the file publisher to the stock
controller for two consecutive updates and guarded restarts. It checks
the command order and settlement digest in both slot directions. On
the first update, a bad reply at any of the seven steps or a change to
the ledger, new RPZ or configuration stops publication with Pending
retained. The fixture supplies synthetic process results and replies.
Actual Unbound behavior, cache contents and DNS answers remain unverified.

The same test now passes two different synthetic feeds through the
updater job, framed request and response, temporary run files and
sealed workspace. It checks the published rules after each restart,
including the retained manual block and exception. Malformed input and
a stale worker reply leave the prior receipts intact and remove the
workspace. Control failures retain the runs and sealed artifacts for
recovery. File metadata, sync, worker launch and transport are simulated.
The test does not fetch feeds or establish installed updater authority.

[Stock refresh retry](../../internal/adminauth/filter_update_control_unix_test.go)
also starts with a successful feed publication. After malformed input or
a stale reply, guarded restarts preserve the active RPZ and rollback.
A backward clock and a retry one second early leave the ledger untouched.
The next daily attempt skips the rejected generation, switches back to A
and clears the rejection. These checks use the same intercepted processes
and synthetic feeds. Native scheduling and DNS responses remain unverified.

The [two-source refresh test](../../internal/adminauth/filter_update_control_unix_test.go)
passes a domain list and a hosts file through the framed updater fixture.
After restart it checks the ordered raw receipts, duplicate counts and
catalog source masks. A malformed hosts file, missing receipt or reversed
receipt order preserves the last acknowledged catalog without starting
resolver control. The next valid pair replaces the prior contributions
and switches back to A. These synthetic inputs exercise publication and
restart without testing HTTPS retrieval or native resolver behavior.

The [stock run handoff test](../../internal/adminauth/filter_update_control_unix_test.go)
uses 250,002 synthetic names to cross the sort boundary before duplicate
removal. It checks the two compacted run receipts and changes the inherited
files after the worker reply. Short or undeclared output stops before manual
input and compiler output open. A same-length replacement reaches compilation
and fails before publication. Guarded restarts retain the acknowledgement.
The clean retry publishes the second run's trigger and retains the raw count.
The fixture intercepts worker exit and resolver commands. This provides no
native resource or capacity qualification.

The [interrupted return test](../../internal/adminauth/filter_update_control_unix_test.go)
first publishes generation two to B. On the return to A it injects a failure
at each of the seven control steps or during readback of the proposed Clean
ledger. After simulated publisher exit, cold startup and guarded restart
refuse the unresolved publication. The test checks the original resolver
lifetime, Pending ledger, both RPZ slots and the candidate and rollback
catalogs and manual files. It distinguishes retained workspaces from a
staged Clean record after workspace disposal. Process exit and commands
are simulated. Native crash recovery and serving behavior remain unverified.

The [manual exception and feed refresh test](../../internal/adminauth/filter_update_management_unix_test.go)
uses the one-request CLI handler with a synthetic login after a daily feed
rejection. It rejects a stale revision, then publishes an exception against
the last good catalog. The durable feed timestamps, failure and receipts
survive both edits. A retry one second early leaves the ledger unchanged.
At the original daily boundary the next feed clears the failure and adds a
trigger. After restart the excepted name keeps its source bit and remains
absent from the RPZ triggers. Eight interruption cases cover each resolver
command and proposed Clean readback during manual publication. Simulated
publisher exit leaves Pending intact. Cold startup and guarded restart refuse
the unresolved edit. The checks retain the rejected feed attempt, receipts,
candidate exception and rollback files, including the sealed manual input
on command failure. Worker launches and resolver control are
intercepted. Installed role admission and native DNS behavior remain unverified.

The same intercepted fixture exercises authenticated rule removal across
overlapping domains and hosts feeds. A malformed replacement leaves both
source bits on each exception. After a complete retry, removing the exceptions
drops a withdrawn name and restores the hosts-only trigger. Removing the last
manual block leaves an empty manual file. At the next daily boundary both
feeds restore the withdrawn name as one trigger with two source bits. Each
successful publication checks the catalog, manual file and RPZ after guarded
restart. No installed resolver or live feed was used.

In the intercepted protected-name test, authenticated manual blocks for
`x.lan.`, the infrastructure host and the enrolled feed host persist across
guarded restarts. All three keep the protected catalog reason and emit no
RPZ trigger when the feed lists, withdraws and relists them. Their source
bits follow the feed. Children of the two exact hosts and `x.plan.` remain
blocked. These checks inspect generated files without querying a live resolver.

The [exact-name test](../../internal/adminauth/filter_update_management_unix_test.go)
checks generated RPZ triggers after authenticated edits and guarded restarts.
When the overlap between two feeds moves from the alias to its target, the
exception stays on the alias. A separate target exception survives replacing
the alias exception with a block. Removing the target exception restores its
trigger. The alias child remains blocked throughout. The fixture uses independent
names and intercepted commands. Native CNAME traversal remains unverified.

The [intercepted HTTPS worker](../../internal/feedfetch/completion_test.go)
writes one sorted run before requesting a second feed. A late range trailer,
read failure, close failure or unsupported rule yields a single rejection
without a manifest. Both bodies close and the third request never starts.
The complete case returns all three source receipts and both runs.

The separate [publisher test](../../internal/adminauth/filter_update_control_unix_test.go)
rejects a malformed hosts feed after a first run reaches the inherited file.
The worker retires and the workspace is discarded before compilation or
resolver control. The last good policy survives guarded restart. A retry one
second early is refused and the complete update succeeds at 86,400 seconds.
Transport and process boundaries are simulated. No live fetch or native
resolver execution was exercised.

The [updater exit test](../../internal/adminauth/filter_update_control_unix_test.go)
intercepts a nonzero exit, signal, wait error or release error after the
publisher receives a compiled reply. Confirmed unsuccessful exits discard
the workspace and allow a complete retry one day later. Unconfirmed retirement
retains the writer, resource charge and run file in Updating. Simulated
publisher exit leaves the ledger intact. Cold startup and guarded restart
refuse that state. All five cases, including channel close failure, preserve the prior policy without starting
resolver control. No real process was launched or signalled.

The [management exit test](../../internal/adminauth/filter_update_management_unix_test.go)
uses a synthetic authenticated edit after a failed daily refresh. A nonzero
exit or signal prevents publication. An immediate edit retry succeeds and
the feed still becomes eligible at its original daily deadline. Failed wait,
release or channel close retains the empty manual workspace and the failed
feed attempt in Updating. Restart refuses the unresolved edit. For both roles
a failed channel close after process release retains the writer and charge.
These cases intercept process and channel operations without installed execution.

The intercepted `TestStockRefreshWorkerExit` and `TestStockRefreshManagementExit`
cases also truncate a worker reply by one byte, repeat the frame or return a
deadline error with the final bytes. Despite successful worker exit, each
case rejects the reply before compilation or resolver control and preserves
the prior policy across restart. A valid reply delivered one byte at a time
with EOF on the last byte succeeds on retry. Feed refresh waits for its daily
deadline. An immediate manual retry leaves that deadline unchanged. These
fixtures do not establish native channel behavior.

The same two tests pair each of the three delivery failures with a failed
wait, process release or channel close. All 18 intercepted combinations
confirm the reader encountered the fault. Neither role supplies compiler
inputs or starts resolver control. The publisher reports unavailable and
keeps the writer, resource charge and workspace in Updating. Restart refuses
the unresolved operation and preserves the prior policy. The feed run remains
intact and the manual workspace stays empty. No native processes were used.

The two worker exit tests also insert an unexpected file when the simulated
process is released. With a valid reply or any of the three delivery failures,
both roles finish worker retirement and release its resource charge. The
publisher refuses disposal, keeps the writer and Updating record, and leaves
the acknowledged policy intact. No protected rule lookup or resolver control
starts. Before and after restart refusal, all eight cases check the identity
and contents of the unexpected file and, for feed updates, all eight run files.
These are intercepted host tests. Native recovery remains unqualified.

In `TestStockRefreshWorkerExit`, the release callback moves either the
populated run or the last empty endpoint outside the workspace. It leaves
the name absent or installs a byte-identical copy with a different file
identity. Each change runs against a valid, truncated, repeated and
deadline-ending reply. In all 16 cases the simulated process is reaped and
released, but the publisher cannot confirm run identity. It retains the
charge, writer and Updating record without opening protected rules or
starting resolver control. The fixture checks the held readers and remaining
files before and after restart refusal. Native recovery remains unqualified.

The feed and management exit tests move the workspace at simulated process
release. The original name stays absent, names a new directory with a marker
file, or becomes a symbolic link that resolves to the held directory. Each
case runs with a valid reply and three delivery failures. In all 24 cases
the publisher keeps the writer, charge and Updating record without opening
protected rules or starting resolver control. Before and after restart
refusal the tests check the held directory, its files and the original name,
including any replacement marker or link. These host fixtures do not qualify
native OpenBSD recovery.

The intercepted feed and management exit tests also replace one ledger
input at process release while preserving its bytes. Each role receives a
valid, truncated, repeated or deadline-ending reply. Replacing the lock
prevents confirmed retirement and keeps the resource charge. Replacing the
ledger, policy, enrollment or ledger directory allows retirement and releases
the charge. In all 40 cases the publisher retains the original writer,
Updating bytes and workspace without opening protected rules or starting
resolver control. The tests check the replacement and workspace before
and after restart refusal. These cases simulate file identities and worker
release. Native OpenBSD recovery remains unqualified.

The intercepted feed and management exit tests introduce an unexpected
`filter.next` at process release. The stage is empty, contains half the
prior Clean ledger or contains that complete record. Each case runs with
a valid reply and three delivery failures. In all 24 cases the publisher
retires the worker and releases its charge but retains the original writer,
Updating record and workspace. Cold startup and guarded restart refuse the
stage. Its identity, metadata and bytes remain unchanged, and the original
resolver keeps the acknowledged policy. Native recovery remains unqualified.

`TestStockRefreshBusyRestart` and the intercepted interrupted update tests
exercise restart while the publisher still holds the named lock. The fixture
translates a same-lock conflict into the nonblocking lock error. The owner
reports busy after one attempt, coalesces duplicate requests, drains the
queued notice and preserves the original writer, descriptor set and resolver.
A spent request cannot displace a fresh request. After Clean unlock the
fresh request replaces the resolver once without changing the ledger. After
simulated publisher exit, Updating and Pending still refuse startup and
restart, preserving ledger and stage bytes. The contention check excludes
a replaced lock name because it refers to a different file. Native locking,
signal delivery and recovery remain unqualified.

`TestStockRefreshPublicationRetry` injects a restart after each intercepted
ledger rename, including Clean before unlock. A successful feed, a malformed
feed, a short manual reply, the retried exception and the next scheduled
feed exercise both publication and rejection. Each conflict preserves the
writer, serving resolver and ledger bytes. After unlock the last spent
request cannot displace a fresh request, which retires the old resolver
once and loads the resulting state. The manual retry preserves the feed
deadline and the exception survives refresh. This fixture does not qualify
native lock timing, signals or daemon behavior.

`TestStockRefreshQueuedRestart` observes a restart before opening the
intercepted writer and delays processing until unlock. The pending request
and a queued duplicate survive successful and rejected feed and manual
turns. The resolver loads the resulting Clean state, including changed
health on feed rejection, without rewriting the ledger. The owner drains
the duplicate, replaces the resolver once and refuses replay. The same
sequence checks feed timing and the retained exception. This controlled
ordering does not establish native signal delivery or scheduling.

`TestStockRefreshQueuedRefusal` covers 14 interruptions each for intercepted
feed and manual publication. Three uncertain worker retirement outcomes and
three unexpected stages leave Updating. Seven control failures and a failed
Clean stage readback leave Pending. After simulated publisher exit, cold
startup and the earlier queued restart refuse the unresolved state. The
duplicate notice drains and replay cannot displace a fresh request, which
also refuses. The original resolver retains its acknowledged policy and
slot B triggers. Ledger and stage bytes remain intact. Native recovery,
signal delivery and daemon behavior remain unqualified.

`TestStockRefreshSlotRotation` holds one intercepted restart request across
a successful feed, a rejected feed and a second publication. Slot A returns
at generation 4 after slot B held generation 2. A replacement feed clears
the failure and changes the feed trigger. A manual exception instead
preserves feed health and removes the exact trigger. Both paths check the
loaded ledger, manual rules, source masks, active triggers and prior B
triggers. One replacement drains the duplicate and rejects replay. The
fixture controls ordering and does not qualify native scheduling or DNS.

`TestStockRefreshRevisionDrift` queues a restart across a feed publication
and a manual exception that returns to slot A. Each case overwrites one
current or previous catalog, manual file or RPZ with the other revision’s
bytes on the same inode. The intercepted restart refuses before retirement,
drains the duplicate and leaves the mismatched file and ledger unchanged.
Only the fixture restores the file. A fresh request survives replay of the
spent request and loads generation 3 once. The checks cover both slots,
rules and source masks. Native recovery and live DNS remain unqualified.

`TestStockRefreshRestartGates` delays a restart across a feed publication
and a manual exception. After slot A returns, the fixture injects unavailable
or changed resource limits, admission refusal, profile refusal or cancellation
during profile validation. Each case checks the calls made before refusal,
the unchanged serving lifetime and ledger, duplicate drainage and release
of the store lock and descriptors. The consumed request cannot displace a
fresh request, which loads generation 3 once. Both slots retain their expected
triggers. Native resource limits, process behavior and DNS remain unqualified.

`TestStockRefreshRetirement` reproduced cancellation immediately after
original release leaving restart admission open on a retired lifetime.
A subsequent request turned that known stop into uncertainty. The owner
now uses the same shutdown path as cancellation after ordinal allocation.
Three cancellation cases check known retirement without replacement, five
original retirement failures prevent replacement, and six replacement
failures prevent acknowledgement. All 14 intercepted cases check duplicate
drainage, replay refusal, the unchanged ledger and both revisions’ catalog,
manual and RPZ digests. Native retirement and recovery remain unqualified.

`TestStockRefreshLaunchCancellation` injects cancellation at descriptor
open, process start and descriptor close after the original resolver retires.
Before launch there is no replacement receipt. After a confirmed launch
the intercepted replacement reuses the PID but retires with its own receipt.
Partial launch, descriptor close failure, wait error, wrong PID, stopped
status and failed release remain uncertain. All nine cases check that no
load helper runs, replay fails and the ledger and six artifact digests stay
intact. Native process identity, cancellation and recovery remain unqualified.

`TestStockRefreshRejectedGeneration` checks six intercepted zone lists
after a successful feed on B and a rejected refresh one day later. Only
serial 2 on B permits enablement in these cases. Serial 3 belongs to the
rejected attempt. Both row orders succeed for B2. Reporting the seed serial,
the rejected serial, a match only on A or no serial on B stops the load at
`list_auth_zones`. All cases preserve both revisions, the ledger, the last
success and the rejected attempt time. Native restart remains unqualified.

`TestStockRefreshRetryGeneration` keeps a restart queued across a malformed
feed or stale worker reply. A backward clock and a retry one second early
leave B2 and its rollback intact. Exactly 86,400 seconds after rejection,
the retry publishes A4. Across twelve intercepted cases, either row order
loads A4. Generations 1 through 3 on A and a match only on B stop before
enablement. The recovered feed digest, size, timestamps, ledger and both
revisions survive either outcome. Native recovery remains unqualified.

`TestStockRefreshQueuedManualRecovery` covers fourteen intercepted cases.
One restart spans a rejected feed, a stale edit and a successful exception.
The edit preserves the original retry deadline. At that deadline the feed
publishes B6 with or without the excepted name. Only the source bit changes
for that rule. Both row orders load B6. Serials 2 through 5 on B or a match
only on A stop before enablement. Each outcome preserves the manual rules,
catalog, feed receipt, timestamps, ledger and A5 rollback. Native restart
remains unqualified.

`TestStockRefreshQueuedExceptionRemoval` covers ten intercepted cases.
After feed recovery to B6, removing the exception publishes A7 before the
queued restart runs. A retained name regains its feed trigger. A withdrawn
name disappears from the catalog and stays absent from the trigger set.
Both zone orders load A7. Serials 5 or 6 on A and a match only on B stop
before enablement. Both outcomes preserve the recovered feed receipt,
timestamps and B6 rollback. Native restart remains unqualified.

`TestStockRefreshReplacementSerial` checks nine intercepted zone lists
after a feed switches A to B and a manual exception returns to A. Reordered
zones and valid metadata allow generation 3 on A to load. The original,
rollback and future serials, a match only on B, a missing serial, duplicate A
and a malformed B stop the sequence at `list_auth_zones`. The helper retires
but the writer stays held on rejection. Both paths preserve the ledger and
all six artifacts and refuse request replay. Native control remains unqualified.

`TestStockRefreshLoadInterruption` checks 135 intercepted cases from guard
installation through guard removal after slot reuse. A bad reply or
cancellation during a successful helper release leaves that helper retired.
Wait and release failures retain its charge. Valid output cannot override
nonzero exit, signal, wrong PID, stopped status or partial launch. The
fixture checks the exact child and distinguishes a terminal receipt from
a successful command. A partial launch retains its charge even after
cleanup reaps the helper, with one stop only if it was still running.
Empty output and a valid reply padded to 513 bytes fail before normal
retirement and retain the charge even after a successful reap. A missing
final newline, a repeated reply and a valid prefix padded to 512 bytes
fail command validation after the helper retires and releases its charge.
All cases check the exact command prefix, wait and release counts, retained writer, refusal of further
restarts and unchanged ledger and artifacts for both revisions. The owner
keeps the replacement load uncertain. Native control effects, resolver
availability and recovery remain unqualified.
