# OpenBSD 8.0 scope lab on Apple silicon

This [#58](https://github.com/gonz0w/nomvium/issues/58) development fixture
runs stock OpenBSD/amd64 under QEMU TCG. It exercises the
[reachable listener matrix](../milestones/M1/NAMESPACE-ACL-TDD.md).
Keep the [7.9 continuity lab](native-lab.md) and its receipts separate.
The initial release image has no syspatches. The patched target uses a
separately sealed clone. Never expose either image to a live network
or reuse it for deployment, load qualification or installer acceptance.

## Prepare one base

Use a clean checkout with a locally verifiable signed tip, author DCO,
`origin/main`, the repository Go wrapper and Python environment, Homebrew
QEMU under `/opt/homebrew` and xorriso. Check free memory for four 2 GiB
guests plus QEMU and the host. Follow [storage gates](../engineering/storage.md)
for concurrent work first. The example uses a 20 GB aggregate budget with
12 GB peak growth for installation (including one 8 GiB sparse disk, release
inputs and a temporary CD). Recalculate if retained output or demand changes.

Use a signed contributor checkout when the local trust store cannot verify
GitHub's squash signature. Preserve the reviewed tip alongside the sealed
base for repeat runs. Never bypass the signature check.

Acquire these seven files once from the
[release mirror](https://cdn.openbsd.org/pub/OpenBSD/8.0/amd64/).
The host fetch is separate from both offline QEMU commands.

```sh
(
  set -eu
  umask 077
  mkdir .tools/openbsd80
  cd .tools/openbsd80
  for name in SHA256.sig miniroot80.img INSTALL.amd64 bsd bsd.mp bsd.rd base80.tgz
  do
    curl --fail --show-error --silent --proto '=https' --max-filesize 600000000 \
      --max-time 600 -o "$name" "https://cdn.openbsd.org/pub/OpenBSD/8.0/amd64/$name"
    chmod 400 "$name"
  done
)
make lab80-image IMAGE_OUTPUT_BUDGET_BYTES=20000000000 IMAGE_PEAK_BYTES=12000000000
```

The [media verifier](../../tools/lab80-media/main.go) pins the amd64
manifest and verifies its embedded signature using the
[8.0 base key](https://www.openbsd.org/80.html). Every selected file must
match before launch. The installer has no NIC. It receives the verified
miniroot and a read-only ISO with sets and a disabled-login response.
Require successful installation, relink, halt, independent supervisor
teardown and unchanged inputs. Retain the printed run directory under
`.tools/scope80-runs` privately. Record its UUID and the `disk_sha256`
from the successful `report.json` separately for reuse.

## Build a patched clone

Keep the release image and its receipt. Review the
[8.0 errata](https://www.openbsd.org/errata80.html) and
[amd64 inventory](https://cdn.openbsd.org/pub/OpenBSD/syspatch/8.0/amd64/)
at run entry. This profile freezes the 38 archives through 038 on
2026-12-23. A different manifest requires fresh review and pins.
Allow 10 GB peak growth for a private APFS clone, mirror and temporary
media. Include retained disks and failed attempts in the aggregate budget.

```sh
make storage-image-preflight IMAGE_OUTPUT_BUDGET_BYTES=30000000000 IMAGE_PEAK_BYTES=10000000000
(
  set -eu
  umask 077
  mkdir .tools/scope80-patches
  cd .tools/scope80-patches
  mirror=https://cdn.openbsd.org/pub/OpenBSD/syspatch/8.0/amd64
  curl -fsS --max-time 30 --max-filesize 16384 "$mirror/SHA256.sig" -o SHA256.sig
  chmod 400 SHA256.sig
  test "$(shasum -a 256 SHA256.sig | cut -d' ' -f1)" = d3ae0b41822fcfae1d2e57d545cadb68b6e22cc4bef3ea4e0e91bc9d1838da1f
  awk '/^SHA256 /{print substr($2,2,length($2)-2)}' SHA256.sig |
  while read -r file; do
    curl -fsS --max-time 90 --max-filesize 50000000 "$mirror/$file" -o "$file"
    chmod 400 "$file"
  done
)
LAB80_IMAGE="$install_uuid" LAB80_SHA256="$disk_sha256" \
  make lab80-patch IMAGE_OUTPUT_BUDGET_BYTES=30000000000 IMAGE_PEAK_BYTES=10000000000
```

The controller checks every archive hash before launch. Only a fresh
copy is writable. The [NIC-free patch guest](../../tools/native/scope80-patch.sh)
verifies the key from the sealed installation, manifest signature and
all archives, then runs syspatch from a file mirror. Require the exact
35 applicable entries (no X sets for 007, 010 or 020), zero pending
against that mirror and a changed kernel matching the new relink receipt.
Require halt, confirmed teardown and stable source and ISO. Keep the
successful patch UUID and new sealed disk digest independently. Failed
images cannot be reused. Restart from the original sealed installation.

```sh
LAB80_IMAGE="$patch_uuid" LAB80_SHA256="$patched_disk_sha256" \
  make native-lab80-patched IMAGE_OUTPUT_BUDGET_BYTES=30000000000 IMAGE_PEAK_BYTES=2000000000
```

This separate target boots four new snapshots. Before any test query,
require matching installed inventories, kernel checksum and GENERIC.MP
identity, fixed Unbound and patched NSD digests and identical checkconf
and control binaries across all guests. The release-only target rejects
a patched disk and vice versa. Neither target changes host networking.

## Patched guest setup replay

After shutdown, check each pinned console against its assigned role and
the setup and runtime commands. Match the first kernel, Unbound and NSD
digests to the runtime readings and the client digest to the staged
input manifest. Require successful setup, kernel checksum verification
and runtime exit. Replay the installed patch inventory and all five
runtime digests against the patched image profile, the saved readings
and the resolver guest. Keep the release-only run separate.

Compare the setup configuration digests in guest order. The fixed
profile uses the signed and local authorities. The private-address
profile adds the public zone and resolver filtering rules. Recursion
uses the synthetic parent and child, with separate validator dates.
Encrypted access requires the additional dual-stack plaintext control.
Pin the two different port 53 configurations separately. Recheck the
reviewed script templates when changing any pin. These startup readings
cannot establish what a daemon loaded or later used.

Offline checks matched all 24 guest transcripts across six retained
patched fixed, private-address and recursive runs. Both older access
runs lacked the plaintext control configuration reading and failed
that check. Adding the expected reading in memory exercised the current
layout. Across those eight sets of transcripts, replay rejected 1,694
individual omissions. Console hashes were calculated retrospectively.
Keep the original runs unchanged. Fresh native collection remains open.

## Cross-guest calibration

Use the authority's serial console to read its clock immediately before
and after each resolver barrier, including the end of each closing drain.
This gives 52 independent brackets. For readings P1, R and P2, bound
peer minus resolver at that instant by [P1 − R − 2, P2 − R + 2] µs.
Charge one tick per clock. Reject reversed samples, overlapping edges
or interval widths over 500 ms. Do not estimate one campaign-wide
offset or assume equal transit delays. These bounds require clocks that
advance without steps. Discard suspended runs and preserve anomalies.

For each case, accept peer packets strictly after the later opening
sample and before the earlier closing sample, with two ticks of guard.
Compare each full UDP payload and port pair with the resolver's case
multiset. Reject any unassigned traffic, including gaps and late packets.
Recompute per-lane window hashes against the timing receipt. This uses
both authority ports in the continuous captures. The single-port
`scope-upstream-udp` command remains separate. Brackets establish case
membership, not absolute UTC accuracy or one-way latency.

## Patched pilot evidence, 2026-12-23

Two early patch clones failed before admission. At `8ac94a2` syslogd
required an argument to `-s`. At `e7719c0` a redundant pre-patch
kernel relink failed. Both supervisor teardowns passed. Keep those
private runs for diagnosis. The installer had already relinked its
kernel. The corrected flow verifies that kernel first and requires
a fresh successful relink from syspatch.

Signed source `87ad35e40760a31b77a66d38eb881e4d175b3813` produced
the patched disk SHA-256
`6b84df4499dc59f17fb50b222690bb396c2f1fad98361ffb506c86ac46581650`.
The kernel SHA-256 was
`bdd66590ba28d10dde3435883f0c5c6b041064b802c286bd2abd4096376e41b1`.
The private patch report SHA-256 was
`f565e99ce0d264383cdde21a51a04535d144903694e96bb06c3adbeac3817173`.

Signed pilot `f8b46d6afa824618d9d2dcc3d878fe7cc0fe0582` booted
GENERIC.MP #25 with Unbound 1.26.1 and NSD 4.15.2 on all four
snapshots. The outer peer offset limits across 52 boundaries were
−743802 to −541726 µs. The widest bracket was 202076 µs. All 48
exchanges, 16 cache samples, 36 matched requests, 16 quiet denial
windows and four teardowns passed. All three captures reported zero
kernel drops. Private report SHA-256
`01e8c2fb27eb20081bfec502f26df392b44e25d8511cfc7748097892cb2a3c8e`.
This TCG pilot covers the fixed SCOPE-01 fixture. It does not satisfy
the accelerated target, broader protocol or release gates.

## Private address filtering

Run this separate profile with the same sealed patched disk, storage
checks and isolated topology. The original 48-exchange matrix stays
available through `native-lab80-patched`.

```sh
LAB80_IMAGE="$patch_uuid" LAB80_SHA256="$patched_disk_sha256" \
  make native-lab80-private IMAGE_OUTPUT_BUDGET_BYTES=30000000000 IMAGE_PEAK_BYTES=2000000000
```

The [private matrix](../../tools/fixtures/m1-scope/private.csv) runs 16
cases in each of the four lanes. The development configuration uses
[Unbound private-address and private-domain](https://nlnetlabs.nl/documentation/unbound/unbound.conf/)
for RFC 1918 and IPv6 ULA. The exercised ranges are 10/8 and fc00::/7.
The synthetic default authority serves public.test. and the signed
secure.test. island. Only office.public.test., office.secure.test. and
home.arpa. and their descendants have exceptions. Never copy these
fixture exceptions or trust anchors to a live network.

| Control | Required result |
| --- | --- |
| Ordinary address and signed opening/closing records | Exact address, with verified signatures and AD for signed data |
| Public private A and AAAA, including the sibling otheroffice | NOERROR without an address |
| Public alias | Only the expected CNAME remains |
| Signed private A outside the exception | Valid signed upstream data, then SERVFAIL with EDE 10 and no AD |
| Approved split names | Exact A and AAAA, with signature verification for the signed A |
| Synthetic lease.home.arpa. | A and AAAA via private port 15455 only, REFUSED for denied source without upstream traffic |

Replay `scope-private` with the same arguments as
[scope-clients](../milestones/M1/NAMESPACE-ACL-TDD.md#replay-the-client-messages-offline)
using private.csv and the matching anchor. In addition to 128 client
messages require 20 `.authority` files. The controller pairs primary
questions with NSD replies on the resolver link by case, reversed UDP
ports, ID and question. Repeated replies must match apart from ID.
Keep one per filtered case and lane. Check the original address and
alias or signature before crediting a filtered reply. Compare digests
across both replays. Standalone message replay requires separate review
of capture provenance, timing, routing and loss.

On 2026-12-24 the first collector at `2903578` passed client checks
but failed upstream replay on udp4 blocked4. Retain this failure.
On that patched build each empty unsigned result took two queries,
the alias took one query and two target lookups, and the signed
failure took 12 A queries and one DS query. Require those exact
questions and flags on both sensors, 31 requests per lane. Treat any
change as a new observation requiring review. These retries are a
load consideration. This functional test makes no capacity claim.

This is a DNS answer test. It does not exercise browser behavior,
HTTPS/SVCB address hints, dynamic DHCP publication or lease expiry.
Do not infer filtering of address hints from A/AAAA outcomes.

### Signed upstream answers

After matching both upstream captures and checking the DNSKEY replies,
verify each distinct signed A or DS response with the anchor for that
generation. Require four observations per forwarding question except
the filtered local.secure.test. A, which has 48 including retries.
Require eight initial and 24 rotated recursive A responses. Check the
counts by question before grouping identical replies.

Pass one DNS message with a zero transaction ID on standard input to
`scope-signed` with the mode, anchor path and SHA-256, and actual UTC
start and end. Limit this fixture input to 512 bytes. For each address
require signatures on the A, zone NS and glue. The private DS lookup
must have no answers. Verify the apex SOA and the NSEC for
local.secure.test. pointing to ns.secure.test. with only A, RRSIG
and NSEC present. Require the exact bitmap even if a different one
has a valid signature. Compare the returned digest with the normalized
message and retain the counts by digest and anchor in `signed_answers`.

Offline replay matched 164 responses at each link end across six
pilots. All 18 groups verified, covering 17 address responses and one
DS denial after grouping. Two older fixed runs used the interval in
their client replay receipts. All 656 individual changes to headers,
questions, records, signatures and OPT failed without a digest.
The checks apply to the synthetic zone only. They cannot establish
the daemon's active anchor or fresh native qualification.

### DNSKEY signature replay

After matching the upstream exchanges at both ends, zero the two
transaction ID bytes in each DNSKEY reply. Require four identical
replies for a fixed or private-address run. In a recursive run require
eight initial and 64 rotated replies, including retries. Keep the
per-case generation and ID checks before grouping.

For each group, send one normalized 195-byte DNS message on standard
input to the analyzer's `scope-dnskey` command. Pass `forward` or
`recursive`, the anchor path and SHA-256, then the real UTC start and
end of the run. Check the question, flags, DNSKEY against the pinned
anchor, signature over the single DNSKEY record, original TTL and
empty OPT. Require signature coverage throughout the interval even
for the simulated expiry case. Compare the returned SHA-256 with the
normalized message and retain it with the anchor digest and count in
`dnskeys`. A mismatch fails replay.

Offline replay matched 160 DNSKEY replies per link end across three
fixed, one private-address and two recursive pilots. Two older fixed
reports supplied the UTC interval from their client replay receipts.
All eight groups verified. Flipping one bit in each byte separately
produced 1,560 rejections without a digest. This checks the supplied
anchor and responses. It cannot establish which anchor the daemon
loaded, automatic rollover or fresh native qualification.

### Standalone authority records

For each retained private filtering or recursive trust fault response,
require the scheduled answer, one zone NS pointing to ns in that zone,
its 192.0.2.53 address and an empty OPT advertising 1,232 bytes with DO set.
Require the alias before its target address. The unsigned public.test.
records have zero TTL. In secure.test. require a TTL of 3,600 seconds
and an RRSIG immediately after each address and NS record. Verify all
three signatures against the same anchor over the actual run interval.
Use the rotated anchor for both recursive faults. A valid answer with
an old NS or glue signature fails replay.

Standalone replay checks expanded DNS names. It cannot establish the
compression layout, transaction pairing or retry sequence on the link.
Keep the separate capture comparisons. Replay matched 36 authority
files across one private and two recursive pilots and preserved all
312 client exchanges across seven pilots. Temporary changes to counts,
record fields, signatures and OPT produced 1,004 rejections without
receipts. Fresh native qualification remains open.

### Forwarding authority replies

For the patched fixed and private-address matrices, require each
upstream request and the next reply in the same case on both QEMU
captures. Match the reversed UDP ports, ID, full question and reply
bytes. Compare ordered pairs across the link. The fixed profile checks
local A, AAAA and PTR answers, including the compressed PTR target.
Require NXDOMAIN and the correct zero-TTL SOA for each forward and
reverse miss. Denied requests have no upstream exchange.

Reconstruct the signed A and DNSKEY responses from the fixture
addresses, pinned anchor and zone signatures, including the NS and
glue signatures for A replies. Require the opening A before DNSKEY.
For the signed private-address failure require the original A, one
checking-disabled A retry, the DS lookup and ten further A retries.
Check the DS denial's signed SOA and NSEC, including the next owner
and type bitmap. These comparisons check the synthetic NSD wire format.
Keep the separate [signature replay](#signed-upstream-answers) and
client checks. A byte match alone cannot verify a signature.

Offline replay matched 36 pairs per end of three patched fixed runs
and 124 per end of one private-address run. Across the eight captures
all 5,568 individual reply omissions, duplicates and field changes
failed replay. Preserve different retry orders or compression layouts
for review. Fresh native qualification remains open.

### Private authority reply checks

In the private profile, pair each upstream UDP request with the next
reply in the same case on both QEMU link captures. Match the reversed
ports, transaction ID, response flags and exact question. Compare the
ordered pairs across the link. A reply in a quiet window, an incomplete
retry or a different order requires review. Native packet sensors still
check outbound and ingress questions separately.

For unsigned public and lease names, compare the entire NSD reply with
the fixed zero-TTL fixture, including compression, NS, glue and empty
OPT. Require the CNAME and address together first, then two direct
target answers with the same private address. Keep the existing
client checks and 20 primary authority files. The signed zone uses
the existing signature checks and does not use the unsigned wire
template. Standalone message replay lacks the link-level retry evidence.

Offline replay of the successful private pilot matched 64 client
exchanges and 124 request/reply pairs per capture. The 56 unsigned
pairs per side include eight direct target answers. Removing all eight
from a replay copy left the earlier question counts and primary reply
selection unchanged. The paired check rejected missing replies. Across
both captures it rejected 2,320 individual omissions, duplicates and
field changes. This replay leaves the earlier failed run and the
original pilot identities unchanged. Fresh native collection remains open.

## Recursive privacy and trust recovery

Use the [privacy matrix](../../tools/fixtures/m1-scope/privacy.csv) on
the same sealed patched disk. Keep the release, forwarding and private
address runs separate. Recheck the patch inventory and storage gates above.

```sh
LAB80_IMAGE="$patch_uuid" LAB80_SHA256="$patched_disk_sha256" \
  make native-lab80-privacy IMAGE_OUTPUT_BUDGET_BYTES=30000000000 IMAGE_PEAK_BYTES=2000000000
```

Two NSD processes on one isolated guest serve a synthetic parent
(test. on port 15454) and delegated child (secure.test. on port 53).
The resolver starts iteration at the parent. It has no default forwarder
in this run. This exercises a delegation below a stub, without contacting
the public root. Check the installed default for QNAME minimisation and
explicitly require strict mode. See [RFC 9156](https://www.rfc-editor.org/rfc/rfc9156.html)
and [Unbound configuration](https://nlnetlabs.nl/documentation/unbound/unbound.conf/).

For every allowed exchange the parent may receive only an A query for
secure.test. and A and AAAA lookups for child.test. The child gets
the full host A question and a DNSKEY lookup for secure.test.
The two fault cases each require six DNSKEY attempts. Compare the full
query bytes apart from source port and transaction ID, then match those
fields across sensors too. Require empty EDNS options upstream, including
when the rotated client query carries the synthetic 192.0.2.0/24
[client subnet](https://www.rfc-editor.org/rfc/rfc7871.html).
The parent and child share a host, so the host operator can correlate
both streams. This fixture measures disclosure by endpoint.

### Trust sequence

Generate two independent signing keys in memory for the same records.
Use their public DNSKEYs as local trust anchors. Start a fresh resolver
per lane. Keep it running through the transitions, checking configuration
before reload and requiring fresh authority traffic afterwards.

| Stage | Required behavior |
| --- | --- |
| Open and denied repeats | First key authenticates the opening A. Warm and cold denials stay quiet. |
| Overlap and rotation | Trust both keys. Authenticate under the original key, then restart the child with the new signed zone and authenticate under the new key. |
| Retirement | Trust only the new key and verify its answer. |
| Stale and restored | Restore only the old anchor. Require SERVFAIL with EDE 6. Reinstate the new anchor and verify authenticated service. |
| Expired and close | Advance only the validator date by seven days. Require SERVFAIL with EDE 7. Remove the override and verify authenticated service. |

The failure checks require no answer, no AD and the exact
[extended DNS error](https://www.rfc-editor.org/rfc/rfc8914.html).
Independently verify the child answer against the new key at actual
run time for both faults. For offline replay use `scope-privacy` with
the next anchor path and its SHA-256 **before** the usual
[client arguments](../milestones/M1/NAMESPACE-ACL-TDD.md#replay-the-client-messages-offline).
Pass privacy.csv and the first anchor in the usual positions. Retain
80 client messages, eight authority answers and the observation table.
A message-only pass cannot establish delegation traffic, logging,
reload history or clock calibration.

### Recursive reply and rotation checks

Use both QEMU link captures after checking the outgoing question
inventory and the native sensors. Within each case, match every UDP
reply to a pending request by reversed ports and transaction ID.
Require a distinct tuple and ID combination for each attempt. Compare
the ordered requests and ordered replies separately at both ends.
Independent lookups can overlap, so a request and an unrelated reply
can switch places between captures.

Require the parent referral before further lookups, the child host A
response before the DNSKEY question and the server address A response
before its AAAA lookup. Finish each DNSKEY attempt before retrying.
No pending exchange may cross a case boundary. Refused clients must
leave both directions quiet.

Compare the complete parent referral, glue, A and negative AAAA
responses with the pinned NSD layout. Rebuild the expected child A and
DNSKEY replies from the fixed records and the public signatures in the
digest-checked zone. Match its DNSKEY to the corresponding anchor.
Use the first zone for opening and overlap, then the rotated zone even
when the resolver has reverted to the stale anchor or advanced its
validation date. Keep the separate Go signature and client checks.
Matching wire bytes alone cannot establish which anchors Unbound loaded.

Offline replay of two retained successful pilots matched 200 pairs per
capture, 40 client exchanges and eight fault inputs per run. Both ends
of both runs rejected 7,616 changes in total, including 416 substitutions
of the other generation's signed responses. These are repeat checks of
existing captures. Preserve changed delegation behavior, timing or wire
layouts for review. Fresh native qualification remains open.

### Trust transitions on the consoles

Keep the resolver and upstream consoles private. Pin each file after
guest shutdown and replay the two event sequences in their own clock
domains. For each transport, check the original child zone before the
opening query and the next zone before rotation. Match the 88 upstream
clock readings and 44 resolver readings across the four transports to
the recorded query boundaries.

Reconstruct the initial and expired configurations from the privacy
branch of `scope80.sh` and the pinned validator date. Match both guest
setup digests and the defaults for query logging, reply logging,
permissive validation and QNAME minimisation. Require the override to
fall after the rotated DNSKEY signature expires. Recompute the overlap
digest from the two anchors in installation order. Compare all 32
active anchor and configuration readings with the intended stages and
the report. Denied repeats have no separate transition.

Require a fresh job at each opening and seven successful reloads per
lane. Match the job PID on every process log line. Check validator
and iterator startup, service stops, restarts and six DNSKEY priming
failures during each stale and expired stage. Repeat the guest check
for the fixture client labels and addresses. Reconstruct the log with
LF endings and compare its digest with the guest reading and report.

Offline replay matched two retained successful runs. Their console
digests were calculated retrospectively. Across both runs replay
detected 128 substitutions of active digests and 496 omitted events.
File readings and reload acknowledgements cannot establish which bytes
the daemon used. Retain the separate packet and signed client checks.
This static exercise does not qualify automatic anchor maintenance,
system clock recovery or production log retention.

### Recursive cache replay

Match all 16 private exports to their resolver console dumps and report
digests. Require a successful dump after each start before the first
clock reading, then one after the opening and each refusal before the
next clock reading. Apply the [cache limits](#resolver-timing-and-cache-checks)
and require an empty first dump on each transport.

In each warm sample match the opening A and DNSKEY records and their
signatures to the original zone and anchor. Check the delegation NS,
child IPv4 glue and parent SOA. Require exactly three messages with
their expected references, including the child AAAA negative response
referencing the parent SOA. Match by owner and type in any enumeration
order. Check all 15 TTL readings for positive values within the fixture
limits and reject increases between successive warm samples. The report
continues to summarize only the four opening A lifetime readings.

Offline replay matched 32 samples across two retained pilots with
retrospective console digests. Replay detected all 32 changed dump
digests and 1,104 individual warm dump line omissions or replacements.
Preserve unexpected layouts for review. The samples cannot establish
continuous residency, secure deletion or production retention policy.

### Recursive service logs

Match each resolver command echo between capture startup and shutdown
to its expected operation. Check the ordered anchor inputs, normal or
expired configuration, cache dumps, process startup, reloads, clock
readings, shutdown and guest log check. Reject extra shell commands in
that interval, even when the reported file digests still agree.

Account for every Unbound log entry in each lane, including shutdown
statistics. Require nondecreasing timestamps and check every resolver
barrier against its stage's service start and stop at whole-second
resolution. Opening includes both denied repeats. Each of the eight
stages reports one query, one recursion, no cache answers and a histogram
total of one. Preserve unexpected messages for review even if they omit
the known client names and addresses.

Offline replay of two retained runs matched 856 lines across 64 stages.
It detected 856 omissions, 856 inserted query messages, 120 changed
commands and 128 out-of-window clock substitutions. Another 4,000
seeded log mutations completed without unexpected exceptions. Historical
console hashes were calculated during replay. This covers the captured
service output only. It cannot establish system-wide retention, actual
anchor use or automatic rollover.

### Visibility and retention

The lab checks the effective defaults for query and reply logging
and requires both off. It checks the resolver process log after each
lane for the synthetic query labels and client addresses. This check
does not cover every diagnostic or system log. The operator can still
observe client IPs, names, timing, cache entries and traffic. The test
controller deliberately retains synthetic packets, messages, cache
snapshots, consoles and public anchors in the private run directory.
Apply the evidence retention rules below. Do not collect home traffic.

An [encrypted DNS forwarder](https://www.rfc-editor.org/rfc/rfc7858.html)
terminates the encrypted connection. It can see the resolver's source
address, submitted names, query types, timing and any forwarded subnet
option. Its retention policy is independent of local logging. This lab
does not exercise encrypted forwarding, automatic RFC 5011 maintenance,
a parent DS rollover, a system clock step or production restore.

### Pilot evidence, 2026-12-24

The initial collector `f6d5f6e` failed the existing forwarding
expectation on udp4 open. Retain that failed run. The new oracle
checks iterative questions separately and the two fault rows now
identify the original upstream address for signature replay.

Signed source `565a1e01c274ffc9f686987ba179340e9ebef045`
on the sealed 8.0 amd64 patch 038 clone passed all 40 exchanges
including eight validated fault inputs. Both sensors matched 200
requests. No client subnet option reached either port. All three
captures reported zero kernel drops and all four teardowns passed.
The private report SHA-256 is
`c13cff8e41f8013bce9a89623a802e2a7b2e4282fa0c03a96efdeaf9c20fcb96`.

## Run the matrix

Use the recorded values below. Reserve another 2 GB of transient growth for
this short fixture with four copy-on-write snapshots, CD, captures and logs.
The budget is a preflight estimate. Monitor free space and stop on pressure.

```sh
LAB80_IMAGE="$install_uuid" LAB80_SHA256="$disk_sha256" \
  make native-lab80 IMAGE_OUTPUT_BUDGET_BYTES=20000000000 IMAGE_PEAK_BYTES=2000000000
```

The [controller](../../tools/scope-lab.py) boots four single-user snapshots
with private Unix sockets for serial, QMP and three point-to-point Ethernet
links. There is no host bridge, forwarding, guest default route or shared
directory. Only the private socket directory lives in `/private/tmp`.
The [guest setup](../../tools/native/scope80.sh) uses stock Unbound and two
NSD processes on a separate VM. The two NSDs share a kernel and use
different ports. Guests use synthetic addresses only.

| Peer | IPv4 | IPv6 | Path |
| --- | --- | --- | --- |
| Allowed | 10.58.1.2 | fd58:1::2 | Direct |
| Denied | 10.58.2.2 | fd58:2::2 | Host routes through 10.58.2.1 and fd58:2::1 |
| Resolver listener | 10.58.1.1 | fd58:1::1 | Port 15353 for both clients |
| Authorities | 10.58.3.2 | — | Default 15454, private 15455 |

A guest-local veb connects the two client links to a single resolver
vport with both subnet addresses. IP forwarding remains off. The upstream
link is separate. Enable extended DNS errors in this fixture to exercise
Unbound's [EDNS refusal path](https://github.com/NLnetLabs/unbound/blob/release-1.26.1/daemon/worker.c#L1244-L1264).
A header-only refusal fails the existing echoed-question requirement.

Each of the four lanes starts a new resolver against the same fixture
generation. The [client](../../tools/scope-client/main.go) binds its source
and makes one attempt with a five-second deadline. The host retains raw
questions and replies, including TCP lengths, and runs `scope-clients`
on all 96 messages. Console logs include process output and endpoints.
Each supervisor owns one QEMU process group, with a 1,800-second bound,
controller EOF cleanup and a separate teardown receipt. The controller
uses a 1,700-second deadline. A failed or interrupted run is incomplete.
Inspect each teardown receipt before reuse or removal. Keep failed evidence
and the sealed disk private. Never commit the run directory.

The lab operator owns the run directory. The controller removes the
temporary ISO and generated client after confirmed teardown, including
on failed attempts. The receipt includes retained allocation before
writing the report and free bytes on that volume. Hold uncertain
teardowns, failed installs and incident inputs until diagnosis and
explicit cleanup review. After evidence review, retain the compact
reports, logs, public fixtures and small synthetic captures for #58.
Keep one canonical base and its release inputs until superseded and all
dependent work has ended. Review those exact paths before removal.

QEMU records both ends of each link. After teardown the controller checks
classic Ethernet PCAP framing, complete records, equal packet bytes and
multiplicities, up to 4 MiB and 4,096 frames per file. The limits apply
during replay. Timestamps on separate emulators are not synchronized.
Matched frames alone cannot establish loss-free capture, per-case silence
or warm cache lifetime. Do not feed these logs to the separate synchronized
OpenBSD tcpdump analyzer as if they were native sensor receipts.

## Client and capture console replay

For the fixed, private-address and recursive matrices, pin all four
private consoles after shutdown. Match the lane, case and client
sequence to the pinned matrix. On each client require the command,
source and destination endpoints, question, reply and successful exit
for each exchange in order through halt. Reconstruct the messages
from the resolver-side packet capture, including TCP length prefixes.
Keep the encrypted access profile's control probes separate.

Check the resolver listener and both upstream path captures. Match
the echoed tcpdump commands, including interface, filter and output
file. For long commands validate the repeated text and cursor movement
of the 80-column guest shell. Require distinct concurrent job PIDs on
the resolver. Match the resolver and peer clock readings to the report
between successful starts and stops on each guest. Verify the export
commands, interface banners, guest PCAP hashes and reconstructed log
and packet digests against the saved exports. Keep the separate packet
and drop checks. Preserve changed terminal formats for review.

Offline replay with retrospective console hashes matched 288 exchanges
and 18 exports from three patched fixed runs, one private-address run
and two recursive runs. Removing individual client, clock, capture or
halt markers caused 2,220 rejections. This checks agreement among
retained artifacts. It cannot authenticate the original collection,
prove uninterrupted capture or qualify a fresh native run.

## Patched forwarding resolver replay

For the patched fixed and private-address profiles, match each resolver
start, job PID, empty cache, query barriers, warm dumps and shutdown in
console order. Require the opening A and DNSKEY messages, signed records
and references against the original zone and anchor. Reject extra entries
and increases in any of the eight TTL fields across the two refusals.
Continue reporting the minimum of the four opening A readings.

These profiles explicitly enable query logging. Keep the synthetic logs
private. Require the validator and iterator startup sequence and match
each allowed question in order by source address, name, type and class.
Require its whole-second log timestamp to overlap the resolver listener's
query-to-reply interval. Check the service stop, query and recursion
counts, zero cache hits and the recursion histogram total for each job.
The separate packet checks still have to show the denied exchanges.
Do not apply this log expectation to recursive privacy or encrypted access.

Offline replay matched 148 logged questions, 16 resolver jobs and 64
cache dumps from three fixed runs and one private-address run using
retrospective console hashes. Replay rejected 671 individual omissions
and 64 changed cache digests. These checks cannot distinguish events
within one second by timestamp alone, prove continuous cache residency
or establish production logging defaults. Preserve unfamiliar log formats
for review. Fresh native qualification remains open.

## Resolver timing and cache checks

Run the same four-guest target above. On the resolver, stock tcpdump on
vport0 records port 15353 alongside the outbound capture on vio2. Before
each command and after each lane's closing drain the fixture reads
Unix microseconds on that same guest. Each boundary ends the preceding
case within a lane. Allow ten seconds on either side of the host run for
the signature verification interval. Reject observations outside it.

After teardown, bind listener messages in order to the independently
checked client ports and payload digests. Require the exact set of
outbound requests from each link window strictly between that query
and reply, including empty sets. Reject backward capture times, adjacent
events with overlapping uncertainty, unassigned traffic and kernel drops.
Keep `observations.csv` and the report's `timing` receipt from
[client timing replay](../milestones/M1/NAMESPACE-ACL-TDD.md#check-the-timing-of-the-warm-refusal).
The one microsecond allowance covers timestamp quantization on one
clock. It does not measure UTC accuracy, VM clock steps, capture latency
or offset to the authority VM. Continue to require the host elapsed check
and independent link observations. Check the separate
[peer brackets](#cross-guest-calibration) for upstream case membership.

Only the disposable resolver enables a local Unbound control socket under
`/var/unbound/scope`. It has no IP control listener. Use `dump_cache`
without sending extra DNS queries. Keep four hashed snapshots per lane
under `resolver/`, each limited to 16 KiB. Require an empty cache on
startup. After open, deny-warm and deny-cold require the secure opening
message and signed RRset, the exact fixture address and signature, positive
nonincreasing TTLs and no cold name. A changed dump format requires review.
These samples cannot establish uninterrupted residency between observations.

On 2026-12-23 signed collector `8825335b6d8bb5bba49ecd280436520784ef4e76`
produced private report SHA-256
`eccc4fb4446ccad6da3dc4c9d6558244af92f3c7a9687f90be7fef57ad22f699`.
Offline replay matched 48 exchanges and 36 outbound queries. All 16
snapshots passed with at least 3599 seconds remaining on the warm records.
All four supervisors confirmed teardown.

## Upstream authority evidence

For patched fixed, private-address and recursive runs, require each host
barrier to fall on a whole PCAP record boundary or the end of the file.
Match the ordered upstream questions from each QEMU capture byte for byte
to its guest tcpdump export. The six retained runs preserve Ethernet headers
and checksums here. Keep different offload layouts for review. Compare
timestamps only within the existing clock domains. The guest filter records
requests only, so keep the separate bidirectional link checks for replies.

Read the entire upstream console interval between tcpdump start and stop.
Require distinct concurrent jobs and PIDs, exact NSD commands, successful
startup probes and waits, and the scheduled peer clock readings. Forwarding
keeps ports 15454 and 15455 throughout. Recursion keeps the parent on 15454
and starts the child on 53 with the initial zone in each lane. Require the
child to stop before rotation, check both zone validations and digests, and
require shutdown after the closing readings. These echoes cannot establish
continuous process health or socket ownership.

Offline replay across three fixed, one private-address and two recursive
runs matched 632 requests at both ends and 26 NSD launches. It rejected
1,264 single-frame changes, 12 reversed sequences, 1,152 partial offsets
and 2,078 single-line omissions. Another 3,000 seeded console mutations
completed without unexpected exceptions. Historical console digests were
computed during replay. Keep raw evidence private. Fresh native qualification
and M1 acceptance remain open.

## Complete client connections

For the patched fixed, private-address and recursive profiles, compare
ordered client traffic on both ends of the allowed and denied links.
Exclude recognized link setup traffic. Require resolver file barriers
on complete record boundaries and assign each DNS frame to one case.
For UDP require just the question and reply. For TCP check the three-way
handshake, both payloads, both FINs and their acknowledgements, including
endpoint direction and sequence arithmetic. Keep the encrypted access
profile's separate port 8953 controls.

Match every frame in order to the resolver listener capture, including
the handshake and teardown. Require each timestamp to fall inside its
case with the same two-tick margin used for message replay. Compare
incoming frames byte for byte. For resolver transmissions ignore only
the IPv4 header checksum and UDP or TCP checksum fields because of
offload. Both virtual link captures must still agree exactly. Retain
the separate payload, timing, drop and signature checks.

Offline replay matched 1,584 frames across 144 UDP and 144 TCP exchanges
from six retained runs. Replay rejected 7,200 individual omissions,
duplicates, timestamp or byte changes, including inbound checksum changes.
It accepted transport checksum substitutions on all 720 outbound frames.
These checks cover one connection layout on the fixture. Preserve
retransmissions or different segmentation for review. Fresh native
qualification remains open.

## Client DNS sections and EDNS

For the fixed, private-address, recursive and encrypted access matrices,
match the complete query from the pinned scope client. The transaction
ID starts with byte 0x58 and ends with the one-based matrix row. Require
the exact question, recursion desired, and a single EDNS version 0 OPT
advertising 1,232 bytes with DO set. Only the recursive rotation query
carries the synthetic 192.0.2.0/24 client subnet. No reply echoes it.

Check the echoed question and section counts as well as the existing
answer, signature and denial checks. Only a local NXDOMAIN has an
authority record, the expected SOA. Reject unrelated addresses even
when the answer signature verifies. Require a literal root OPT with
the same size and DO bit on non-refusals. The only extended errors
are 10 for the signed filtering failure, 6 for stale trust and 7 for
the expired signature. REFUSED may omit OPT. When present on a refusal,
require DO clear and extended error 18. The TLS fault has no EDNS options.

Offline replay reproduced all client wire digests for 312 exchanges
from seven retained patched pilots. In temporary copies, adding an
address to each reply and a subnet option to each query produced 624
rejections without completion receipts. These are fixture-specific
checks. Preserve different layouts for review. Client messages alone
cannot prove what was sent upstream or qualify a new native run.

## Unsigned client records

For fixed and private-address replay, check the wire bytes of each
unsigned client record against the zero-TTL fixture. A and AAAA records
must carry the matrix address. The PTR target shares the question's
arpa suffix. The surviving alias points to target.public.test. using
the question's public.test. suffix. Match the compressed owner as well.

For forward and reverse misses, require the zone's ns and hostmaster
names and all five SOA fields. The serial is 2026100801, refresh and
retry are 60 seconds each, expiry is 86400 seconds and minimum is zero.
Both names and the owner point to the zone in the question. A changed
serial or timer requires investigation even if the owner still matches.

Offline replay matched all 312 exchanges across seven retained pilots.
Temporary edits to SOA names and integers, PTR and alias case, and
address bytes produced 228 rejections without receipts. Keep different
encodings for review. These fixture checks complement the separate
[forwarding capture checks](#forwarding-authority-replies) and cannot
establish fresh native containment.

## Client path and TTL checks

At each command barrier the controller records offsets in the resolver's
two client-facing captures as well as the upstream captures. Require
exactly one complete request followed by its response in that case,
on the expected link, client address, listener, port pair and transport.
Compare each payload to its captured client digest, then reconstruct the
length-prefixed lane digests from resolver packets and compare them to
the analyzer receipt. This narrow fixture requires one segment per TCP
message. Unexpected retries, fragments, segmentation, coalescing or
unsupported framing require investigation.

The Mac monotonic interval starts before launching the opening client
and ends after receiving the warm refusal from the next client. Round
up to microseconds. The largest interval across lanes sets the minimum
for both opening answer TTLs to floor(seconds) plus two. This charges
the command overhead and one whole extra TTL tick. Use the recorded
`host_span_us` with the [client replay](../milestones/M1/NAMESPACE-ACL-TDD.md#check-the-timing-of-the-warm-refusal).
This comparison measures lifetime against host elapsed time. It cannot
prove cache residency, exclude a guest clock step or calibrate independent
guest sensors. Discard suspended or interrupted runs from qualification.

On 2026-12-23 the first pilot at `a9f0482c001f213891f552cdaae024e47b1d9a75`
matched all 96 messages and measured 387359, 215625, 266550 and 274929
microseconds for udp4, tcp4, udp6 and tcp6 respectively. Both TTLs met
the two-second minimum in each lane. All four teardowns passed.
Private report SHA-256
`e879357b399636138e46e08097ca4f5f5833c381258a4e903bf7e7028febecb5`.
The subsequent aggregate digest check also passed on these retained files.
The [offline filtering corpus](home-protection.md) reuses four allowed
controls. The native pilot runs stock unfiltered Unbound.

## Native upstream observations

The scope target now starts OpenBSD tcpdump on the resolver's vio2 and
the upstream VM's vio0 before starting either authority. The capture
selects all IPv4 traffic from 10.58.3.1 to 10.58.3.2, without selecting a
port, query name or transport. It spans the four lanes and resolver stops.
The commands must start, terminate on request and return successfully.
The controller verifies each serial export against the guest's SHA-256.
The run retains both native PCAPs and both capture logs alongside the
QEMU captures. Missing, ambiguous or nonzero kernel drop counts fail the
run. Each native export is limited to 48 KiB and a 1,600-byte snapshot.
The full Ethernet frame must be present.

For each case the host records both QEMU upstream file lengths just before
issuing the client command and again after the reply and a 100 ms drain.
The closing case uses one second. A further second precedes each resolver
stop. Complete IPv4 requests must fall within a single case at both ends.
Questions in gaps, before the first case or after the final drain fail
reconciliation. The two native sensors must independently match the entire
outbound collection by source port, destination port, DNS bytes including
transaction ID, and multiplicity. IP and UDP checksum offload is outside
this comparison.

The oracle is specific to this stock configuration. It expects one signed
control A query per positive row and a DNSKEY lookup during each opening
row on port 15454. Each allowed private hit or miss must use port 15455.
Denied cases must have no requests. Retries and changes to flags, OPT or
transport need inspection. These file offsets describe observed writes.
They cannot establish synchronized clock bounds, actual packet send time,
warm cache lifetime or absence of loss outside the observed path. The
[time-based analyzer](../milestones/M1/NAMESPACE-ACL-TDD.md) remains separate.

The first sensor pilot on 2026-12-23 used signed source
`5ba6c63bba61cc6468166c019de4cf4b58215ad2`. Both OpenBSD sensors
exported 36 datagrams with zero reported kernel drops. The two QEMU
views matched the 12 signed A queries, four DNSKEY lookups and 20
private queries in their respective windows. None of the 16 denial
windows contained an upstream request. All 48 exchanges passed client
replay and all four supervisors confirmed teardown. The private report
SHA-256 is `80807a6043b342cb52ea7634032f981c4c587cc6e26af02fa47893d1fa5b42da`.
The broader timing and qualification requirements remain open.

## Pilot evidence, 2026-12-18

The installer at `3f7dd42d7bfc9916af1f2ea504be1f3d0854d8d8` produced
a sealed disk with SHA-256
`ea82636a021b865abc3aaa8f973e626c89b73f55a10f9cbb44461bfa835db15e`.
Its report SHA-256 was
`326735fc38c6195adcbbf7955b0b29319fe335c4520f74938c87a8954de530f6`.
QEMU 11.1.1 ran OpenBSD 8.0 GENERIC.MP #84, Unbound 1.26.1 and NSD 4.15.2.

Retained failures on the same base, in order, all had four verified
supervisor teardowns.

| Signed source | Observation | Change on the next attempt |
| --- | --- | --- |
| `de7055c` | Loopback setup returned invalid argument | Follow stock netstart, which also assigns ::1 |
| `339a537` | A delayed serial reader lost part of the shell prompt. Controller interrupted | Drain all four boot consoles concurrently |
| `93ab461` | First denied UDP request arrived at the second NIC and timed out | Use the guest vport for both source subnets |
| `c46d024` | All 48 exchanges completed. The first header-only REFUSED failed replay | Enable EDE and retain the original checker |

The successful client pilot at `5ba0e57ca760c01377dc8ba5e120fb716ad2521d`
(tree `7d6bca96a08a1114de79ec7d9c28f6b98ae746d1`) ran from
10:50:07 to 10:50:21 UTC, measured around the queries. Its private report
SHA-256 is `ab26056c9cea87ac9f6df4e203a205576002633d60bf5d52f8e14f66a0d5bb92`.
The generated anchor SHA-256 was
`5759679570eadfd84e0d43b530fef1082ef6367951a2084de7c4b8c852257638`.
The unchanged analyzer checked 12 signed A controls, 16 explicit refusals,
12 private answers and eight private negative SOAs. All four guests halted
and passed independent supervisor teardown. Base and ISO digests matched.
Both ends recorded the same 217 allowed, 125 denied and 92 upstream frames.

For this run, inspecting the upstream capture with the following command
showed four of each signed A control and four DNSKEY requests at the default
port. The three private hits and two misses each appeared four times at the
private port. This aggregate observation is separate from client replay.

```sh
tcpdump -nnr "$run/resolver/upstream.pcap" 'ip and dst host 10.58.3.2' -T domain
```

Keep #58 open. The [qualification profile](../milestones/M1/QUALIFICATION-PROFILE.md)
still requires exact target and patch identity, clock and loss evidence,
case attribution with final drain, additional ACL/control paths, trust and
time failures, recursive and conditional failure/recovery and TLS testing.
This pilot establishes neither SCOPE-01 acceptance nor accelerated performance.

## Client prefixes and encrypted forwarding

Use the sealed patched image and the same memory, storage and teardown
checks as the patched pilot. Run from a clean signed candidate. New runs
require the [plaintext controls](#plaintext-observation-controls) below.
The original 24-case receipt predates these controls and the
[guest capture checks](#guest-captures-for-plaintext-controls).

```sh
LAB80_IMAGE="$patched_uuid" LAB80_SHA256="$patched_sha256" \
  make native-lab80-access IMAGE_OUTPUT_BUDGET_BYTES=30000000000 IMAGE_PEAK_BYTES=2000000000
```

The [matrix](../../tools/fixtures/m1-scope/access.csv) exercises four
source prefixes on two links. The third IPv4 octet and second IPv6 hextet
identify LAN (1), guest (2), VPN (4) and WAN (5). Each client uses host 2
and reaches host 1 on prefix 1. The resolver allows 1 and 4, with default
refusal for both families. VPN primes a signed answer, guest asks for the
same name and WAN asks for a cold name. LAN supplies the surrounding TLS
controls. Every exchange requires a refused TCP connection on 8953.
The operator checks status through Unbound's local Unix socket on each
start. These are synthetic source addresses. No VPN tunnel, firewall,
routed WAN or product administration listener is exercised.

The upstream guest generates two temporary CAs and four leaves for the
[certificate controls](../milestones/M1/TLS-FORWARDING-TDD.md). Only
public DER crosses the console. The host checks all six before installing
the single trusted public CA in the resolver snapshot. The server key
stays on the disposable upstream snapshot. A Go TLS peer on 10.58.3.2
port 18530 uses the local NSD fixture for signed answers. It disables
session tickets and records decrypted questions. Unbound authenticates
`upstream.test` at the fixed address with `forward-first: no`.

| Client lane | Fault between healthy controls |
| --- | --- |
| UDP/IPv4 | Different server name |
| TCP/IPv4 | Alternate issuer |
| UDP/IPv6 | Expired leaf |
| TCP/IPv6 | Listener stopped |

Each lane starts fresh resolver and peer processes for the opening group,
fault and recovery. The LAN client has 15 seconds including its control
probe, other clients five. Allow one second of drain after each LAN query.
Require a matching SERVFAIL for the fault and signed AD responses before
and after it. Preserve the private report, public certificate hashes,
resolver diagnostics, peer logs and paired captures. A failure keeps its
own run directory. Confirm all four supervisor teardowns and unchanged
inputs before reuse.

The original pilot observed one numeric IPv4 forwarding endpoint. Paired QEMU
captures cover the three private links. They do not measure guest packet
loss or clock error. Full TLS-01 still needs independent plaintext positive
controls, calibrated sensors and drain, name-based bootstrap testing,
additional upstream paths and the qualification target.

### Development evidence

Candidate `d1cc8ca` stopped before queries because the startup log
collided with OpenBSD's NSD directory. Candidate `28b6b72` collected
24 exchanges but replay expected unpadded requests. Both failed receipts
remain private with four confirmed teardowns each. The second capture
showed a 128-byte question with EDNS padding and a final encrypted record
on each healthy resolver shutdown. Replay now checks the complete padded
question apart from transaction ID and includes shutdown in the last
window of each stage. Each fault requires ten connection attempts on this
build. Require a matching resolver diagnostic and peer alert for every
certificate rejection, or ten resets for the offline case. Reject other
upstream transport endpoints and outbound data in denied windows.

### Patched access pilot, 2026-12-24

Signed candidate `7e29d8c`, tree `40f9681cf421dd4f9d6285ae249d86a4422dfeac`,
passed all 24 exchanges on OpenBSD 8.0 amd64 GENERIC.MP #25 through 038.
Unbound 1.26.1 returned 12 authenticated answers, eight refusals and
four SERVFAILs. All 24 network control probes received resets. Local
control worked on all 12 resolver starts. Each substituted certificate
produced ten matching peer alerts and resolver errors with no decrypted
DNS question. The stopped peer produced ten resets. All four repairs
restored signed answers. The longest host fault interval was under 0.33 s.

Both ends matched on 177 allowed, 112 denied and 700 upstream frames.
Independent reconstruction found 30 client streams with a TLS handshake
record followed by one encrypted record, ten with no payload, and eight
healthy streams. No plaintext DNS appeared on the observed upstream link.
The replay check pins the observed outbound record types and sizes for
this guest pair. A different handshake, retransmission or missing segment
requires investigation. Framing alone cannot prove authentication.

The disk and ISO were unchanged. Four supervisor teardowns passed and
staging was removed. Private report SHA-256
`c28162f1373dccbb3ee3d59f5eebcd3159529fd5dc24d581f9f2efe4f2832801`.

### Offline replay of the access pilot

Replay checks the pinned guest pair one window at a time. Whole-run
counts alone cannot distinguish an encrypted alert in a fault window
from the same alert moved into recovery. Require complete capture records
inside each window and account for every upstream TCP frame. The VPN
request opens one connection with two padded requests. Guest and WAN
must send no payload or new connection. LAN adds one request on that
connection before shutdown. Each certificate fault has ten separate
ClientHello and alert streams. For the stopped peer, match each reset
to the preceding connection attempt by client port and acknowledgement
number. Recovery opens a new connection with two requests and shutdown.

The healthy peer log must start with the pinned identity, one accept
and a handshake, then pair every frame length with its decrypted question.
Extra errors, partial frames and reordered events invalidate the observation.
Synthetic regressions exercise swapped streams, sequence gaps, reset mismatches
and contradictory peer logs. Offline replay of the retained report above
and its paired captures reproduced the same 24 observations. This adds no
new native run, clock calibration or independent plaintext positive controls.

### Paired observations and access deadlines

For each access case, replay reads the resolver and upstream captures
against their own file digests and byte offsets. Each boundary must fall
between complete records. Both observers must assign the same TCP frames
in the same order to that case in each direction. Opposite directions may
interleave differently at the two endpoints. In the retained pilot, three
certificate fault windows showed different interleaving. All 680 upstream
TCP frames agreed by direction across the 24 cases. A gap containing TCP
traffic, including traffic after the last window, invalidates replay.

On the client links, match the control reset acknowledgement to the SYN
sequence plus one modulo 2³², as well as the client port, family and prefix.
Charge the whole host command, including the control probe and console
overhead, against the existing 15-second LAN or five-second other-client
limit. Require nonoverlapping monotonic intervals. An overrun leaves the
observation inconclusive even if the guest reported success. These checks
do not measure one-way delay, prove lossless observation or calibrate the
guest clocks. They add no new native run.

### Plaintext observation controls

The access fixture now brackets the 24 client exchanges with eight
labeled queries. A second NSD process on the isolated upstream guest
serves the existing synthetic zone on TCP and UDP port 53. It remains
available during the faults. The TLS peer continues to use port 15454
for its own backend. The resolver guest sends the controls directly
while Unbound is stopped, before its first start and after its final
shutdown. No plaintext route is added to Unbound.

| Transport | Opening A query | Closing A query |
| --- | --- | --- |
| UDP over IPv4 | load09.secure.test. | load13.secure.test. |
| TCP over IPv4 | load10.secure.test. | load14.secure.test. |
| UDP over IPv6 | load11.secure.test. | load15.secure.test. |
| TCP over IPv6 | load12.secure.test. | load16.secure.test. |

Use only the existing guest link from 10.58.3.1 to 10.58.3.2 or
fd58:3::1 to fd58:3::2. Each command has five seconds followed by a
one-second drain. Retain client messages in the private controls directory.
Require a nonrecursive question and the exact minimal authoritative A
answer for the numbered fixture, including the transaction ID, one-hour
TTL and TCP length where applicable. Each message must fit one payload.
These direct probes check visibility of plaintext, not DNSSEC validation.

Both captures must show the same frames per direction inside the assigned
control windows. Reject missing or extra payloads, any plaintext within
the encrypted cases, and unattributed transport traffic between windows.
Preserve failed evidence and check supervisor teardown before reuse.
Replay historical evidence with its original source. Missing controls
cannot establish coverage under this revision.

Portable tests exercise message construction, collection and paired replay
using synthetic frames. The guest listener configuration, exact NSD response
layout, segment boundaries and drain require a new disposable OpenBSD run.
This single link cannot establish coverage of every egress path or calibrated
packet loss. TLS-01 remains open.

### Guest captures for plaintext controls

For new access runs, start stock tcpdump on the resolver's vio2 and the
upstream guest's vio0 before the first direct query. Both captures use
`(udp or tcp) and port 53` in both directions. Keep the observers running
through all 24 encrypted cases and the closing controls. Stop each with
SIGINT and require a successful wait. Retain the guest logs and captures
as `native.log` and `native.pcap` under each role. The existing 1,600-byte
snapshot, 48 KiB export cap, guest digest and zero kernel drop checks apply.
A missing or ambiguous drop count leaves the run inconclusive.

Read each guest clock over its serial console before each direct query
and after the one-second drain. Compare packet timestamps only with the
bounds from that same guest. A frame on a boundary, in a gap, during the
encrypted cases or after the last control invalidates replay. Require all
eight exchanges at both ends. Match each direction in order to the paired
QEMU frames, ignoring only IPv4 header and UDP or TCP checksum fields
that offload can change. Keep the original frames and file digests intact.

The synthetic tests exercise capture commands, log and PCAP checks,
guest-local timing and frame comparison. No new native observation is
claimed. This filter measures port 53 on one fixture link. It cannot
establish loss or silence on other routes or ports, clock agreement
between guests, or the adequacy of the drain. Keep the broader QEMU
transport checks and TLS-01 qualification requirements in force.

### Access clock brackets and drains

For each of the eight plaintext controls and 24 access cases, read the
upstream clock, the resolver clock, then the upstream clock again. Take
one sample before the command and one after the drain. Check that Unbound
is alive at each resolver reading during the access cases. The direct
controls run with Unbound stopped.

Require serial order on each guest within the UTC interval used for
certificate and DNSSEC replay, including the ten-second host margins.
Allow two microseconds of uncertainty on each edge. Reject a bracket wider
than 500 ms including those guards. Report the widest bracket and the
extreme upstream offsets from all 64 samples. For upstream port 53 frames,
use the later opening reading and earlier closing reading. On both guests
exclude frames within two microseconds of either boundary.

Measure drains from command completion on the host monotonic clock.
Require 200 ms for VPN, guest and WAN and one second for LAN and direct
controls before sampling again. Reject a new command during a prior drain.
Synthetic replay checks these limits. The samples cannot prove continuous
clock stability, packet latency or that the drain caught all late traffic.
Historical reports lack these samples and require their original replay code.

### Resolver trust across restarts

Replay runs the Go fixture verifier again on all six retained public DER
files for the original certificate interval. Require the complete receipt
to match, including the trusted CA digest, peer name and leaf identities.
Rebuild the resolver's single-certificate PEM from the checked trusted CA
and compare its digest with the recorded guest bundle digest.

Before starting Unbound and after waiting for its exit, collect SHA-256
digests of the access configuration, DNSSEC anchor and TLS bundle over
the resolver console. Compare with the pinned configuration generated by
the access branch of `scope80.sh`, the fixture anchor and the checked PEM.
Replay requires both readings for the initial, fault and recovery stages
of each lane, including the offline fault. Missing or changed inputs stop
the run. Keep failed evidence and verify teardown before another attempt.

The retained pilot's public files reproduced its certificate receipt and
bundle digest. Substituting the valid leaf for the wrong-name control in
a temporary copy failed verification. The pilot lacks stage readings.
Synthetic checks cover file drift and stage order. Boundary readings
cannot establish which bytes the process loaded or exclude changes
between readings. Native observation and TLS-01 qualification remain open.

### Per-connection certificate selection

For each accepted connection, the peer logs the SHA-256 digest of the
public leaf selected by the TLS callback. Require one matching selection
after each accept, even when the client omits SNI. Compare it with the
verified fixture leaf for that stage. Keep the listener's readiness digest
and the resolver's certificate diagnostics as separate checks.

On success the peer logs the negotiated version and resumption flag before
reading DNS. Tickets stay disabled and a resumed session stops before DNS.
The pinned record sequence expects a fresh TLS 1.3 handshake
(`HANDSHAKE 0304 resumed=false`). A different version requires separate
review of the record sequence. This limit applies to the fixture only.
Each failed certificate attempt must end with a remote alert after selection,
without a completed handshake or DNS frame. The offline case has no peer.

The in-memory Go tests compare the selected digest with the client-observed
leaf on success and check selection before certificate rejection. The
historical pilot lacks these events. Combined replay used synthetic selections
for 30 failed attempts and eight healthy connections. Use the original
source for historical replay. Selection alone cannot establish delivery
or resolver verification. Fresh guest logs and paired observations are
still required for TLS-01.

### TLS server reply windows

Use the paired directional check first. For each online attempt, match
the server's SYN acknowledgement to the resolver port and initial
sequence number. Track contiguous payload bytes in the reverse direction
across TCP segments and the VPN to LAN connection. A guest or WAN refusal
must carry no server data. Require a server FIN at the end of each stage.
Allow a repeated payload-free FIN at the same sequence number. Reject
data after a FIN, ambiguous port reuse within a stage and missing closes.
The stopped peer still requires ten matched resets.

For this fixture, require the observed ServerHello and compatibility
change-cipher-spec framing followed by four encrypted handshake records.
Allow the two middle encrypted lengths to vary with the certificate and
signature. Require two subsequent encrypted records of 436 and 214 bytes
for VPN and recovery, one of 436 bytes for the continuing LAN request,
and none for certificate failures. These are pinned observations of record
types and lengths. They cannot identify encrypted contents, prove DNS
answers or replace peer logs, client checks or certificate verification.
A changed resolver or peer record layout requires fresh review.

Offline replay of the retained paired captures matched all 24 windows.
Removing the last server payload segment in each of the eleven online
opening, fault and recovery windows left the client stream unchanged
and failed server replay. The first close check rejected duplicate FINs
in the pilot. The revised check and synthetic tests cover those repeats,
missing data, wrong acknowledgements, sequence gaps and misplaced replies.
No additional native run or TLS-01 acceptance follows from this replay.

### Paired access client links

For each allowed and denied link, check the client and resolver capture
digests and compare the ordered frames after excluding the recognized
link setup traffic. Use resolver file offsets at complete record boundaries
to assign those frames to cases. Reject extra traffic in gaps or after
the final window. Keep each capture's own timestamps. Do not assume that
guest clocks agree.

Require the port 8953 SYN and matching reset before each DNS exchange.
UDP has one question and one answer. The pinned TCP client opens a fresh
connection, writes one question and receives one reply. Require the
three-way handshake, both payloads and both FINs with their acknowledgements.
Check endpoint direction, sequence and acknowledgement numbers modulo
2^32, including the bytes consumed by SYN and FIN. Retransmissions,
different segment layouts or incomplete observations require review.
The existing source prefix, message digest and DNS analyzer checks apply.

Both ends of the retained pilot agreed in all 24 windows. In-memory
mutations reversed each client's control pair or changed an acknowledgement
at both ends while holding digest checks fixed. All 48 were rejected.
This establishes the observed refusals on the fixture's selected listener
addresses. It cannot establish general management isolation, tunnel policy
or coverage of all interfaces. Fresh OpenBSD qualification remains open.

### Access console and local control evidence

Keep the resolver, upstream and both client serial logs private. After shutdown
hash each complete regular file, up to 1 MiB per console. Replay checks
these digests before parsing. The OpenBSD shell can echo commands with
two carriage returns before a newline. Accept LF, CR LF and CR CR LF
line endings and preserve embedded carriage returns.

For each client, reconstruct the ordered commands from the pinned case
matrix. Require the matching source on the control refusal, both DNS
endpoints including the captured client port, lane and row number, the
exact base64 query and reply from the paired link and a successful shell
status. Require the complete sequence through the halt command. This
links each refusal to its DNS exchange without exposing raw logs.

At each Unbound start, compare the job PID with the running PID returned
by local control. Require Unbound 1.26.1, verbosity 3, one thread, validator
and iterator in order, numeric uptime and named-pipe control. Retain a
digest of each normalized status block. Compare all 12 in order with the
resolver console and require successful command exits.

Focused replay of the retained pilot matched 24 client exchanges and 12
status blocks. The console and status digests were derived from the retained
files during replay. New collection still needs an OpenBSD run. Changing
the DNS destination port in each exchange or the job PID at any start
failed replay. These observations do not establish authorization for other
local callers, management reachability on other interfaces or general
DNSSEC correctness.

### VPN cache and guest refusal

For each lane of the access matrix, take an empty-cache control after
Unbound starts and before the VPN query. Use the Unix socket to save
three more dumps after the VPN answer, guest refusal and WAN refusal.
Apply the [cache checks](#resolver-timing-and-cache-checks) to these 16
files. Each dump must fit 16 KiB. The signed opening message and RRset
must remain present with positive, nonincreasing TTLs. The cold WAN
name must stay absent. Preserve unexpected results for review.

Charge the entire host interval from the start of the VPN command
through completion of the guest command, including the intervening dump.
Round each duration up to microseconds. Use the largest value with
`scope-access --host-span-us` after the usual message arguments.
Require both the opening A and RRSIG TTLs and the minimum TTL in the
first warm dump to meet the [whole-second margin](#client-path-and-ttl-checks).
The sampled cache cannot exclude eviction or restart between readings.

Offline replay of the 24-case pilot measured 704549, 413508, 429361 and
387654 microseconds for udp4, tcp4, udp6 and tcp6. The retained wire
messages met the two-second floor. Lowering either opening TTL to one
second on any lane failed replay. The pilot lacks access cache exports.
Synthetic dumps using the retained zone and an intercepted command
sequence exercise the checks. Native collection and continuous cache
residency remain unverified.

### Cold fault and recovery controls

For each lane, also save `fault-cold` and `recovery-cold` dumps after
the corresponding local status check and before the first query clock
reading. Both RRset and message caches must be empty. These eight
additional dumps bring the access inventory to exactly 24 entries.
Keep the same 16 KiB limit and preserve failures.

Replay the resolver console in order. Match all 12 process status
blocks, the 24 dump digests and the 64 resolver clock readings around
the eight plaintext controls and 24 access queries. Hash the output
after `CACHE_BEGIN` through `EOF` with LF separators and no final LF.
Check successful command completion. Each warm sample follows its
closing clock reading and precedes the next query. A matching file
digest alone cannot establish that order.

Offline comparison reproduced all 16 saved dumps from a separate
non-access console. The combined sequence has synthetic coverage only.
Empty samples establish cache state at those readings. They cannot
establish uninterrupted process identity or exclude intervening traffic.

### TLS resolver query paths

For each access process, match the resolver's informational messages
and selected transport diagnostics in order. Require the configured
forwarding point, trusted key and local status before the first allowed
query. Check each logged client address, question, target and reply in
the corresponding resolver clock window at whole-second resolution.
The opening VPN and later LAN queries have separate windows even though
they use the same resolver process. Neither denied control adds a query.

Require DNSKEY priming for the opening and recovery queries, secure
validation for each successful answer and only the expected peer on
port 18530. For each fault, match five sends with two transport errors
apiece, then SERVFAIL. Keep the individual certificate and offline
diagnostics, peer logs, packet comparisons and client results as separate
checks. Verify service shutdown after the last reading and reconcile
query, recursion, reply and histogram totals. When the process logs
cache commands, require the cold reading before traffic and the three
opening-process warm readings between VPN and LAN. The separate console
and cache file checks remain mandatory.

Offline replay matched 12 resolver logs from the retained access pilot.
The pilot predates cache exports and clock brackets. For the focused
replay, derive simulated windows from the logged question and fault
timestamps. These bounds test the parser only. Replay rejected 636 event
omissions, 636 duplicates, 60 substitutions of port 53 and 16 shifted
query starts. Another 3,000 seeded log mutations completed without
unexpected exceptions. Cache command ordering and independent clock
windows have synthetic coverage. Preserve different diagnostic layouts
for review. Fresh native qualification remains open.

### TLS trust handoff

Collect exactly six distinct public certificates from the peer. Accept
the Go map's output in any order. Require fixed fixture names, canonical
base64 and 1 to 16,384 decoded bytes per certificate before writing the
public files. Keep the separate Go certificate and validity checks.

Immediately after each guest runtime reading, replay the upstream prepare
command and compare all six DER digests with the verified receipt. Rebuild
the resolver PEM from the trusted CA alone. Require each append command
and its successful status in order, followed by the bundle digest and
checked resolver configuration. Verify the command that measures those
files and the anchor at each stage.

On the upstream console, check the plaintext authority startup, both
groups of control clock commands and plaintext shutdown. Between them
require the signed authority and all 11 online peer launches, including
the expected fault modes. Check job and PID separation from the signed
authority, each READY leaf digest, clock brackets, termination output
and saved log. Reject a launch during the offline fault. Preserve other
shell layouts for review.

The retained pilot matched 25 resolver and eight upstream setup lines
and 220 process lines without clock readings. Replay detected each
single-line omission and each setup line suffix change. It accepted
100 certificate order permutations and rejected 2,000 seeded changes
to certificate lines. Console hashes were computed retrospectively.
The complete sequence with plaintext controls, clocks and file readings
has synthetic coverage only. These checks cannot establish what a live
resolver loaded or qualify encrypted forwarding on a fresh target.

### TLS stage logs and upstream clocks

Include the upstream console in the four file digests. Compare its 128
clock readings in order with both ends of the upstream bracket for
each of the 64 resolver readings. Compare clocks within each guest.
Keep the [clock and drain checks](#access-clock-brackets-and-drains)
for timing and uncertainty.

On the resolver, require the three expected file hashes before each
local status block and again after the last query in that process.
Check all 24 readings in order against the expected configuration,
anchor and trust bundle. The closing reading precedes the resolver log.
On each console, compare every stage log with the output after `LOG`
through the line before the successful shell status. Use LF separators
without an added final newline. Read only nonempty regular files from
the fixed stage paths, at most 1 MiB in total per role. Use those same
bytes for TLS checks. Require 12 resolver logs and 11 peer logs. Reject
a peer log during the offline fault.

Offline comparison matched all 23 logs with the retained pilot consoles.
The pilot predates the clock brackets, file readings and cache samples.
A synthetic sequence combined those logs and status blocks with simulated
clocks and file readings and cache dumps from a separate run. Replay
rejected omission of each of 136 resolver and 139 upstream events and
a one-byte change to each log. These checks establish consistency of
the supplied records. They cannot authenticate their origin, establish
clock accuracy or replace fresh native observation.

### Plaintext control files and console

For the [eight direct probes](#plaintext-observation-controls), replay
each saved query and reply from its numbered path in `controls`. Require
a regular file with exactly the expected DNS bytes, including the length
prefix for TCP. Read at most one byte beyond the expected length. Apply
the same fixed message checks to the paired captures and guest frames.

Derive the source port from the resolver link capture on replay. Between
each pair of resolver clock readings, match the direct command, source
and destination endpoints, transport and control number, base64 question
and answer, and successful exit. Include both clock commands, their readings and
their successful shell statuses in one contiguous 11-line block. Reject
intervening output and commands moved outside their assigned intervals.

The retained access pilot lacks these direct probes. Synthetic tests
cover both address families and transports, including changed ports,
missing or repeated blocks and modified message files. Fresh OpenBSD
collection must still confirm the command echo, response layout, packet
visibility and timing. The direct probes cannot establish the absence of
fallback on other paths.

### Access command replay

Check the shell echoes for both port 53 captures. Require the expected
interface, filter, snapshot length, startup check, interrupt, wait,
export paths and halt. Match the launch and stop commands to their job
markers and require an uninterrupted export after the stop succeeds.
Keep the separate packet, loss and timing checks.

On the resolver, consume the entire interval between the capture markers.
Require the eight direct controls around the 12 Unbound processes. Check
each launch and local status, both live clock commands per case, cache
dumps, shutdown and wait, input readings and log collection. A resolver
job cannot share the live capture's job number or PID. Preserve the
separate checks on the contents and order of the readings. Missing a
shutdown or inserting an extra shell command can leave those readings
unchanged.

An offline composite used the retained access pilot's process commands,
status blocks and logs, cache dumps from a different run and simulated
clock, file and control records. Replay matched 156 commands and 156
success statuses. It rejected every individual command or status
omission, a suffix change and an insertion at each command, and 2,000
seeded single-bit changes to commands. The capture command tests use
simulated shell responses to the controller. These checks cannot
establish continuous observation or qualify a fresh native run.

### Capture jobs and serial exports

For access runs, record the tcpdump job PID, interface and selected
filter after the startup liveness check on each guest. Match the PID
with the shell job line. Require successful startup before the first
clock sample. After the last sample, signal the same PID with SIGINT
and record it again only after a successful wait. Require successful
command exits and exactly one subsequent export on each console.

Replay the console export with the same 48 KiB capture limit and guest
digest check used at collection. Check the tcpdump listening line for
the expected Ethernet interface and match both log and capture digests
to the [guest capture evidence](#guest-captures-for-plaintext-controls).
The filter receipt records the requested expression. It cannot establish
the active kernel filter or continuous observation by itself.

A separate non-access run supplied two retained console exports. Each
matched its saved log and 124-frame capture. With simulated job markers,
replay rejected an early stop, a premature export, a different job PID
and a failed export on both guests. The access pilot lacks these records.
Fresh OpenBSD collection, loss calibration and wider egress coverage
remain outstanding.

### TCP completeness for plaintext controls

Apply the [client TCP sequence checks](#paired-access-client-links) to
each direct TCP control on both sides of the link and in each guest
capture. For this fixture, require nine frames in order. Check the
three-way handshake, one question, one reply, the client FIN and its
acknowledgement, then the server FIN and its acknowledgement. Check both
directions, ports and sequence and acknowledgement numbers modulo 2^32.
Keep the existing port 53 endpoint, DNS payload and clock checks. The
four UDP controls still require one question and one answer each.

The retained access pilot has 12 client TCP exchanges matching this
layout on the resolver listener. It lacks direct TCP controls to NSD.
The four synthetic direct exchanges passed replay. Dropping, duplicating
or changing the acknowledgement of any one frame failed all 108 trials.
Matching corruption at both link endpoints also failed. These tests do
not establish NSD segmentation or close behavior on OpenBSD. Preserve
other layouts and retransmissions for review. An incomplete or unexpected
exchange leaves observer coverage inconclusive.

### Upstream TCP connection checks

Check each endpoint's capture independently after matching the frames
by direction. Group connections by resolver port within each process.
Keep the VPN connection through the LAN control. Require ten distinct
ports for each fault and one connection for each healthy process.
For an unavailable peer, require ten serial SYN and reset pairs with
zero SYN acknowledgement and reset sequence fields.

For online attempts require a complete three-way handshake. Track both
sequence spaces modulo 2^32. Each acknowledgement must cover all peer
bytes seen so far in that capture. Count adjacent payload segments from
one sender as one transfer. Check the observed order of transfers and
standalone acknowledgements separately for certificate failure, opening
and recovery. Keep the [TLS record checks](#tls-server-reply-windows).

Either endpoint can close first. Require each FIN and its acknowledgement.
In the observed simultaneous close, both peers send a FIN, repeat it at
the same sequence number acknowledging the other FIN, then send final
acknowledgements. Allow either order within each pair. Reject payloads
during teardown. Preserve different layouts or retransmissions for review.

Offline replay matched 680 TCP frames at each end of the retained pilot
across 38 online connections and ten refused attempts. Removing or
duplicating each frame in turn, or changing its sequence number or
acknowledgement by one bit, failed all 5,440 trials. These checks describe
this fixture. They cannot prove TLS authentication, continuous capture
or absence of plaintext traffic on other links.

### Resolver and peer fault diagnostics

Match every resolver log line to the job PID confirmed by local status
for that stage. Require worker zero, nondecreasing whole-second timestamps
and validator then iterator startup notices no later than the first query
second. The opening log is named for the final LAN control, but the VPN
query supplies its startup bound. Match the fault diagnostics
to the seconds overlapping the resolver query and drain interval. This
cannot establish ordering within a second. Reject unexpected errors on
healthy starts and recovery.

For this build each certificate fault must show ten verification failures
at the fixed endpoint. Compare the exact resolver reason and peer alert
after each [certificate selection](#per-connection-certificate-selection).
The offline fault instead requires ten broken pipes alongside the ten
matched resets. For all four faults, expect a TCP error after each
attempt, one address error per pair and both final SERVFAIL diagnostics.

| Fault | Resolver reason | Peer TLS alert |
| --- | --- | --- |
| Wrong name | Hostname mismatch | unknown certificate |
| Wrong CA | unable to get local issuer certificate | unknown certificate authority |
| Expired leaf | certificate has expired | expired certificate |

Offline replay matched all 1,108 resolver lines to their stage PIDs and
all 30 peer alerts to their expected faults. The pilot has no query clock
brackets, selection records or detailed success metadata. For this check
only, derive synthetic bounds from each log and supply simulated selection
and successful handshake fields in memory. Changing each PID or replacing
each alert in turn failed replay. Fresh OpenBSD observation must confirm
the timing and event sequence. Preserve other versions or retry patterns
for review.

### Accepted TLS sockets

Before each handshake, the fixture peer records the remote resolver
address and port followed by its own listening address and port on the
`ACCEPT` line. Keep these logs in the private run directory. Match each
accept to the [validated TCP opening](#upstream-tcp-connection-checks)
before checking the selected certificate, handshake or rejection alert.

Within each resolver process, order connections by the final ACK of
the three-way handshake. A SYN alone does not establish an accepted
socket. Require the same order on both captures and in the peer log.
Match the resolver address 10.58.3.1 and observed source port to the
fixed listener 10.58.3.2 port 18530. The opening VPN connection stays
in use through the LAN control. Each certificate fault has ten distinct
ports. Recovery starts a new process. The offline fault has no accept.

Both retained captures agreed on all 38 online connection openings.
The historical peer recorded only a bare `ACCEPT`. In-memory Go tests
exercise socket reporting with distinct fixture ports. Offline replay
supplied synthetic accept lines from the captured ports alongside the
[simulated metadata](#resolver-and-peer-fault-diagnostics). Removing the
endpoints or changing the resolver address, source port or listener port
on each line failed all 152 trials. Fresh collection must still confirm
native accept order. Preserve divergent ordering for review.

### Requested TLS server name

Keep the requested name fixed at `upstream.test` even when the server
presents the wrong-name certificate. On each online attempt, replay
reassembles the outbound stream and checks the first TLS record. For
this pinned 1,527-byte ClientHello, walk the length-prefixed fields
and require exactly one server_name extension with one matching host
name, byte for byte. Extension order may vary. Reject duplicate
extensions, malformed vector lengths and names found only in padding.
The two captures must already agree on the outbound bytes.

The peer's certificate callback appends `sni=expected`, `sni=absent` or
`sni=other` to SELECT. Keep the raw client input out of the log. Only
the expected name passes replay. Missing or different names still
exercise certificate selection in the in-memory controls. Preserve any
unexpected transcript or changed ClientHello format for review.

Both retained captures matched all 38 online attempts. Changing the
name without changing its length failed all 38 checks at each endpoint.
The pilot lacks callback classifications. Replay supplied them in
memory and rejected all 114 missing, absent or different classifications.
SNI shows what name the client sent. Resolver authentication still needs
the separate trust, certificate failure and recovery observations.
Fresh native collection remains open.

### Matching TLS handshakes

For each new online connection, match the 32-byte legacy session ID in
the ClientHello to the ServerHello echo on the same resolver port.
Require distinct IDs across retries, lanes and restarts. The LAN control
continues the VPN connection without another handshake. An offline
attempt ends with a reset and supplies no hello pair.

This fixture offers TLS 1.3 then 1.2 and includes suite 0x1301. Require
the server to select TLS 1.3 and that suite, with supported_versions
and key_share as its only extensions. Reject duplicate extensions,
pre_shared_key, early_data and nonempty legacy session tickets. Preserve
a different negotiation for review. The session ID correlates records.
It cannot establish authentication or rule out resumption by itself.
Keep the separate checks on disabled tickets, peer handshake state,
certificate rejection and signed answers. Replay does not validate the
key material or decrypt the handshake.

Both retained captures matched all 38 distinct pairs, including the 30
certificate failures. Changing the echo, suite, version or replacing the
server key_share extension type with pre_shared_key failed replay on
each connection at each endpoint (304 trials). These are offline checks
of the pilot. Fresh native observation remains open.

### Warm access cache inventory

After the VPN query and each refusal, expect only the opening A record
for `load01.secure.test.` and the `secure.test.` DNSKEY used for
validation. Both questions appear in the healthy TLS peer transcript.
Require exactly one signed RRset and one matching message per question.
An extra answer for a later LAN control would undermine the cold query
check. Preserve any different inventory or dump format for review.

Compare the public DNSKEY to the pinned anchor and signed zone. Match
both RRSIG records to the zone, allowing the observed optional key ID
comments. Check each message reference and the fixture's trust and
security fields. Match entries by owner because the two sections may
enumerate them in different orders. Track the header, data, signature
and message TTLs separately for both owners. All eight values must be
positive, at most 3,600 seconds and nonincreasing through the refusals.
Apply the VPN lifetime floor to their minimum. This comparison checks
sampled state. The client analyzer separately verifies signed answers.

The access pilot has no cache exports. All 24 synthetic snapshots used
its retained zone and anchor. The inventory checker also matched 48
warm dumps from four separate scope and private forwarding runs.
Replay rejected all 1,440 trials that removed a content line, duplicated
one or added a field to it. These checks cannot establish
native access cache contents or continuity between samples.
