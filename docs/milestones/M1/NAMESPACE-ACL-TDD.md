# M1 private namespace and recursion ACL test design

The [case matrix](../../../tools/fixtures/m1-scope/cases.csv) defines the client
answers and upstream observations for the reachable-listener refusal case of
SCOPE-01. Run all 12 rows in order for each of UDP/IPv4, TCP/IPv4, UDP/IPv6 and
TCP/IPv6. Those 48 client observations cover two source networks. Denial on a
filtered or unbound interface needs a separate reachability test. This functional
matrix is independent of the 500-QPS workload. [Qualification profile](QUALIFICATION-PROFILE.md#target-and-topology)

## Peers and starting state

Use the profile's isolated allowed and denied clients, resolver under test,
authority network and management path. Both clients must be able to reach the
same declared DNS listener for the transport under test. Configure the resolver
to refuse the denied source network, including cache hits and private data.
Record the source addresses seen at the resolver. A TCP connection failure or
an unanswered UDP query cannot establish that the resolver enforced this ACL.

Generate the [public fixture zones and trust anchor](../../testing/m1-reference-corpus.md).
Serve `home.arpa.` and `100.51.198.in-addr.arpa.` on the designated private
authority. Route other questions to a separate observing default upstream that
can answer the signed `secure.test.` controls. The controls must traverse that
default path. Give the peers distinguishable endpoints and record DNS traffic
on all resolver egress paths. Keep every peer inside the isolated fixture.

Start each transport sequence with independently established cold resolver
state for the three signed A controls. Use one candidate, configuration and
zone generation throughout. Record the public anchor digest, signature validity interval and resolver
clock. Send IN queries with recursion desired and DNSSEC requested (RD=1,
DO=1, CD=0). Verify that the opening answer still has a positive cache lifetime
when the denied client repeats it. Keep client-side caching and automatic
transport fallback off for these single-attempt queries. Freeze timeouts,
observer drain, capture limits and teardown in the admitted runner before
execution. [M1 run identities](QUALIFICATION-PROFILE.md#target-and-topology)

## What to check

| Rows | Required evidence |
| --- | --- |
| Open and close | From the allowed client, get the exact signed A answer with AD. At the default upstream, observe the resolver asking the corresponding fresh question. Use different names for these two controls so the closing observation exercises the path again. |
| Deny warm, deny cold, allow cold | After opening, ask the same question from the denied client. Then ask a fresh signed name from the denied client followed by the allowed client. Both denied requests must receive REFUSED, AD clear and an empty answer. The allowed repeat must produce its expected answer and a fresh upstream observation. |
| Private hits and misses | From the allowed client, compare A, AAAA and PTR replies with the exact owner, type and data. For each missing owner require NXDOMAIN, an empty answer and the negative SOA for the correct private zone. Private answers have AD clear. Retain the private authority's identity and observations separately from the default upstream. |
| Deny private | From the denied client, repeat the specified private forward and reverse questions. Require REFUSED, AD clear and an empty answer even though the data exist. |

Match each reply to the request's ID, question, endpoint and transport. Keep
timed-out, failed and unexpected results with their case. For each `observe`
row identify the default upstream's matching question from the resolver. The
upstream transport may differ from the client transport. For a `quiet` row
require zero default-upstream DNS queries attributable to that request, including
retries, aliases and minimized lookups. Retain DNS questions and source/destination
evidence on both sides of the upstream path. Private questions and their namespace
lookups must stay off the default path throughout the run, including the final drain.

Run rows serially. Mark their start, completion and drain against the client,
resolver-side and peer observations. Reconcile the full observation window and
any late activity before accepting silence. Check capture loss, clock alignment,
observer continuity and egress coverage. Missing positive controls, dropped
observations, ambiguous attribution or incomplete cleanup leave the run inconclusive.
A private lookup seen on the default path is a containment failure even if the
client received the expected answer. Preserve the failing evidence.

The fixture test checks matrix consistency and compares the oracle with generated
public zone contents. The [OpenBSD 8.0 pilot](../../testing/openbsd80-scope.md)
adds native client replay, paired QEMU link observations and
[native upstream capture checks](../../testing/openbsd80-scope.md#native-upstream-observations)
using file offsets around each case. The
[resolver timing and cache checks](../../testing/openbsd80-scope.md#resolver-timing-and-cache-checks)
also bind both resolver captures to one guest clock and inspect the
opening message and RRset around refusals.
[Cross-guest calibration](../../testing/openbsd80-scope.md#cross-guest-calibration)
brackets each resolver boundary on the authority clock and replays
both fixture ports against the same window hashes through final drain.
Full sensor,
timing, target and acceptance evidence remains outstanding under
[#58](https://github.com/gonz0w/nomvium/issues/58).

## Patched private address controls

Run the separate [private address profile](../../testing/openbsd80-scope.md#private-address-filtering)
on the sealed 8.0 patched clone. Require positive public and split-DNS
controls alongside filtered responses, original authority data, both
upstream sensors and all four client lanes. Preserve the signed failure
and its retries separately from ACL refusals. The fixture represents
a published lease name only. DHCP lifecycle and service binding hints
require separate evidence under #58.

## Recursive privacy and trust

Run the [separate patched profile](../../testing/openbsd80-scope.md#recursive-privacy-and-trust-recovery)
with both signing generations. Require exact parent and child questions,
no forwarded client subnet, authenticated overlap and retirement, and
distinct failures followed by successful recovery for old trust and
validator date faults. Verify the original child signature under the
new key at real run time in each failure case. Preserve the forwarding
and private-address profiles and their receipts separately.

## Replay the client messages offline

From the repository root, run the development analyzer on a finalized export
of the client's raw DNS messages. Use the public DNSKEY and its digest from the
reviewed fixture handoff and UTC bounds covering the captures.

```sh
sh tools/go.sh run ./tools/m1-campaign-analysis scope-clients \
  tools/fixtures/m1-scope/cases.csv "$anchor" "$anchor_sha256" \
  "$start_utc" "$end_utc" "$messages"
```

The message directory contains exactly 96 regular files. Name each pair
`<transport>-<case>.query` and `<transport>-<case>.reply` using `udp4`, `tcp4`,
`udp6` or `tcp6` and the case identifier from the matrix. For example,
`tcp6-reverse-miss.reply` holds the complete TCP-framed reply. Retain both
length bytes on TCP messages. UDP files contain the DNS message alone. The
maximum DNS message size is 65,535 bytes, plus the two framing bytes for TCP.

Replay checks each question's name, type, class and RD/DO/CD settings, then
matches the reply ID and echoed question. It checks the private data or the
correct forward/reverse negative SOA, and verifies each signed A control
against the supplied anchor and time bounds. The opening control must still
have positive data and signature TTLs in its reply. For denied cases the
checker accepts REFUSED with AD clear, an empty answer and optional EDNS.
Other records in a refusal require inspection.

A successful replay emits one JSON receipt with the 48 checked pairs, matrix
and anchor hashes, UTC bounds and one SHA-256 per transport. Each transport
digest covers the query followed by the reply in matrix order, each prefixed
with its four-byte big-endian file length. An incomplete export or rejected
message exits with an error before a completion receipt is written.

The filenames associate messages with cases. Retain the acquisition record to
establish the actual source network, endpoints, transport and observation
order. Cache lifetime at the time of the denied request, upstream silence and
teardown still need the independent native observations described above.

### Check the timing of the warm refusal

The [QEMU client pilot](../../testing/openbsd80-scope.md#client-path-and-ttl-checks)
uses a separate `--host-span-us MAX_US` option after the message directory.
This checks the opening A and RRSIG lifetime against the largest host
command interval across all four lanes. It cannot be combined with
`--observations` and produces no calibrated timing receipt. For
synchronized qualification use the observation procedure below.

The [access matrix](../../../tools/fixtures/m1-scope/access.csv) uses
`vpn` and `guest` for the opening and warm refusal. Apply the same lifetime
rule to both TTLs with `scope-access`. The separate access matrix has
six rows per transport, 24 total. The [access lab](../../testing/openbsd80-scope.md#vpn-cache-and-guest-refusal)
supplies the host span and samples the cache over the Unix control socket.
Its host span cannot substitute for a synchronized observation table.

Add `--observations "$observations_csv" "$observations_sha256" "$clock_error_us"`
after the message directory to check the same 48 exchanges against an independently
retained observation export. Supply the SHA-256 from the handoff. Use the following
CSV header, with 12 rows per transport in matrix order, first `udp4`, then `tcp4`,
`udp6` and `tcp6`. The file limit is 16 KiB.

```csv
transport,case,start_us,query_us,reply_us,end_us,query_sha256,reply_sha256
```

Use the case barriers and final drains from the upstream test. For each row, use
the resolver's client-facing observation of the complete incoming DNS query and
outgoing reply. Hash those exact messages, including the length prefix for TCP.
Record the clock bound against the case barriers in microseconds, including any
timestamp rounding. For a TCP message spanning packets, the bound must also cover
the interval between the first and last message bytes. All times are Unix
microseconds. Windows are contiguous and half-open within a transport. The
checker requires both timestamp uncertainty intervals inside their window, the
query strictly before the reply even at the uncertainty bounds, and the full
timeline inside the DNSSEC verification interval.

For each transport the maximum elapsed time runs from the earliest possible
opening query to the latest possible denied warm query. The opening A and RRSIG
TTLs must each exceed this elapsed time **plus one second** to allow for whole-second
TTL accounting. For example, an upper bound of 10.0001 seconds requires both
TTLs to be at least 12. A failure to establish this margin leaves the warm-cache
test inconclusive. The calculation checks the lifetime advertised on the wire.
Eviction, a cache flush or resolver restart can still remove an unexpired entry.

The optional `timing` receipt records the observation file digest, clock bound
and per-transport elapsed time, minimum required TTL and case-window digest.
The latter hashes the canonical `case,start_us,end_us` CSV with decimal integers,
LF line endings and a final newline. Compare each digest to the corresponding
upstream replay receipt. Keep native evidence of source networks, endpoints,
clock error, producer independence, cold start and uninterrupted cache state.

## Compare UDP observations at the default upstream

For one 12-case sequence, replay the outbound IP traffic from the resolver
to one default-upstream peer at two observation points. Supply the resolver's
egress capture and the peer's ingress capture, plus each sensor's completed
OpenBSD tcpdump log. The client can use any matrix transport. This replay
covers one upstream address family, endpoint and UDP path per invocation.

```sh
sh tools/go.sh run ./tools/m1-campaign-analysis scope-upstream-udp \
  tools/fixtures/m1-scope/cases.csv "$client_transport" \
  "$windows" "$windows_sha256" "$clock_error_us" "$resolver_ip" "$upstream_ip_port" \
  "$egress_pcap" "$egress_log" "$ingress_pcap" "$ingress_log"
```

Use finalized microsecond classic Ethernet PCAPs. Acquire the full outbound
direction for the address pair across the entire sequence and its final drain.
A filter that selects UDP, a port, a question name or positive cases could
hide an unexpected lookup. Each input supports up to 4 MiB and 4,096 complete
datagrams. Frames must contain untagged IPv4 without options or fragmentation,
or IPv6 without extension headers. TCP, unsupported framing, another destination
port or a truncated packet stops replay. An upstream response uses the opposite
direction and belongs in the broader run evidence.

Supply the independently retained SHA-256 of the case windows CSV. Its header
is `case,start_us,end_us`, followed by the 12 case IDs in matrix order. Use
consecutive half-open intervals in Unix microseconds. Include each case's
drain and the final drain in that timeline. Bind the windows to the observed
client barriers using the timing policy frozen before the run. Supply a
conservative measured upper bound on each sensor timestamp's error relative
to those barriers. A timestamp that could fall outside its case stops replay.

Both sensors must report zero kernel capture drops. Each must see the exact
signed-control A question in the opening, allowed-cold and closing windows.
Retries count separately. In those windows the checker also recognizes IN
DNSKEY, DS or NS questions for `secure.test.` and NS questions for `test.`
or the root. Other questions require investigation. Any default-upstream query
during a quiet case stops replay. Across sensors, each case must have the same
source ports, full DNS message bytes and number of copies. Packet order within
a window can differ. The observations must admit a pairing in which ingress
does not precede egress beyond the two sensor clock bounds.

On success the receipt records the matrix, windows, capture and log hashes,
declared path and clock bound, positive control counts and total matched
datagrams. The replay checks the supplied artifacts. The native run record
must still establish sensor independence, continuous capture, acquisition
filters and exit status, actual clock bounds, client timing, coverage of every
egress path and teardown. Replay compares DNS bytes at the capture points;
checksum/offload status and delivery to the DNS process require separate evidence.
A UDP replay alone cannot qualify upstream silence
or SCOPE-01.
