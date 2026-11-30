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
public zone contents. Native client, resolver, upstream and teardown receipts
remain outstanding under [#58](https://github.com/gonz0w/nomvium/issues/58).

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
