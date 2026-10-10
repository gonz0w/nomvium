# Unsigned-child DNSSEC characterization

Status: Authorized isolated research scope; no product correction or qualification.
Tracking: [#52](https://github.com/gonz0w/nomvium/issues/52), Refs broader
[M1 gate #22](https://github.com/gonz0w/nomvium/issues/22).
Related: [PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md).
Requirement coverage: M1-03, M1-07, M1-09 and VALIDATE-01.

## Question and retained evidence

Run `a52a5db2-a92d-4bd0-afbe-00a938ec6483` returned SERVFAIL for
`ok.unsigned.secure.test. A` before the owned-copy experiment. Its resolver log
reported no DS while building the chain of trust and unusable parent stub
servers. That observation does not distinguish timeout, infrastructure history,
fixture behavior or resolver defects. The original failed report and log remain
unchanged. Later passing runs do not explain this failure.

## Bounded experiment

Run two fresh disposable patched OpenBSD 7.9 AMD64 guests using the existing
restricted QEMU/supervisor, bootstrap revocation, pinned image/patches and native
stock binaries. Each run generates its own public signed synthetic corpus without
persisting a signing private key. Keep the original short retry/RTT settings,
512-byte EDNS buffer, validator restart budget, verbosity and namespace trust
anchor. No domain-insecure override, timer adjustment, base patch or product
configuration correction is introduced.

Each guest holds one native NSD corpus constant and creates three separate native
Unbound processes/directories:

- Cold: the first DNS query is the unsigned-child A query.
- Original sequence: valid UDP/TCP/IPv6 followed by bogus/expired/future, then unsigned.
- DS primed: that same sequence plus a validating child DS query before unsigned.

Each state retains four serial unsigned-child queries, without client retries or
implicit success-only filtering. Compare DNS RCODE, AD, data and dig exit status.
All states subsequently retain direct authoritative parent DS denial and DNSKEY,
child SOA/A, validating resolver DS, signed-valid and deliberate-bogus controls.
Direct queries occur after the target window and cannot prime its resolver cache.
Capture native infrastructure snapshots immediately before and after that window.
Do not interpret the priming comparison or diagnostic sampling as causal proof.

## Observable criteria

| ID | Required evidence |
|---|---|
| UNSIGNED-01 | Exact source/tree/input/image/native binary/corpus identities; fresh guest and resolver-state identities; three declared states and four target queries per state. |
| UNSIGNED-02 | Raw questions, headers and answers, including every dig error/SERVFAIL; independent host parsing separates DNS header AD from EDNS DO. |
| UNSIGNED-03 | Direct authoritative DS denial contains the parent signed NSEC at the delegation with NS and no DS; parent DNSKEY and unsigned child SOA/A match the generated corpus. A validating resolver DS observation remains separate. |
| UNSIGNED-04 | Original-sequence controls retain actual valid/bogus/expired/future results; priming is explicit; cache/infrastructure observations are bounded and cannot claim packet-level timing or cause. |
| UNSIGNED-05 | Native processes are reaped, their owned paths removed, base binaries/corpus unchanged and supervisor VM teardown independently verified. Partial/failing attempts remain failed. |
| UNSIGNED-06 | Two complete fresh guest runs yield 24 retained target observations. Report reproduced failure or explicit non-reproduction/unknown cause. This cannot pass broader DNSSEC, continuity, load/soak or release gates. |

The host analyzer checks structural and scoped evidence separately from target
correctness. It may accept complete characterization containing target SERVFAIL;
that never becomes a DNS behavior pass. The overall run stays failed if a target
result or the unchanged security suite fails. If direct authority/control evidence is
missing or invalid, the characterization is incomplete. The unchanged full
16-case security suite still runs separately after collection and retains its
own failure if it fails.

Native collection has a 420-second SSH deadline, finite query/poll counts,
export limits of 64 KiB per query/infrastructure snapshot, 1 MiB per resolver
log and 4 MiB total. No packet capture or syscall trace is added in this slice. It cannot
establish wire correlation, scheduler/timeout cause or a statistical failure rate.
A proposed correction requires a separately scoped reviewed issue/design.

Serial repeated names may be cache hits, not independent DS fetches. Infrastructure
sampling and DS priming alter timing/cache state and can mask timing-sensitive
failures. The original-sequence arm preserves resolver query order rather than
historical execution timing. Launched daemon PIDs and owned paths are measured;
individual NSD worker PIDs are not sampled. Functional emulation does not qualify
hardware or performance. Preserve these limits alongside the
[native receipts](../../testing/native-lab.md#unsigned-child-dnssec-characterization).
