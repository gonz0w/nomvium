# P-NATIVE-SOURCE/1: fixed installation and owned I/O source

Continues the source-only approved [P-SOURCE/1](publisher-source-contract.md).
No runtime activation, credential/security change, privileged launch, native DNS
or deployment is authorized. `RunPublisher` remains refusing before all effects.

Implement the fixed root-controlled managed-zone path using the existing actual
atomic-file kernel. The root journal lock and exact durable Busy reservation
must remain live. The complete existing zone must match the accepted root hash;
protected policy bytes must match the pair. Refuse drift before creating next.
The zone tree is fixed `/var/nsd/zones/nomvium.zone`, root-owned protected
directories, root0644 single-link zone/candidate, whole <=73728. These source
roles do not provision or change any installed permissions.

Create exclusive `.next` read/write, write once, file-sync, double-read exact
staged bytes and validate the fixed candidate path with the owned command
boundary. Recheck held/named facts and bytes after validator completion. Only
then close once, rename, directory-sync and reread the exact committed inode and
bytes. Never remove next, roll back, retry a short write/unknown close, or treat
validator exit as storage/child cleanup proof. Unknown zone-reader/candidate
close poisons the enclosing root lifetime.

The concrete native-I/O sequencer performs only these fixed actions: validator,
zone installation, NSD reload of the bound zone, distinct qualified queued-reload
settlement, Unbound flush of that namespace, then16 independently checked raw
SOA/A exchanges at policy-bound numeric IPv4/IPv6 UDP/TCP endpoints. No shell,
request-selected command/path/endpoint, proxy, hidden retry or DNS discovery.
Query packets carry exactly the source verifier's expected ID/question/class and
RD profile. Resource, socket ownership, endpoint provenance and cleanup remain
mandatory qualification obligations, not facts supplied by an answer payload.

Owned process source must retain actual process/channel/I/O lifetime until known
termination and cleanup; a stop request or deadline never proves reclamation.
Privileged child launch source uses the approved fixed management executable,
explicit unprivileged UID/GID and one inherited private channel. Exact installed
executable/credential/descriptor provenance, descendant exclusion, bound resource
admission and actual terminal cleanup must be qualified before a positive
production constructor exists. Do not silently substitute process exit for the
whole lifetime or add a native-security profile to obtain acceptance.

Focused fixtures connect the existing real authentication, M/native journals,
zone-file kernel and wire verifier. Only process, settlement and query I/O are
synthetic. Existing independent15-case literals (especially zone-refusal,
settlement-failure and query-failure) remain frozen. These preimplementation literals already cover native admission, zone refusal,
settlement/query failure and unknown cleanup. Preserve them; freeze any additional
independently supplied fixture literals before implementing those new cases.
Native filesystem/crash, reload settlement, resource, continuity, recovery and
whole-product acceptance stay mandatory and unrun.

The additional [adapter expectations](../../../internal/adminauth/testdata/publisher-adapter-independent.json)
were received after the first uncommitted zone-adapter Go, before its focused
tests; they are independent review expectations, not a pre-Go oracle. The
original pre-Go15-case table remains unchanged. This chronology is intentional
evidence, not a backdated contract claim.

## Implemented source and remaining qualification

The zone candidate uses O_RDWR, and successful validator status must include the
owned helper/FD/resource terminal check before post-validation byte checks and
rename. Numeric exchange source uses a4097-byte UDP buffer for a4096-byte limit,
or exact bounded TCP framing, and propagates close errors instead of success.
Root/zone/M stores are connected to these adapters in retained-file tests.

Inherited-launch and owned-command source has no native-success factory. An
installed profile must prove its exact executable exclusion window, actual
credential/descriptor inheritance, descendant exclusion and aggregate resource
lifetime. The [terminal controller](publisher-settlement-and-wait.md) now uses
serialized exact-child nonblocking reaping and one bounded stop escalation,
retaining the lease on final timeout or uncertainty. It does not use concurrent
blocking Wait/Signal, whose OpenBSD PID-reuse race is documented in the pinned
Go source. Deadlines remain failure even after known cleanup. Native timing and
whole lifetime qualification remain absent; process exit alone is insufficient.
The queued-reload settlement interface also requires known terminal resources;
its actual predicate/provider remains unimplemented. Retained NSD4.15.2 source
exposes no supported exact-request queue/retirement barrier; the proposed local
backend extension is a separate unadopted decision. These are acceptance gates,
not permission to exceed memory limits or perform native/security operations.
