# Private installed management composition

Source implementation under P-SOURCE/1, the adopted one-shot publisher,
fixed-child pledge and exec-only entry contracts. No new trust boundary or
positive native qualification issuer is adopted. Both installed entrypoints
still refuse before effects.

The installed parent source already connected its real journal, role ledger,
launcher and native adapters. Its child fixtures still composed Bootstrap,
protected Busy pairing and the record stream directly. The private M startup
now supplies that same connection in production source:

1. Consume the sole startup attempt. Missing qualification, nil/canceled
   invocation or a non-OpenBSD source refuses without acting on fd3 or stdin.
2. Native admission must bind the actual borrowed stdin, fixed inherited fd3,
   exact M entry/image, parent lifetime and resource profile. There is no issuer
   yet. A parsed Hello, UID, PID or descriptor number is insufficient. Only this
   admission transfers fd3 ownership; an unidentified descriptor is never closed.
3. Use raw fd3 with checked CLOEXEC. No `net.FileConn`, socket creation,
   post-exec socket/peer introspection, descriptor passing or reconnect exists.
4. Read the real root-protected policy/enrollment/Busy journal through existing
   read-only store code. Close its inputs once, retain any uncertainty, require
   the independently qualified policy/profile/pairing and freeze epoch, policy,
   incarnation, baseline and the complete Busy-frame digest (including the M
   generation floor/hash). This happens before Bootstrap or credential reads.
5. Call the fixed `StartBootstrap` singleton and retain its exact Manager. The
   native binding cannot supply a fresh Manager or owner after a failed attempt.
6. Consume the invocation once. Recheck native admission and the actual protected
   Busy snapshot before Hello or secret reads; changed state cannot be repaired
   by a matching old Hello. Invoke the existing authenticated paired stream and
   its actual Pending, post-commit handoff, Observed and completion protocol.
7. Retire the same owner, require its existing cleanup predicate and close the
   owned protocol channel once. Caller stdin remains borrowed. Keep fixed first
   fault and separate cleanup uncertainty; never retry an uncertain fd number.

Recheck caller eligibility after native admission, descriptor preparation, protected
pairing and Bootstrap, and before the consumed invocation reads Hello or stdin.
Successful native admission transfers fd3 even when cancellation becomes visible
inside that admission; the same retained invocation still closes it once. An
uncertain close remains cleanup uncertainty. Recheck cancellation between Hello,
secret and candidate reads, after authentication, and before owner startup and
handoff to the existing apply transaction. Acquired sessions and owners retain
their normal cleanup. A canceled read does not create NoApply or publication proof.

The caller context limits eligibility only. Once the candidate is handed to
`applyPaired`, its existing Pending, post-commit authorization, immutable send and
Observed/completion protocol drains without caller-context interruption. Session
and owner authorization still apply at their existing distinct gates; context is
not a replacement authorization or a way to retract an admitted effect.
Raw stdin/channel/storage operations
can block. P's qualified physical lifetime owner remains responsible for timeout,
stop escalation, actual wait/reap and descendant/resource cleanup. An M return,
EOF or close attempt cannot issue P's terminal proof or final user success. No
abort worker, timeout refund or positive callback is introduced here.

The composition's uncertainty field covers its root readers, owner and protocol
channel. Existing Bootstrap returns fixed configuration/unavailable errors,
including after a verifier-reader Close failure; it exposes no separate cleanup
classification. Its failed singleton remains failed and the composition cannot
retry it. This field does not inventory every Bootstrap descriptor or replace
P's physical process-exit/resource proof.

The private syscall seams are fixed in installed source and selectable only by
package tests. Tests never inspect, replace, duplicate or close host fd3. They
intercept CLOEXEC/Read/Write/Close and reuse newly created retained synthetic
files, the real Manager and both protected stores. The existing connected parent
factory scenario now starts this child composition instead of assembling the
stream directly. No real child, DNS query, credential, pledge/limit operation,
publication, service or recovery runs.

[M01–M12](../../../internal/adminauth/testdata/publisher-management-freeze.md)
were independently supplied before this composition's Go implementation.
Focused fixture execution needs exact containment review. Portable checks and
OpenBSD compilation cannot qualify native descriptor/parent provenance, resource
bounds, patched NSD settlement, crash/continuity or cleanup. Draft219 remains
Draft, and the current full-verification hold is unchanged.
