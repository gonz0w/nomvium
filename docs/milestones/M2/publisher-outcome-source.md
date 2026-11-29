# Publisher completion output

This connects the adopted [foreground-owner requirement](publisher-installed-owner-proposal.md)
to the actual publisher coordinator and retained installed invocation. It adds
no native qualification or foreground process. Public P/M entries still refuse.

Only the actual successful apply/seal branch creates Applied. Only the verified
NoApply branch creates NoApply, including after earlier applied history. A Clean
record, historical ACK, copied fields or decoded output cannot issue either
private branch result. Deferred root-reader/root-lock cleanup finalizes the
candidate; any failure clears it before final output. The exact native.state
frame already committed and read back supplies the result digest.

The private installed invocation consumes its one attempt, runs that typed
coordinator and writes one canonical line after all nested cleanup succeeds:

```text
nomvium-publisher-outcome-v1 Applied|NoApply epoch policy-sha256 incarnation state-frame-sha256
```

There are six tokens, single ASCII spaces and one terminal LF. Epoch is canonical
positive uint64; incarnation uses the existing 1–32 byte identifier rule; both
digests are nonzero lowercase 64-character hexadecimal. Maximum valid length is
221 bytes; the data parser rejects inputs above 512 bytes. Parsing returns plain
untrusted data, never the private branch stamp or any authority.

Nil output consumes the invocation and refuses before dispatch, closing only
known unstarted root readers/lock once. The installation lease intentionally
stays held through P exit. Output is borrowed and is never closed here. One
partial, invalid-count, errored or panicking write fails without retry, rollback
or a second output. Even a complete line plus an error is not success. A stalled
write stays owned; there is no abort worker or timeout refund.

The finalized branch result also owns one shared output-attempt guard, created
only after coordinator cleanup and record validation succeed. Every pointer alias
or value copy observes that same guard. The first call consumes it before output
validation or I/O; nil output, malformed data, invalid counts, errors and panics
cannot restore it. Concurrent or later callers refuse without calling their
writers, including while the first writer remains blocked. Parsing still returns
only data and creates neither this guard nor a branch stamp. The guard is an
in-process delivery bound, not native qualification or process-exit proof.

The external qualified foreground owner must still match protected durable
records and its actual ordinary zero P exit after complete nested cleanup.
NoApply is not applied success. A sealed transaction followed by lost output,
unknown exit or cleanup failure requires reconciliation, not another apply.
No output byte proves P termination, NSD settlement, resource bounds or closure.

[O01–O18 and exact literals](../../../internal/adminauth/testdata/publisher-outcome-freeze.json)
were independently frozen before implementation. Source fixtures use the actual
coordinator/stores/Manager and installed composition, intercepting native
process/query boundaries. They exercise applied-then-NoApply history, final
seal/cleanup failures and single-write uncertainty. The historical full source
pass at151dd29 remains bound to that head; its finite batch closed at first pass
and covers no later source. Native entry/image/channel/profile, patched NSD,
memory, continuity, crash/recovery and cleanup acceptance remain required.
