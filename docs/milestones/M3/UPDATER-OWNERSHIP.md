# Fixed updater ownership and source composition

Within the adopted M3 direction, extend the existing non-setuid entry with two
fixed roles: `filter-publisher` (root P, separate resolver policy/ledger) and
`feed-updater` (unprivileged F). Preserve the NSD/M/helper family and its grants.
Both P variants use the same installed-version exclusion mechanism; it grants
no DNS namespace authority. The installed entry still has no qualification issuer.

F inherits null stdio0–2, the private P channel at3 and exactly eight regular
write-only root-owned newly-created run files at4–11. Entry validates these
roles and prunes at12. F receives `stdio rpath inet` at exec, excluding proc,
exec, id, cpath, wpath and descriptor passing. Its file-size hard limit is8MiB;
DATA/STACK/NOFILE and all resident/kernel/thread/loader costs still require the
unavailable exact native profile. A fixed promise/FD table is not that profile.

P commits Updating before creating the generation's exclusive protected work
directory or starting F. It precreates the files and keeps its own readers.
Throughout this path and the manual variant, [job expiry](EDD.md#job-deadlines)
at a cancellation check has the same effect as delivered cancellation,
even before the context timer fires. Check the clock before every channel
read or write and on return from the worker reply write. A complete frame
alone cannot establish timely completion.

If P observes cancellation before Updating for an eligible attempt, it leaves
the durable state alone.
Finish worker admission and [check the reservation](EDD.md#filter-ledger-replacement)
before starting workspace creation. If Updating commits and P observes
cancellation by the end of those checks with the reservation still current,
P durably restores the prior Clean state while keeping the reserved generation
spent. The daily feed attempt remains available. Failure to persist this
transition retains ownership for recovery.
If cancellation is observed once the workspace is prepared but before process
setup, close the unpublished stage writers and dispose of the verified workspace
through the pre-effect rejection path. Partial setup or loss of custody still
requires recovery.
Set the private channel deadline to the earlier of the invocation deadline
and the caller deadline. Recheck cancellation at the end of channel setup,
before process launch. If launch is suppressed and all temporary endpoints
close successfully, dispose of the verified workspace through the same
rejection path. An uncertain endpoint close retains the owner and the stage.
If cancellation is already visible after launch, withhold the worker request.
When the reservation changes during channel setup, suppress launch, attempt
each endpoint close once and retain staging. If it changes during launch,
withhold the request and still attempt the original wait, release and channel
cleanup. Keep the original owner and outstanding charge on uncertainty.
After retirement, check Updating before consuming output or disposing of a
rejected workspace. A failed check cannot authorize a Clean rejection.
During the exchange, cancellation advances the channel deadline to wake a
blocked read or write. If the update fails, the initial deadline still
applies. Join the deadline callback before the original owner waits, releases
or closes the channel.

For both the updater and management exchanges, require progress on each
blocking read of the 12-byte header and the declared payload. Accept positive
short reads. A zero-byte read before completion, even without an error, stops
the exchange. Preserve errors returned with the last bytes of either part.
Only bare EOF delivered with the final payload byte is a clean terminal status.
The shared reader consumes one request without waiting for the publisher to
close its side. For replies, P still checks for EOF and refuses any suffix.
These checks bound calls that return and leave the existing physical deadlines
and original-child retirement requirements in force.

A failed request cannot start preparation or authorize a management edit.
On a failed reply, P still waits for the original child. After confirmed
retirement and cleanup, reject before compiling or entering Pending. Record
a failed feed attempt for F and preserve feed health for M. Uncertain
retirement or cleanup retains the original owner.

F receives only bounded enrolled source/binding data through the private channel,
not an administrator verifier/manual/private-zone catalog or native operation.
F rechecks cancellation after decoding that request and before reporting its
preparation result. Each admitted request keeps its own [source deadline](EDD.md#source-deadlines)
through lookup, connection and response closure. Source expiry alone yields
a typed rejection while the job is live. HTTPS preparation checks cancellation between
body reads and inherited run writes and withholds a manifest on observed late
cancellation, while still closing acquired bodies once. Partial run files remain
P-owned unpublished staging until the original-child retirement and cleanup gates.
Its result is a bounded manifest, never retirement/publication authority. P
waits for its original child and checks the qualified leaf premise, actual wait,
Release and once-only temporary/control/writer cleanup before reading any run.
While waiting for the worker, cancellation or expiry permits the existing
once-only stop request for that original child and the bounded reap window.
If all retirement checks pass after the limit, discard the result and retire
staging through the rejection path. An unknown wait, release or cleanup
keeps the original owner.
The actual invocation strongly retains child, installation/resource owner, root
writer and staging on uncertain return. No PID lookup or reconstructed receipt
is permitted. P exit itself cannot prove F cleanup; durable uncertainty requires
the existing cold recovery, not an automatic replacement.

Manual rules are read from a fixed protected root-only file after F retirement.
P streams actual bytes, checks stable held/named metadata, renders/seals its own
catalog/RPZ and applies the existing Pending/native-settlement path. Unknown
stage/kernel/file/close outcomes retain ownership and block the next normal job.
Cancellation observed after known worker retirement skips compilation and takes
the pre-effect rejection path. During compilation and seal readback, check
cancellation between file operations, including between staged file syncs.
Each [staging block](EDD.md#staging-writes) passes through the same
cancellation checks as the initial headers. Flush the catalog before the
RPZ at completion. Observed cancellation between those writes stops the
remaining output and withholds sealing. Completed writes remain in the
owned stage until verified disposal.
Cancellation observed after Pending commits
withholds the native handoff and retains Pending and the owner for recovery.
If the handoff has already occurred, check [publication completion](EDD.md#publication-completion)
on return and before acknowledging success. A late return keeps the sealed
workspace. If disposal has begun, finish that attempt once. Either expiry
keeps the original writer and Pending for recovery.
After known writer retirement, [check the bounded workspace](EDD.md#workspace-handoff)
before protected rule access, during sealing, before Pending, at resolver
handoff and again before closing or removing any stage file. Keep all run
observations through handoff, including those of empty endpoints. A missing,
replaced or unexpected member stops cleanup.
Recheck the configured base path against the held root during staging
and disposal, and recheck each file before unlinking it. Native
installation and settlement own the current and rollback files.
The sealed manual section carries its verified length into the resolver
alongside the catalog and RPZ sizes. Apply the [local file read limits](EDD.md#local-file-reads)
before syncing each copy. Any length mismatch after Pending keeps the
original owner and the partial stage for recovery.

Freeze failure expectations: wrong role/FD count/type/access/size/ownership,
limit cap+1, duplicate/replayed frame, wrong policy/incarnation/generation, short
channel I/O, Start with uncertain process, wrong/unknown wait, Release failure,
writer/control close error and stage identity/sync/readback/cleanup failure all
refuse without inferred reclamation. Daily composition is a fixed invocation,
not a running scheduler. Its default installed gate stays false. Portable tests
intercept process/socket/security boundaries and use only new owned fixtures.

## Connected manual and resolver source

The fixed filter-management role now uses4 inherited descriptors and its own
enrolled UID/GID/image; F retains12 and a different identity. The same original
child owner/kernel wait/Release/channel proof drives either role, never both.
Only feed updates create or open feed run files. Manual edits use their existing
acknowledged catalog and rule files.
The actual M handler authenticates and sends one revision-bound edit; P alone
streams protected current files and reserves native intent. Default P/M entries
remain refusing. M carries its invocation context into that handler, checks it
before secret access and between secret/edit reads, and withholds replies after
observed cancellation. A session created during cancellation is still logged out;
an uncertain logout remains a cleanup failure. Cancellation during a reply write
withholds successful child completion but cannot retract bytes already sent.
The installed preparation also rechecks cancellation after hello/pairing and
bootstrap, without supplying a native qualification issuer. Blocking input and
original-child retirement retain their existing bounds and gates. The fixed
resolver adapter is constructed after the actual root
opens, consumes still-owned sealed artifacts, checks root config identity, and
retains exact current/previous product files across atomic replacements.

See [the engineering contract](EDD.md) for the complete576MiB conservative source
disk estimate and [finite native prerequisites](TDD.md#finite-first-openbsd-qualification-plan-73).
There is still no positive native settlement or installed qualification issuer.
