# M3 focused failure and native acceptance tests

The [home protection corpus](../../testing/home-protection.md) defines
offline exact-rule controls, scoring and the independent source review
proposal. Its passing result cannot qualify a running resolver.

Freeze independent literal expectations before implementation:

| Input/transition | Expected result |
| --- | --- |
| Hosts sink+mixed-case name, duplicate feed names | canonical unique name with merged source provenance |
| Complete plain feed, blank/comment lines | accepted; raw byte hash includes all input |
| Single-hash comments, hash-only dividers, tabs, CRLF and mixed-case reserved hosts aliases | keep the exact raw digest and size, emit only the ordinary canonical names |
| A domain list and hosts source both claim `localhost.localdomain.` in a run or retained catalog | reject the hosts attribution, including for manual, excepted and protected rows |
| Domain-only attribution, a manual-only block or a hosts alias below that name | preserve the correct bits and accept removal of the manual block |
| Refresh receives a reserved hosts alias with matching run digest | record source rejection after retirement, keep the acknowledged policy and skip Pending and native apply |
| Manual edit starts with matching catalog and RPZ digests but impossible hosts provenance | refuse to seal and preserve the acknowledged manual and catalog files |
| Full CRLF hosts line with 255 aliases, shorter and empty lines, then a domain source | verify raw digests and counts, sorted run bytes and shared source bits without carrying aliases across lines |
| Full sort chunk followed by a hosts line with a bad final alias or a sink alone | refuse the feed before flushing the chunk and return no receipts |
| IPv4 with or without a final dot, IPv6 and numeric DNS names | reject address literals and keep names with extra labels, mixed labels or an out-of-range octet |
| Prepare 1,024 lowercase names, one per line in each format | allow three allocations per name plus 128 for setup and check the raw receipt and run size in rows |
| Domain or hosts name followed by an element selector, exception, style or script marker | reject the whole input, including when earlier sources were valid |
| Unscoped selector or ambiguous double-hash heading mixed with valid names | reject without dropping the line as a comment |
| Non-ASCII reserved alias, Unicode space or vertical tab in data, or a bare CR anywhere | reject before accepting a normalized field or a hidden record |
| Element rule in an otherwise complete HTTPS body | close once, skip subsequent requests and return a typed rejection with no manifest or provider detail |
| Refresh encounters an element rule | preserve the prior acknowledged generation, settlement and source receipts, record source rejection and skip Pending and native apply |
| Wrong network, host or port, or cancellation visible before lookup | no resolver call or TCP dial |
| Cancellation of job or transport during lookup | no TCP dial after observation |
| HTTP transport detaches its connection context during lookup or dial | both operations receive the source deadline and observe expiry while the job remains active |
| Source or transport cancels during lookup or dial, including a late successful connection | propagate cancellation to the operation and close any late connection before TLS |
| Headers, final data with EOF or body close return after one minute, including 45 seconds reading plus 16 seconds closing | close once, skip the next request, return a typed rejection without a manifest and withhold late bytes |
| Two consecutive sources each take 45 seconds, or the job expires after 20 seconds | grant each admitted source its own minute, respect the earlier job deadline and withhold a canceled job's reply |
| Failed lookup with a partial result, zero or 33 addresses, or one invalid or nonpublic address | no dial, even if a public address comes first |
| First and last addresses of IPv6 documentation prefix 3fff::/20 | reject both, without extending the exclusion to 3fff:1000:: |
| Valid IPv4 or IPv6 first, up to 32 returned addresses | one absolute lookup and one numeric TCP dial to the first address on port 443, no fallback on dial failure |
| TLS client hello after a numeric dial | retain enrolled hostname without a terminal dot, require certificate verification and reject a failed handshake |
| Same-host, other-host, loopback or downgrade redirect | no second request, close response once and return no manifest |
| HTTPS unknown length or exact identity response | accept complete bytes and close body once |
| F cancellation before a request, after response arrival, during body read/close or between run writes | no later body read or run write after observation; no manifest; acquired body closed once |
| F cancellation during the final run write | keep partial unpublished output and withhold the manifest |
| F cancellation during request decoding or preparation | skip preparation or withhold the worker response, respectively; original-child retirement remains required |
| Job clock reaches the deadline before timer delivery at worker entry, header, payload, rejection, first or final run block or reply | stop before the next I/O, withhold the manifest and any unsent reply, report failure if the reply was already written |
| Feed or manual job expires during setup, after launch or while reading the reply header | suppress launch, request or payload respectively, with verified original-child retirement where launched |
| Repeat publisher transaction and authenticated manual cancellation cases at the exact deadline with a delayed timer | preserve reservation, rejection, Pending and logout outcomes, including failed restore and uncertain logout |
| Timer delivery lags during resolver copy, file sync, readback or between renames | keep Pending and the owned files, skip the next operation and withhold settlement |
| Inconsistent HTTPS length, range metadata, or multiple coding fields | refuse the feed without producing a candidate or skipping body cleanup |
| Known length below three bytes for domains or six for hosts, or above the allowance left by mixed known and unknown feeds | close once without reading the body and withhold the manifest |
| Excess bytes returned with the declared bytes or in the next read | read only one excess byte and reject without a receipt |
| Chunked feed declares a range or coding trailer | refuse before the first application read and close the body once |
| Range, coding, length, transfer coding or a trailer declaration appears only at EOF | reject even with valid final bytes and no advance declaration |
| Ordinary chunked feed or unrelated timing trailer | accept the same body bytes and canonical run |
| Final read fails alongside EOF, or body close returns EOF | close once, skip the next request and return a typed rejection without a manifest or error detail |
| Wrapped or joined EOF after complete feed, run, manual rules or retained catalog | withhold receipts and candidate even when all bytes and digests match |
| Unknown-length source exceeds 16 MiB or the remaining aggregate allowance | read at most one excess body byte, close once and withhold the manifest |
| Four full feeds followed by another source, or only five bytes left for hosts | reject without issuing the fifth request |
| Eight sources, 24 bytes left for the fifth and three later feeds requiring 12 bytes | refuse a 13-byte declaration before reading, stop an unknown body after 13 bytes and skip all later requests. Accept 12 bytes followed by the three minimum feeds |
| Aggregate reaches exactly 64 MiB with a known or unknown final length, `a.b` or `:: a.b` and no newline | require clean completion and preserve the last source identity, size, digest and count |
| Matching run or retained catalog followed by excess data | read only the first trailing byte and return no candidate |
| 500,000 names across two local runs, retained replay or multi-block manual input | use bounded 32 KiB local refills and preserve all receipts, with no increase in HTTPS read-ahead |
| Overlong manual line across a local buffer boundary | enforce the original physical line limit and return no artifact |
| Empty, fragmented, exact-block or partial-block readback | require exact length and digest, accepting bare EOF with or after the last byte |
| Readback stalls, ends early, returns an error with EOF or has extra data | stop on the first failure or excess byte and withhold verification |
| Retired run ends with a read failure after valid rows | record source rejection, preserve the acknowledged generation and provenance, and skip Pending and native apply |
| Adblock, redirect hosts, wildcard, IP, bad labels, overlong line, truncated I/O | whole candidate rejected |
| Exact exception on alias name | only that exact trigger removed; target trigger retained |
| Protected private suffix or infrastructure name | no RPZ trigger, including manual block |
| Overlapping and repeated suffixes, exact hosts, similar labels and manual overrides | compare catalog reasons, source bits and RPZ bytes, then replay with unchanged and changed protection |
| 127 labels and the last of 256 entries in each protection list | match the final label or exact entry and reject a 257th entry even if duplicated |
| Fuzz canonical names, suffixes and exact entries | agree with direct equality and whole-label suffix comparisons including the three built-ins |
| Compile 1,024 nonmatching rows with and without 128 long suffixes and 128 exact entries | bound extra allocations by policy size and benchmark fresh and retained compilation separately |
| Unsorted, duplicate, wrong-source, oversize or short-write run | rejected; no publication |
| 500,000 sequential synthetic names split at 250,000 | preserve both run digests and generation 123 catalog and RPZ digests, with one write per 32 KiB block or tail plus separate headers |
| Short write or full count with error on the first data block or final tail of a run, manual edit, catalog or RPZ | stop without retries and return no manifest, artifact or candidate |
| Manual edit crosses a block boundary and the original digest fails at EOF | leave the first block unpublished, withhold the tail and return no receipt |
| Cancellation after the first run block or during the final catalog flush | no further run write or RPZ tail respectively, no sealing or native apply, preserve the prior acknowledgement |
| Missing enrolled source or excess rows attributed to one source | reject even when aggregate counts and run digests match |
| Duplicate names within a source and across valid runs | accept bounded counts and merge exact provenance |
| Eight feeds and one manual-only name covering all 256 source masks | match independently rendered catalog and RPZ bytes, replay identical receipts and reject malformed masks and extra fields |
| Each interior block split of a protected catalog row at the artifact ceiling | accept an exact fit, reject a one-byte excess without buffering a prefix or flushing the prior block |
| Fresh and retained compilation of 1,024 simple names | compare candidates and allow up to four allocations per row averaged across the fixture, including setup |
| Two million raw names compact to one row per chunk | verify all eight runs and merge to one trigger, skip any further source request and reject the first excess name |
| Eighth chunk leaves two rows or 14 bytes for two later sources | compile both exact fits. One row or byte less must stop before another read or request, close once and withhold the manifest |
| Raw names exceed eight chunks, or omitted names cannot fit the declared runs' remaining rows and bytes | refuse inconsistent receipts at startup and reject an invalid manifest before reading runs or staging compiler output |
| A source would have to borrow space in a run where it has no row, or multiple sources jointly exceed the available space | reject during merge, withhold sealing, preserve last-good policy and skip native apply |
| Two sources fill 250,000 rows while another run has space, including a pair among eight sources | accept the exact fit with all source bits and refuse one extra claimed name in the pair |
| Mixed 32-byte and 64-byte rows fill 8 MiB before compaction | accept the exact fit and reject an extra copy even with free row slots |
| The source's shortest name occurs only in a full chunk | charge the longer duplicates in another chunk, accept the exact raw length and reject one byte less regardless of merge order |
| Long duplicate names at the exact encoded byte ceiling or one copy over | accept the exact fit and reject excess copies in fresh and retained compilation, including all eight source bits |
| Invalid later run declaration or overlarge chunk | refuse before reading any run |
| Retired endpoint changes before reader handoff, a declared size differs, or an unused endpoint contains data | reject before opening manual rules or creating compiler artifacts |
| Source name count or run row count exceeds the declared byte capacity | refuse before reading any run or writing candidate artifacts |
| Shortest domain names or hosts aliases without a final newline | accept exact source and canonical run byte bounds |
| 256 or 766 shortest hosts aliases with one byte missing from the required sink prefixes | reject the receipt before asking for run readers or manual rules, including at startup for acknowledged receipts |
| Mixed alias widths, whole-field limits and a final 1,024-byte line without LF | accept exact fits in fresh and retained compilation and reject one byte less |
| A full first chunk followed by longer hosts duplicates in the second | charge the longer copies and every required sink, preserve prior policy and skip apply on rejection |
| Individually valid source sizes with too many bytes in the declared run rows after reserving omitted copies | reject before reading runs or creating compiler output and refuse inconsistent Pending state |
| All-zero source or run digest, fewer total rows than sources or over 257 bytes per row | refuse the declaration before reading a run or writing any compiler output |
| A 257-byte canonical run row with a protected name | retain the source bit in the catalog and emit no trigger |
| Known-retired worker reports a zero source digest, impossible source count or excess run count | skip manual input and sealing, close once, record rejection, spend the generation and preserve the prior acknowledged policy |
| Missing manifest or more than eight sources or runs | retire the original child before rejection, skip run handoff and close once |
| A source or run digest changes or the job replaces the source list during retirement or compilation | reject before Pending, preserve prior receipts and skip resolver apply |
| Sealed feed or manual job changes its source receipt, or a sealed feed changes a run digest | dispose of verified staging once and preserve the prior acknowledgment and manual job's feed health |
| Job receipt drift during the Pending rename, resolver return or cleanup | keep the confirmed Pending manifest and writer. Skip resolver handoff or disposal if still possible and never write Clean |
| Impossible acknowledged counts in Clean or Updating, invalid Pending source or run receipts, or substituted manual provenance | refuse startup and leave stored evidence unchanged |
| Valid feed or manual Pending state | read for recovery only, refuse normal operation |
| Rejected or unfinished feed claims no attempt or success at the attempt time, including a rejection carried by a manual job | refuse startup without changing the ledger. Permit manual work before any feed or after a successful feed |
| Manual reservation, rejection or completion changes either feed timestamp, the rejection marker or an acknowledged receipt | refuse before staging and keep the original writer, ledger and confirmed state |
| Reopen after feed success and after rejection, then try a backward clock, one second early and at the daily boundary | start no early work. On rejection retain the prior success. Exactly 86,400 seconds after rejection allow a new generation and clear the rejection on success |
| Start from a guarded local seed, reject the first malformed feed, retry one second early and again at 86,400 seconds, restarting after each outcome | keep generation one, its receipts and zero feed success through rejection and early refusal. Publish generation three to slot B, retain A for rollback and reload without changing the ledger. Preserve manual rules and exclude private and feed host names |
| Interrupt the first refresh at slot B stage sync, settlement, workspace close or readback of the staged Clean ledger | retain the original writer and Pending generation two with the seed still acknowledged. After simulated publisher exit, refuse cold startup and reject restart before stopping the old child. Preserve the candidate RPZ, Pending ledger and any staged Clean bytes |
| Publish A to B and then B to A through the stock controller, restarting after each update | require Pending at every command, retirement before the next helper, the selected serial before enable, enable before old slot disable, then request and cache flushes. Check the settlement digest against the candidate and all seven replies |
| Pass different synthetic feeds through the framed updater exchange and inherited run files on both switches | require worker retirement and channel closure before control. After restart verify source size and digest, replacement of the old trigger, manual block and exception, private and feed host exclusions, and disposal of the completed workspace |
| Send a malformed feed or reply for the previous generation | retire the updater, discard the workspace, record rejection without changing acknowledged receipts and issue no control command |
| After publishing generation two to B, reject generation three for malformed input or a stale worker response. Restart after rejection, a backward clock and a retry one second early | preserve the active B bytes, rollback, settlement and source receipts. Neither premature attempt starts work. At exactly 86,400 seconds after rejection, publish generation four to A through all seven control commands and clear the failure |
| Interrupt control after handing over the sealed workspace | verify the retained run files, inventory and candidate catalog and RPZ digests against Pending |
| After a successful switch to B and guarded restart, fail each control command on the return to A or fail readback of the staged Clean ledger | retain Pending generation three and the original writer with B acknowledged. Simulate publisher exit. Cold startup and guarded restart must refuse without disturbing the running child, changing the ledger or losing the candidate and rollback files. Preserve the workspace on control failure or the proposed Clean record after workspace disposal |
| Split 250,002 input names across two inherited runs. After the reply but before worker exit, truncate run two, write to an unused endpoint or replace a valid name with another of equal length | reject size mismatches before opening manual rules or compiler outputs. Reject the same-length change during compilation. Preserve the acknowledged policy through restart without starting control. A clean retry merges the shared exception once and publishes the second run's trigger |
| Publish overlapping domains and hosts feeds through the framed updater. Reject a malformed second source, missing second receipt and reversed receipts on successive days, then replace both feeds | check ordered source identities, raw sizes and digests, counts before deduplication and exact catalog masks after restart. Keep both prior receipts and catalog on each rejection without starting control. On recovery remove obsolete triggers and provenance while retaining the manual block, exception and protected names |
| Feed one writes a compacted run before feed two returns a late range trailer, read or close error, or unsupported rule | close both bodies, skip feed three, write no more runs and return one Rejected response without a manifest. A complete control must report three sources and two runs |
| Reject a malformed hosts list after the first source has populated an inherited run file | retire the worker and discard the workspace without compiling or starting control. Preserve the last good catalog, triggers and receipts through restart and early refusal. Accept a complete replacement exactly one day after rejection |
| After a compiled reply, observe a nonzero exit or signal from the original updater | skip compilation and control, dispose of staging, record rejection and preserve the last good policy through restart. Refuse a retry one second early and accept a complete retry at the daily boundary |
| After the same reply, fail the original-child wait or process release | distinguish unknown wait from reaped but unreleased. Keep the writer, charge, run and Updating ledger. Refuse cold startup and guarded restart without disturbing the loaded resolver or recording a clean rejection |
| Reject each update reply in turn, including a stale selected serial, or change the ledger during serial inspection, the new RPZ during enable or the configuration during the final flush | start no further helper. Retain Pending, the original writer and workspace, the seed acknowledgement and the previous success time |
| Feed Pending changes the manual digest, or a manual reservation or candidate has no enrolled management role | refuse startup without rewriting evidence, including on a dual-role policy for a feed digest change |
| Pending skips Updating, changes its role, generation, acknowledged manual digest or receipts, or follows a replaced or reopened reservation | reject before writing Pending and keep the original record |
| Reopened Pending with the original candidate and readers | refuse resolver handoff before any file open |
| Policy, enrollment or Pending file is replaced with identical bytes during staging, or an unexpected filter.next appears | stop before the next artifact and retain the owner and staged files |
| Pending is replaced between renames, during settlement or during cleanup | stop at the next check and withhold acknowledgement, preserving the last confirmed generation |
| Lock replacement or in-memory receipt drift during settlement | withhold success and retain the original owner for recovery |
| An ancestor of the ledger or policy changes during staging, between catalog renames or during settlement | stop at the next Pending check, preserve the original writer and withhold acknowledgment |
| Resolver opens a replacement manual directory with identical rule bytes | retain Pending and stop before opening the RPZ directory or staging the catalog |
| Observed names exceed one source's declared bytes, including repeat rows across runs and the minimum reserve for deduplicated names | reject the candidate even when other sources have spare bytes and all run digests match |
| Source failure after earlier runs | no accepted result; existing native policy untouched |
| Input/canonical/RPZ/record/run limit+1 | reject without unbounded allocation |
| F retired but P sees a forged override digest | no authority; P reads/enforces actual trusted rules |
| Candidate failure before Pending | last-good state retained; no native call |
| Cancellation before Updating or during its commit | skip worker launch and retain last-good state and feed health. If Updating committed, durably restore Clean with the generation spent |
| Feed or manual admission observes cancellation or the exact deadline before workspace creation | start no job, restore Clean with the reserved generation spent and preserve the daily attempt even before timer delivery |
| Ledger, policy, enrollment, directory or lock replacement or unexpected `filter.next` after reservation, at retirement or during failed compilation | withhold the next handoff or rejection cleanup and retain Updating, the writer and existing staging |
| Replace the ledger, policy, enrollment, ledger directory or lock at process release for either role with a valid or failed reply | keep Updating, the original writer and workspace through restart refusal. Lock replacement prevents retirement and refund. Other replacements stop the next handoff after retirement |
| Empty, partial or prior Clean `filter.next` appears at process release for either role | finish worker retirement, withhold publication and disposal, preserve the stage and Updating record and refuse cold startup and guarded restart |
| Resolver restart while the publisher holds the named lock in Clean, Updating or Pending | report busy after one lock attempt, drain a queued notice, keep the resolver and writer intact and reject reuse of the consumed request. A fresh request succeeds after Clean unlock and refuses unresolved publication after simulated publisher exit |
| Restart at each ledger rename during feed and manual publication | Updating, Pending and Clean all report busy until unlock. Rejection skips Pending. A fresh request replaces the resolver once and loads the resulting Clean state without rewriting it. Preserve the feed retry deadline and manual exception across later refresh |
| Restart observed before the writer opens and processed after unlock | Keep the request bound to the serving lifetime through feed or manual success and rejection. Drain the duplicate notice, load the resulting Clean state once, preserve the ledger bytes and reject replay |
| Restart observed before feed or manual publication that leaves Updating or Pending | After simulated publisher exit, refuse the queued request and drain its duplicate. Reject replay without displacing a fresh request, refuse the fresh restart and preserve the serving lifetime, acknowledged policy, ledger and any stage |
| One restart spans slot A to B, a rejected feed and a return to A by feed or manual exception | Keep the request and duplicate pending until the final unlock. Replace the original resolver once, load generation 4 with the latest health and exact source masks, preserve the prior B triggers and reject replay |
| After returning to A, substitute the other revision’s bytes in either catalog, manual file or RPZ before processing a queued restart | Refuse all six mismatches before stopping the resolver. Preserve the file and ledger, drain the duplicate and reject replay. After fixture restoration a fresh request loads the latest Clean revision once |
| Queued restart after slot reuse encounters unavailable or changed resource limits, admission or profile refusal, or cancellation during the profile check | Stop at the expected check, drain the duplicate, preserve the loaded resolver and ledger, and release the writer and descriptors. Reject replay without displacing a fresh request that loads generation 3 once |
| Cancellation after original release, after allocating the next ordinal or before replacement launch | Close restart admission, retain known retirement and release the writer. Reject replay and later requests without poisoning the confirmed stop. Preserve the ledger and both revisions |
| Uncertain original retirement or replacement after slot reuse | Retain uncertainty, forbid further launches and never acknowledge an uncertain replacement. Keep both revisions and ledger bytes intact |
| Cancel during replacement descriptor open, process start or descriptor close after slot reuse | Never load the replacement. Distinguish no launch from verified retirement of a distinct child with the same PID. Preserve uncertainty on partial start, close failure, failed or mismatched wait, stopped status or failed release. Refuse replay and preserve both policy revisions |
| Interrupt each of the nine replacement load commands after slot reuse with a bad reply, cancellation at release, wait error or release error | Stop at the exact command, withhold load acknowledgement, retain the writer and both policy revisions, and refuse replay. Release the helper charge only after confirmed retirement |
| Queue a restart through publication of B2 and rejection of generation 3 | Accept B2 in either row order. Stop before enable if B reports 3, 1 or no serial, even when A reports 2. Preserve both revisions, the rejection and the original retry clock |
| Keep the restart queued through B2, malformed or stale worker rejection, backward time, one second early and successful daily retry | Preserve both revisions on early refusal. At the boundary publish A4. Load A4 in either row order and stop before enable for generations 1–3 or a match only on B. Preserve refreshed health, source receipt and B2 rollback even on load failure |
| Queue one restart through B2, feed rejection, stale edit, A5 exception and daily recovery to B6 | Refuse the early retry. Keep the exception whether the feed retains or withdraws the name. Check its source bit, receipt and A5 rollback. Accept B6 in either row order and stop before enable for serials 2–5 or a match only on A |
| Remove the exception after recovery to B6 while the restart remains queued | Publish A7. Restore a feed trigger only for a retained name and omit a withdrawn name from the catalog. Accept A7 in either order. Stop before enablement for A5, A6 or a match only on B. Preserve B6, the recovered receipt and retry timestamps |
| Inspect the replacement zone list after A1 to B2 to A3 | Accept reordered zones and valid metadata. Stop before enable for stale, future, missing or misplaced serials, a duplicate zone or a malformed peer. Confirm helper retirement, writer ownership and both revisions |
| Empty, truncated, repeated or padded replies at each replacement command | Reject all five variants. Empty and 513-byte reads retain the charge despite cleanup. Truncated, repeated and 512-byte replies permit normal helper retirement but fail command validation |
| Valid helper output with nonzero exit, signal, wrong PID, stopped status or partial launch at any replacement command | Stop the load and retain the charge. Distinguish unsuccessful exit from an unknown wait. For partial launch reap the exact helper, requesting one stop only if still running. Cleanup cannot authorize the reply |
| Reservation changes during worker admission, channel setup, process launch or original release in either role | respectively skip workspace creation, suppress launch, withhold the request or skip compiler inputs. Attempt each acquired endpoint close once, retire any launched original child and retain existing staging without writing Clean |
| Clean restore fails after a canceled Updating commit | retain Updating and its owner for recovery with no worker or native effects |
| Filter startup, successful refresh and source rejection | every policy, enrollment and ledger read uses the observed size plus one byte. Check both passes, transition order and acknowledged generation |
| Empty or oversized observation, growth, short read, error with data or different bytes on reread | reject invalid sizes before reading and withhold the record on any read mismatch or error |
| Policy, ledger or enrollment is replaced with identical bytes, or in-memory receipts change, before reservation or during feed or manual rejection | refuse before staging a ledger write. Before reservation start no job. After reservation retain Updating and the original writer |
| Reopened Updating record followed by an attempted rejection | refuse the Clean write and leave recovery evidence unchanged |
| Any of the six ledger path directories is replaced before reservation or during feed or manual rejection | withhold the next write even when the policy, ledger and enrollment files match |
| Directory device, generation, mode, group or flags change before Pending, or the ledger directory is replaced during cleanup | keep the original writer and last confirmed state, skip the proposed transition |
| Workspace creation and removal change directory sizes, timestamps and positive link counts only | allow the normal update and acknowledgment |
| Destination, policy or staged ledger changes after writer close, or stage reappears under a different identity after reader close | stop before rename, preserve both names and retain the original writer |
| Staged ledger open, read or reader close fails during reservation, cancellation restore, rejection, Pending or completion | no rename attempt, keep the stage and original writer and withhold further effects |
| Write, file sync, rename, directory sync or readback fails during reservation, cancellation restore, rejection, Pending or completion | retain the original writer and last confirmed acknowledgement, refuse reuse and block a competing opener even when a replacement Clean file is visible |
| Policy changes during cleanup after rejection or settlement | refuse the Clean write before replacement and retain the original owner |
| Manual rejection or completion loses directory sync after rename | preserve feed health and the prior in-memory acknowledgement, retain the owner after one child retirement and withhold success |
| Cancellation after known worker retirement | close owned staging through the pre-effect rejection path without compiling |
| Cancellation during feed or manual compilation, a staged file sync or seal readback | stop further compilation or sync work at the next file operation and reclaim verified staging before Pending |
| Cancellation during successful workspace preparation before process setup | restore Clean through the rejection path after verified stage disposal, with no child launch or native handoff |
| Earlier caller deadline during feed or manual handoff | the private channel uses the earlier deadline |
| Cancellation during channel setup before launch | skip process launch, attempt each endpoint close once, and retain the owner if closure is uncertain |
| Cancellation already visible after launch | send no worker request and require original-child retirement before cleanup |
| Cancellation during a blocked private-channel read or write | advance the deadline, join the callback, and retain the normal wait, release and cleanup gates |
| Cancellation or expiry during worker retirement with known cleanup | discard even a successful frame, reclaim verified staging and preserve the acknowledged generation |
| Cancellation during retirement with unknown wait or cleanup | keep the owner, workspace and charge for recovery |
| Cancellation during the Pending commit | retain Pending and its owner and withhold the native handoff |
| Feed or manual resolver returns a nonzero settlement result after cancellation or at the deadline with delayed timer delivery | keep the sealed workspace, original writer and Pending, with one child retirement and no Clean write |
| Cancellation or expiry during workspace directory sync after settlement | finish the disposal attempt once, retain Pending and the writer and preserve the prior acknowledgment and feed success time |
| Cancellation or expiry during the Clean rename after settlement | complete the normal sync and readback and recognize a confirmed Clean result |
| Pending commit uncertain | no native call; owner requires recovery |
| Native failure or settlement/cleanup unknown | Pending retained; next normal update refused |
| Known clean success | exact candidate/generation acknowledgement only after durable completion |
| Ledger, directory, policy, enrollment or lock replacement, or a new `filter.next`, after Pending commit or on resolver return | skip the resolver call where still possible and retain the original writer and sealed workspace without advancing Pending |
| Cancellation or deadline during the last path observation at either boundary | stop before handoff or disposal even with delayed timer delivery |
| Feed or manual resolver returns settlement after the ledger identity changes | preserve every staged member and withhold Clean after one child retirement |
| Individually valid proposal returns to Updating, restores old Clean or changes the ceiling, artifacts, manual digest, receipts, Previous or feed health | reject before staging and retain confirmed Pending and the writer |
| Rollback | new generation, same validation/settlement/cleanup gates |
| Remove exact exception with a retained feed entry | restore that feed trigger without downloading feeds |
| Remove manual-only block | remove it, never turn it into feed provenance |
| Acknowledged catalog digest matches but a reason, protected name or manual-only row conflicts with the original rules | refuse before creating candidate catalog or RPZ files and preserve the acknowledged inputs |
| Acknowledged RPZ names a different trigger or uses the proposed generation instead of the acknowledged one | reject replay before Pending and make no resolver call |
| Staged manual block changes to a different valid same-length block during compilation and would be restored at sync | refuse before sealing, retire once, clean verified staging and preserve feed health |
| Consistent acknowledged policy followed by block, exception, removal of a feed exception or removal of a manual-only rule | acknowledge only the new manual digest and exact generation-specific RPZ after settlement, retaining original feed receipts |
| Legacy effective-only/wrong-hash/unsorted retained catalog | refuse manual recompilation; current files unchanged |
| Matching retained hash with missing enrolled-source bits | refuse candidate and preserve acknowledged files |
| Matching retained hash but one source has too many names or too few bytes | refuse before sealing, preserve current catalog, manual file, receipts and feed health, clean up verified staging and skip Pending and native calls |
| Missing or reordered acknowledged source receipts | refuse before reading the retained catalog |
| Shared protected and excepted names across eight sources, a manual-only row and a shorter duplicate that sorts last | charge each set bit independently, ignore the manual-only row for feed counts and reproduce the fresh candidate with the same manual policy and generation |
| Duplicates collapse into one name but the source cannot fit a repeat of its shortest observed name | refuse fresh or retained compilation even if another source has spare bytes |
| Malformed catalog/manual digest declaration | refuse before input or staging I/O |
| Wrong current revision/manual drift/new-manual readback failure | no sealed candidate or native publication |
| Sealed artifact handoff | consume actual still-owned readers, reject after close; no digest-selected input |
| M authentication/wrong principal/reference/stale tuple/invalid edit | no positive edit; session logged out, no credential sent to P |
| M cancellation before input, during secret/login/edit/admission or reply | no subsequent input or new reply after observation; acquired session logged out; a reply already written cannot yield successful child completion |
| M cancellation followed by unconfirmed logout | report unknown cleanup even though the edit was withheld |
| Manual success, rejection or uncertain retirement/settlement | the durable feed attempt, success and rejection fields retain their prior values |
| After a rejected daily refresh, receive an authenticated edit and then observe management exit with a nonzero status or signal | spend the manual generation without publishing. Preserve feed failure and receipts, allow immediate edit retry, then enforce the original daily feed deadline |
| Fail the wait, release or channel close after an authenticated edit, or fail channel close after a compiled feed reply | distinguish unknown wait, failed release and known release with uncertain channel closure. Retain Updating, the writer, charge and role-specific workspace. Refuse restart and preserve the prior policy |
| After a good feed and a rejected daily refresh, submit a stale manual revision and then a valid exception through the authenticated CLI fixture | start no control on stale input. Give management no feed descriptors. Preserve feed health and receipts through every durable manual transition and guarded restart. Keep the excepted name's feed bit, refuse the feed one second early, then clear the rejection at the original daily boundary while retaining the exception and publishing the new trigger |
| Interrupt that manual exception at each of seven resolver commands or during proposed Clean readback | retain Pending with the rejected attempt, prior success and receipts. Refuse cold startup and guarded restart without changing the ledger, candidate, rollback files or proposed Clean stage. Retain sealed manual, catalog and RPZ files on command failure |
| Replace overlapping domains and hosts lists under two exceptions. Reject the malformed second list, accept a complete retry, then remove both exceptions and the manual-only block through the authenticated CLI | preserve both masks on rejection. After restart drop the withdrawn name, restore only the surviving hosts trigger and remove the manual-only row. Keep the manual file empty when both feeds later restore the withdrawn name at the original daily boundary |
| Submit authenticated blocks for a private descendant, an infrastructure name and the enrolled feed host. Withdraw and relist all three names on successive days | after each restart retain the manual blocks and protected catalog reasons. Clear and restore only the source bits. Emit no trigger for those names. Keep children of the exact hosts and a lookalike outside the private suffix blocked |
| Exempt an alias through the authenticated CLI, move the feed overlap to its target, exempt the target separately, replace the alias exception with a block and remove the target exception | after every guarded restart check exact trigger sets, manual rules and source masks. Keep the child blocked throughout. The target trigger disappears only under its own exception. Qualify actual CNAME traversal separately |
| Manual workspace | prepare no feed run files or feed endpoint descriptors |
| Feed refresh succeeds after a recorded source rejection | acknowledge the new feed generation and clear its previous source rejection |
| Manual response suffix/replay/feed-role magic | refuse before compilation/publication |
| Request, hello or reply delivered one byte at a time, including bare EOF with the last payload byte | accept valid frames, still require a clean reply boundary |
| Bare EOF at header completion or a read failure with the last header or payload byte | refuse even when the bytes are canonical and a subsequent read would return clean EOF |
| Raw management channel makes no progress during hello | stop without a retry, pairing or secret access |
| Feed request ends with a joined EOF and failure | skip preparation and send no response |
| Feed or manual reply returns a deadline error with the complete payload | wait, release and close once, reject before compiler input or Pending, preserve last-good policy and reclaim verified staging |
| Feed or manual worker exits successfully after a truncated or repeated reply | reject before compilation or resolver control, retain the prior policy across restart and accept a valid retry delivered one byte at a time with EOF on its final byte |
| Truncated, repeated or deadline-ending reply plus failed wait, process release or channel close for either role | report unavailable, keep Updating, writer, resource charge and workspace, refuse restart and preserve acknowledged policy |
| Manual job original wait/Release or resolver settlement failure | no acknowledgement; retain writer and charges on uncertainty |
| Missing, replaced or unexpected workspace member, or a detached configured base directory at cleanup | refuse before removing any stage file and keep the owner for recovery |
| Unexpected workspace member at feed or manual child retirement | do not open the protected rules or create compiler outputs. Keep Updating, the writer and the workspace |
| Unexpected file at confirmed feed or manual worker exit with a valid, truncated, repeated or deadline-ending reply | release the worker charge, refuse disposal and restart, preserve the writer and acknowledged policy and check every file identity and byte before and after restart refusal |
| Used or unused feed run missing or replaced by an identical copy at process release | refuse retirement before compilation, retain the charge, writer and Updating record, and preserve the held readers and remaining inventory across restart refusal |
| Feed or manual workspace directory missing, replaced or linked back to its original location at process release | withhold retirement and publication, retain the charge and writer, and preserve the moved directory and any replacement across restart refusal |
| Used run changes, an unused endpoint receives bytes or a timestamp changes after compiler handoff | withhold sealing or Pending and record source rejection only after verified disposal |
| Extra feed or manual workspace entry at sealing or before Pending, replacement of an empty run or loss of the directory reader | retain the writer, Updating and all remaining files without resolver apply |
| Run drift, replacement or unexpected feed or manual workspace member after Pending | release no resolver readers and retain Pending, the writer and staging |
| Staged output or acknowledged input changes during final directory sync | refuse sealing and keep the owner before Pending |
| Drift after sealing before Pending | refuse the update and preserve the acknowledged generation |
| Drift at reader handoff after Pending | release no readers, retain Pending and the owner for recovery |
| Current/config drift or native staged readback mismatch | Pending retained, no settlement callback |
| Catalog, manual or RPZ reader supplies extra bytes after Pending | inspect just the first excess byte, keep it out of the stage, retain the writer and Pending and skip rotation and settlement |
| Cancellation during resolver copy, staged sync or readback after Pending | stop the next data or sync operation, retain the owned stage and keep Pending without settlement |
| Owned native stage changes just after readback | keep the current file and retain Pending without settlement |
| Superseded backup changes after verification or an unexpected backup appears before rotation | preserve the file at that backup path and retain Pending without settlement |
| Superseded RPZ backup changes before the first removal on a second update | keep the earlier catalog backup and the changed RPZ backup, retain Pending |
| Byte-identical current RPZ replacement during catalog staging | retain the owned stage, withhold manual staging and settlement |
| RPZ stage changes or unexpected RPZ backup appears before catalog rotation | leave current catalog and manual rules in place, preserve unexpected files |
| RPZ stage changes during the catalog backup sync | keep the catalog stage and withhold its installation and manual rotation |
| Installed catalog bytes or timestamp, rollback copy or vacant stage name changes during catalog installation sync | retain Pending and stop before manual rotation or settlement |
| RPZ stage reappears during settlement | preserve the unexpected file and withhold acknowledgement |
| Enrolled configuration changes during staged file sync | keep the current catalog and owned stage, withhold later staging and settlement, and retain Pending |
| Staged file, backup file or enrolled configuration changes, current name reappears, or cancellation is observed during the backup rename sync | keep the staged file and retain Pending without installing it or calling settlement |
| Earlier installed file changes during a later rotation | retain Pending and withhold settlement |
| Rotated rollback copy changes during a later rotation | retain Pending and withhold settlement |
| Installed file, rollback copy or enrolled config changes during settlement | withhold acknowledgement and retain Pending and the owner |
| Installed directory path resolves to a different root during staging, rotation or settlement | withhold the next rotation or settlement step where possible and retain Pending without acknowledgement, even when the file bytes agree |
| Restrictive new-file creation | set only the owned descriptor's exact mode, never global umask |
| Second successful native-file rotation | only immediately prior generation retained; no unbounded backup set |

Use synthetic readers, bounded retained files and intercepted OS boundaries;
do not download feeds or execute DNS in portable tests. Include natural-scale
synthetic streaming input, multi-run merge, provenance, negative/error and race
tests. Cross-build amd64 and arm64 without running target binaries.

Native acceptance remains unrun: actual OpenBSD8.0 stock RPZ grammar/alias/warm
cache/DNSSEC/DO/CD/no-stale behavior; all-worker/in-flight old-query settlement;
full selected licensed feed plus500k/1M workloads; old/new generations and P/F/
helper overlap, FD/kernel/storage/full-disk limits; crash/recovery/continuity,
known original-child cleanup and immutable installation lifetime. No source
test or independent query substitutes for these gates.

## Finite first OpenBSD qualification plan (#73)

This is a plan, not an execution grant or a new harness. Use the existing native
lab tools, one fresh disposable OpenBSD8.0 amd64 guest and retained synthetic
inputs. Other architectures/boards remain separate qualification targets; an
amd64 first run does not declare the product amd64-only. Preserve all7.9 receipts.

Before any run, pin the exact fresh guest image/build/patch hashes, backend
source/builds and candidate binaries. These8.0 inputs are not yet verified.
Retained native evidence uses Unbound1.26.1 and NSD4.15.2 on7.9; it cannot qualify
8.0. For the stock MVP path, qualify the actual stock NSD binary and observed
publication contract adopted in [#70](https://github.com/gonz0w/nomvium/issues/70).
The package recipe still pins a patched build. The [installer handoff assessment](../M2/bootweave-appliance-requirements.md#bootweave-handoff-for-the-first-openbsd-80-target)
distinguishes this recipe from the working stock source and identifies the required original owners.

1. Close the actual installed entry/loader/dependency, original P/M/F/helper,
   stdin/channel, leaf/descriptor and resource qualification prerequisites.
   The current default P/M gates stay false. A test flag, receipt or mocked
   settlement cannot stand in for these private capabilities. Resolve the actual
   Unbound all-worker/in-flight RPZ/cache barrier first; reload exit, a point
   query, ordinary restart or a maintenance-window weakening is not accepted.
2. Prepare only the newly owned isolated guest: protected fixed paths, separate
   M/F identities, offline synthetic verifier/feed/private-zone fixtures and
   enrolled policy/config identities. Actual guest creation, security/credential
   provisioning, native launches/listeners and termination need an exact effects
   packet; none is authorized by this source plan. No live network/feed download,
   real account/credential, host security change or existing-image reset.
3. Demonstrate install/start/use: selected retained feed-scale inputs plus500k/1M
   synthetic limits; authenticate block/except/remove and show exact/protected/
   alias behavior; add/replace one private A record and query both authority and
   resolver independently. Then restart the guest service normally and repeat
   reads, with no automatic recovery of an uncertain publisher generation.
4. Exercise one bounded failure set: invalid feed and stale caller before native
   effects, current/config drift, failed durable step, queued reload/in-flight
   old queries, failed original-child wait/cleanup and cold-recovery refusal.
   Verify old/accepted/Pending truth separately. Preserve original failures;
   known query success cannot erase continuity or cleanup failures.
5. Measure/enforce complete P+M-or-F/helper/exec overlap, resolver workers, NSD
   generations, loader/thread/kernel/FD costs against805306367 runtime bytes.
   Qualify actual disk closure (576MiB conservative source groups plus overhead,
   not the earlier512MiB candidate), full-disk/crash readback and owner retirement.
   Accept only matching durable records plus actual settlement/cleanup evidence.

The smallest remaining prerequisites are exact8.0 artifacts, the real installed
qualification providers and a supported Unbound settlement implementation. Until
those are concrete, a native effects packet is not Ready. The shared Mac reboot
receipt establishes only present retirement of pre-boot host processes; it does
not supply any guest/profile/settlement permission or reopen closed source-test
grants. No campaign starts, image is acquired or historical fixture is disposed
by documenting this plan.

The [continuous disposable handoff experiment](../M2/bootweave-commissioning.md#continuous-disposable-handoff-experiment)
defines the separate lab outcome, design and acceptance checks for one
held installation through media-free guarded loading. Installed admission
and all production qualification requirements remain unchanged.

The [automatic guarded DNS experiment](../M2/bootweave-commissioning.md#automatic-guarded-dns-experiment)
adds default multi-user startup and two cold restarts to this isolated
profile, with independent console and kernel continuity checks.

The [persistent guarded DNS experiment](../M2/bootweave-commissioning.md#persistent-guarded-dns-experiment)
separates service lifetime from observation and bounds recovery and
availability measurements on the disposable target.

The [resolver crash experiment](../M2/bootweave-commissioning.md#resolver-crash-experiment)
requires a kernel-confirmed abrupt exit and a verified gap before
guarded replacement on each of three isolated boots.
