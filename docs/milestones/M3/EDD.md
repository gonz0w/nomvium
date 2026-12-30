# M3 filtering engineering contract

One root-invoked P holds the exclusive resolver-filter owner. It runs either
authenticated manual management or the separately enrolled unprivileged feed
updater F, never both in the same job. No setuid program, standing privileged
listener, arbitrary shell, external database or suite runtime dependency.
The existing NSD owner, zone serial and grant do not authorize this path.

F consumes at most8 enrolled sources,16MiB each/64MiB total decoded and raw input,
1024 bytes per physical line. Initial uncompressed text only: reject encoded
compression and unsupported source syntax. Hosts accepts only sink addresses
0.0.0.0/127.0.0.1/::/::1 and explicit reserved localhost preamble names; domain
lists have exactly one ASCII LDH name per noncomment line. Canonicalize case and
an optional terminal dot; reject IP literals, wildcards and empty/root labels.
Names never receive IDNA or permissive Adblock conversion.

## Feed fields and comments

Accept LF, CRLF and a final line without a terminator. Reject bare CR, even
in a comment. Before splitting fields or comparing reserved hosts aliases,
require printable ASCII or tab in the data portion. Only space and tab
separate fields. This prevents Unicode case folding and whitespace handling
from silently accepting an unsupported record.

The first `#` starts a comment, including directly after a name. Check for
ambiguous rule syntax before discarding the comment. If the first two hashes
are adjacent or separated solely by characters from `@?$%`, reject the entire
feed. This includes `site.example##.advert`, `#@#.advert` and `## heading`.
Allow divider lines containing only hashes, spaces and tabs. Ordinary comments
such as `# heading` may contain non-ASCII text and later hashes. Include every
raw byte in the source receipt. Never translate an element rule into a DNS block.

### Hosts preamble provenance

Reserved hosts aliases contribute raw bytes to the source digest and size.
They contribute no names, run rows or catalog bits. The publisher checks
each run row and each retained source bit against the enrolled format.
Reject the entire candidate if a hosts source claims a reserved alias,
even if another source supplies it or current policy suppresses the trigger.

For example, `localhost.localdomain.` is a valid two-label name and a
reserved hosts alias. A domain list can supply it and a manual rule can
name it independently. The hosts exclusion is exact and does not extend
to `x.localhost.localdomain.`. A matching run or catalog digest cannot
establish that a source format permits the claimed name.

### Feed line storage

Iterate the fields of a validated ASCII data portion. Retain only the
canonical names of the current physical line in a reusable slice. The
1,024-byte line limit bounds this list to 255 names even with the shortest
hosts prefix and aliases. A hosts line needs at least one alias after the
sink, including when every alias is reserved. A domain line has one name.
Blank lines and comments contribute no names.

Validate the complete line before adding any of its names to the sort
chunk. An invalid final alias cannot force a run write through an earlier
alias. Clear the temporary name references after queuing the line. Duplicate
names still count toward the source receipt and chunk limits before sorting.

The label grammar rejects IPv6 punctuation. After checking the labels,
only a four-label name beginning with a digit needs the IPv4 literal check.
Keep the same address parser for these names and accept valid DNS names
that merely resemble addresses.

## HTTPS feed destinations

Use the enrolled hostname and TCP port 443. Resolve that hostname with a
[terminal dot](https://go.dev/src/net/dnsclient_unix.go) so the Go resolver
does not append local search suffixes. Keep the original hostname in the
request and for TLS verification. Prefer Go's resolver with
[StrictErrors](https://pkg.go.dev/net#Resolver) enabled so a temporary failure
of one address family cannot silently select a partial result from the other.
A successful lookup with only one address family is still allowed.

Reject lookup errors, empty answers and more than 32 addresses. Check every
returned address before connecting. A single disallowed address rejects the
set, including either IPv6 documentation prefix
([RFC 3849](https://www.rfc-editor.org/rfc/rfc3849.html) and
[RFC 9637](https://www.rfc-editor.org/rfc/rfc9637.html)).
Dial the first approved numeric address directly. Do not retry another
address, follow redirects or use a proxy. The address checks cannot establish
how a particular network routes public addresses.

### Source deadlines

Start the one-minute source allowance when the parser first requests bytes
from that source. An earlier job deadline still applies. Use one deadline
for lookup, connection, response headers, all body reads and body closure.
Keep the shorter dial, TLS handshake and header timeouts. A following
source gets its own allowance only after the previous one succeeds.

The [HTTP transport](https://go.dev/src/net/http/transport.go) can detach
its dial context from request cancellation. Pass the source deadline to
lookup and TCP dial and propagate transport cancellation to both. Check
both lifetimes before lookup, before dialing and before handing a connection
back to the transport. Close a connection returned after cancellation.

Check for expiry after the response arrives, around every body read and
after closing the body. Even a complete final read with EOF cannot make a
late source valid. If only the source expires, F reports rejection without
a manifest or another request. Job cancellation still withholds the worker
reply. These checks cannot interrupt an arbitrary blocked operation or
establish retirement. P still requires the original child's actual result.

### Job deadlines

At each cancellation check in the filter publisher, updater and manual
handler, check the context error first and then compare the current time
to any deadline. Reaching the deadline counts as expiry even while the
timer callback is waiting to run. Use the original context for cancellation
and keep the physical channel deadlines. A source timeout alone can still
produce a typed rejection while the enclosing job remains live.

Check before each private channel read and write, including a partial
frame's next read and the publisher's check for EOF. On job expiry stop
before the next run write, withhold the manifest and skip any unsent
reply. A reply already written cannot be recalled. If the updater detects
expiry on return from that write it must report unsuccessful completion.

Use the same check at launch, compilation, sealing, Pending handoff and
resolver file operations. Follow the existing [ownership rules](UPDATER-OWNERSHIP.md)
for a spent reservation, verified rejection and uncertain publication.
Expiry does not excuse session logout, original-child retirement or
required cleanup. These checks cannot interrupt a call already in progress.

### Publication completion

For both feed and manual updates, the publisher checks the writer's
confirmed Pending bytes, path observations, held lock and absence of
`filter.next` before calling the resolver adapter and again on its
successful return. Check the job before and after these observations.
Drift, cancellation or expiry prevents the next step even with a nonzero
settlement result. Keep the original writer, the sealed workspace and
the Pending evidence for recovery. These checks supplement the adapter's
own checks during installation.

If the job expires during disposal, finish the cleanup attempt and check
the job again before starting the Clean transition. Keep Pending and the
writer even when disposal succeeded. Neither case advances the acknowledged
generation, settlement or feed success time. Report unavailability because
resolver effects may already have occurred.

Only a Clean record acknowledging the Pending generation, catalog, RPZ,
manual digest and source receipts can follow Pending. Preserve the
generation ceiling and copy the former acknowledgement into Previous.
Feed success uses the reserved attempt time. Manual completion preserves
the prior feed result. Reject an inconsistent transition before staging
even if the proposed record would pass startup validation in isolation.

Once the Clean transition starts, complete its normal sync, readback and
failure handling. Later cancellation cannot undo a confirmed replacement.
The pre-publication rejection and cancellation restore paths still require
their own durable cleanup.

## HTTPS feed completion

The HTTPS worker only accepts a full-response status without range metadata.
A response may advertise identity coding in a single field. Multiple coding
fields are refused. Before reading a body with a known length, check that
one name can fit and that the length fits both the source limit and the
remaining job allowance. Charge earlier sources by actual bytes read,
including those with unknown lengths. For a known length, read at most
one byte beyond the declaration to detect overflow and require an exact
match at EOF. Unknown lengths retain the same streaming byte limits.
These rules apply before a source receipt can contribute to a candidate.
[HTTP content coding](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.4),
[range metadata](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.4)

Check [response trailers](https://pkg.go.dev/net/http#Response) before the
first body read and again when the body ends. A declared key can have no
value yet, and an undeclared key can appear only at EOF. Reject
`Content-Range`, `Content-Encoding`, `Content-Length`, `Transfer-Encoding`
and `Trailer` in that map. Ignore unrelated trailers. Require successful
body closure before requesting the next source. An EOF from Close is a failure.

Only [bare io.EOF](https://pkg.go.dev/io#EOF) ends a feed, sorted run, manual
input or retained catalog successfully. A wrapped or joined EOF is a read
failure even if the bytes match an expected digest. Discard the candidate
and treat any staged output as unpublished. A known rejection after verified
cleanup preserves the last acknowledged policy and records the failed attempt.

Within the 64 MiB job allowance, reserve enough bytes for one name from
each later source (three bytes for `a.b`, six for `:: a.b`). Release each
reservation when its source starts. Apply the smaller of 16 MiB and the
available bytes to both the declared length and the stream before buffering.
For example, with 24 bytes left and two domain lists and a hosts file still
to follow, the current source can use at most 12 bytes. Reject a declaration
of 13 without reading the body. Stop an unknown-length stream on byte 13.
Apply the same read discipline to declared run and retained catalog lengths and the
manual input ceiling. Allow one extra byte solely to detect overflow and
reject it. At the exact limit require actual EOF, including the final trailer
and close checks. These bounds cover bytes delivered by the input readers.
Transport framing and lower-layer buffering have separate costs.

F checks its job context before each HTTPS body read and inherited run write,
including buffered work after the response arrives. Cancellation observed during
a read withholds those bytes from parsing. Cancellation during final output or
body cleanup withholds the manifest. Close every acquired response body once,
including refusal paths. The one-request worker rechecks cancellation after
request decoding and preparation, before starting work or reporting a result.
These checks do not interrupt an arbitrary blocked file operation or establish
original-child retirement; P retains its existing deadline/stop/wait/cleanup gates.

## Policy processing and publication

F writes at most8 P-precreated inherited run endpoints, each<=8MiB, total<=64MiB.
Run records are canonical `name. TAB source-index LF`, sorted and unique per
run. Bounded sort chunks contain at most250000 rows and8MiB encoded bytes; no
whole-feed map. F creates no files after exec. P owns child/endpoints, waits for
actual terminal/known cleanup, validates each run/order/source/bound itself,
then streaming-merges with its current trusted sorted manual rules. Run declarations
must fit one producer chunk and carry canonical digests before any run is read.
Before reader handoff, match each declared run's byte size to its original
endpoint at retirement. All remaining endpoints must be empty. Recheck the held
and named observations for every endpoint before opening the manual rules or
creating compiler outputs. The compiler still checks the streamed run digests.
Keep the retirement observations for all eight endpoints, including empty
ones, through the [workspace checks](#workspace-handoff).

The chunk limits apply before sorting and deduplication. A repeated name takes
one row and its full encoded size each time. Stop when a name would require
a ninth chunk. In the eighth chunk, check after each physical line that
one row and seven encoded bytes remain for every later source. Otherwise
reject the job before the next line or HTTPS request. At the exact limit,
still require complete input, successful body closure and verified run output.

### Local file reads

Read sorted runs, retained catalogs and manual rules with a 32 KiB buffer
per active stream. A fresh merge needs at most nine such buffers (eight
runs and one manual reader, 288 KiB total). Retained replay uses two and
manual editing uses one. These counts cover input buffers only. Keep the
1,024-byte physical line limit and apply the stream limit plus one byte
before buffering. The HTTPS parser keeps its 1,026-byte buffer.

For artifact readback and resolver staging, copy in blocks of at most
32 KiB through the expected byte count. The sealed manual reader supplies
its length from the held section, including zero after removing the last
rule. The ledger still records its digest. Require bare EOF at the exact
length, either with the final bytes or on a one-byte probe. Never copy or
hash an overflow byte. Reject a stalled file read, truncation, read error,
short write or write error. These stream checks supplement the file
identity, size and digest checks on the held and named files.

### Staging writes

Use one 32 KiB output buffer for the active sorted run in F. P uses one
for a manual edit and two while rendering the catalog and RPZ, including
retained replay. Check byte ceilings before buffering. Write the fixed
catalog and RPZ headers immediately so an early output failure or observed
cancellation stops compilation before the row merge.

Rows can cross block boundaries without changing their encoding. Hash each
block after the destination accepts it. Flush a run before recording its
receipt, a manual edit after verifying the original digest, and the catalog
then RPZ before returning a candidate. A short write or error, even with
the full byte count, withholds the result. Do not flush remaining bytes on
failure. Already written blocks remain unpublished staging. These buffers
do not change the file limits, sync, readback or cleanup requirements.

### Streaming policy rows

Before writing any field of a catalog, RPZ or manual row, check that the
entire row including its LF fits the remaining artifact allowance. Write
the fields into the existing block buffer without building a formatted
string for each row. A failure partway through a block still invalidates
the entire candidate.

Each `NVFILTER2` row has three tab-separated fields. The middle field uses
exactly two lowercase hexadecimal digits, including any leading zero.
Bit zero identifies the first enrolled source and bit seven the eighth.
On replay, split at the two tabs and check the complete reason field.
Reject any bit outside the enrolled set and any `feed` row with mask
`00`. Keep the mask when a manual rule or protection suppresses a feed
trigger so a later replay can apply the current policy.

### Source and run sizes

Source and run counts must fit their declared byte sizes. Each raw name needs
at least three bytes and a separator, with an allowance for the missing final
newline. Each canonical run row needs at least seven bytes, including the
terminal dot, tab, source index and newline. Before reading any run, reserve
the minimum raw bytes for every declared name, including omitted copies.
The aggregate bytes above seven per run row must fit the remaining raw
allowance across the sources.

### Hosts line capacity

Reserve at least three bytes for the sink and separator (`:: `) on every
hosts line carrying aliases. With a 1,024-byte physical line limit, at most
1,021 bytes remain for names and their separators. The last line can hold
1,022 such bytes if it omits LF. Bound the number of lines both by total
field bytes and by how many whole fields fit at the shortest possible
width. Use the larger lower bound. For example, 256 shortest aliases need
at least two lines and 1,029 raw bytes.

Use four bytes per field for the declaration check. Refine the bound with
the observed widths and the cost of omitted copies during compilation.
Apply the same line limits when recompiling a retained catalog. These
checks cannot establish the original line breaks or exact packing.

Each enrolled source must appear in the merged input. Count every run row against
its own source's declared raw name count, including duplicates across runs.
Charge each observed name's minimum raw length and separator to the same
source's byte allowance. A canonical final dot accounts for that separator.
At end of input, reserve at least the length of the shortest canonical name
seen in that source for each remaining declared duplicate. A shorter name
may appear late in the merge. No source can lend another its unused bytes.
These bounds check consistency with the observed runs. The
raw-byte receipt and hash come from F and confer no publication authority.

### Sort capacity and duplicate counts

All acknowledged source receipts together can describe at most two million
raw names across eight chunks. This is separate from the million-record
catalog limit. For a fresh manifest, each run's omitted duplicates must fit
both its unused rows and its remaining encoded bytes. Before reading a run,
bound the shortest row by seven bytes and by the bytes left if every other
row used 257 bytes. A one-row run gives the exact length.

After verifying each run, retain its receipt and the shortest observed row
for each source in it. At the end of the merge, compute a lower bound on the
encoded bytes needed by each source's omitted copies. Use the shortest rows
first, up to that run's free row and byte limits. A longer row must be charged
when the cheaper slots run out. Subtract the tab, source digit and LF per copy
to check the remaining raw input allowance.

Check each nonempty group of sources claiming duplicates. Eight sources give
at most 255 groups. For each group, count a run's spare space once and only
if the run contains a member of the group. Use its shortest row from that
group to bound the number of copies. Also compare the sum of the members'
minimum encoded costs with the available bytes. This catches competing claims
even when other runs have spare capacity. The check uses at most eight run
summaries and needs no further file reads.

Retained catalogs lack run boundaries. For those,
charge every observed source bit its encoded row length and reserve at least
the shortest row seen for that source per missing copy across the 64 MiB
combined sort budget. These are necessary bounds. They cannot reconstruct
the original order or prove a particular distribution of duplicates.

### Feed receipts in durable state

Before retiring the child, P copies the ordered source and run receipts
from the job's reply into separate slices. Bound each list at eight
entries before copying. The receipt fields contain only immutable strings
and scalar values. Missing, oversized or failed replies still require
retirement. Only after known retirement can P validate the captured
declarations and use them for compilation, Pending and acknowledgment.

Compare the job's current receipt lists with the captured values after
retirement, at run handoff, after compilation and sealing, and before
writing Pending. On a mismatch, take the rejection path after verified
cleanup. A manual rejection still preserves prior feed health. Check
again after Pending commits, after resolver return and after cleanup.
A mismatch at those points retains Pending and the writer. Skip any
resolver call or disposal that has yet to start. These comparisons
detect observed changes at the boundaries and cannot prove continuous
custody or independently confirm the provider's contents.

P checks declarations after known worker retirement, before requesting run
readers, opening manual rules or creating compiler outputs. The compiler
repeats the checks before reading a run. Require nonzero canonical SHA-256
digests on source and run receipts. A run must contain 7 to 257 bytes per
declared row in aggregate (absolute name, tab, one source digit and LF).
The total row count must cover at least one row per enrolled source and
cannot exceed the declared raw name count. The streamed merge still verifies
actual coverage, content and provenance.

At startup and on each state transition, check the acknowledged receipts
against the enrolled order, formats, byte ceilings and minimum name sizes.
For Pending feed updates also check the candidate source and run declarations.
For manual changes require the exact acknowledged source receipts and no runs.
Manual Updating and Pending records require an enrolled management role.
A feed Pending record must preserve the acknowledged manual digest, even if
the policy also enrolls management. An authenticated manual edit may change
that digest, including removal of the last rule.
Refuse inconsistent stored evidence without rewriting it or inferring cleanup.
Valid Updating and Pending records still require recovery. A malformed new
worker result takes the ordinary rejection path only after known retirement.
Uncertain cleanup retains the owner.

Only the writer that confirmed Updating may advance that reservation to
Pending. Remove the candidate, manifest and proposed manual digest from the
proposed Pending record and compare the resulting Updating record with the
writer's confirmed bytes. The operation, generation, acknowledged inputs and
feed health must still match. Reopening an existing record for recovery
cannot supply that confirmation.

### Feed health across generations

At startup and before each write, require the last success time to be
no later than the last attempt. A feed in Updating or Pending, or any
record carrying `source-rejected`, needs an attempt strictly later than
the last success. Zero means no such event yet. Equal times are valid
after successful publication and both can be zero before the first feed.
Do not reconstruct a missing failure marker from timestamps alone.

Check both sides of every manual transition, including reservation and
the return to Clean. Preserve the attempt, success, failure and ordered
source receipts exactly. Refuse contradictory records without repairing
the ledger. Recovery still owns unfinished work.

Measure the next daily refresh from the last feed attempt, including a
known rejection. Refuse a backward clock or fewer than 86,400 elapsed
seconds before reserving another generation. A later successful refresh
clears the prior rejection and sets success to that attempt's time.

### Protected name lookups

For each fresh or retained compilation, the publisher builds two lookup
tables from the current validated policy. The compiler accepts at most 256
exact entries and 256 suffix entries before collapsing duplicates. Root
enrollment keeps its tighter limits of 128 infrastructure names and 128
private suffixes, adding the enrolled feed hosts to the exact entries.
The suffix table also includes `localhost.`, `local.` and `arpa.`. Neither
table accumulates feed or manual rows or survives the compilation.

Check the entire canonical name once for exact protection. For suffixes,
start with the full name and remove one complete leading label at a time.
An absolute name of at most 254 bytes requires at most 127 suffix lookups.
This covers the suffix apex and its descendants. An exact entry alone
protects only the named host. Protection takes precedence over manual
rules while preserving the source bits in the catalog.

### Retained policy and manual rules

Trusted manual rules use sorted unique `name. TAB block|except LF` records. Both
input bytes and resulting catalog/RPZ are bounded64MiB and1M records. Protected
suffixes and exact infrastructure names come from root policy; protection wins
even over a manual block. Exact exceptions win over every matching exact block.
The `NVFILTER2` canonical catalog retains every accepted feed name and source
bitset, including exact-excepted and protected names, plus current manual-only
rows. Its reason is feed/manual/except/protected; protected policy wins. The
64MiB/1M catalog bounds cover retained rows, while Candidate.Records counts only
effective RPZ triggers. An effective-only legacy catalog cannot reconstruct a
removed exception and is refused for manual-only recompilation. The root owner
must persist the complete acknowledged catalog as protected
`/var/db/nomvium-filter/filter.catalog`; its exact hash/length and source ordering
remain bound to current policy/state. Manual recompilation requires the complete
acknowledged feed catalog, with at least one retained provenance bit for every
enrolled source. Suppressed and protected rows count toward that coverage.
P supplies the ordered receipts from the acknowledged state. Check each set
bit against its own source's raw name count and byte allowance, using the same
separator, hosts prefix and duplicate accounting as the run merge. A retained
name counts once per set bit, including when several sources share it. A
manual-only row has no set bits and consumes no feed allowance. Keep only
per-source counters and the shortest observed length alongside the stream.
Reject inconsistent input before sealing, even when the catalog digest matches.
This cannot reconstruct the original feed or independently verify its hash.
Validate digest syntax before reading the files and enforce the declared catalog
byte limit during streamed verification. Matching bytes remain evidence supplied
by the current owner.
One exact-name block/except/remove streams over the actual acknowledged manual
file, binding policy/incarnation/current generation/catalog/manual hashes. It
stages a fresh snapshot and recompiles from retained feed bits without F/network.
Before creating the candidate catalog or RPZ, P replays the acknowledged
generation from the held catalog, source receipts and original manual rules.
Discard the rendered output and compare both computed lengths and SHA-256
digests with the acknowledged catalog and RPZ. This checks the reasons for
retained rows, including protected names and manual-only rows, and binds
the effective triggers to the acknowledged SOA serial.

Hash the manual bytes the compiler consumes in each pass. Require the original
digest during replay and the staged edit digest during candidate generation.
Final sealed-file readback still applies. A change restored before readback
can otherwise leave the compiled policy inconsistent with the manual file.
Replay adds one bounded read of each held input (up to 64 MiB each) and one
render to discard under the same deadline. It opens no additional files and
stores no extra copy. A mismatch rejects the edit before Pending. This checks
consistency with the ledger. The resolver adapter still has to verify the
actual installed files and establish settlement.

Old manual-only rows never become feed input. Both current files remain unchanged
until the separate Pending/native transaction installs and settles the candidate.
P renders an RPZ using relative QNAME owners with CNAME root (NXDOMAIN), never
PASSTHRU, provider-selected redirects or executable configuration. The filter
SOA generation is separate from NSD and cannot wrap/reuse. The resolver profile
requires respip/validator/iterator, no stale answers and no provider logging.
Canonical QNAME plus the fixed RPZ suffix must fit the254-byte presentation
owner limit. An unrepresentable candidate refuses as a whole, never drops that
rule. Effective names whose final label is `rpz-ip`, `rpz-client-ip`, `rpz-nsip`
or `rpz-nsdname` also refuse the whole candidate: stock RPZ interprets those as
other trigger types rather than exact QNAMEs. Those labels earlier in a name
remain ordinary QNAMEs; protected/excepted catalog-only rows emit no trigger.
This source correction neither changes the resolver profile nor proves its
readiness. F's HTTPS implementation is a separate Go package so P does not link its
HTTP/TLS initialization or gain feed-fetch operations.

### Workspace handoff

After child retirement and before opening the protected rules, compare the
workspace listing with the names created by this invocation. At this point
a feed update has eight run files and a manual edit has an empty workspace.
Repeat the check at sealing, before committing Pending, at resolver reader
handoff and before disposal. Rewind the held directory for each listing and
request at most one entry beyond the expected set. The complete set includes
at most ten files for feed updates or three for manual edits. Refuse a failed
rewind or listing, duplicate names, missing members and unexpected entries.

The staging owner finishes file and directory sync before the final readback of
the candidate catalog, RPZ, and any new manual rules. It then rechecks the held
and named staged files against their original identities and the readback
observations. For a feed update, compare every held and named run with its
retirement metadata, including endpoints omitted from the manifest. This
requires no second pass over run contents. Recheck the acknowledged manual
input and, for a manual edit, the
acknowledged catalog against the metadata captured before compilation. Observed
drift refuses sealing before Pending. Retain the verified file metadata through
the transaction. Recheck it just before committing Pending and again before
releasing readers to the resolver adapter. A failed check before Pending preserves
the last-good generation. A known rejection can return to Clean only after
verified disposal. Uncertain ownership or cleanup retains Updating and the
writer. A failure after Pending withholds readers and retains
Pending and its ownership for recovery. The resolver still verifies copied bytes.
These observations assume the existing exclusive owner and do not establish
native settlement or recovery.

The resolver owner uses separate protected policy/enrollment/state/lock paths.
Commit Pending after trusted candidate compilation and before any native effect;
readback, exact policy identity, current revision, exclusive lifetime and native
settlement/cleanup must all hold before acknowledgement. A point query or
flush_zone success is insufficient: retained flush_zone only expires selected
entries and is not proved complete cache/in-flight/all-worker settlement.
No positive installed native capability is supplied by these source changes.

### Filter ledger replacement

For both worker roles, compare Updating with this writer's confirmed
bytes and check the named ledger inputs, original held lock and absence
of `filter.next` after worker admission, before launch, before sending
the request, after retirement and before disposal on rejection. Use the
same identity checks as for Pending. If a check fails, retain Updating,
the writer and any workspace for recovery. Withhold further handoffs.
An already launched child still requires bounded retirement. These
observations do not establish continuous custody.

Before a feed refresh or manual edit reserves a generation, require the
in-memory Clean record to match the canonical bytes read at startup.
Subsequent transitions, including rejection and cancellation restore,
require the current writer's confirmed Updating or Pending bytes. Reopening
an unfinished record cannot authorize a return to Clean. On every transition,
compare the reopened policy, ledger and enrollment files with their prior
observations. A byte-identical replacement still stops the write.

For each held policy, ledger and enrollment file, check the observed
size against the nonempty 32 KiB bound before allocating read buffers.
Read from offset zero twice, requesting the observed size plus one byte
each time to detect growth. Require both reads to return exactly the
observed number of bytes without error and with identical contents.
Use the same rule for ledger readback after rename.

Keep the six directories on the ledger paths bound to their original
device, inode, generation, owner, group, mode and flags. Compare the
reopened directories before each ledger write and check all six named
directories whenever checking Pending during publication. Directory size,
timestamps and positive link counts may change as the workspace and files
are created, rotated and removed. Regular files still require exact metadata.
These comparisons add six path observations to each Pending check and
require no extra held descriptors.

After writing, syncing and closing `filter.next`, reopen it without following
links in the vacated ledger descriptor slot. Verify its identity and read the
exact proposed bytes twice, checking EOF within the 32 KiB ledger bound plus
one byte. Close that reader once. Before rename, recheck the held inputs,
the staged name and the original destination. A mismatch leaves the stage
and destination in place for recovery. These checks assume exclusive ownership
and do not remove the need for directory sync and post-rename readback.

During a feed refresh or manual edit, a failed ledger replacement keeps
the original writer and prevents reuse of its last confirmed state. A failed
write or file sync can leave a staged file. From the rename attempt through
directory sync and verified readback, the replacement outcome can be unknown.
Even a visible Clean file cannot establish durable completion. After Updating,
release requires confirmed cleanup and a confirmed Clean transition, including
cancellation, rejection and successful settlement. If the transition fails,
report unavailability and retain the last confirmed acknowledgement in memory.
Recovery must establish the actual installed state before normal work resumes.

Feed workspace closure is old catalog+old RPZ+F runs+new catalog+new RPZ+current
manual+bounded metadata/temporary overhead: six64MiB groups=384MiB before overhead.512MiB is a
planning candidate only. New F inherited descriptors/syscalls, file size and
closed resource envelope require native proof; the old4-FD M profile does not
cover F. Keep P/M-or-F/helper overlap within the existing adopted group ceilings.

Manual compilation also retains old/new manual snapshots (up to64MiB each).
Its source workspace is old catalog/RPZ + new catalog/RPZ + old/new manual =
384MiB before metadata/native-copy/rollback overhead; F's run group is absent.
The former320MiB list omitted manual bytes.512MiB remains only a planning
candidate, not a complete native storage/RAM proof or an increased hard limit.

The connected installation adapter additionally copies bounded native `.next`
files and retains the exact previously acknowledged catalog/manual/RPZ set.
Check cancellation between bounded copy and readback operations and between
the staged file sync and directory sync. Observed cancellation withholds
further publication and retains Pending with the owned stage for recovery.
It verifies the old `.previous` set against durable Previous metadata before
retiring only those superseded product files and rechecks each verified backup
observation immediately before removal. Sync each staged file and its directory
before hashing the staged bytes. Match the held writer to that exact readback
observation. Track the current, `.previous` and `.next` names for the catalog,
manual rules and RPZ together. When the resolver opens the catalog and
manual directories, compare both held roots to the directories observed
for Pending before staging any file. Matching file contents alone cannot
establish that the same directories were opened.
Before removing a superseded backup, creating a
stage or rotating a file, compare all nine names with their last verified
observations or required absence. Refuse even a byte-identical replacement.
Rename each current file to `.previous`, then its sealed `.next` to current.
After each rename, record the destination metadata, allowing only the change
time to differ from the source. Sync its directory and recheck the complete
set, including absence of the vacated name. Observed drift or cancellation
stops further rotation. Pending spans all three files.
After all rotations and syncs, verify both the installed set
and the immediately prior rollback set against their expected digests and file
identities, including stability of both rename observations. This reads at most
three additional bounded artifacts and writes no
extra copies. Compare those file observations and the enrolled configuration
observation immediately before and after settlement. Require every `.next`
name to remain absent at both checks. The final comparisons use
metadata without another full-file hash. Recheck the enrolled configuration
observation before staging each artifact and before each rename. At the same
boundaries and around settlement, resolve the installed directory paths and
compare their identities with the held roots for the catalog, manual, RPZ and
configuration. Before handing off readers, at these same publication checks
and before acknowledging completion, compare the in-memory Pending record
with this writer's confirmed bytes. Check the original lock, the named
policy, ledger and enrollment file observations and the absence of
`filter.next`. When reopening inputs to enter or complete Pending, reject
even byte-identical file replacements. These checks reuse existing file
observations and require no new descriptors. Metadata comparisons cannot
establish continuous custody between checks.

A partial rename, drift, failed readback, unknown native
settlement, or failed cleanup
retains Pending and prevents acknowledgement or another normal update.
Historical development evidence is never in these fixed product paths.

Conservatively the complete feed/manual installation path may hold nine64MiB
groups (576MiB) before metadata/native filesystem overhead, as compiler staging
remains until settlement. The earlier512MiB workspace candidate does NOT bound
this path. Exact disk sizing/quota/crash behavior remains to qualify;576MiB is
an estimate, not an admitted profile or a RAM-cap change. The805306367-byte
aggregate runtime target and evidence/export ceilings remain unchanged.

Manual source uses the separate fixed filter-management executable, inherited
operator stdin plus private fd3 only (null stdout/stderr), `stdio rpath` final
promises, and separately enrolled M UID/GID/image. F UID/GID must differ. P never
parses the credential. M's existing shared Bootstrap/Manager authenticates the
single principal, checks the exact current tuple and logs out before successful
process completion. NVMANU1 framed canonical messages are bounded32768 bytes;
one CLI edit body is bounded4096 bytes after the fixed secret line. Neither a
message nor a Manager Context is transferable publication authority. The actual
original M wait/Release/channel proof and qualified parent/leaf/profile remain
required; no issuer is added. Manual jobs carry the feed's last attempt, last
success and source-rejection result through Updating, Pending and completion.
Manual outcomes are reported through the manual transaction result and its
durable phase. The next daily feed attempt updates its own health record.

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
