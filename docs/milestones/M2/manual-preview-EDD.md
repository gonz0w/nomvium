# R-M02/1 pure manual-change review

Status: Adopted focused source design after independent review, 2026-10-20.
Read the [requirements](manual-preview-PRD.md) and [tests](manual-preview-TDD.md).

Add internal/records.PreviewManualChange(base, candidate *Draft), returning an
immutable *ManualPreview or a fixed classified error and nil. Nil/zero drafts
return ErrInput. Call CheckManualChange first and preserve its refusal; no partial
review or best-effort ownership repair is returned. Validated Draft construction
stays private to ParseDraft. This is not a second candidate parser.

Compare records by ID using all existing record fields. Iterate the sorted union
of IDs. Omit unchanged manual records. Emit each removed or added ID once; emit
one full replacement for an existing ID with any changed field. Never infer that
different IDs identify one logical record, pair A/AAAA with PTR, or infer lease
expiry from TTL. Include all unchanged external records sorted by ID in a separate
protected_records context. They are identical in both inputs by CheckManualChange.

ManualPreview has detached Export() bytes and BaseRevision()/CandidateRevision()
accessors. Nil/zero previews have nil Export and empty revisions. No mutable
record/map/slice, input reference, usable plan ID or apply capability is exposed.

The private review representation has exactly version (1), base_revision,
candidate_revision, changes and protected_records. This is neither a public API
nor a native format or complete catalog import. Each change has exactly id,
before and after. before/after is a complete R-M01 record object or JSON null for
absence; at least one side exists. For replacements both snapshots use the entry
ID. protected_records contains complete unchanged external record objects. Every
snapshot retains id, zone_id, name, type, value, ttl and owner {kind,source}.

Use the existing restricted JCS encoder, adding explicit encoding of trusted null
values for absent snapshots; this must not broaden ParseDraft's accepted syntax.
Sort fixed object members bytewise and changes/protected_records by ID. Export
compact JSON without trailing newline. Revisions retain R-M01's existing digest
meaning; do not invent a preview hash or reuse either revision as review authority.

Bound the union to 512 IDs and protected_records to 256 before building output.
Before encoding, compute a checked conservative byte bound of 256 envelope bytes,
both canonical draft byte lengths and 40 bytes plus the ID length per change;
refuse above 256 KiB with ErrPreviewLimit and nil. The empty envelope is 234 bytes
with two 71-byte revision strings; an empty-ID change with two nulls is 36 bytes.
The 40-byte allowance also covers separators. Every emitted snapshot already
occurs in an input catalog, with external snapshots retained only once. Recheck
actual encoded length before return and require it not to exceed the preflight.
The bound accounts for all input record snapshots (external records appear once)
and permits the maximum disjoint 256-record catalogs within R-M01's 64-KiB bounds.
No truncation. Keeping two source drafts and review bytes has no qualified RSS
claim. ErrPreviewLimit is a fixed error and contains no submitted content.

No HTTP/CLI/UI endpoint, file/child/socket/timer, authenticated source identity,
current-state binding, storage or native apply changes are part of this slice.
Future adapters must establish their own caller/current-authority bindings and
render review data as untrusted text. M2/native acceptance remains separate.
