# R-M02/1 manual-change preview requirements

Status: Adopted focused source extension after independent review, 2026-10-20.
Refs DNS-03/DNS-06 and #63/#64. Extends the adopted R-M01/1 record model.

An operator-facing adapter can inspect every manual record change between two
supplied validated drafts before any later authorized operation. The component
returns complete before/after replacements, not a TTL-only or count-only summary.
Name, zone, type, value, TTL and provenance cannot disappear from a changed record.
An ID replacement is an explicit removal and addition, never guessed identity.

The existing CheckManualChange constraints apply before a usable result exists:
zones are identical, every external record remains unchanged under its ID, no new
external record appears and manual changes cannot take over an external name.
Retain unchanged external records and their exact opaque source IDs as review
context. Provenance is supplied intent, not authenticated namespace authority.

Both revisions identify the supplied drafts only. Neither input is established
as current, desired, published or observed state. This private in-memory component
does not authenticate callers, read/write files, run DNS/native commands, persist,
publish, serve, expire leases, synthesize forward/reverse records or add an API.
No new record type, namespace or R-M01/1 input limit is introduced.

The preview is deterministic, immutable and bounded: at most 512 changed IDs,
256 unchanged external records and 256 KiB of exported review bytes. These are
source-component limits, not measured RSS, native capacity or release acceptance.
