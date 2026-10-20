# R-M01/1 in-memory draft catalog

Status: Adopted scoped source design, independently reviewed 2026-10-20.
No runtime adoption.

`internal/records.ParseDraft([]byte)` produces an immutable draft with detached
`Export()` bytes and a domain-separated `Revision()` hash. It is not an
authorization token or native state. `CheckManualChange(old, next)` checks a
structural constraint against supplied drafts; it does not authenticate either
input or prove that old is the current observed authority. A future adapter must
obtain and bind that authority independently before any mutation.

The private component fixture format has exactly this shape; it is neither a
public management API nor a native zone-file format:

```json
{"version":1,"zones":[{"id":"lan","name":"home.arpa.","kind":"forward"}],"records":[{"id":"host","zone_id":"lan","name":"host.home.arpa.","type":"A","value":"192.168.1.2","ttl":300,"owner":{"kind":"manual","source":""}}]}
```

Every listed field is required, with unknown/duplicate keys, extra values,
invalid UTF-8/unpaired UTF-16 escapes, nulls and nonliteral unsigned integers
rejected. Limit nesting to eight containers. Root cardinalities are 1..8 zones and 0..256 records. Zone IDs and record IDs are unique.
Zone names are unique and may not overlap at label boundaries. Zone kind is
`forward`, `reverse-ipv4` or `reverse-ipv6`. Record owners lie in their referenced
zone; A/AAAA belong only to forward zones, PTR to the matching reverse family.
No subtree is implicitly adopted or delegated by accepting a suffix.

Owner kind is `manual` with empty source, or `external` with one syntactically
valid opaque source ID. This is retained provenance, not a DHCP wire/provider
identity or authenticated source. Every record at the same zone/name has exactly
the same owner; each name/type RRset has one TTL and no duplicate RDATA. The
component never expires external records or converts TTL into a lease deadline.

`CheckManualChange` requires identical zone identities/kinds/names. Every external
record must remain byte-for-byte semantically identical under its ID, including
owner, name, type, value and TTL. No new external record or owner change is
permitted. Manual records may be added/removed/replaced within those existing
zones while ParseDraft's namespace/owner constraints remain true. This stops a
manual candidate deleting an external name then recreating it as manual; it does
not prove restart history, source freshness, authorization or live drift freedom.

Normalize only zone and record arrays by ID. All textual values are already
canonical ASCII; fixed member names sort bytewise and numbers are bounded decimal
integers. Export is compact deterministic JSON, with no trailing newline.
Revision is `sha256:` plus SHA-256 of `nomvium-record-draft-v1\n` and export bytes.
Return fixed classified errors without echoing submitted content. Retained and
returned storage is detached. There is no runtime dependency or shared suite
service; Go standard library only.
