# R-M03/1 manual-change admission policy requirements

Status: Scoped requirements authorized by Cam on 2026-10-20; adopted source design
and Test Design after independent review. Refs DNS-03/DNS-07/DNS-08/DNS-09 and
#63/#64. Extends R-M01/1 and R-M02/1; no runtime adoption.

The initial manual-publication principal is one authenticated administrator,
limited to explicitly assigned existing private zones. A pure source policy
compares a separately authenticated principal against that configured identity,
the request's exact retained authority stamp/current revision, and the exact
candidate revision. Reject stale requests, unauthorized changes and external
record modification; return a complete detached R-M02 review on success.

Every changed manual record requires permission for both its previous and next
zone, where present. This includes removal, addition, same-ID movement and
different-ID replacement. Unchanged manual/external context may remain outside
assigned zones. No wildcard assignment, implicit subtree authority, zone change,
new external record, ownership conversion or DHCP/peer publication is granted.

This slice evaluates policy over a trusted fixed authority snapshot. It does not
authenticate credentials, establish that the snapshot is live/current, allocate
generations, change desired/published/observed state, serialize jobs, persist,
publish DNS or issue an apply capability. Future runtime owners must establish
and recheck current authority independently at their serialized mutation boundary.
An accepted review is insufficient authority for any subsequent effect.

Keep the R-M01 catalog and R-M02 review bounds unchanged. One retained current
draft, at most eight assignments and fixed bounded identity/stamp fields suffice.
This source bound is not measured RSS; the strict process limit remains
134217727 bytes and ownership/lifetime/native qualification remains open.
