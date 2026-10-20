# R-M03/1 manual admission policy Test Design

Status: Adopted source Test Design after independent review before Go
implementation, 2026-10-20. Independent literal vectors were frozen with it.

Before Go implementation, an independent reviewer authors retained literal JSON
fixtures and a Python reference oracle without importing/invoking product code.
For accepted cases retain full expected R-M02 review bytes and both revisions;
for refusals retain the exact fixed error class. Record trusted authority setup,
authenticated principal, expected stamp, candidate and candidate revision as
separate inputs. These are inert private fixtures, not an API or credentials.

Cover one-zone add/change/remove/no-op; subset assignments in multi-zone
catalogs; unchanged out-of-scope manual/external context; moves requiring both
zones; additions/removals/ID replacements outside assignments; exact external
record preservation and every existing structural ownership refusal; A/AAAA/PTR;
principal mismatch/empty/case changes; changed incarnation/generation/current
revision; identical-content snapshots with different generation/incarnation;
candidate-revision mismatch; missing candidates; and deterministic error order.
Unknown/duplicate/empty/oversized assignments, invalid/oversized identities,
zero generation and nil/zero inputs reject construction. Maximum uint64
generation compares exactly without increment or overflow.

Test nil/zero accessors, detached constructor inputs and Stamp value copies,
unchanged draft bytes/revisions, mutated review exports and concurrent policy
reads. Replay R-M02 accepted and refused transitions with all zones assigned to
show admission preserves that existing review/ownership contract. Exercise
maximum valid 256-record catalogs and all eight assigned zones without raising
the 64-KiB input or 256-KiB review bounds. Successful reviews change no snapshot.

A three-second, single-worker fuzz smoke test parses bounded draft pairs,
compares all-zone admission to the structural preview, and perturbs principal,
stamp, candidate revision and assignments. Every refusal returns nil; accepted
review bytes are deterministic, detached and equal to R-M02. Authority operations
perform no files, processes, sockets, clocks or native calls.

After independent source review, run clean identified candidate make verify,
focused staticcheck/advisory and records race checks, plus bounded model,
preview and admission fuzz checks through the owned portable runner. Retain exact
source/tree/base, tool hashes, logs, terminal receipts and failed attempts. Verify
signed contributor commits and matching author DCO, fresh exact-head/base remote
gates, and canonical tree/signature/DCO before completing an authorized merge.
Actions remain disabled; local checks are not hosted CI enforcement.

No result here proves authentication, active-owner serialization, native serving,
storage/recovery, process RSS, security/browser/performance or M2 acceptance.
No live credentials, persistent access, DNS publication or deployment is needed.
