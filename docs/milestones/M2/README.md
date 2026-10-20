# M2 focused private record-model packet

Status: Adopted for scoped source implementation after independent design review
on 2026-10-20. Refs #63/#64; DNS-03/DNS-06.
Read [requirements](records-PRD.md), [design](records-EDD.md) and
[tests](records-TDD.md) together. Only R-M01/1's in-memory draft model is in scope.
This is no adoption of a DNS daemon, zone-file format, storage system, apply API,
DHCP provider contract, serving path or native authority.

The broader M2 packet and M1 backend/publication/privilege/recovery decisions
remain incomplete. #63 is materially advanced, not wholly closed. #64 gains a
bounded implementation after scoped review; its native publication and ownership
acceptance remains open. #177's closed issue state does not establish its unchecked
bootstrap criteria. #212's denied metadata is untouched. Native construction,
ownership/lifetime/memory and the strict 134217727-byte gate remain unchanged.
