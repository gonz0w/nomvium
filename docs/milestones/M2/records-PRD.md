# R-M01/1 private record draft requirements

Status: Adopted scoped source contract, independently reviewed 2026-10-20.
Refs #63/#64; DNS-03/DNS-06.

An operator can validate and round-trip a bounded catalog of private forward and
reverse record intent, inspect retained provenance, and reject a manual candidate
that would alter an externally owned name. This source component performs no DNS
query, publication, lease update, file I/O or authenticated operation.

The initial subset is A, AAAA and PTR. Other record types, wildcard/IDN/relative
names, CNAME/apex aliases, DNSSEC signing, split views, arbitrary zone-file import
and automatic forward/reverse synthesis are unsupported and reject. A private
catalog is operator-supplied intent, not evidence of ownership of a public zone.

IDs are 1..32 lowercase ASCII letters/digits/hyphens, beginning with a letter.
Names are canonical lowercase absolute ASCII DNS names with a terminal dot,
at most 253 bytes including the dot, labels 1..63 letters/digits/hyphens without
edge hyphens. Forward zones cannot lie in reverse namespaces. Reverse zones
contain 1..4 canonical decimal octets before `in-addr.arpa.`, or 1..32 lowercase
hex nibbles before `ip6.arpa.`. PTR owners are complete four-octet/32-nibble names.
No network lookup validates or repairs a name.

Source bounds: 64 KiB of JSON, 1..8 zones, 0..256 records, TTL 1..86400 seconds.
These are explicit initial source-policy bounds, not general DNS standard limits
or measured capacity. TTL is cache lifetime, never a lease expiry/cleanup promise.
Addresses must be canonical numeric unicast of the record family, with no scope,
mapped IPv6, unspecified, multicast or IPv4 limited-broadcast value. Numeric
loopback and link-local unicast remain permitted as draft intent. PTR values are canonical names;
matching A/AAAA is not synthesized or required.
