# R-M03/1 fixed-snapshot manual admission policy

Status: Adopted source design after independent review under the authorized
2026-10-20 administrator/zone scope; no runtime adoption.
Read the [requirements](manual-admission-PRD.md) and
[Test Design](manual-admission-TDD.md). Go standard library only.

Add internal/records.ManualAuthority with a private retained current *Draft,
configured administrator ID, detached assigned-zone set and an AuthorityStamp.
This name denotes trusted integration input for a policy comparison, not proof
of a runtime authority. Construction is restricted to trusted future owner code;
never populate it from a request's claimed identity, zones or old draft.

AuthorityStamp has Incarnation string, Generation uint64 and Revision string.
Incarnation is an opaque R-M01-style identifier (1..32 lowercase ASCII
letters/digits/hyphens, initial letter), generation is nonzero, and revision is
computed from the retained current draft. The component does not generate,
increment, persist or recycle either stamp value. Incarnation/generation prevent
identical-content/ABA or replacement-owner requests from matching a differently
stamped snapshot, but their uniqueness and monotonic allocation are future owner
obligations. These are private Go types, not a chosen wire schema or token.

NewManualAuthority(current *Draft, administrator string, assignedZones []string,
incarnation string, generation uint64) returns an immutable *ManualAuthority.
Reject nil/zero current, invalid administrator/incarnation, zero generation,
zero or more than eight assignments, duplicate assignments or IDs absent from
the current draft with ErrAdmissionInput and nil. Administrator is an opaque
R-M01-style identifier mapped by the future authenticator, not a username format
or a credential. Use exact case-sensitive identity comparison. Copy the zone set;
retain only immutable Draft data. Assignment order does not change behavior.

Stamp() returns a value copy; nil/zero authority returns an empty stamp.
ReviewManualChange(authenticatedPrincipal string, expected AuthorityStamp,
candidate *Draft, candidateRevision string) returns *ManualPreview or nil/error.
authenticatedPrincipal comes from a separately authenticated trusted adapter,
never an authenticated=true flag or a principal claimed in an untrusted body.
No adapter, listener, session, authentication mechanism or privilege IPC is added.

Evaluate in this fixed order:

1. Nil/zero authority returns ErrAdmissionInput.
2. Principal unequal to the configured administrator returns ErrUnauthorized.
3. Expected stamp unequal in any of its three fields returns ErrStaleAuthority.
4. Nil/zero candidate or candidateRevision unequal to candidate.Revision()
   returns ErrAdmissionInput. Empty or malformed revisions cannot match.
5. Run CheckManualChange against the retained current, preserving its fixed
   ErrOwnership refusal. Zone definitions and all external records remain exact.
6. For every changed ID in the union, require its before and after zone, where
   present, in the assigned set; otherwise ErrUnauthorized. Ignore unchanged IDs.
7. Return PreviewManualChange(current,candidate), preserving ErrPreviewLimit.

All refusals return nil, fixed errors and no submitted content. No-op changes
are permitted only after identity/stamp/candidate checks and retain full external
context. The review bytes and revision meanings are exactly R-M02/1; no new
authorization digest, plan ID, admission token or serialized schema is introduced.
The caller retains the expected stamp separately; review bytes do not carry it
and cannot prove identity, freshness or permission to apply.

No mutation, Advance, Apply, native validator, storage interface or callback is
provided. Concurrent reads are safe. A replaced/revoked snapshot is still just
an old policy object: future runtime integration must serialize active-owner,
current-stamp, principal and assignment revalidation with its actual effect.
Never accept this object's old successful review as proof of live authorization.

Identity verification/session/Host/Origin/CSRF controls, independent native caller
authorization, authoritative backend and cache behavior, durable storage,
generation allocation, crash/reboot/partial-forward-reverse recovery, bounded
job ownership and native validation/postconditions still need separate designs
and qualification. They do not block this effect-free policy component. Keep
desired, intended, acknowledged published and observed state distinct; no state
transition is selected here. No Aervium dependency or public authority is added.
