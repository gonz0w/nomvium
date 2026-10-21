# Serialized intended-state owner semantics

Status: **Adopted logical semantics, 2026-10-21; owner implementation absent.**
Refs #63/#64/#65/#66, [administrator design](admin-access-EDD.md),
[fixed-snapshot admission](manual-admission-EDD.md) and
[A-HTTP](admin-http-contract.md). This decision adds no constructor, storage
adapter, caller capability or management route.

## Maintainer decision and exact scope

The maintainer was asked on 2026-10-21:

> Nomvium: use one serialized owner of durable intended DNS state, with review-only
> integration first. A failed native update preserves intent but blocks further
> normal changes until recovery resolves it. Approve those semantics? Storage,
> caller identity and restore handling still need a concrete design.

The maintainer replied **"approved both."** at10:12:16UTC, approving this and the
separately presented Arxwall design choice. Trusted session evidence:
question Sentinel_a46b2e30ae8c819187c49a2f0a084d4c at10:07:07UTC;
reply Sentinel_f9c45d2493008191a9dee875ddf14450. Neither approval permits live
security changes, capture execution or deployment. Model-A custody is unchanged.

## Adopted behavior

One serialized logical owner holds durable intended private DNS state. For future
R-M03 integration, current means that committed intended/desired catalog, not the
last acknowledged native state, a query observation or a request's old draft.
The owner independently binds the single administrator's explicit existing-zone
assignments and current revision; authentication and a policy reference alone
cannot establish those facts or grant publication authority.

Deliver trusted review-only integration before native publication. A successful
review remains detached data, never an apply capability. It still requires the
real current owner, exact assignments/revisions, active lifetime and final shared
session/owner admission; no positive provider may be fabricated from request data
or synthetic fixture results. R-M03's existing checks/error order are unchanged.

A failed native update preserves committed intent and blocks further normal
changes until separately authorized recovery resolves the pending state. This
does not prohibit the distinct corrective-recovery transition. Keep desired,
pending intent, historical acknowledgement and current observation separate.
A known later native refusal may follow earlier successful steps, leaving partial
state; a lost acknowledgement may leave uncertainty. Neither implies a clean
unchanged native baseline or permits silent rollback, blind retry or bypass.

## Remaining design and qualification

Physical storage, atomic catalog/intent/generation commitment, caller/process
identity and IPC, exclusive lifetime, nonreused generations, recovery authority,
restore/clone lineage and native backend/apply remain unselected or unqualified.
This logical adoption does not adopt every detail of a broader owner proposal.
The [bounded backend proposal](owner-backend-proposal.md) recommends concrete
storage, local caller/review composition and restore/clone alternatives. It
records the checkpoint/cold-recovery direction adopted for scoped source work
at12:16:56UTC on2026-10-21. Its [pure checkpoint contract](checkpoint-source-contract.md)
does not implement the real storage/lifetime/auth or native publication gates.
Freeze their concrete scoped PRD/EDD/Test Design and independent literal failure/
transition expectations before implementation; keep source versus actual durable,
caller, restoration and native evidence distinct. Local counters alone cannot
prove whole-store/VM anti-rollback. The accepted old-verifier rollback limitation
does not approve rollback of publication-owner generations.

Current A-CORE/A-BOOT/A-HTTP source still has no real owner bridge or publication
operation. Retain Draft219 until its full required acceptance passes. No new
credential, zone right, DHCP writer, Aervium dependency or runtime authority is
introduced. The strict process maximum remains134217727bytes, with required
ownership/lifetime/native/RSS qualification unchanged.
