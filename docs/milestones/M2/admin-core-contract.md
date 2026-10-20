# Model-A administrator verifier and session core — A-CORE/1

Status: **Scoped source contract, 2026-10-20. Model A selected by the operator.**
Refs [PRD](admin-access-PRD.md), [EDD](admin-access-EDD.md),
[Test Design](admin-access-TDD.md), #63/#66. The original signed proposed packet
at `9137c1cbd75527b6db832722ab78fef77e1f6ec9` remains historical evidence.

## Observable scope and boundary

`internal/adminauth` implements the actual dedicated-secret verifier and finite
process-local session lifecycle shared by future trusted browser/CLI adapters.
It authenticates a fixed configured principal; it does not authenticate an OS
account, read configuration, provision a secret, serve HTTP or perform a native
operation. Model A is adopted; native provisioning and runtime acceptance are not.
The later [A-HTTP/1](admin-http-contract.md) source supplies authentication-only
Host/Origin/prelogin/CSRF routing, shared prebody/class work slots and bounded
in-memory handler behavior. Its real service transport and credential delivery
remain unqualified. This core alone introduces no current-owner view, apply
operation or wire schema. Independent publisher authority, assigned zones, current revisions,
caller validation and existing R-M03 checks remain unchanged and mandatory.

## Exact internal source interface

- `type Channel uint8`: `Browser=1`, `CLI=2`; all other values refuse.
- `New(principal string, verifier [32]byte) (*Manager, error)` copies trusted
  verifier configuration. The constructor validates config/private dependencies,
  samples the clock once (nonnegative), initializes last-sample/refill-reference
  to it, budget10, serial0, empty table, then reads epoch32. Invalid config or
  missing private dependency returns ErrInput; initial clock/entropy failure
  returns ErrUnavailable and no Manager. Principal uses existing R-M03 identifier syntax:1–32
  ASCII bytes, first lowercase letter, subsequent lowercase letters/digits/hyphen.
  An all-zero digest is refused as unset. No constructor hashes or provisions a
  real secret. A private injected constructor supplies deterministic clock/entropy
  seams for same-package tests; production uses Go monotonic elapsed time and
  `crypto/rand.Read`, never request-supplied callbacks. The pinned default RNG
  may fatally terminate on OS entropy failure and has no core-enforced hard
  completion bound. ErrUnavailable describes a provider that returns an error;
  it is not a recoverable-default-OS-entropy claim. Using rand.Reader would not
  change the pinned default fatal path. No valid fixture calls production New.
- `Login(channel Channel, secret string, previous *Context) (*Session, error)`
  verifies the strict encoded secret and issues one session/CSRF pair. Optional
  previous is an opaque context previously obtained from this manager; only the
  same live row/class may be replaced. A stale/foreign/cross-class context refuses.
- `Session.Token() string`, `Session.CSRF() string`, `Session.Context() *Context`
  return detached transfer strings/context copies; nil receivers return empty/nil.
  Session material is never logged or included in error text.
- `Lookup(channel Channel, token string) (*Context, error)` checks the exact live
  row/class and expiry without refreshing idle time.
- `Context.Principal() string` returns the fixed authenticated identity (or empty
  for nil/zero context). This captured identity is not current authority; every
  protected response still needs the final `Admit` check.
- `CheckCSRF(context *Context, csrf string) error` accepts only the same current
  Browser row with exact canonical CSRF. CLI contexts refuse; routing determines
  whether a browser mutation requires this call. It does not refresh idle time.
- `Admit(context *Context, successful bool) error` is the final locked response
  admission barrier. It checks exact manager/row serial/class/current epoch and
  unexpired row. Only a successful Browser completion refreshes that existing
  row. The Boolean never creates identity or bypasses a check. No missing row is
  inserted. Write admitted bytes outside the lock; later logout cannot retract
  bytes already admitted. This is not native-effect serialization.
- `Logout(context *Context) error` removes only that same current row. An old
  context cannot revoke a replacement. Lost delivery/revocation acknowledgement
  remains an adapter-level uncertain outcome, bounded by session expiry.

Manager is an immutable exported handle containing only a pointer to one private
state. All Manager value copies alias that same mutex, clock watermark, login
slots/budget, serial and table. Context ownership uses private state identity,
not the wrapper address. Copying a Manager cannot clone authority/capacity or
resurrect a row after logout/poison; a noCopy/vet marker alone is insufficient.
Session and Context value copies contain only detached private metadata and
immutable strings; their lifecycle still observes the same shared state.

Manager/Context/Session have private fields and no setter or caller-asserted
principal/zone/Boolean-authentication constructor. The zero Manager refuses.
Configuration is immutable for its lifetime. Trusted management bootstrap must
construct exactly one Manager/private state and share it across every future
adapter. Constructing a second Manager in-process does not revoke the first or
legitimately reset its poison/budget/table. Replacement means actually stopping
the old management process and restarting with the new verifier/epoch. Separate
test Managers represent independent synthetic instances; no process-global
singleton or runtime bootstrap wiring is claimed here. Fresh replacement/restart
creates a new Manager/epoch and empty table; there is no reload, persistence, timer, worker,
callback into publication, or credential rollback history. Restoring an old
verifier may re-enable its old secret; new epoch revokes sessions, not credentials.

## Canonical bytes and independent expected values

Secret syntax is exactly43 ASCII strict unpadded URL-base64 characters decoding to
32 bytes and re-encoding identically. No trimming/normalization. The verifier is
SHA256(`nomvium-admin-secret-v1\n` || raw32), compared in constant time.
Session and CSRF each consume independent32-byte entropy draws. Epoch is a fresh
32-byte draw at construction. Transfer token bytes are HMAC-SHA256(epoch,
`nomvium-admin-session-v1\n` || channelByte || sessionRaw32); CSRF bytes use
`nomvium-admin-csrf-v1\n` || channelByte || csrfRaw32. Encode each digest as the
same canonical43-character URL-base64. Domain/class/epoch binding is a routine
implementation detail; the manager still stores only bounded session rows.

The independent Python oracle and retained JSON literals use only explicit public
zero/ascending/all255/repeated-byte arrays, synthetic times and fixed error
classes. No randomness, generated fixture credential, live secret or Go invocation
is used to derive expected values. Bind the independent fixed verifier digest
cross-check supplied by the coordinating reviewer before Go implementation.

## Finite state, clock and transaction rules

Store at most64 fixed rows, each with opaque token/CSRF, class, unique increasing
row serial, issued and last-use elapsed nanoseconds. No attacker-keyed map. Serial
overflow permanently invalidates the manager, clearing rows. Context holds only
manager identity, exact row serial and class; caller mutation cannot alias rows.
Browser expiry is idle20minutes or absolute8hours; CLI expires absolutely30seconds
without renewal. Equality expires. Reclaim expired rows before insertion; never
evict another healthy row. Replacing a live same-class row may reuse its slot at
capacity. An identical token colliding with any live row refuses that candidate.

The private clock is sampled while holding the manager state mutex, never sampled
outside it then compared later. Each successful sample is nonnegative and at least
the previous sample. Error/regression permanently poisons the manager and clears
all rows; it cannot extend sessions/refill budget. Concurrent operations therefore
cannot create false regression from out-of-order sampled commits. Expiry/refill
arithmetic uses nonnegative differences without signed addition overflow.

Login work has two nonwaiting slots owned by the core, acquired before entropy.
Class/oversize input (>43bytes) and nil/zero Manager refuse before work admission.
Every other bounded valid-channel Login consumes the global attempt budget before
syntax/credential comparison. Burst10, refill1 per complete elapsed2seconds,
capacity10, preserving fractional remainder while below capacity. Once full,
restart refill reference at the current sample so saved idle time cannot produce
extra attempts. No permanent account lockout or per-client map.

After verification and optional previous-context validation, release the mutex
before reading entropy. At most8 complete session/CSRF entropy-pair attempts are
made. Each candidate commit samples the trusted clock again under the lock,
revalidates previous context and available capacity, checks collision, then removes
that exact previous row and inserts the replacement atomically. Failed comparison,
syntax, entropy/collision/capacity or changed previous row cannot remove a healthy
old row or half-insert a new one. Clock invalidation is independently terminal.
A returned entropy error/collision exhaustion returns unavailable, preserving
healthy rows. This private-seam behavior does not model recovery from production
OS fatal/block behavior or establish a runtime entropy deadline.
Check serial exhaustion before entropy at initial admission and again before
candidate insertion (another in-flight login can consume the last serial).
Each successful insertion increments serial from0 to1 and upward without wrap.
One separate private entropy mutex serializes the provider and complete two-draw
pairs outside the state lock, including deterministic test seams; no concurrent
provider access or entropy I/O under the state lock is permitted.
No entropy, body/output I/O or external operation occurs under the state lock.

## Fixed refusal classes and precedence

`ErrInput`: invalid construction, nil/zero manager, invalid channel, oversize input
or malformed bounded encoding. `ErrUnauthenticated`: wrong verifier, absent/stale/
foreign/cross-class context/session, wrong CSRF or wrong CSRF class.
`ErrThrottled`: exhausted global Login budget. `ErrBusy`: full table or both
nonwaiting Login slots occupied. `ErrUnavailable`: entropy failure,8collisions,
clock invalidation or serial exhaustion. No error includes submitted bytes.

Construction validates trusted config before clock/entropy. Login checks receiver,
channel/size, work slot, serialized clock, rate debit, encoding, verifier, previous
context and capacity/serial exhaustion, then entropy/serialized candidate commit. Each other method
checks receiver/basic encoding where applicable, serialized clock, exact row/class/
expiry, and then CSRF or operation-specific behavior. After receiver/channel/size and the nonwaiting Login-slot checks, eligible
operations sample the private clock and refuse a poisoned state as unavailable.
Both occupied Login slots therefore return busy even if another operation has
already poisoned the state; no slot is admitted and no authentication occurs. All refused Login/
Lookup return nil; refused final admission cannot return a principal/result.

## Qualification and remaining work

Freeze this contract plus independent literal vectors before Go. Replay exact
verifier/encoding/epoch/class/token/CSRF values and state/error sequences, limits,
refill/expiry boundaries, full-table replacement/collision atomicity, clock poison,
logout/replacement/final-admission barriers, copied Manager/Session/Context
lifecycle, shared-copy capacity/budget/slots/clock poison, and deterministic races. Add meaningful
same-package concurrency/aliasing tests, bounded parser/security fuzzing, source
review, exact-head make verify/race/focused static/advisory checks and signature/DCO.
All check children use the owned portable runner and isolated pinned SDK/cache.

No Go source result qualifies real held-file loading/provisioning, browser/CLI
transport delivery, prelogin/Host/Origin/HTTP parsing, actual listener/tunnel,
native caller/confinement, publisher freshness/storage/recovery, or process RSS.
The strict maximum remains134217727bytes; M1 positive-admission/ownership/lifetime/
memory proof and full M2 acceptance remain unqualified. Continue PR219 as Draft
while its broader authenticated management capability remains incomplete.
