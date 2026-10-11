# Portable UDP probe composition Test Design

Authorized M1 research under the [probe EDD](UDP-PROBE-EDD.md) and
[complete Test Design](UDP-PROBE-TDD.md); PROBE-03–PROBE-08 component checks only.
Extend merged [callback placement](SERVICE-CALLBACK-TDD.md) with a portable
composition harness against its unchanged cumulative artifact. Native controls,
collection, packet/client outcomes and the capability matrix remain separate.

## Source boundary

Keep the eight existing partial patches, manifests, plans, generators, helper code
and emitter core unchanged. Reproduce a bounded context from the existing exact
six-target callback postimages after validating all original preimages. Include
actual initial-send callback, response/delay callbacks, shared service retirement,
worker reply handler and earlier timer/pending/socket/send/lookup/delivery bodies.
Retain BSD notices; normalize trailing whitespace only. Bind context and selected
patch to a small composition manifest. This is test input, never a native build input.

Service factory/complex serviced destructor surroundings, event/clock/trace, memory,
network, tree, packet/encoding, cache and mesh interfaces are injected. Initial service
allocation and tagging/arm orchestration are modeled; actual initial timer callback
starts actual pending/send/response-arm bodies. Actual shared service retirement
must delete the initial timer before service end/free. No native ABI or deadlines.

## Observable acceptance

- Strictly compile extracted unchanged patch helpers and complete selected native
  bodies in both port modes. Generator checks and independent pins admit only exact
  context/patch/preimages/postimages; prior source/artifacts stay unchanged.
- Compose positive reply, wrong-ID then accepted reply, bad-opcode worker conversion
  and silent-peer retry/exhaustion/delay-close flows. Use actual callback bodies and
  actual worker header branch; preserve sent/received IDs, fresh retry attempts,
  timer roles/arms, callback nesting, error/status and post-retirement returns.
- Independently compare every 128-byte emission, summary and native behavioral
  hook counter. Disabled versions execute the same bodies with zero probe work.
- Decode these emitted bytes with the Go record decoder and check complete lifetimes
  against the separately exported C summary. Assert independent counts for each
  flow; reject truncation, missing outcomes, forged ancestry/return, altered arm,
  bad-header attribution and summary faults/count disagreement with empty results.
- Retain any checker/placement disagreement as failed working evidence; narrow claims
  rather than weaken lifetime checks to obtain a pass. No earlier native report is
  erased or rebound.
- Pass clean signed/DCO `make verify`, strict ASan/UBSan in both modes, relevant Go
  race and bounded lifetime/patch fuzz checks; document source-bound candidate evidence,
  fixtures/teardown and compatibility limits.

## Remaining work

These emitted records and summaries use injected hooks, not authenticated native
CALL/USER/RET or daemon stderr. Mesh/client answers, actual packet encoding/parser,
TCP/DNSTAP/complex destructor/region/cache internals, real event registration/timing,
source/build authentication, native matched resolver controls and all capability/M1/
stability gates remain open. Caps/backup error-conversion and uncommon immediate
callbacks outside these four flows retain the previous component's limitations.
