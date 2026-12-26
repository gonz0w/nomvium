# 0004. Isolate wazero in the feed benchmark

Cam requested an embedded wazero comparison in [#366](https://github.com/gonz0w/nomvium/issues/366).
This decision covers the host experiment only. No appliance dependency,
new runtime support or native execution is approved.

## Decision

Keep the native Go code and the existing Node worker as controls.
The Go standard library has no Wasm engine. The worker alone cannot measure
the cost of running a guest inside the host. Use wazero compiler mode in
the test overlay with context cancellation enabled. Do not register host
modules. Check the guest digest, memory limit, imports and function results.
A single parent watchdog covers the whole measured request.

Use the [alternate module file](../../tools/wasm-pilot/bench.mod) and
[checksums](../../tools/wasm-pilot/bench.sum) with Go 1.27.5. The product
module stays unchanged. Keep the upstream licenses and notices with the
local module cache. No dependency source or executable is distributed.

| Research input | Purpose | Terms |
|---|---|---|
| [wazero v1.12.0](https://github.com/tetratelabs/wazero/tree/2ab480b55fa408d6b35df97fe32a60d08bd6e201) | Embedded Wasm runtime | Apache-2.0, retain LICENSE and NOTICE |
| golang.org/x/sys v0.44.0 | Transitive platform support | BSD-3-Clause, retain LICENSE |
| Zig 0.16.0 and Node 26.8.1 | Freestanding compiler and existing V8 worker | MIT with separate bundled notices |

## Consequences

Embedding removes the pipe and child process. It adds runtime code to the
test process and shares its failure domain. The runtime's checks and the
host's validation remain part of the measured cost. The pinned version's
[compiler selection](https://github.com/tetratelabs/wazero/blob/2ab480b55fa408d6b35df97fe32a60d08bd6e201/internal/platform/platform.go)
excludes OpenBSD. No interpreter or appliance evidence comes from this test.

Cam owns advisory review, license review and removal before any further use.
Recheck pins and transitive changes, rerun the safety controls and repeat
the comparison before interpreting a version change. Retire the overlay and
alternate module files together to remove this dependency. Preserve historical
measurement records. Production use requires separate design and target review.
