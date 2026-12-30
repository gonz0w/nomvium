# Prepare the first OpenBSD VM blocklist offline

[Issue #71](https://github.com/gonz0w/nomvium/issues/71) needs a complete
initial policy before the guest can rely on scheduled HTTPS updates.
This source step implements [F-01 through F-03 and F-07](PRD.md) for local
inputs using the [adopted stock profile](https://github.com/gonz0w/nomvium/issues/70).
The [protected consumer](stock-startup.md) requires trusted installer custody before first boot.

## Inputs

The OpenBSD package builds the existing updater with the
`nomvium_filter_source` tag. Its explicit data mode takes exactly two paths.

```text
nomvium-feed-updater --offline-seed INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY
```

Use a dedicated nonroot caller with matching real and effective IDs and
nonzero UID and GID. Give it exclusive use of the workspace. Both paths must
be absolute, clean and disjoint. The input directory, output parent and all
ancestors must be real directories owned by root or that caller, without
special mode bits or group or other write access. Shared temporary directories
are unsuitable. The destination must be absent. Each input must be a regular
single-link file with the same ownership and write restrictions.

| File | Required contents |
| --- | --- |
| `seed.plan` | Canonical JSON, 1 to 32,768 bytes, without a trailing newline |
| `manual` | Canonical manual rules, up to 64 MiB. Supply an empty file for no rules. |
| `source-0` through `source-N-1` | One to eight lists in plan order, each 1 byte to 16 MiB, at most 64 MiB combined. Use the [feed grammar](EDD.md). |

This synthetic plan uses a placeholder for the lowercase SHA-256 digest of
the intended protected policy. It must be replaced for an actual build.

```json
{"v":1,"policy":"1111111111111111111111111111111111111111111111111111111111111111","compiler":{"Sources":[{"ID":"local","Format":"domains"}],"ProtectedSuffixes":["home.arpa."],"ProtectedNames":[],"RPZSlot":"a"}}
```

The policy digest, source names and supplied protections are untrusted data.
No URL, freshness, generation or live state comes from the plan. The producer
validates generation one with origin `nomvium-rpz-a.` and discards the RPZ.
The extra two characters in this origin count toward the DNS owner limit.
The ordinary compiler and retained-policy paths keep their existing origin
and wire formats. The [inherited worker](UPDATER-OWNERSHIP.md) still takes
no arguments and its installed qualification gate remains closed.

## Output and failure handling

A successful exit leaves a new 0700 directory with 0600 files. Keep the eight
bounded scratch files `run-0` through `run-7` separate from the three handoff
files. Only the latter are inputs for a future protected setup step.

1. `seed.catalog` retains normalized names, source bits and manual decisions,
   including suppressed names.
2. `seed.manual` preserves the exact validated manual bytes.
3. `filter.seed` records version 1, the policy digest, catalog byte count
   and digest, manual digest and ordered local source receipts. It is written
   last after file sync, readback, directory sync and identity checks.

Require a successful original process exit as well as the files. On any error,
including late sync or close failure, retain the whole partial directory for
inspection. Even a complete declaration can survive a failed attempt. Never
reuse it or retry into the same directory. The producer makes no network
request and performs no root placement, enrollment, service change or DNS
operation. Setup must independently authenticate source and policy inputs,
verify the complete catalog and manual data, and regenerate the RPZ under the
current protected policy before guarded loading. See the
[appliance requirements](../M2/bootweave-appliance-requirements.md).

## Verification boundary

Exercise canonical plan rejection, slot-specific owner length, mixed
protected and excepted names, manual restoration data, raw receipt digests,
missing and unsafe inputs, same-byte replacement, short reads, bad readback,
existing output and attempted reuse. Keep the 24 file and directory
descriptors at maximum input separate from standard streams and runtime
descriptors. Allow up to eight 8 MiB runs, a 64 MiB catalog, a 64 MiB manual
copy and a 32 KiB declaration plus filesystem overhead. Actual OpenBSD
resource use, interruption, full disk, sync and close failures, startup
guard, cold restart and independent DNS queries remain native tests under
[#73](https://github.com/gonz0w/nomvium/issues/73).
