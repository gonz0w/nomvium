# Embedded wazero, Node and Go feed comparison

[Issue #366](https://github.com/gonz0w/nomvium/issues/366) ·
[Raw observations](wasm-feed-triples.csv)

## Disposition

Research ended without adoption. Only the recorded measurements and reports
remain on this branch. No runtime or benchmark tool is required to read them.

## Decision

Keep the native Go feed path. Both Wasm designs exceeded the agreed 10%
p95 latency tolerance in all eight preparation cases. Wazero used less
memory than Node in every preparation case. Its peak estimate still
exceeded the Go tolerance in six of eight cases.

| Warm preparation, 250,001 names | Go | Node | Embedded wazero |
|---|---:|---:|---:|
| Domains, median | 49.97 ms | 71.02 ms | 580.94 ms |
| Hosts, median | 58.88 ms | 81.42 ms | 863.04 ms |
| Domains, peak | 53.4 MiB | 100.8 MiB | 60.0 MiB |
| Hosts, peak | 50.6 MiB | 108.2 MiB | 61.2 MiB |

For the large warm feeds, wazero took about 11.6 times as long as Go for
domains and 14.7 times as long for hosts. CPU time also rose. Removing
the worker did help with cold starts on small inputs. For 4,096 domains,
cold median preparation fell from 42.51 ms with Node to 11.39 ms with
wazero. Go completed the same operation in 0.86 ms.

The guest has no direct host I/O, but the updater still needs to validate
its output. This host comparison gives no reason to accept the measured
cost or to add a second parser to the appliance.

## What the experiment measures

Does removing the Node process make the isolated parser competitive with
the current Go implementation? The three paths share a test binary, synthetic
input bytes, native framing and receipt code. Both Wasm paths use the same
guest bytes and the same Go checks on the guest's output. The comparison
changes both runtime and transport. It cannot attribute a difference to
IPC alone.

- **Go** runs the original parser and preparation loop.
- **Node** runs V8 in a child process over bounded pipes.
- **wazero** runs compiled guest code in the Go process with no host modules,
  a 16-page linear memory limit and termination on context cancellation.
  There is no persistent compilation cache. Warm samples reuse the module
  within one synthetic corpus.

Parsing includes line framing, source hashing and normalization. Preparation
adds staging, sorting, compaction and run receipts with discard writers.
Neither times network fetch, final catalog compilation, disk publication or
query serving. Cold measurements start with a fresh process per path. The
timer starts after common Go startup and fixture construction. It includes
Node startup or wazero initialization, module reading, verification and
compilation as applicable. It excludes teardown.

## Source and host

The [measurement plan](https://github.com/gonz0w/nomvium/issues/366#issuecomment-8101092679)
retains the 10% tolerance against Go for p95 and peak memory. The
[optional Suite profile](https://github.com/gonz0w/suite-standards/blob/bd6293a16cbf44a6db6ca33c92483fa8f8e3e126/docs/webassembly.md)
is a research reference. No product pin changed.

- Harness `78199490e2d8eed64085ed47c87a861e785c18ed`, tree
  `87cfa8a9bc22838c09af1085ca2f8a8a394414ab`, base
  `bdbf413030670fe3f06c88321e1133eec34ee3d3`.
- macOS 27.3 arm64, Go 1.27.5 with PGO off and GOMAXPROCS=4,
  Zig 0.16.0 at -O2, Node 26.8.1 with V8 14.6.202.34-node.28,
  Python 3.14.7 and wazero v1.12.0 in explicit compiler mode.
- Guest SHA-256 `f1c6d7c56f0a0f6f71f43e5fe1087f49ce4d824ec1c28624ef3d4451c23852ce`.
  Test binary SHA-256 `ac7ee5ed7bcf9abc770a826b018a01f1b6e5a53599a72c85704f5618b11b9566`.
- The [four fixture hashes](wasm-feed-pilot.md#evidence-identity) apply to
  the same generator and counts. All timings below are from the new run.

## Controls and interpretation

The two guest paths matched Go for the checked source receipts, stage bytes,
rejections and catalog boundaries. The [original corpus](wasm-feed-pilot.md#correctness-and-limits)
includes mixed case, invalid bytes, duplicates, byte limits, sort boundaries
and the million-record catalog limit. The engine checks exercised import
denial, growth refusal, traps and interruption of a nonterminating guest.
The embedded test also verified closure on timeout and refusal of an oversized
batch. The experiment has no publication endpoint. It does not demonstrate
live last-good recovery or isolation from a compromised engine.

The embedded path includes context checks. The pinned compiler inserts a
[termination check at loop headers](https://github.com/tetratelabs/wazero/blob/2ab480b55fa408d6b35df97fe32a60d08bd6e201/internal/engine/wazevo/frontend/lower.go#L1355-L1366)
when that setting is active. The parser has byte-by-byte loops. This is a
possible cost, but the experiment does not isolate its contribution. The
[automatic compiler selection](https://github.com/tetratelabs/wazero/blob/2ab480b55fa408d6b35df97fe32a60d08bd6e201/internal/platform/platform.go#L20-L37)
does not select OpenBSD. This run provides no OpenBSD or interpreter evidence.

## Reading the table

Each group runs its paths serially, cycling through all six permutations.
Each path has 30 cold observations and 100 warm observations after five
unreported warmups per case. Median throughput uses input rows divided by
median wall time. The p95 uses nearest rank. CPU includes Go user and system
time plus differences in child CPU for Node. Resource sampling introduces
some overhead. Peak MiB uses the highest observed process high-water RSS.
For Node the sum of host and child peaks is conservative because their peaks
may occur at different times. Warm peaks include warmup. The 512 MiB stop
threshold checks observations after each operation. It is not an OS limit.

## Measurements

The report validated 1,040 complete triplets (3,120 measured operations).
Go was fastest in 1,037 triplets and Node in three. The median within-triplet
wazero/Go ratios for large warm preparation were 11.70 for domains and 14.36
for hosts. The decision above compares the two paths’ separate medians.
Raw CSV SHA-256 `959cdd11b3c28d7381bb7f26a40ba278fa183585c3c4a82d15ba80bc5048230c`.

| Format | Rows | Stage | Start | Path | Median ms | p95 ms | M rows/s | Median CPU ms | Peak MiB |
|---|---:|---|---|---|---:|---:|---:|---:|---:|
| domains | 4096 | prepare | cold | go | 0.864 | 1.006 | 4.741 | 0.932 | 8.2 |
| domains | 4096 | prepare | cold | node | 42.510 | 51.028 | 0.096 | 43.387 | 52.0 |
| domains | 4096 | prepare | cold | wazero | 11.390 | 12.828 | 0.360 | 11.918 | 12.8 |
| domains | 4096 | prepare | warm | go | 0.772 | 1.024 | 5.305 | 0.817 | 12.8 |
| domains | 4096 | prepare | warm | node | 1.160 | 1.471 | 3.531 | 1.284 | 59.0 |
| domains | 4096 | prepare | warm | wazero | 9.085 | 9.438 | 0.451 | 9.111 | 14.6 |
| domains | 4096 | parse | cold | go | 0.634 | 0.710 | 6.464 | 0.688 | 7.9 |
| domains | 4096 | parse | cold | node | 43.067 | 45.510 | 0.095 | 43.171 | 51.6 |
| domains | 4096 | parse | cold | wazero | 10.959 | 11.656 | 0.374 | 11.377 | 12.6 |
| domains | 4096 | parse | warm | go | 0.623 | 0.773 | 6.571 | 0.658 | 12.8 |
| domains | 4096 | parse | warm | node | 1.050 | 1.305 | 3.902 | 1.138 | 58.6 |
| domains | 4096 | parse | warm | wazero | 9.110 | 10.307 | 0.450 | 9.225 | 14.1 |
| domains | 250001 | prepare | cold | go | 57.900 | 77.274 | 4.318 | 62.846 | 41.2 |
| domains | 250001 | prepare | cold | node | 131.006 | 171.354 | 1.908 | 142.202 | 89.4 |
| domains | 250001 | prepare | cold | wazero | 659.372 | 769.210 | 0.379 | 655.378 | 47.1 |
| domains | 250001 | prepare | warm | go | 49.973 | 65.101 | 5.003 | 54.516 | 53.4 |
| domains | 250001 | prepare | warm | node | 71.022 | 102.183 | 3.520 | 83.085 | 100.8 |
| domains | 250001 | prepare | warm | wazero | 580.941 | 719.629 | 0.430 | 586.659 | 60.0 |
| domains | 250001 | parse | cold | go | 40.786 | 45.524 | 6.130 | 40.363 | 39.5 |
| domains | 250001 | parse | cold | node | 113.556 | 145.746 | 2.202 | 123.209 | 83.0 |
| domains | 250001 | parse | cold | wazero | 635.434 | 716.509 | 0.393 | 636.933 | 41.0 |
| domains | 250001 | parse | warm | go | 41.087 | 48.502 | 6.085 | 41.636 | 34.8 |
| domains | 250001 | parse | warm | node | 64.810 | 89.085 | 3.857 | 71.273 | 84.3 |
| domains | 250001 | parse | warm | wazero | 643.782 | 722.555 | 0.388 | 643.322 | 37.3 |
| hosts | 4096 | prepare | cold | go | 0.934 | 1.445 | 4.383 | 0.986 | 8.5 |
| hosts | 4096 | prepare | cold | node | 41.848 | 59.101 | 0.098 | 43.057 | 52.5 |
| hosts | 4096 | prepare | cold | wazero | 14.881 | 18.190 | 0.275 | 15.309 | 13.3 |
| hosts | 4096 | prepare | warm | go | 0.986 | 1.356 | 4.153 | 1.085 | 12.9 |
| hosts | 4096 | prepare | warm | node | 1.419 | 2.186 | 2.886 | 1.603 | 59.3 |
| hosts | 4096 | prepare | warm | wazero | 13.679 | 17.508 | 0.299 | 13.867 | 14.1 |
| hosts | 4096 | parse | cold | go | 0.720 | 1.191 | 5.687 | 0.767 | 8.1 |
| hosts | 4096 | parse | cold | node | 43.458 | 62.068 | 0.094 | 44.681 | 52.3 |
| hosts | 4096 | parse | cold | wazero | 14.898 | 20.459 | 0.275 | 15.240 | 13.2 |
| hosts | 4096 | parse | warm | go | 0.775 | 1.105 | 5.286 | 0.839 | 13.3 |
| hosts | 4096 | parse | warm | node | 1.179 | 1.975 | 3.475 | 1.391 | 58.8 |
| hosts | 4096 | parse | warm | wazero | 13.494 | 17.175 | 0.304 | 13.572 | 13.7 |
| hosts | 250001 | prepare | cold | go | 59.262 | 73.684 | 4.219 | 62.807 | 46.2 |
| hosts | 250001 | prepare | cold | node | 133.854 | 172.898 | 1.868 | 146.567 | 93.0 |
| hosts | 250001 | prepare | cold | wazero | 861.768 | 958.780 | 0.290 | 865.426 | 50.2 |
| hosts | 250001 | prepare | warm | go | 58.879 | 73.852 | 4.246 | 63.602 | 50.6 |
| hosts | 250001 | prepare | warm | node | 81.425 | 113.764 | 3.070 | 94.414 | 108.2 |
| hosts | 250001 | prepare | warm | wazero | 863.037 | 989.028 | 0.290 | 851.014 | 61.2 |
| hosts | 250001 | parse | cold | go | 44.716 | 53.612 | 5.591 | 45.394 | 45.8 |
| hosts | 250001 | parse | cold | node | 115.853 | 161.355 | 2.158 | 125.013 | 90.8 |
| hosts | 250001 | parse | cold | wazero | 857.948 | 985.577 | 0.291 | 862.001 | 47.1 |
| hosts | 250001 | parse | warm | go | 41.319 | 54.918 | 6.050 | 41.912 | 44.5 |
| hosts | 250001 | parse | warm | node | 63.259 | 93.510 | 3.952 | 69.028 | 93.4 |
| hosts | 250001 | parse | warm | wazero | 828.615 | 955.714 | 0.302 | 804.898 | 45.0 |
