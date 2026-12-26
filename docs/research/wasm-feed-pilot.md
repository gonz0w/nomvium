# Offline Wasm feed pilot on macOS arm64

[Issue #366](https://github.com/gonz0w/nomvium/issues/366) ·
[Raw observations](wasm-feed-samples.csv)

## Disposition

Research ended without adoption. Only the recorded measurements and reports
remain on this branch. No runtime or benchmark tool is required to read them.

## Decision

Keep the existing Go feed path. Defer adoption of this worker. All eight
preparation comparisons exceeded the predeclared 10% tolerance for both
p95 latency and peak memory. At 250,001 names, warm preparation took 42%
longer for domains and 32% longer for hosts at the median. The corresponding
p95 increases were 44% and 40%. The combined peak estimate rose from about
53 MiB to 102–104 MiB. Fresh worker startup was particularly expensive on
small inputs.

Go finished sooner in 1,035 of the 1,040 pairs, including all 200 warm
large preparation pairs. Median within-pair Wasm/Go time ratios for those
large inputs were 1.408 for domains and 1.331 for hosts. These medians
of ratios can differ from ratios of the medians in the table.

The guest cannot directly request host I/O. This is useful containment,
but the host still validates guest output and the bridge adds another
trusted process. The evidence does not justify the extra parser, bridge and
maintenance burden. An embedded engine would be a different experiment.
No OpenBSD performance or product security claim follows.

## Scope

This compares two implementations on one development host. It includes
the cost of bridging Go to a separate Node process. It cannot isolate the
cost of the Wasm instruction set or predict an embedded engine on OpenBSD.
No runtime dependency, consumer pin, privileged operation or serving path changed.

## Evidence identity

- Harness commit `774aad363944f427f2dfd900b46158ca873939d0`, tree
  `f607042a24e5a9b1e559d005a8adab3a958455e8`, PR base
  `84bbcb9f2e6087dc08318067b9efc8b02684e6d4`.
- [Suite profile](https://github.com/gonz0w/suite-standards/blob/bd6293a16cbf44a6db6ca33c92483fa8f8e3e126/docs/webassembly.md)
  used for research. The [measurement freeze](https://github.com/gonz0w/nomvium/issues/366#issuecomment-8100915157)
  records tool digests and decision thresholds.
- macOS 27.3 arm64, Go 1.27.5 with PGO off and GOMAXPROCS=4, Python 3.14.7,
  Zig 0.16.0 at -O2, Node 26.8.1 with V8 14.6.202.34-node.28 defaults.
- Wasm SHA-256 `f1c6d7c56f0a0f6f71f43e5fe1087f49ce4d824ec1c28624ef3d4451c23852ce`.
  Go test binary SHA-256 `5751a29ede0b6022d53fc371048ca1731eb7bf2b1015972162f584038d84b2c9`.

| Format | Names | Input SHA-256 |
|---|---:|---|
| domains | 4096 | 9e60e078c1ee93fb444198553afa70442d68ebffbdc9887ce63bd58ea9438232 |
| domains | 250001 | 7901461b6e53d2ab98f0f70b033416f6c926f9b3cb04927356f7b382f22b4d0b |
| hosts | 4096 | 9e2aeb06ae64c3dd06977c16607b8542fe10c07bb971168998bccd6b717f6bcd |
| hosts | 250001 | 77b6b7951c74e36e11fa1834822830b449e734868fb21878956943d743833855 |

## Correctness and limits

The two paths agreed on the exercised cases. Tests compared receipts and
sorted bytes across 249,999, 250,000 and 250,001 rows, duplicate and mixed-case
names, CRLF, hosts aliases, malformed input, 1,024-byte physical lines,
16 MiB per source and 64 MiB aggregate. A duplicate-heavy 1,000,001-name
input remained admissible. Separate compilation tests matched catalog and
RPZ receipts for 999,999 and 1,000,000 distinct names and rejected 1,000,001.
The original Go tests independently check literal output and receipt values.

Wrong module identity, imported functions, malformed replies and growth
beyond fixed memory were refused. Standalone V8 controls exercised a trap and
a timed-out loop. These controls do not prove recovery of the full updater.
Rejected preparations returned no usable manifest. No publication endpoint or
live last-known-good state was available. Batch read-ahead can change which
error surfaces first for multiple simultaneous defects. This corpus does not
establish equivalence for every input.

## Method

Each cell has 30 cold samples in fresh processes or 100 warm samples after
five warmups. Order alternates within pairs. The timer excludes Go process
startup, fixture construction and teardown. Cold Wasm includes Node launch
and module compilation. Both stages include framing and hashing. Prepare also
sorts, compacts and writes through the native artifact writer to a discard
sink. Neither stage times network fetch, final catalog compilation, disk
publication or DNS traffic.

The report uses nearest-rank p95 and derives throughput from median wall time.
CPU combines Go user and system time with differences in cumulative child
CPU, including some measurement overhead. Peak MiB is the maximum sum of
the two processes' high-water RSS values. Their peaks need not coincide.
Warm peaks include warmup. The 512 MiB threshold checks observations after
each operation and provides no OS-enforced memory cap.

## Observations

All 1,040 pairs were present in the declared order. Raw CSV SHA-256
`f08632d1b18689a98e48f141b46aec01fd9bfa29eea37a24c0c424335977c4ec`.

| Format | Rows | Stage | Start | Path | Median ms | p95 ms | M rows/s | Median CPU ms | Peak MiB |
|---|---:|---|---|---|---:|---:|---:|---:|---:|
| domains | 4096 | prepare | cold | go | 0.939 | 1.074 | 4.362 | 1.051 | 7.5 |
| domains | 4096 | prepare | cold | wasm | 46.295 | 49.158 | 0.088 | 47.432 | 51.2 |
| domains | 4096 | prepare | warm | go | 0.888 | 1.098 | 4.615 | 0.888 | 12.0 |
| domains | 4096 | prepare | warm | wasm | 1.281 | 1.568 | 3.198 | 1.339 | 58.0 |
| domains | 4096 | parse | cold | go | 0.771 | 0.870 | 5.310 | 0.875 | 7.3 |
| domains | 4096 | parse | cold | wasm | 50.735 | 53.384 | 0.081 | 51.357 | 50.9 |
| domains | 4096 | parse | warm | go | 0.747 | 0.918 | 5.487 | 0.742 | 12.2 |
| domains | 4096 | parse | warm | wasm | 1.171 | 1.460 | 3.497 | 1.318 | 57.9 |
| domains | 250001 | prepare | cold | go | 64.512 | 69.595 | 3.875 | 68.788 | 44.6 |
| domains | 250001 | prepare | cold | wasm | 145.101 | 191.615 | 1.723 | 161.944 | 89.3 |
| domains | 250001 | prepare | warm | go | 60.630 | 65.934 | 4.123 | 65.700 | 53.1 |
| domains | 250001 | prepare | warm | wasm | 85.908 | 94.929 | 2.910 | 100.897 | 101.9 |
| domains | 250001 | parse | cold | go | 44.458 | 58.178 | 5.623 | 43.447 | 37.8 |
| domains | 250001 | parse | cold | wasm | 127.847 | 150.758 | 1.955 | 139.221 | 82.1 |
| domains | 250001 | parse | warm | go | 42.552 | 45.776 | 5.875 | 43.223 | 35.1 |
| domains | 250001 | parse | warm | wasm | 66.140 | 71.229 | 3.780 | 73.936 | 83.4 |
| hosts | 4096 | prepare | cold | go | 1.179 | 1.540 | 3.474 | 1.287 | 7.7 |
| hosts | 4096 | prepare | cold | wasm | 50.784 | 63.222 | 0.081 | 52.290 | 51.6 |
| hosts | 4096 | prepare | warm | go | 1.289 | 1.728 | 3.178 | 1.132 | 12.1 |
| hosts | 4096 | prepare | warm | wasm | 1.978 | 2.478 | 2.070 | 1.868 | 58.0 |
| hosts | 4096 | parse | cold | go | 0.849 | 1.050 | 4.822 | 0.927 | 7.6 |
| hosts | 4096 | parse | cold | wasm | 50.192 | 63.628 | 0.082 | 51.567 | 51.3 |
| hosts | 4096 | parse | warm | go | 0.807 | 0.980 | 5.073 | 0.804 | 12.5 |
| hosts | 4096 | parse | warm | wasm | 1.169 | 1.497 | 3.505 | 1.294 | 57.9 |
| hosts | 250001 | prepare | cold | go | 63.522 | 78.680 | 3.936 | 66.507 | 45.5 |
| hosts | 250001 | prepare | cold | wasm | 135.943 | 170.796 | 1.839 | 151.923 | 93.0 |
| hosts | 250001 | prepare | warm | go | 66.344 | 76.572 | 3.768 | 70.380 | 52.5 |
| hosts | 250001 | prepare | warm | wasm | 87.820 | 107.096 | 2.847 | 102.688 | 104.1 |
| hosts | 250001 | parse | cold | go | 45.179 | 50.136 | 5.534 | 45.371 | 44.2 |
| hosts | 250001 | parse | cold | wasm | 117.150 | 127.302 | 2.134 | 127.597 | 89.4 |
| hosts | 250001 | parse | warm | go | 45.542 | 56.500 | 5.489 | 45.824 | 40.7 |
| hosts | 250001 | parse | warm | wasm | 69.920 | 88.508 | 3.576 | 76.916 | 88.2 |
