# Offline feed parser comparison

This opt-in macOS arm64 experiment belongs to
[#366](https://github.com/gonz0w/nomvium/issues/366).
See the [three-way measurements](../../docs/research/wasm-feed-three-way.md)
and the [original worker comparison](../../docs/research/wasm-feed-pilot.md).
No appliance build, service or native lab uses these tools.

## Boundary

All three paths share one test binary. Each measurement process handles one
path and one synthetic corpus. The baseline uses the existing Go parser. Both
alternatives run the same freestanding C parser built with Zig. The Node
path starts a child over private pipes. The [embedded path](embedded.go.in)
calls wazero in Go and exchanges bytes through guest memory. Both engines
run without guest imports or WASI. Node itself has normal host process
privileges. The embedded runtime shares the Go process and its authority.

The host keeps physical framing, byte limits, hashing, sorting, compaction and
receipt generation. The [build script](build.py) checks the digest of feeds.go
and splices a second copy of Prepare into a Go test overlay. Only its line
parser changes. Review that splice again if the reference source changes.
The normal build sees neither the alternate function nor the engines.

Each batch contains up to 64 KiB of LF-framed lines. The Node pipe protocol
prefixes a little-endian 32-bit length and one hosts flag byte. Zero length
requests resource counters. Embedded calls pass length and flag directly.
Both guests have fixed 1 MiB linear memory and return a signed 32-bit byte
count, or -1 for rejected input. Go checks the 128 KiB reply ceiling, framing,
line count, alias limits, canonical form and reserved hosts aliases. A valid
name alone cannot prove that it came from the supplied data. The reference
comparison checks the actual staged bytes.

## Reproduce

Use a clean isolated checkout with the pinned Go toolchain, reviewed Zig,
Node and Python installations and local storage capacity. Work from the root.
Review [the research dependency decision](../../docs/adr/0004-wazero-research.md).
Only the explicit cache preparation needs network access on a fresh setup.
Use the existing approved Go proxy and checksum database. Stop on a missing
pin, checksum error or unexpected module change.

```sh
set -e
make storage-preflight
export GOTOOLCHAIN=local GOENV=off
sh tools/go.sh mod download -modfile=tools/wasm-pilot/bench.mod github.com/tetratelabs/wazero golang.org/x/sys
sh tools/go.sh mod verify -modfile=tools/wasm-pilot/bench.mod
git diff --exit-code -- go.mod tools/wasm-pilot/bench.mod tools/wasm-pilot/bench.sum
```

Run the remaining steps offline on synthetic data only. Review the tool,
guest and host identities before timing. Run one campaign per fresh worktree.
The driver opens the output exclusively to preserve earlier observations.

```sh
set -e
make storage-preflight
python3 tools/wasm-pilot/build.py
shasum -a 256 .tools/wasm/parser.wasm .tools/wasm/pilot
export PILOT_HASH=f1c6d7c56f0a0f6f71f43e5fe1087f49ce4d824ec1c28624ef3d4451c23852ce
export GOMAXPROCS=4 GOMEMLIMIT=200MiB
.tools/wasm/pilot -test.run '^TestEmbeddedLimits$' -test.v -test.timeout=10s
for engine in wazero node; do
    PILOT_PATH=$engine .tools/wasm/pilot -test.run '^TestPilot(Parity|Catalog)$' -test.v -test.timeout=60s
done
python3 -B tools/wasm-pilot/faults.py
python3 -B tools/wasm-pilot/compare.py
python3 tools/wasm-pilot/report.py .tools/wasm/triples.csv
```

Stop at any failed step. Preserve partial samples for diagnosis. A different
guest digest needs fresh review. Never update the pin merely to run the tool.
The report also works offline on the recorded CSV for either campaign.
The original two-path file labels the Node worker `wasm`. The three-path
file uses `node` and `wazero`. The `pair` column identifies a matched group
within one format, size, stage and start mode in either file.
