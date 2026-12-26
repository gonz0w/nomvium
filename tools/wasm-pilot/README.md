# Offline feed parser comparison

This is an opt-in macOS arm64 experiment for [#366](https://github.com/gonz0w/nomvium/issues/366).
The [measurement record](../../docs/research/wasm-feed-pilot.md) identifies the
tested source and host. No appliance build, service or native lab uses these tools.

## Boundary

The baseline uses the existing Go parser in the feed updater. The alternative
moves syntax and canonicalization into a freestanding C module built by Zig.
A Go test process starts one Node child over private pipes. Each child handles
only synthetic inputs. Node runs the pinned guest without imports or WASI.
The bridge and Go remain trusted. Node itself has normal host process privileges.
The experiment cannot establish that an untrusted runtime is safe.

The host keeps physical framing, byte limits, hashing, sorting, compaction and
receipt generation. The [build script](build.py) checks the digest of feeds.go
and splices a second copy of Prepare into a Go test overlay. Only its line
parser changes. Review that splice again if the reference source changes.
The normal build sees neither the alternate function nor the worker.

Each request has a little-endian 32-bit byte length, a one-byte hosts flag
and up to 64 KiB of LF-framed lines. Zero length requests resource counters.
The guest uses fixed 1 MiB linear memory. Each reply starts with a signed
little-endian 32-bit byte count, or -1 for rejected input. Go checks the
128 KiB reply ceiling, framing, line count, alias limits, canonical form and
reserved hosts aliases. A valid name alone cannot prove that it came from
the supplied data. The reference comparison checks the actual staged bytes.

## Reproduce

Use a clean isolated checkout with the pinned Go toolchain, reviewed Zig,
Node and Python installations and local storage capacity. Work from the root.
Review the tool and module identities before execution. Keep the environment
offline and use only synthetic fixtures. The comparison deliberately refuses
to overwrite a prior samples file. Use a fresh worktree for a new campaign.

```sh
make storage-preflight
python3 tools/wasm-pilot/build.py
shasum -a 256 .tools/wasm/parser.wasm .tools/wasm/pilot
export PILOT_HASH=f1c6d7c56f0a0f6f71f43e5fe1087f49ce4d824ec1c28624ef3d4451c23852ce
GOMAXPROCS=4 GOMEMLIMIT=200MiB .tools/wasm/pilot -test.run '^TestPilot(Parity|Catalog)$' -test.v -test.timeout=60s
python3 -B tools/wasm-pilot/faults.py
python3 -B tools/wasm-pilot/compare.py
python3 tools/wasm-pilot/report.py .tools/wasm/samples.csv
```

Stop at any failed step. Preserve partial samples for diagnosis. A different
module digest needs fresh review. Do not update the pin merely to run the tool.
The report also works offline on the [recorded samples](../../docs/research/wasm-feed-samples.csv).

## Research dependency decision

Cam approved this host-only tool choice for the experiment. The standard Go
toolchain lacks a general Wasm engine. Installed Node provides V8 without
adding Go modules or a package install. Zig supplies a freestanding compiler
and linker. This adds process startup, IPC and a second parser to maintain.
No runtime or upstream code is distributed. Zig and Node use MIT licenses
with separate terms for bundled components. Retain upstream notices in their
installations. Cam owns version review before reuse. A new version needs a
new build, digest review, parity tests and measurements. Remove the research
directory to retire the harness. Production adoption would require a separate
dependency decision and OpenBSD evidence.
