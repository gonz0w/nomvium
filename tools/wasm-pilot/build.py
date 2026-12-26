# SPDX-License-Identifier: BSD-3-Clause
"""Run from the repository root after storage preflight. No product edits."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

out = Path(".tools/wasm").resolve()
out.mkdir(exist_ok=True)
src = Path("tools/wasm-pilot")
pkg = Path("internal/filtering").resolve()
feeds = (pkg / "feeds.go").read_bytes()
if hashlib.sha256(feeds).hexdigest() != "8aca5f7d4ce5e0062f3996dd0cb5b4f32a0f2c31aeb13f035c87bcb52652d397":
    raise SystemExit("review the Prepare splice against the changed source")
# Keep Prepare intact. Compile a second copy in the test overlay with only
# the parser changed. Both use the same native framing, sort and staging.
body = feeds.decode().split("func Prepare(", 1)[1]
start = body.index("line, ok, err := l.next()")
end = body.index("for _, name := range parsed", start)
body = body[:start] + """var ok bool
            var err error
            parsed, ok, err = p.next(l, in.Source.Format)
            if err != nil { return empty, err }
            if !ok { break }
            """ + body[end:]
test = out / "pilot_test.go"
test.write_text((src / "host.go.in").read_text() + "\nfunc (p *peer) prepare(" + body)
overlay = out / "overlay.json"
overlay.write_text(json.dumps({"Replace": {str(pkg / "pilot_test.go"): str(test),
    str(pkg / "embedded_test.go"): str((src / "embedded.go.in").resolve())}}))
env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(out / "zig"), ZIG_LOCAL_CACHE_DIR=str(out / "local"),
           GOTOOLCHAIN="local", GOENV="off", TMPDIR=str(out))
subprocess.run(["zig", "cc", "-target", "wasm32-freestanding", "-O2", "-nostdlib",
                "-Wl,--no-entry", "-Wl,--export-memory", "-Wl,--initial-memory=1048576",
                "-Wl,--max-memory=1048576", "-Wl,-z,stack-size=65536",
                "-Wl,--export=parse", "-Wl,--export=input", "-Wl,--export=output",
                "-Wl,--strip-all", str(src / "parser.c"), "-o", str(out / "parser.wasm")],
               check=True, env=env)
subprocess.run(["sh", "tools/go.sh", "test", "-modfile=tools/wasm-pilot/bench.mod", "-c", "-pgo=off", "-overlay", str(overlay),
                "-o", str(out / "pilot"), "./internal/filtering"], check=True, env=env)
