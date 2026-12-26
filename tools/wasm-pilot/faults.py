# SPDX-License-Identifier: BSD-3-Clause
"""Exercise bridge rejection and V8 limits on synthetic fixtures only."""
import hashlib
import subprocess
from compare import ENV, ROOT

node = ["node", "--max-old-space-size=96"]
bridge = node + ["tools/wasm-pilot/bridge.mjs"]
guest = ROOT / "parser.wasm"


def refused(path, digest, message):
    proc = subprocess.run([*bridge, path, digest], input=b"", capture_output=True, env=ENV, timeout=5)
    if not proc.returncode or message not in proc.stderr or proc.stdout:
        raise RuntimeError("unexpected admission result")


refused(guest, "0" * 64, b"guest identity")
# Minimal module with one imported function x.y, type () -> ().
imported = ROOT / "import-test.wasm"
imported.write_bytes(bytes.fromhex("0061736d01000000 010401600000 020701017801790000"))
refused(imported, hashlib.sha256(imported.read_bytes()).hexdigest(), b"imports denied")
subprocess.run(node + ["-e", """
const bytes = require('node:fs').readFileSync('.tools/wasm/parser.wasm');
const {memory} = new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports;
require('node:assert').throws(() => memory.grow(1), RangeError);
"""], env=ENV, timeout=5, check=True)
# Export f() with either unreachable or an endless loop. Require confirmed
# startup before attributing a timeout to the running guest.
prefix = "0061736d010000000104016000000302010007050101660000"
for body, trap in [("0a05010300000b", True), ("0a0901070003400c000b0b", False)]:
    script = """
const bytes = Buffer.from(process.argv[1], 'hex');
const {f} = new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports;
require('node:fs').writeSync(1, 'ready');
f();
"""
    try:
        proc = subprocess.run(node + ["-e", script, prefix + body], capture_output=True, env=ENV, timeout=1)
    except subprocess.TimeoutExpired as exc:
        if trap or exc.stdout != b"ready":
            raise
    else:
        if not trap or proc.stdout != b"ready" or b"RuntimeError: unreachable" not in proc.stderr:
            raise RuntimeError("unexpected guest exit")
print("digest, import, memory growth, trap and timeout controls passed")
