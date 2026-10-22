#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Compile source; run intercepted entry/descriptor/pledge/limit tests."""
import os
from pathlib import Path
import subprocess
import sys

source = Path(__file__).resolve().parent
out = Path(sys.argv[1]).resolve()
out.mkdir(mode=0o700)  # Fresh retained outputs, no historical replacement.
env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "TMPDIR")}
cc = ["/usr/bin/cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
      "-Wno-deprecated-declarations", "-I" + str(source)]
commands = [
    cc + [str(source / n) for n in ("entry.c", "system.c", "main.c")]
    + ["-o", str(out / "nomvium-entry-unqualified")],
    cc + ["-include", str(source / "system-fixture.h"),
          "-Dgetrlimit=nv_fixture_getrlimit", "-Dsetrlimit=nv_fixture_setrlimit",
          "-c", str(source / "system.c"), "-o", str(out / "system-fixture.o")],
    cc + [str(source / "entry.c"), str(source / "entry-test.c"),
          str(out / "system-fixture.o"), "-o", str(out / "entry-synthetic-test")],
    [str(out / "entry-synthetic-test")],
]
for command in commands:
    subprocess.run(command, env=env, check=True, timeout=30)
print("unqualified production entry linked but never executed")
