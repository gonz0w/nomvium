#!/usr/bin/env python3
"""Offline patch preparation and portable module/parser tests; never run NSD."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile


HERE = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(archive, destination):
    manifest = json.loads((HERE / "manifest.json").read_text())
    for line in (HERE / "nsd-4.15.2.patch").read_text().splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            if line != line.rstrip(" \t"):
                raise ValueError("patch addition has trailing whitespace")
    if sha(archive) != manifest["archive_sha256"] or destination.exists():
        raise ValueError("wrong retained archive or nonfresh destination")
    # The exact authenticated archive is required before inspecting/extracting.
    with tarfile.open(archive, "r:gz") as source:
        members = source.getmembers()
        if len(members) > 400 or sum(m.size for m in members) > 8 * 1024 * 1024:
            raise ValueError("archive bounds")
        for member in members:
            path = Path(member.name)
            if path.is_absolute() or ".." in path.parts or not (
                member.isfile() or member.isdir()
            ):
                raise ValueError("unsupported archive member")
        destination.mkdir(parents=True)
        source.extractall(destination, filter="data")
    work = destination / "nsd-4.15.2"
    for row in manifest["files"]:
        if sha(work / row["file"]) != row["pre_sha256"]:
            raise ValueError("preimage mismatch")
    subprocess.run(
        ["/usr/bin/patch", "-s", "-p1", "-F0", "-i", str(HERE / "nsd-4.15.2.patch")],
        cwd=work,
        check=True,
    )
    for row in manifest["files"]:
        if sha(work / row["file"]) != row["post_sha256"]:
            raise ValueError("postimage mismatch")
    for name in ("nomvium-completion.c", "nomvium-completion.h"):
        shutil.copyfile(HERE / name, work / name)
    print("exact retained archive and patch pre/postimages verified")


def unit(work, evidence):
    # Caller must configure/build the parser library with documented compile-only
    # cross mode. No test executes a produced NSD/control/validator executable.
    manifest = json.loads((HERE / "manifest.json").read_text())
    for row in manifest["files"]:
        if sha(work / row["file"]) != row["post_sha256"]:
            raise ValueError("tested source differs from patch")
    for name in ("nomvium-completion.c", "nomvium-completion.h"):
        if sha(work / name) != sha(HERE / name):
            raise ValueError("tested module differs")
    evidence.mkdir(parents=True)
    fixture = evidence / "fixtures"
    fixture.mkdir()
    temporary = evidence / "compiler-temporary"
    temporary.mkdir()
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG")}
    env["TMPDIR"] = str(temporary)
    base = [
        "/usr/bin/cc", "-std=c11", "-O0", "-g", "-I" + str(HERE),
        "-I" + str(work / "simdzone/include"),
        "-I/opt/homebrew/opt/openssl@3/include",
    ]
    commands = [
        base + ["-Dfstat=nv_fixture_fstat", "-c", str(HERE / "nomvium-completion.c"),
                "-o", str(evidence / "completion.o")],
        base + [str(HERE / "completion-test.c"), str(evidence / "completion.o"),
                str(work / "simdzone/libzone.a"),
                "-L/opt/homebrew/opt/openssl@3/lib",
                "-Wl,-rpath,/opt/homebrew/opt/openssl@3/lib", "-lcrypto",
                "-o", str(evidence / "completion-test")],
        [str(evidence / "completion-test"), str(fixture)],
    ]
    for command in commands:
        subprocess.run(command, check=True, env=env)
    print("actual module and captured parser tests passed; native gates unrun")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("archive", type=Path)
    p.add_argument("destination", type=Path)
    p = sub.add_parser("unit")
    p.add_argument("work", type=Path)
    p.add_argument("evidence", type=Path)
    args = parser.parse_args()
    if args.mode == "prepare":
        prepare(args.archive.resolve(), args.destination.resolve())
    else:
        unit(args.work.resolve(), args.evidence.resolve())


if __name__ == "__main__":
    main()
