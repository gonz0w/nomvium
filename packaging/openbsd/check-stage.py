#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Check the private staging tree against Nomvium's fixed packing lists."""

import os
from pathlib import Path
import re
import stat
import sys


COMMISSION = Path("usr/local/share/nomvium/commissioning.json")


def check_commissioning(path, info):
    # The reviewed source tree is the reference, never a second staged file.
    # Bound the read by that public contract and never print staged contents.
    reference = Path(__file__).with_name(COMMISSION.name).read_bytes()
    if not reference or info.st_size != len(reference):
        raise ValueError("incorrect staged commissioning.json size")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as staged:
        if (not os.path.samestat(info, os.fstat(staged.fileno()))
                or staged.read(len(reference) + 1) != reference
                or not os.path.samestat(info, path.lstat())):
            raise ValueError("staged commissioning.json differs from source")


def packing_list(path):
    expected = {}
    mode = None
    for line in path.read_text().splitlines():
        if not line or line in {"@owner root", "@group wheel", "@conflict nsd-*"}:
            continue
        if line.startswith("@mode "):
            value = line.removeprefix("@mode ")
            if not re.fullmatch(r"0[0-7]{3}", value):
                raise ValueError(f"invalid packing-list mode: {value}")
            mode = int(value, 8)
            continue
        directory = line.startswith("@dir ")
        parts = line.removeprefix("@dir ").split("/")
        if mode is None or any(
            part in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.-]+", part)
            for part in parts
        ):
            raise ValueError(f"invalid packing-list entry: {line}")
        member = Path("usr", "local", *parts)
        if member in expected:
            raise ValueError(f"duplicate packing-list member: {member}")
        expected[member] = (directory, mode)

    if not expected:
        raise ValueError("empty packing list")
    for member in tuple(expected):
        for parent in member.parents:
            if parent == Path("."):
                break
            if not expected.setdefault(parent, (True, None))[0]:
                raise ValueError(f"packing-list parent is not a directory: {parent}")
    return expected


def check_stage(stage, expected):
    if not stat.S_ISDIR(stage.lstat().st_mode):
        raise ValueError("stage must be a directory")

    def visit(relative):
        with os.scandir(stage / relative) as entries:
            for entry in entries:
                member = relative / entry.name
                if member not in expected:
                    raise ValueError(f"unexpected staged member: {member}")
                directory, mode = expected.pop(member)
                info = entry.stat(follow_symlinks=False)
                if directory and not stat.S_ISDIR(info.st_mode):
                    raise ValueError(f"staged member must be a directory: {member}")
                if not directory and not stat.S_ISREG(info.st_mode):
                    raise ValueError(f"staged member must be a regular file: {member}")
                if not directory and info.st_nlink != 1:
                    raise ValueError(f"staged member must have a single link: {member}")
                if mode is not None and stat.S_IMODE(info.st_mode) != mode:
                    raise ValueError(f"incorrect staged mode for {member}: expected {mode:04o}")
                if directory:
                    visit(member)
                elif member == COMMISSION:
                    check_commissioning(stage / member, info)

    visit(Path("."))
    if expected:
        raise ValueError(f"missing staged member: {min(expected)}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: check-stage.py PLIST STAGE")
    try:
        check_stage(Path(sys.argv[2]), packing_list(Path(sys.argv[1])))
    except (OSError, ValueError) as exc:
        sys.exit(f"package stage refused: {exc}")
