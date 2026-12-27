#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Check trusted local build outputs for role and target drift without execution."""

import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
MODULE = "github.com/gonz0w/nomvium"
ROLES = {
    "libexec/nomvium-publisher": "nomvium_publisher",
    "libexec/nomvium-filter-publisher": "nomvium_publisher",
    "libexec/nomvium-publication-enroll": "nomvium_publisher",
    "libexec/nomvium-management": None,
    "libexec/nomvium-filter-management": None,
    "libexec/nomvium-feed-updater": "nomvium_filter_source",
    "libexec/nomvium-commission": None,
    "sbin/nomvium-admin": None,
}
# The resolver owner ships with the guarded-startup appliance. Select the
# reviewed role from the source inventory, never from files found in staging.
OWNER = "libexec/nomvium-resolver-owner"
if OWNER in Path(__file__).with_name("PLIST").read_text().splitlines():
    ROLES[OWNER] = None

TARGETS = {"amd64": (62, "GOAMD64", "v1"), "arm64": (183, "GOARM64", "v8.0")}


def check_image(path, member, arch):
    machine, feature, baseline = TARGETS[arch]
    # ELF64, little-endian, current version, OpenBSD, ET_EXEC, e_machine.
    with path.open("rb") as image:
        header = image.read(20)
    if (header[:8] != b"\x7fELF\x02\x01\x01\x0c"
            or header[16:] != bytes((2, 0, machine, 0))):
        raise ValueError("wrong ELF target")

    result = subprocess.run(
        [ROOT / ".tools/go/bin/go", "version", "-m", "-json", path],
        env={**os.environ, "GOENV": "off", "GOFLAGS": "", "GOTOOLCHAIN": "local",
             "GOWORK": "off", "GOPROXY": "off", "GOSUMDB": "off"},
        capture_output=True, check=True, timeout=30,
    )
    info = json.loads(result.stdout)
    version = (ROOT / ".go-version").read_text().strip()
    if (info["GoVersion"] != "go" + version
            or info["Path"] != MODULE + "/cmd/" + Path(member).name
            or info["Main"]["Path"] != MODULE):
        raise ValueError("wrong Go command or toolchain")

    expected = {
        "-buildmode": "exe", "-compiler": "gc", "-trimpath": "true",
        "CGO_ENABLED": "0", "GOARCH": arch, "GOOS": "openbsd", feature: baseline,
    }
    if ROLES[member]:
        expected["-tags"] = ROLES[member]
    settings = info["Settings"]
    if (len(settings) != len(expected)
            or {row["Key"]: row["Value"] for row in settings} != expected):
        raise ValueError("wrong Go build settings")


def main(args):
    if len(args) not in (2, 3) or args[0] not in TARGETS:
        sys.exit("usage: check-go-images.py ARCH PREFIX | ARCH IMAGE MEMBER")
    arch, path = args[0], Path(args[1])
    if len(args) == 3:
        if args[2] not in ROLES:
            sys.exit("unknown package role")
        images = {args[2]: path}
    else:
        images = {member: path / member for member in ROLES}
    for member, image in images.items():
        try:
            check_image(image, member, arch)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            sys.exit(f"package image refused: {member} for OpenBSD/{arch}")


if __name__ == "__main__":
    main(sys.argv[1:])
