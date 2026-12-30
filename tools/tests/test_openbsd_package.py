# SPDX-License-Identifier: BSD-3-Clause
"""Pure source-bound package/commission consistency; no build or package tools."""
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "packaging/openbsd"


class OpenBSDPackageTests(unittest.TestCase):
    def test_closed_package_member_and_runtime_dependency_contract(self):
        members = set()
        for line in (PACK / "PLIST").read_text().splitlines():
            if line and not line.startswith("@"):
                members.add("/usr/local/" + line)
        expected = {
            "/usr/local/libexec/nomvium-entry",
            "/usr/local/libexec/nomvium-publisher",
            "/usr/local/libexec/nomvium-filter-publisher",
            "/usr/local/libexec/nomvium-publication-enroll",
            "/usr/local/libexec/nomvium-management",
            "/usr/local/libexec/nomvium-resolver-owner",
            "/usr/local/libexec/nomvium-setup",
            "/usr/local/libexec/nomvium-filter-management",
            "/usr/local/libexec/nomvium-feed-updater",
            "/usr/local/libexec/nomvium-commission",
            "/usr/local/sbin/nomvium-admin",
            "/usr/local/share/nomvium/commissioning.json",
            "/usr/local/share/doc/nomvium/LICENSE",
            "/usr/local/share/doc/nomvium/LICENSE.Go",
            "/usr/local/share/doc/nomvium/PATENTS.Go",
        }
        expected.update("/usr/local/share/doc/nomvium/" + notice + ".Go-x-" + module
                        for notice in ["LICENSE", "PATENTS"]
                        for module in ["crypto", "net", "sys", "text"])
        self.assertEqual(members, expected)
        targets = set(re.findall(r'"(/usr/[^"\n]+)"',
                                 (ROOT / "native/entry/entry.c").read_text()))
        self.assertEqual(targets - members, {
            "/usr/local/sbin/nsd-checkzone", "/usr/local/sbin/nsd-control",
            "/usr/sbin/unbound-control", "/usr/sbin/unbound",
        })
        self.assertIn("sbin/nsd-control", (PACK / "nsd/PLIST").read_text())
        self.assertIn("sbin/nsd-checkzone", (PACK / "nsd/PLIST").read_text())
        for name in ["PLIST", "nsd/PLIST"]:
            text = (PACK / name).read_text()
            self.assertFalse(re.search(r"^@(exec|unexec|newuser|newgroup|rcscript)", text, re.M))
            self.assertNotIn("/var/db", text)
            self.assertNotIn(".verifier", text)
        self.assertIn("local/nomvium-nsd:=:nomvium-nsd-4.15.2p0", (PACK / "Makefile").read_text())
        self.assertIn("@conflict nsd-*", (PACK / "nsd/PLIST").read_text())

    def test_shared_go_recipe_covers_the_fixed_package_members(self):
        recipe = (PACK / "build-go.sh").read_text()
        roles = re.findall(r"^    build_role (\S+)(?: -tags=(\S+))?$", recipe, re.M)
        members = {
            line for line in (PACK / "PLIST").read_text().splitlines()
            if line.startswith(("libexec/", "sbin/"))
        } - {"libexec/nomvium-entry"}
        self.assertEqual(len(roles), len(members))
        self.assertEqual({name for name, _ in roles}, members)
        self.assertEqual({name: tag for name, tag in roles if tag}, {
            "libexec/nomvium-publisher": "nomvium_publisher",
            "libexec/nomvium-filter-publisher": "nomvium_publisher",
            "libexec/nomvium-publication-enroll": "nomvium_publisher",
            "libexec/nomvium-feed-updater": "nomvium_filter_source",
        })

    def test_appliance_roles_follow_source_inventory(self):
        owner = "libexec/nomvium-resolver-owner"
        setup = "libexec/nomvium-setup"
        for members in ([], [owner + ".other", setup + ".other"], [owner], [setup], [owner, setup]):
            with self.subTest(members=members), mock.patch.object(
                    Path, "read_text", return_value="\n".join(members) + "\n"):
                roles = runpy.run_path(str(PACK / "check-go-images.py"))["ROLES"]
                for member in (owner, setup):
                    self.assertEqual(member in roles, member in members)
                    if member in roles:
                        self.assertIsNone(roles[member])

    def test_go_images_match_each_package_slot_before_archive_creation(self):
        checker = runpy.run_path(str(PACK / "check-go-images.py"))
        recipe = (PACK / "Makefile").read_text()
        self.assertLess(recipe.index("check-stage.py"), recipe.index("check-go-images.py"))
        self.assertLess(recipe.index("check-go-images.py"), recipe.rindex("check-stage.py"))
        self.assertLess(recipe.rindex("check-stage.py"), recipe.index("pkg_create -B"))
        roles = re.findall(r"^    build_role (\S+)(?: -tags=(\S+))?$",
                           (PACK / "build-go.sh").read_text(), re.M)
        self.assertEqual(checker["ROLES"], {name: tag or None for name, tag in roles})
        with tempfile.TemporaryDirectory() as temp:
            prefix = Path(temp)
            module = "github.com/gonz0w/nomvium"
            images = {}
            for member, tag in roles:
                path = prefix / member
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(bytes.fromhex("7f454c460201010c 0000000000000000 02003e00"))
                settings = {
                    "-buildmode": "exe", "-compiler": "gc", "-trimpath": "true",
                    "GOOS": "openbsd", "GOARCH": "amd64", "GOAMD64": "v1", "CGO_ENABLED": "0",
                }
                if tag:
                    settings["-tags"] = tag
                images[path] = {
                    "GoVersion": "go" + (ROOT / ".go-version").read_text().strip(),
                    "Path": module + "/cmd/" + path.name, "Main": {"Path": module},
                    "Settings": [{"Key": k, "Value": v} for k, v in settings.items()],
                }

            def inspect(command, **kwargs):
                self.assertEqual(command[:-1], [ROOT / ".tools/go/bin/go", "version", "-m", "-json"])
                return subprocess.CompletedProcess(command, 0, json.dumps(images[command[-1]]))

            with mock.patch.object(subprocess, "run", side_effect=inspect) as read:
                check = checker["main"]
                check(["amd64", str(prefix)])
                self.assertEqual(read.call_count, len(roles))
                publisher = prefix / "libexec/nomvium-filter-publisher"
                updater = prefix / "libexec/nomvium-feed-updater"
                original = images[publisher]
                settings = original["Settings"]
                for fault, replacement in {
                    "swapped": images[updater],
                    "same tag": images[prefix / "libexec/nomvium-publisher"],
                    "old SDK": dict(original, GoVersion="go1.27.3"),
                    "missing tag": dict(original, Settings=settings[:-1]),
                    "duplicate": dict(original, Settings=settings + settings[:1]),
                    "extra tag": dict(original, Settings=settings[:-1] + [
                        {"Key": "-tags", "Value": "nomvium_publisher,nomvium_linksize"}]),
                    "wrong target": dict(original, Settings=[
                        dict(row, Value="arm64") if row["Key"] == "GOARCH" else row
                        for row in settings]),
                }.items():
                    with self.subTest(fault=fault):
                        images[publisher] = replacement
                        with self.assertRaisesRegex(SystemExit, "nomvium-filter-publisher"):
                            check(["amd64", str(prefix)])
                images[publisher] = original
                read.reset_mock()
                for header in (b"", publisher.read_bytes()[:18] + bytes((183, 0))):
                    publisher.write_bytes(header)
                    with self.assertRaisesRegex(SystemExit, "nomvium-filter-publisher"):
                        check(["amd64", str(publisher), "libexec/nomvium-filter-publisher"])
                read.assert_not_called()

    def test_native_recipe_architectures_have_pinned_go_archives(self):
        pins = json.loads((ROOT / "tools/go-artifacts.json").read_text())
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                pin = pins["artifacts"]["openbsd_" + arch]
                self.assertEqual(pin["url"], f"https://go.dev/dl/{pins['version']}.openbsd-{arch}.tar.gz")
                self.assertRegex(pin["sha256"], r"^[0-9a-f]{64}$")

    def test_native_package_go_preflight_checks_host_and_toolchain_before_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "packaging/openbsd"
            package.mkdir(parents=True)
            script = package / "build-go.sh"
            script.write_bytes((PACK / script.name).read_bytes())
            version = (ROOT / ".go-version").read_text()
            (root / ".go-version").write_text(version)
            sdk = "go version go" + version.strip()
            tools = root / "bin"
            tools.mkdir()
            go = root / ".tools/go/bin/go"
            go.parent.mkdir(parents=True)
            for path, content in (
                (tools / "uname", 'case "$1" in -s) echo "$HOST_OS";; -r) echo 8.0;; -m) echo "$HOST_ARCH";; *) exit 99;; esac'),
                (tools / "id", 'test "$1" = -u && echo "$HOST_UID"'),
                (go, 'test "$1" = version && test "$GOTOOLCHAIN" = local && '
                     'test "$GOENV" = off && test "$GOWORK" = off && test "$GOPROXY" = off '
                     '&& printf "%s\\n" "$SDK_VERSION"'),
            ):
                path.write_text("#!/bin/sh\n" + content + "\n")
                path.chmod(0o755)

            def run(host, arch, uid, sdk, mode="preflight"):
                return subprocess.run(
                    ["sh", str(script), mode],
                    env={**os.environ, "PATH": str(tools) + os.pathsep + os.defpath,
                         "HOST_OS": host, "HOST_ARCH": arch, "HOST_UID": uid, "SDK_VERSION": sdk,
                         "GOTOOLCHAIN": "auto", "GOENV": "inherited", "GOWORK": "inherited"},
                    capture_output=True, text=True, check=False,
                )

            cases = [
                ("OpenBSD", "amd64", "1000", f"{sdk} openbsd/amd64", 0),
                ("OpenBSD", "arm64", "1000", f"{sdk} openbsd/arm64", 0),
                ("OpenBSD", "arm64", "1000", f"{sdk} openbsd/amd64", 77),
                ("OpenBSD", "arm64", "1000", "go version go1.27.4 openbsd/arm64", 77),
                ("OpenBSD", "arm64", "1000", "go version go1.27.3 openbsd/arm64", 77),
                ("OpenBSD", "arm64", "0", f"{sdk} openbsd/arm64", 77),
                ("Darwin", "arm64", "1000", f"{sdk} darwin/arm64", 77),
            ]
            for *host, expected in cases:
                with self.subTest(host=host):
                    result = run(*host)
                    self.assertEqual(result.returncode, expected, result.stderr)
            result = run("OpenBSD", "arm64", "1000", f"{sdk} openbsd/amd64", "stage")
            self.assertEqual(result.returncode, 77, result.stderr)
            self.assertFalse((package / ".source-package").exists())

        recipe = (PACK / "Makefile").read_text()
        self.assertLess(recipe.index("sh ./build-go.sh preflight"), recipe.index('mkdir '))

    def test_both_package_recipes_check_the_closed_stage_before_archive_creation(self):
        for recipe in (PACK / "Makefile", PACK / "nsd/Makefile"):
            with self.subTest(recipe=recipe):
                text = recipe.read_text()
                guard = "check-stage.py' PLIST '${STAGE}'"
                self.assertIn(guard, text)
                self.assertLess(text.rindex("install -m "), text.index(guard))
                self.assertLess(text.index(guard), text.index("pkg_create -B"))
                self.assertRegex(text, r"(?m)^PACKAGE= nomvium[-.a-z0-9]+\.tgz$")
                output = "'${WORK}/${PACKAGE}'"
                command = text.split("pkg_create -B", 1)[1].splitlines()[0]
                self.assertIn(' -A "$$(uname -m)" ', command)
                self.assertTrue(command.endswith(output))
                self.assertIn("@test -s " + output, text)

    def test_closed_stage_rejects_member_type_mode_and_inventory_drift(self):
        contract = (PACK / "commissioning.json").read_bytes()
        changed_role = contract.replace(b"nonroot", b"root   ", 1)
        self.assertNotEqual(changed_role, contract)
        self.assertEqual(len(changed_role), len(contract))
        altered_contracts = {
            "changed-role": changed_role,
            "truncated": contract[:-1],
            "appended-input": contract + b"synthetic-site-input",
            "empty-contract": b"",
        }
        for plist in (PACK / "PLIST", PACK / "nsd/PLIST"):
            cases = [
                ("none", ""),
                ("missing", "missing"),
                ("extra", "unexpected"),
                ("file-mode", "mode"),
                ("dir-mode", "mode"),
                ("symlink", "regular file"),
                ("hardlink", "single link"),
                ("prefix-symlink", "directory"),
            ]
            if plist == PACK / "PLIST":
                cases.extend((fault, "commissioning.json") for fault in altered_contracts)
            for fault, diagnostic in cases:
                with self.subTest(plist=plist, fault=fault), tempfile.TemporaryDirectory() as temp:
                    stage = Path(temp) / "stage"
                    prefix = stage / "usr/local"
                    source = plist.read_text().splitlines()
                    directories = [prefix / line[5:] for line in source if line.startswith("@dir ")]
                    files = [prefix / line for line in source if not line.startswith("@")]
                    for path in directories:
                        path.mkdir(parents=True)
                        path.chmod(0o755)
                    for path in files:
                        path.parent.mkdir(parents=True, exist_ok=True)
                        if path == prefix / "share/nomvium/commissioning.json":
                            path.write_bytes(altered_contracts.get(fault, contract))
                        else:
                            path.write_text("fixture")
                        path.chmod(0o444 if path.is_relative_to(prefix / "share") else 0o555)
                    first = files[0]
                    if fault == "missing":
                        first.unlink()
                    elif fault == "extra":
                        (prefix / "unexpected").touch()
                    elif fault == "file-mode":
                        first.chmod(0o755)
                    elif fault == "dir-mode":
                        directories[0].chmod(0o700)
                    elif fault == "symlink":
                        first.unlink()
                        first.symlink_to(files[1])
                    elif fault == "hardlink":
                        os.link(first, Path(temp) / "other-link")
                    elif fault == "prefix-symlink":
                        moved = Path(temp) / "moved"
                        prefix.rename(moved)
                        prefix.symlink_to(moved)

                    result = subprocess.run(
                        [sys.executable, str(PACK / "check-stage.py"), str(plist), str(stage)],
                        capture_output=True, text=True, check=False,
                    )
                    if diagnostic:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(diagnostic, result.stderr)
                        self.assertNotIn("synthetic-site-input", result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)

    def test_commission_prepared_is_not_dns_or_filter_acknowledgement(self):
        contract = json.loads((PACK / "commissioning.json").read_text())
        self.assertEqual(contract["schema"], "nomvium-commission/1")
        self.assertEqual(contract["argv"], [])
        self.assertEqual(contract["success_stdout"], "NOMVIUM-COMMISSION/1 PREPARED\n")
        self.assertEqual(contract["entry"], "/usr/local/libexec/nomvium-commission")
        self.assertEqual(len(contract["inputs"]), 4)
        self.assertEqual({
            x["path"]: (x["owner"], x["mode"], x["maximum_bytes"])
            for x in contract["inputs"]
        }, {
            "/var/db/nomvium-management/admin.verifier": ("management UID", "0600", 4096),
            "/etc/nomvium/owner.policy": ("root", "0644", 8192),
            "/etc/nomvium/owner.initial": ("root", "0644", 65536),
            "/var/db/nomvium-management/owner.lock": ("management UID", "0600", 0),
        })
        self.assertEqual(contract["output"]["path"], "/var/db/nomvium-management/owner.state")
        self.assertNotIn("native.state", contract["output"]["path"])
        self.assertNotIn("filter.state", contract["output"]["path"])
        source = (ROOT / "internal/adminauth/commission.go").read_text()
        self.assertIn("const freshCommissionNativeQualified = false", source)
        self.assertIn("StartBootstrap()", source)
        self.assertIn("EnrollReviewState()", source)
