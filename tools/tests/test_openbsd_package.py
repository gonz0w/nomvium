# SPDX-License-Identifier: BSD-3-Clause
"""Pure source-bound package/commission consistency; no build or package tools."""
import json
from pathlib import Path
import re
import unittest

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
            "/usr/sbin/unbound-control",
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

    def test_commission_prepared_is_not_dns_or_filter_acknowledgement(self):
        contract = json.loads((PACK / "commissioning.json").read_text())
        self.assertEqual(contract["schema"], "nomvium-commission/1")
        self.assertEqual(contract["argv"], [])
        self.assertEqual(contract["success_stdout"], "NOMVIUM-COMMISSION/1 PREPARED\n")
        self.assertEqual({x["path"] for x in contract["inputs"]}, {
            "/var/db/nomvium-management/admin.verifier", "/etc/nomvium/owner.policy",
            "/etc/nomvium/owner.initial", "/var/db/nomvium-management/owner.lock",
        })
        self.assertEqual(contract["output"]["path"], "/var/db/nomvium-management/owner.state")
        self.assertNotIn("native.state", contract["output"]["path"])
        self.assertNotIn("filter.state", contract["output"]["path"])
        source = (ROOT / "internal/adminauth/commission.go").read_text()
        self.assertIn("const freshCommissionNativeQualified = false", source)
        self.assertIn("StartBootstrap()", source)
        self.assertIn("EnrollReviewState()", source)
