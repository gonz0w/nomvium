"""Exercise the real CLI with disposable copies, synthetic output and a private HOME."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
POLICY = """runner = "tools/run_retained.py"
keep = 2
budget_bytes = 16000000
peak_bytes = 1000000
reserve_bytes = 1000000
"""


class RunnerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.root = self.base / "checkout"
        tools = self.root / "tools"
        tools.mkdir(parents=True)
        self.policy = self.root / "retention.toml"
        self.policy.write_text(POLICY)
        for name in ("retention.py", "storage_guard.py", "run_retained.py"):
            shutil.copyfile(HERE / name, tools / name)
        self.script = tools / "run_retained.py"
        self.options = dict(env=dict(os.environ, HOME=str(self.home), FIXTURE="value"),
                            cwd=self.base, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def command(self, code, group="reader"):
        return [sys.executable, "-B", str(self.script), group, "--",
                sys.executable, "-B", "-c", code, "private-argument"]

    def check(self, code="print('pass')", status=0, group="reader"):
        p = subprocess.run(self.command(code, group), timeout=12, **self.options)
        self.assertEqual(p.returncode, status, p.stderr)
        return p

    def reports(self, group="reader"):
        ledger, = [p for p in self.home.rglob("cycles.json")
                   if any(r["suite"] == group for r in json.loads(p.read_bytes())["state"]["reports"])]
        self.store = ledger.parent
        self.assertEqual(self.store.stat().st_mode & 0o077, 0)
        self.assertNotIn("private-argument", ledger.read_text())
        return json.loads(ledger.read_bytes())["state"]["reports"]

    def legacy(self, suite="reader"):
        # Construct a real v1 ledger with the old limits and a prior retirement.
        setup = """
import os, tomllib
import run_retained as runner
import retention as rt
group = dict(suite="reader", platform=os.uname().sysname, arch=os.uname().machine,
             command="nomvium/reader")
policy = tomllib.loads(open("retention.toml").read())
policy.pop("runner")
policy["keep"] = 3
store = runner.prepare(group, policy)
group["suite"] = %r
for code in (17, 0, 0, 0, 0, 0, -15):
    def execute(log, scratch):
        log.write(b"diagnostic")
        return code
    result = rt.run(store, execute, source="fixture", policy=policy, **group)
    if code == 0 and len(rt.inspect(store)["reports"]) == 2:
        rt.set_hold(store, result["id"], True, "investigation")
rt.retire(store, rt.inspect(store)["plan"])
""" % suite
        subprocess.run([sys.executable, "-B", "-c", "import sys; sys.path.insert(0,'tools')\n" + setup],
                       cwd=self.root, env=self.options["env"], check=True, timeout=10)
        return self.reports(suite)

    def migrate(self, status=0):
        p = subprocess.run([sys.executable, "-B", str(self.script), "--migrate", "reader"],
                           timeout=10, **self.options)
        self.assertEqual(p.returncode, status, p.stderr)
        if status == 0:
            return json.loads(p.stderr.removeprefix(b"retention "))

    def test_explicit_migration_preserves_receipts_holds_and_window(self):
        rows = self.legacy()
        self.check("open('started','w').close()", 125)
        self.assertFalse((self.base / "started").exists())
        receipt = self.migrate()
        self.assertEqual((receipt["previous_keep"], receipt["keep"]), (3, 2))
        self.assertEqual(receipt["retired"], [rows[3]["id"]])
        rows[3]["retired"] = True
        self.assertEqual(self.reports(), rows)
        self.assertEqual(self.migrate()["retired"], [])
        self.check()
        self.assertEqual([i for i, row in enumerate(self.reports()) if row["retired"]], [2, 3, 4])
        for i in (0, 1, 6):
            self.assertEqual((self.store / (rows[i]["id"] + ".log")).read_bytes(), b"diagnostic")

    def test_migration_rejects_foreign_suite(self):
        rows = self.legacy("writer")
        self.migrate(125)
        self.assertEqual(self.reports("writer"), rows)

    def test_migration_refuses_drift_before_rebinding(self):
        rows = self.legacy()
        ledger = self.store / "cycles.json"
        before = ledger.read_bytes()
        self.policy.write_text(POLICY.replace("16000000", "17000000"))
        self.migrate(125)
        self.assertEqual(ledger.read_bytes(), before)
        self.policy.write_text(POLICY)
        (self.store / (rows[0]["id"] + ".log")).write_bytes(b"DIAGNOSTIC")
        self.migrate(125)
        self.assertEqual(ledger.read_bytes(), before)
        self.assertTrue((self.store / (rows[3]["id"] + ".log")).exists())

    def simulate_remount(self, change=None):
        # Only the disposable fixture is given a synthetic earlier device.
        self.check("print(1234); raise SystemExit(17)", 17)
        for _ in range(3):
            self.check()
        original = self.reports()
        ledger = self.store / "cycles.json"
        packet = json.loads(ledger.read_bytes())
        state = packet["state"]
        state["directory"][0] += 1
        for row in state["reports"]:
            row["file"][0] += 1
        if change:
            change(state)
        encoded = json.dumps(state, sort_keys=True, separators=(",", ":")).encode()
        packet["checksum"] = hashlib.sha256(encoded).hexdigest()
        ledger.write_text(json.dumps(packet))
        return original

    def reconcile(self, *args, status=0):
        p = subprocess.run([sys.executable, "-B", str(self.script), "--reconcile-device",
                            "reader", *args], timeout=10, **self.options)
        self.assertEqual(p.returncode, status, p.stderr)
        if status == 0:
            return json.loads(p.stdout)

    def test_device_reconciliation_requires_preview_and_preserves_history(self):
        original = self.simulate_remount()
        ledger = self.store / "cycles.json"
        before = ledger.read_bytes()
        self.check("open('started','w').close()", 125)
        self.assertFalse((self.base / "started").exists())
        preview = self.reconcile()
        self.assertFalse(preview["applied"])
        self.assertEqual(preview["held"], [original[0]["id"]])
        self.reconcile("--apply", "bad", status=125)
        self.assertEqual(ledger.read_bytes(), before)
        receipt = self.reconcile("--apply", preview["plan"])
        self.assertEqual(receipt, dict(preview, applied=True))
        original[1]["file"][0] += 1  # retired history keeps its original device
        self.assertEqual(self.reports(), original)
        self.reconcile("--apply", preview["plan"], status=125)
        self.check()
        self.assertEqual(self.reports()[0], original[0])

    def test_device_reconciliation_rechecks_lock_plan_inventory_and_held_bytes(self):
        rows = self.simulate_remount()
        ledger = self.store / "cycles.json"
        before = ledger.read_bytes()
        fd = os.open(self.store, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.reconcile(status=125)
        finally:
            os.close(fd)
        preview = self.reconcile()
        ledger.write_bytes(before)
        self.reconcile("--apply", preview["plan"], status=125)
        preview = self.reconcile()
        extra = self.store / "unknown"
        extra.touch()
        self.reconcile("--apply", preview["plan"], status=125)
        extra.unlink()
        held = self.store / (rows[0]["id"] + ".log")
        held.write_bytes(b"x" * held.stat().st_size)
        self.reconcile("--apply", preview["plan"], status=125)
        self.assertEqual(ledger.read_bytes(), before)

    def test_device_reconciliation_refuses_other_identity_changes(self):
        self.simulate_remount(lambda s: s["directory"].__setitem__(1, 0))
        self.reconcile(status=125)

    def test_window_holds_and_cleanup(self):
        p = self.check("import os,sys; print(os.environ['FIXTURE']); "
                       "print('problem', file=sys.stderr); sys.exit(17)", 17)
        self.assertEqual(p.stdout, b"value\n")
        self.assertEqual(p.stderr, b"problem\n")
        self.check(group="writer")
        for _ in range(3):
            p = self.check()
        rows = self.reports()
        self.assertEqual(len(rows), 4)
        self.assertEqual([i for i, r in enumerate(rows) if r["retired"]], [1])
        self.assertEqual([r["exit_code"] for r in rows if r["hold"]], [17])
        self.assertIn(rows[1]["id"].encode(), p.stderr)
        self.assertEqual({p.name for p in self.store.iterdir()},
                         {"cycles.json"} | {r["id"] + ".log" for r in rows if not r["retired"]})
        self.assertIn(b"problem", (self.store / (rows[0]["id"] + ".log")).read_bytes())
        self.assertEqual(list(self.root.rglob("__pycache__")), [])
        writer, = self.reports("writer")
        self.assertFalse(writer["retired"])

    def test_capacity_and_binding_stop_before_child(self):
        for policy in (POLICY.replace("16000000", "1000000"),
                       POLICY.replace("keep = 2", "keep = 3"),
                       POLICY.replace("run_retained.py", "other.py")):
            self.policy.write_text(policy)
            self.check("open('started','w').close()", 125)
            self.assertFalse((self.base / "started").exists())

    def test_interrupt_does_not_evict_or_leave_writer(self):
        for _ in range(2):
            self.check()
        code = "import os,time; print(os.getpid(),flush=True); time.sleep(30)"
        with subprocess.Popen(self.command(code), **self.options) as p:
            try:
                import selectors
                with selectors.DefaultSelector() as ready:
                    ready.register(p.stdout, selectors.EVENT_READ)
                    self.assertTrue(ready.select(timeout=5))
                child = int(p.stdout.readline())
                self.check("open('started','w').close()", 125)
                self.assertFalse((self.base / "started").exists())
                self.check(group="other")
                p.terminate()
                _, err = p.communicate(timeout=8)
                self.assertEqual(p.returncode, 143, err)
                with self.assertRaises(ProcessLookupError):
                    os.kill(child, 0)
            finally:
                if p.poll() is None:
                    p.kill()
        self.check("raise SystemExit(130)", 130)
        rows = self.reports()
        self.assertEqual([r["result"] for r in rows if r["hold"]], ["interrupted"] * 2)
        self.assertEqual(len(list(self.store.iterdir())), 5)
        self.assertFalse(any(r["retired"] for r in rows))

    def test_changed_log_stops_retirement(self):
        for _ in range(2):
            self.check()
        first = self.reports()[0]["id"]
        log = self.store / (first + ".log")
        log.write_bytes(b"edit\n")
        self.check(status=125)
        self.assertEqual(log.read_bytes(), b"edit\n")
        self.assertFalse(any(r["retired"] for r in self.reports()))

    def test_preserve_outer_supervisor_group(self):
        p = self.check("import os; print(os.getpgrp())")
        self.assertEqual(int(p.stdout), os.getpgrp())

    def test_capture_limit_preserves_forwarding_cleanup_and_failure(self):
        exact = self.check("print('x' * 1000000, end='')")
        self.assertEqual(len(exact.stdout), 1000000)
        for status in (0, 17):
            with self.subTest(status=status):
                command = ("import sys; print('x' * 1500000, end='', flush=True); "
                           "print('cleanup complete', file=sys.stderr); "
                           f"sys.exit({status})")
                result = self.check(command, status or 125)
                self.assertEqual(len(result.stdout), 1500000)
                self.assertIn(b"cleanup complete", result.stderr)
                self.assertIn(b"log truncated", result.stderr)
                row = self.reports()[-1]
                self.assertEqual(row["exit_code"], status or 125)
                self.assertTrue(row["hold"])
                content = (self.store / (row["id"] + ".log")).read_bytes()
                self.assertEqual(len(content), 1000000)
                self.assertTrue(content.endswith(b"[log truncated]\n"))

    def test_project_across_checkouts_and_late_hold(self):
        self.check()
        first = self.reports()[0]["id"]
        hold = ("import retention as rt,sys; "
                "rt.set_hold(sys.argv[1],sys.argv[2],True,'review requested')")
        subprocess.run([sys.executable, "-B", "-c", hold, str(self.store), first],
                       cwd=HERE, check=True, timeout=8)
        second = self.base / "second"
        shutil.copytree(self.root, second)
        self.script = second / "tools" / self.script.name
        for _ in range(3):
            self.check()
        rows = self.reports()
        self.assertEqual([r["id"] for r in rows if r["hold"]], [first])
        self.assertEqual([i for i, r in enumerate(rows) if r["retired"]], [1])

    def test_shared_budget(self):
        self.check()
        self.reports()
        # Simulate another suite consuming the project budget.
        extra = self.store.parent / "other"
        extra.mkdir(mode=0o700)
        blob = extra / "held.log"
        blob.write_bytes(b"z" * 15_100_000)
        self.check("open('started','w').close()", 125)
        self.assertFalse((self.base / "started").exists())
        self.assertEqual(blob.stat().st_size, 15_100_000)


if __name__ == "__main__":
    unittest.main()
