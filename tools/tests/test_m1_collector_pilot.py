# SPDX-License-Identifier: BSD-3-Clause
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import m1_collector_pilot as pilot


class CollectorPilotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.classes = pilot.load_classes()

    def test_maximum_occupancy_and_storage_reservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            writer = pilot.ChunkWriter(path)
            self.assertEqual(pilot.collect("maximum", writer, self.classes), 1000)
            receipt = pilot.readback(path, writer.chunks, "maximum", self.classes)
            self.assertEqual(receipt["outcomes"], {"ok": 2048})
            timing = receipt["synthetic_timing"]
            self.assertEqual(timing["minutes"], [timing["whole"]])
            self.assertEqual(timing["whole"]["aggregate"]["successful_latency_us"],
                             dict.fromkeys(("p50", "p95", "p99", "max"), 1_999_999))
            self.assertEqual(receipt["capture_bytes"], 2048 * (512 + 4096 + 17))
            self.assertLessEqual(receipt["largest_chunk"], 256 * 1024)
            self.assertGreater(writer.chunks, 1)
            plan = pilot.storage_plan(2048)
            self.assertEqual(writer.chunks, plan["max_files"])
            self.assertGreaterEqual(plan["proposed_capture_reserve_bytes"],
                                    plan["max_capture_bytes"] * 1.25)

    def test_mixed_completion_preserves_every_slot_including_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            writer = pilot.ChunkWriter(path)
            pilot.collect("mixed", writer, self.classes)
            receipt = pilot.readback(path, writer.chunks, "mixed", self.classes)
            self.assertEqual(receipt["outcomes"], {"ok": 1280, "wrong": 256, "timeout": 256, "unsent": 256})
            self.assertEqual(receipt["late_sent"], 256)
            whole = receipt["synthetic_timing"]["whole"]
            for stream in whole["streams"].values():
                self.assertEqual(stream, dict(scheduled=256, attempted=224, replies=192,
                                              ok=160, wrong=32, timeout=32, unsent=32,
                                              late_sent=32, max_send_lag_us=2500,
                                              successful_latency_us=dict(p50=7500, p95=10500,
                                                                         p99=10500, max=10500)))
            with patch.object(pilot, "COUNT", pilot.COUNT + 1):
                with self.assertRaisesRegex(ValueError, "missing scheduled slot"):
                    pilot.readback(path, writer.chunks, "mixed", self.classes)
            first = path / "0000.bin"
            data = first.read_bytes()
            first.write_bytes(data[:-1])
            with self.assertRaises(ValueError):
                pilot.readback(path, writer.chunks, "mixed", self.classes)
            first.write_bytes(data[:pilot.HEADER.size] + data)  # duplicate initial unsent slot
            with self.assertRaisesRegex(ValueError, "duplicate"):
                pilot.readback(path, writer.chunks, "mixed", self.classes)

    def test_nearest_rank_and_failed_outcomes(self):
        # One fewer success moves the p95 boundary from 20 to 19.
        successes = [(pilot.OK, 0, n) for n in range(1, 21)]
        failures = [(pilot.WRONG, 7, 50_000), (pilot.TIMEOUT, 0, 2_000_000),
                    (pilot.UNSENT, pilot.NO_SEND, 0)]
        self.assertIsNone(pilot.timing_counts(failures)["successful_latency_us"])
        for records, want in ((successes, 19), (successes + [(pilot.OK, 20, 21)], 20)):
            counts = pilot.timing_counts(list(reversed(records)) + failures)
            self.assertEqual(counts["successful_latency_us"]["p95"], want)
            self.assertEqual(counts["successful_latency_us"]["max"], len(records))
            self.assertEqual(counts["attempted"], len(records) + 2)
            self.assertEqual(counts["replies"], len(records) + 1)
            self.assertEqual(counts["late_sent"], 1 + (len(records) == 21))
            self.assertEqual(counts["max_send_lag_us"], 20 if len(records) == 21 else 7)

    def test_scheduled_minute_and_stream_own_late_terminals(self):
        # The final TCP6/private slot in minute 0 times out in minute 1.
        records = [(pilot.OK, 0, 11)] * 29_999 + [(pilot.TIMEOUT, 0, 2_000_000),
                  (pilot.OK, 2500, 7000), (pilot.UNSENT, pilot.NO_SEND, 0)]
        report = pilot.timing_report(records, self.classes)
        first, last = report["minutes"]
        self.assertEqual((first["first_slot"], first["end_slot_exclusive"]), (0, 30_000))
        self.assertEqual((last["first_slot"], last["end_slot_exclusive"]), (30_000, 30_002))
        self.assertEqual(first["streams"]["tcp6/private"]["timeout"], 1)
        self.assertEqual(last["aggregate"]["timeout"], 0)
        self.assertEqual(last["streams"]["udp4/cached"]["successful_latency_us"]["p95"], 7000)
        unsent = last["streams"]["udp4/private"]
        self.assertEqual((unsent["scheduled"], unsent["attempted"], unsent["unsent"]), (1, 0, 1))
        self.assertIsNone(unsent["successful_latency_us"])
        self.assertIsNone(unsent["max_send_lag_us"])
        self.assertEqual(last["streams"]["tcp6/private"]["scheduled"], 0)
        self.assertEqual(report["whole"]["aggregate"]["scheduled"], len(records))
        self.assertEqual(report["whole"]["aggregate"]["successful_latency_us"]["p95"], 11)

    def test_pending_cap_refuses_an_extra_request(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(pilot, "PENDING", 999):
            writer = pilot.ChunkWriter(Path(tmp))
            with self.assertRaisesRegex(ValueError, "pending-request limit"):
                pilot.collect("maximum", writer, self.classes)

    def test_capture_caps_and_storage_failure_preserve_completed_chunks(self):
        with tempfile.TemporaryDirectory() as tmp:
            writer = pilot.ChunkWriter(Path(tmp))
            for q, r in ((513, 1), (1, 4097)):
                with self.assertRaisesRegex(ValueError, "capture limit"):
                    writer.add(0, 0, 1, pilot.OK, bytes(q), bytes(r))
            with patch.object(pilot, "CASE_BYTES", 20):
                writer.add(0, 0, 1, pilot.OK, b"Q", b"R")
                writer.flush()
                saved = (Path(tmp) / "0000.bin").read_bytes()
                with self.assertRaisesRegex(ValueError, "case byte"):
                    writer.add(1, 0, 1, pilot.OK, b"Q", b"R")
            writer.add(1, 0, 1, pilot.OK, b"Q", b"R")
            with patch.object(pilot.os, "fsync", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    writer.flush()
            self.assertEqual(writer.chunks, 1)
            self.assertTrue((Path(tmp) / "0001.bin").exists())
            self.assertEqual((Path(tmp) / "0000.bin").read_bytes(), saved)
