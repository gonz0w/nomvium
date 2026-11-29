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
            first = path / "0000.bin"
            data = first.read_bytes()
            first.write_bytes(data[:-1])
            with self.assertRaises(ValueError):
                pilot.readback(path, writer.chunks, "mixed", self.classes)
            first.write_bytes(data[:pilot.HEADER.size] + data)  # duplicate initial unsent slot
            with self.assertRaisesRegex(ValueError, "duplicate"):
                pilot.readback(path, writer.chunks, "mixed", self.classes)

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
