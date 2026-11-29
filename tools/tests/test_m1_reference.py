# SPDX-License-Identifier: BSD-3-Clause
import csv
from collections import Counter, defaultdict
import io
import ipaddress
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import m1_reference as ref


def slots(interval, start, count):
    out = io.StringIO()
    ref.preview(interval, start, count, out)
    return list(csv.DictReader(io.StringIO(out.getvalue())))


class ReferenceCorpusTests(unittest.TestCase):
    def test_healthy_oracle(self):
        with ref.CORPUS.open() as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(len(rows), 128)
        by_query = {(r["qname"], r["qtype"]): r for r in rows}
        self.assertEqual(len(by_query), 128)
        counts = Counter()
        for r in rows:
            name, qt, data = r["qname"], r["qtype"], r["rdata"]
            cached = r["class"] == "cached"
            self.assertEqual(r["ad"], "1" if cached else "0")
            if qt == "PTR":
                self.assertFalse(cached)
                self.assertTrue(data.endswith(".home.arpa."))
                addr = by_query[data, "A"]["rdata"]
                self.assertEqual(ipaddress.ip_address(addr).reverse_pointer + ".", name)
            else:
                self.assertTrue(name.endswith(".secure.test." if cached else ".home.arpa."))
            kind = qt
            if r["rcode"] == "NXDOMAIN":
                self.assertFalse(r["cname"] or data)
                self.assertEqual(qt, "A")
                self.assertEqual(sum(s["qname"] == name for s in rows), 1)
                kind = "NXDOMAIN"
            else:
                self.assertEqual(r["rcode"], "NOERROR")
                if qt in ("A", "AAAA"):
                    network = ("192.0.2.0/24" if cached else "198.51.100.0/24") if qt == "A" else "2001:db8::/32"
                    self.assertIn(ipaddress.ip_address(data), ipaddress.ip_network(network))
                if r["cname"]:
                    self.assertTrue(cached)
                    self.assertEqual(qt, "A")
                    target = by_query[r["cname"], "A"]
                    self.assertFalse(target["cname"])
                    self.assertEqual(target["rdata"], data)
                    kind = "alias"
            counts[r["class"], kind] += 1
        self.assertEqual(counts, {(c, k): 16 for c, third in
                                 [("cached", "alias"), ("private", "PTR")]
                                 for k in ("A", "AAAA", third, "NXDOMAIN")})

    def test_each_stream_covers_full_class_at_fixed_rate(self):
        streams = defaultdict(list)
        for idx, row in enumerate(slots("arm", 0, 512)):
            self.assertEqual(int(row["offset_ms"]), 2 * idx)
            streams[row["transport"], row["class"]].append(row)
        self.assertEqual(len(streams), 8)
        for stream in streams.values():
            self.assertEqual(len({(r["qname"], r["qtype"]) for r in stream}), 64)
            for a, b in zip(stream, stream[1:]):
                self.assertEqual(int(b["offset_ms"]) - int(a["offset_ms"]), 16)
        self.assertEqual(slots("arm", 0, 8)[0]["qname"], slots("arm", 512, 1)[0]["qname"])

    def test_interval_edges_and_output_bound(self):
        for interval, last in (("arm", 899999), ("soak", 43199999)):
            self.assertEqual(int(slots(interval, last, 1)[0]["offset_ms"]), last * 2)
            for start, count in ((last, 2), (-1, 1), (0, 513), (0, 0)):
                with self.assertRaises(ValueError):
                    slots(interval, start, count)
