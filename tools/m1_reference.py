# SPDX-License-Identifier: BSD-3-Clause
"""Preview the fixed M1 offered schedule on stdout, without sending queries."""

import argparse
import csv
from pathlib import Path
import sys

CORPUS = Path(__file__).parent / "fixtures" / "m1-reference" / "corpus.csv"
TRANSPORTS = ("udp4", "udp6", "tcp4", "tcp6")
SLOTS = {"arm": 900_000, "soak": 43_200_000}


def load_classes():
    with CORPUS.open(encoding="ascii", newline="") as source:
        rows = list(csv.DictReader(source))
    classes = [[row for row in rows if row["class"] == name]
               for name in ("cached", "private")]
    if len(rows) != 128 or any(len(group) != 64 for group in classes):
        raise ValueError("expected two classes of 64 reference queries")

    return classes


def scheduled_question(classes, slot):
    cycle, stream = divmod(slot, 8)
    transport, query_class = divmod(stream, 2)
    # Each stream traverses all 64 rows. Stagger transports by 1/4 cycle.
    return TRANSPORTS[transport], classes[query_class][(cycle + 16 * transport) % 64]


def preview(interval, start, count, output):
    if not 1 <= count <= 512 or start < 0 or start + count > SLOTS[interval]:
        raise ValueError("choose 1–512 slots wholly inside the selected interval")
    classes = load_classes()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("slot", "offset_ms", "transport", "class", "qname", "qtype"))
    for slot in range(start, start + count):
        transport, row = scheduled_question(classes, slot)
        writer.writerow((slot, slot * 2, transport,
                         row["class"], row["qname"], row["qtype"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interval", choices=SLOTS)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--count", type=int, default=8)
    args = parser.parse_args()
    try:
        preview(args.interval, args.start, args.count, sys.stdout)
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
