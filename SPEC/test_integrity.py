"""The run record file chain, recomputed from the specification alone.

This file does not call the implementation. It checks that the fixed vectors
follow SPEC/integrity.md, so a change to the Rust code that still agrees with
itself is caught by the vectors, and a change to the vectors is caught here.
"""
import hashlib
import json
from pathlib import Path
import struct
import unittest

SPEC = Path(__file__).resolve().parent
VECTORS = json.loads((SPEC / "vectors" / "run-jsonl-chain.json").read_text(encoding="utf-8"))
DOMAIN = b"pasu-run-jsonl-chain-v1"
MAGIC = b"pasu-run-jsonl-chain v1\n"


def start(generation):
    return hashlib.sha256(DOMAIN + b"\0" + generation).digest()


def link(generation, seq, previous, row):
    return hashlib.sha256(
        DOMAIN + b"\0" + generation + struct.pack(">Q", seq) + previous
        + struct.pack(">Q", len(row)) + row
    ).digest()


class Vectors(unittest.TestCase):
    def setUp(self):
        self.generation = bytes.fromhex(VECTORS["generation"])

    def test_the_domain_and_the_start_link(self):
        self.assertEqual(VECTORS["domain"].encode(), DOMAIN)
        self.assertEqual(len(self.generation), 16)
        self.assertEqual(start(self.generation).hex(), VECTORS["start_link"])

    def test_every_link_follows_from_the_one_before(self):
        head, end = start(self.generation), 0
        for number, row in enumerate(VECTORS["rows"], 1):
            data = bytes.fromhex(row["row_hex"])
            head = link(self.generation, number, head, data)
            end += len(data)
            self.assertEqual((row["seq"], row["end"], row["link"]), (number, end, head.hex()))
            self.assertTrue(data.endswith(b"\n") and data.count(b"\n") == 1)
        self.assertEqual(head.hex(), VECTORS["head"])

    def test_the_companion_file_is_the_header_and_fixed_width_entries(self):
        header = MAGIC + b"generation " + VECTORS["generation"].encode() + b"\n"
        self.assertEqual(header.hex(), VECTORS["header_hex"])
        self.assertEqual(len(header), 68)
        entries = b"".join(
            f"{row['seq']:020d} {row['end']:020d} {row['link']}\n".encode()
            for row in VECTORS["rows"]
        )
        self.assertEqual(len(entries), 107 * len(VECTORS["rows"]))
        self.assertEqual((header + entries).hex(), VECTORS["companion_hex"])
        for row in VECTORS["rows"]:
            self.assertEqual(len(row["entry"]), 107)

    def test_the_data_is_the_rows_in_order(self):
        rows = b"".join(bytes.fromhex(row["row_hex"]) for row in VECTORS["rows"])
        self.assertEqual(rows.hex(), VECTORS["data_hex"])

    def test_an_empty_pair_has_the_start_link_as_its_head(self):
        empty = VECTORS["empty"]
        self.assertEqual(empty["data_hex"], "")
        self.assertEqual(empty["companion_hex"], VECTORS["header_hex"])
        self.assertEqual(empty["head"], VECTORS["start_link"])

    def test_another_generation_gives_other_links_for_the_same_row(self):
        other = VECTORS["other_generation"]
        generation = bytes.fromhex(other["generation"])
        first = bytes.fromhex(VECTORS["rows"][0]["row_hex"])
        self.assertEqual(start(generation).hex(), other["start_link"])
        self.assertEqual(link(generation, 1, start(generation), first).hex(), other["first_link"])
        self.assertNotEqual(other["first_link"], VECTORS["rows"][0]["link"])

    def test_each_part_of_a_link_changes_it(self):
        row = bytes.fromhex(VECTORS["rows"][0]["row_hex"])
        base = link(self.generation, 1, start(self.generation), row)
        self.assertNotEqual(base, link(self.generation, 2, start(self.generation), row))
        self.assertNotEqual(base, link(self.generation, 1, bytes(32), row))
        self.assertNotEqual(base, link(self.generation, 1, start(self.generation), row + b" "))


class Document(unittest.TestCase):
    def test_the_specification_states_the_constants_the_vectors_use(self):
        text = (SPEC / "integrity.md").read_text(encoding="utf-8")
        for needed in ("pasu-run-jsonl-chain-v1", "run-jsonl", "pasu-run-jsonl-chain v1",
                       "68 bytes", "107 bytes", "65537", "big-endian"):
            self.assertIn(needed, text, needed)


if __name__ == "__main__":
    unittest.main()
