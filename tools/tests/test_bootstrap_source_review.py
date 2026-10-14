# SPDX-License-Identifier: BSD-3-Clause
import gzip
import hashlib
import importlib.util
import io
import os
import random
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('bootstrap_review', ROOT / 'tools/review-bootstrap-sources.py')
REVIEW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REVIEW)


class SourceReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def archive(self, members):
        path = self.root / 'input.tgz'
        with tarfile.open(path, 'w:gz', format=tarfile.USTAR_FORMAT) as archive:
            for name, data, kind in members:
                member = tarfile.TarInfo(name)
                member.type = kind
                member.size = len(data) if kind == tarfile.REGTYPE else 0
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    member.linkname = 'selected.c'
                archive.addfile(member, io.BytesIO(data) if member.size else None)
        return path, (hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_size)

    def review(self, members, selected=('selected.c',), **kwargs):
        path, pin = self.archive(members)
        return REVIEW.review_archive(path, pin, selected, **kwargs)

    def test_complete_digest_review_is_not_native_authority(self):
        result = self.review([('ignored', b'', tarfile.DIRTYPE),
                              ('ignored/link', b'', tarfile.SYMTYPE),
                              ('selected.c', b'public source\x00\xff', tarfile.REGTYPE)])
        self.assertEqual(result['files'], {'selected.c': {'bytes': 15, 'sha256': hashlib.sha256(b'public source\x00\xff').hexdigest()}})
        self.assertTrue(result['held_unchanged'])
        self.assertFalse(result['installed_native_authenticated'])
        self.assertFalse(result['native_executed'])
        self.assertEqual(result['members'], 3)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['input.tgz'])

    def test_selected_symlink_and_hardlink_and_special_files_rejected(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.review([('selected.c', b'', kind)])

    def test_duplicate_and_canonical_alias_rejected(self):
        for name in ('selected.c', './selected.c'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.review([('selected.c', b'one', tarfile.REGTYPE), (name, b'two', tarfile.REGTYPE)])

    def test_invalid_member_names_rejected_without_extraction(self):
        for name in ('../escape', '/absolute', 'a/../escape', 'a//escape', '././escape', 'a\\escape', 'a\tescape'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.review([(name, b'payload', tarfile.REGTYPE), ('selected.c', b'source', tarfile.REGTYPE)])
        self.assertFalse((self.root.parent / 'escape').exists())

    def test_missing_empty_or_oversized_selection_rejected(self):
        for members in ([], [('other.c', b'data', tarfile.REGTYPE)],
                        [('selected.c', b'', tarfile.REGTYPE)],
                        [('selected.c', b'x' * (REVIEW.MAX_FILE + 1), tarfile.REGTYPE)]):
            with self.subTest(count=len(members)), self.assertRaises(ValueError):
                self.review(members)

    def test_pin_size_hash_and_route_mismatch(self):
        path, pin = self.archive([('selected.c', b'data', tarfile.REGTYPE)])
        for wrong in (('0' * 64, pin[1]), (pin[0], pin[1] + 1), ('BAD', pin[1]), (pin[0], REVIEW.MAX_ARCHIVE + 1)):
            with self.subTest(pin=wrong), self.assertRaises(ValueError):
                REVIEW.review_archive(path, wrong, ('selected.c',))
        link = self.root / 'link'
        link.symlink_to(path)
        with self.assertRaises(OSError):
            REVIEW.review_archive(link, pin, ('selected.c',))
        os.link(path, self.root / 'hardlink')
        with self.assertRaises(ValueError):
            REVIEW.review_archive(path, pin, ('selected.c',))

    def test_selection_definition_rejected(self):
        path, pin = self.archive([('selected.c', b'data', tarfile.REGTYPE)])
        for selected in ((), ('selected.c', 'selected.c'), ('../selected.c',), ('./selected.c',), tuple(str(i) for i in range(33))):
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                REVIEW.review_archive(path, pin, selected)

    def test_member_and_selected_and_expansion_bounds(self):
        members = [('selected.c', b'x' * 128, tarfile.REGTYPE)]
        for name, cap in (('MAX_MEMBERS', 0), ('MAX_SELECTED', 1), ('MAX_EXPANDED', 1024)):
            with self.subTest(name=name), patch.object(REVIEW, name, cap), self.assertRaises(ValueError):
                self.review(members)

    def test_clock_zero_rollback_and_deadline(self):
        for times in ([0], [10, 9], [10, 40]):
            index = 0

            def clock():
                nonlocal index
                value = times[min(index, len(times) - 1)]
                index += 1
                return value

            with self.subTest(times=times), self.assertRaises(ValueError):
                self.review([('selected.c', b'data', tarfile.REGTYPE)], now=clock)

    def test_path_replacement_rejected_even_with_identical_bytes(self):
        path, pin = self.archive([('selected.c', b'data', tarfile.REGTYPE)])
        old = REVIEW.canonical
        replaced = False

        def replace(name):
            nonlocal replaced
            if not replaced:
                replaced = True
                data = path.read_bytes()
                path.rename(self.root / 'original')
                path.write_bytes(data)
            return old(name)

        # Selection validation also calls canonical; mutate only during parsing.
        calls = 0

        def parsing_replace(name):
            nonlocal calls
            calls += 1
            return replace(name) if calls > 1 else old(name)

        with patch.object(REVIEW, 'canonical', parsing_replace), self.assertRaises(ValueError):
            REVIEW.review_archive(path, pin, ('selected.c',))

    def test_content_mutation_rejected_with_original_route_retained(self):
        path, pin = self.archive([('selected.c', b'data', tarfile.REGTYPE)])
        old, calls = REVIEW.canonical, 0

        def mutate(name):
            nonlocal calls
            calls += 1
            if calls > 1:
                with path.open('r+b') as stream:
                    stream.seek(0)
                    stream.write(b'X')
            return old(name)

        with patch.object(REVIEW, 'canonical', mutate), self.assertRaises(ValueError):
            REVIEW.review_archive(path, pin, ('selected.c',))

    def test_truncated_or_corrupt_gzip_tail_rejected(self):
        path, _ = self.archive([('selected.c', b'data', tarfile.REGTYPE)])
        original = path.read_bytes()
        for data in (original[:-6], original[:-1] + bytes([original[-1] ^ 1])):
            path.write_bytes(data)
            pin = (hashlib.sha256(data).hexdigest(), len(data))
            with self.subTest(size=len(data)), self.assertRaises((OSError, ValueError, EOFError, tarfile.TarError)):
                REVIEW.review_archive(path, pin, ('selected.c',))

    def test_bounded_mutated_tar_corpus(self):
        path, _ = self.archive([('selected.c', b'bounded public fixture', tarfile.REGTYPE)])
        original = gzip.decompress(path.read_bytes())
        rng = random.Random(175)
        accepted = rejected = 0
        with patch.object(REVIEW, 'MAX_EXPANDED', 128 << 10), patch.object(REVIEW, 'MAX_MEMBERS', 32):
            for _ in range(256):
                data = bytearray(original)
                for _ in range(rng.randint(1, 5)):
                    position = rng.randrange(len(data))
                    data[position] ^= rng.randint(1, 255)
                if rng.randrange(3) == 0:
                    data = data[:rng.randrange(len(data))]
                compressed = gzip.compress(data, mtime=0)
                path.write_bytes(compressed)
                pin = (hashlib.sha256(compressed).hexdigest(), len(compressed))
                try:
                    result = REVIEW.review_archive(path, pin, ('selected.c',), now=lambda: 1)
                    self.assertFalse(result['native_executed'])
                    self.assertLessEqual(result['expanded_bytes'], 128 << 10)
                    self.assertEqual(list(result['files']), ['selected.c'])
                    accepted += 1
                except (OSError, ValueError, EOFError, tarfile.TarError):
                    rejected += 1
        self.assertEqual(accepted + rejected, 256)
        self.assertGreater(rejected, 0)
        self.assertLessEqual(path.stat().st_size, 32 << 10)


if __name__ == '__main__':
    unittest.main()
