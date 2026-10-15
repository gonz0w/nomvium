# SPDX-License-Identifier: BSD-3-Clause
"""Real private cache/transport failures; no native or signature admission."""
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import unittest
import urllib.request

TOOLS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('bootstrap_authority_inputs', TOOLS / 'bootstrap-authority-inputs.py')
INPUTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INPUTS)


class AuthorityInputAcquisitionTests(unittest.TestCase):
    def fixture(self, temporary):
        cache = Path(temporary).resolve() / 'bundle'
        pins = {'fixture.tgz': {'url': 'https://cdn.openbsd.org/pub/OpenBSD/7.9/amd64/fixture.tgz',
                               'bytes': 4, 'sha256': hashlib.sha256(b'data').hexdigest()}}
        return cache, pins

    def test_acquisition_is_atomic_and_idempotent(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache, pins = self.fixture(temporary)
            calls = []
            def opened(url, timeout):
                calls.append((url, timeout))
                return io.BytesIO(b'data')
            self.assertEqual(INPUTS.acquire(cache, pins, fetch=True, opener=opened), 1)
            self.assertEqual(INPUTS.acquire(cache, pins, fetch=True, opener=opened), 1)
            self.assertEqual(len(calls), 1)
            self.assertEqual(sorted(p.name for p in cache.iterdir()), ['fixture.tgz'])
            self.assertEqual((cache / 'fixture.tgz').stat().st_nlink, 1)
            self.assertEqual((cache / 'fixture.tgz').stat().st_mode & 0o777, 0o600)

    def test_wrong_or_incomplete_download_never_publishes(self):
        for content in (b'dat', b'datax', b'evil'):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as temporary:
                cache, pins = self.fixture(temporary)
                with self.assertRaises(ValueError):
                    INPUTS.acquire(cache, pins, fetch=True, opener=lambda *a, **k: io.BytesIO(content))
                self.assertEqual(list(cache.iterdir()), [])

    def test_existing_bad_bytes_are_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache, pins = self.fixture(temporary)
            INPUTS.directory(cache)
            path = cache / 'fixture.tgz'
            path.write_bytes(b'evil')
            path.chmod(0o600)
            def forbidden(*args, **kwargs):
                self.fail('bad existing input was silently redownloaded')
            with self.assertRaises(ValueError):
                INPUTS.acquire(cache, pins, fetch=True, opener=forbidden)
            self.assertEqual(path.read_bytes(), b'evil')

    def test_nonregular_or_unknown_cache_members_fail(self):
        for kind in ('symlink', 'fifo', 'extra', 'hardlink'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                cache, pins = self.fixture(temporary)
                INPUTS.directory(cache)
                path = cache / 'fixture.tgz'
                if kind == 'symlink': path.symlink_to('missing')
                elif kind == 'fifo': os.mkfifo(path, 0o600)
                else:
                    path.write_bytes(b'data')
                    path.chmod(0o600)
                    if kind == 'extra': (cache / 'extra').write_bytes(b'x')
                    else: os.link(path, cache.parent / 'alias')
                with self.assertRaises(ValueError):
                    INPUTS.acquire(cache, pins)

    def test_interrupted_download_is_not_an_input_or_retry_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache, pins = self.fixture(temporary)
            downloads = cache.parent / 'downloads'
            INPUTS.directory(downloads)
            partial = downloads / 'asset-interrupted'
            partial.write_bytes(b'evil')
            self.assertEqual(INPUTS.acquire(cache, pins, fetch=True,
                opener=lambda *a, **k: io.BytesIO(b'data')), 1)
            self.assertEqual(partial.read_bytes(), b'evil')
            self.assertEqual((cache / 'fixture.tgz').read_bytes(), b'data')

    def test_cancelled_acquisition_and_namespace_symlink_fail(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache, pins = self.fixture(temporary)
            def expired(): raise TimeoutError('original acquisition deadline')
            with self.assertRaises(TimeoutError): INPUTS.acquire(cache, pins, check=expired)
            self.assertFalse(cache.exists())
            cache.symlink_to(cache.parent, target_is_directory=True)
            with self.assertRaises(ValueError): INPUTS.acquire(cache, pins)

    def test_pins_and_redirect_destinations_remain_official(self):
        self.assertEqual(len(INPUTS.load_pins()), 79)
        for url in ('http://cdn.openbsd.org/pub/OpenBSD/x', 'https://example.com/pub/OpenBSD/x',
                    'https://cdn.openbsd.org:444/pub/OpenBSD/x', 'https://user@cdn.openbsd.org/pub/OpenBSD/x'):
            with self.subTest(url=url), self.assertRaises(ValueError): INPUTS.checked_url(url)
            request = urllib.request.Request('https://cdn.openbsd.org/pub/OpenBSD/start')
            with self.assertRaises(ValueError):
                INPUTS.OfficialRedirect().redirect_request(request, None, 302, 'Found', {}, url)

    def test_missing_verify_cache_is_not_created(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache, pins = self.fixture(temporary)
            with self.assertRaises(FileNotFoundError): INPUTS.acquire(cache, pins)
            self.assertFalse(cache.exists())
