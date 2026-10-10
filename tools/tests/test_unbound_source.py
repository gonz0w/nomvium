# SPDX-License-Identifier: BSD-3-Clause
"""Source authenticity, reconstruction and cleanup are independent requirements."""
import copy
import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]

def module(name, file):
    spec = importlib.util.spec_from_file_location(name, TOOLS / file)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

CACHE = module('source_cache', 'openbsd-unbound-source.py')
REPORT = module('source_report', 'unbound-source-report.py')

class SourceTests(unittest.TestCase):
    def text(self):
        pins = CACHE.PINS
        profile = {'lab': '/var/dns-lab-source.abcdefgh',
                   'base-key-sha256': pins['assets']['openbsd-79-base.pub']['sha256'],
                   'pins-sha256': 'a'*64, 'extractor-sha256': 'b'*64,
                   'signify-sha256': 'd'*64, 'patch-sha256': 'e'*64,
                   'stock-before-sha256': 'c'*64, 'stock-after-sha256': 'c'*64}
        for name, value in pins['assets'].items():
            profile[name+'-sha256'] = value['sha256']
            profile[name+'-bytes'] = str(value['bytes'])
        raw = {name: [] for name in REPORT.BLOCKS}
        raw['profile.tsv'] = [k+'\t'+v for k, v in profile.items()]
        raw['authenticate.log'] = ['manifest-signature\tVERIFIED', 'archive-checksum\tVERIFIED', 'patch-signature\tVERIFIED']
        for name in ('tamper-manifest.log', 'tamper-patch.log'):
            raw[name] = ['signify: signature verification failed']
        raw['targets.log'] = ['256 existing patch targets verified']
        for name in ('patch-check.log', 'patch-apply.log'):
            raw[name] = ['patching file '+str(i) for i in range(pins['preparation']['patch_files'])]
        for name in ('release.log', 'extract-patched.log', 'patched.log', 'release-after.log'):
            stage = 'patched' if name == 'patched.log' else 'release'
            q = pins['preparation']
            snapshot = {'files': q[stage+'_files'], 'bytes': q[stage+'_bytes'],
                        'sha256': q[stage+'_tree_sha256'], 'mode_sha256': q['mode_sha256'],
                        'unbound_sha256': pins['patched_unbound']['tree_sha256'] if stage == 'patched' else q['release_unbound_sha256'],
                        'unbound_files': pins['patched_unbound']['regular_files'] if stage == 'patched' else q['release_unbound_files'],
                        'unbound_bytes': pins['patched_unbound']['regular_bytes'] if stage == 'patched' else q['release_unbound_bytes']}
            raw[name] = [json.dumps(snapshot)]
        return raw

    def render(self, raw):
        return '\n'.join(sum((['BEGIN\t'+name]+raw[name]+['END\t'+name] for name in REPORT.BLOCKS), [])) + '\n' + '\n'.join('RESULT\t'+name+'\tPASS' for name in REPORT.CASES)

    def analyze(self, text):
        return REPORT.analyze(text, pins=CACHE.PINS, pins_sha256='a'*64,
                              extractor_sha256='b'*64, stock_sha256='c'*64)

    def test_complete_source_result_does_not_claim_rebuilt_equivalence(self):
        result = self.analyze(self.render(self.text()))
        self.assertTrue(result['source_preparation_passed'])
        self.assertIn('no resolver rebuild', result['scope'])

    def test_missing_duplicate_or_false_cleanup_rejected(self):
        text = self.render(self.text())
        for candidate in (text.replace('RESULT\tunbound-source-cleanup\tPASS', ''),
                          text+'\nRESULT\tunbound-source-cleanup\tPASS',
                          text.replace('cleanup\tPASS', 'cleanup\tFAIL'),
                          text.replace('BEGIN\tguard.log', 'BEGIN\tunknown')):
            with self.subTest(candidate=candidate[-200:]), self.assertRaises(ValueError):
                self.analyze(candidate)

    def test_authentication_tamper_and_target_gates_required(self):
        for name in ('authenticate.log', 'tamper-manifest.log', 'tamper-patch.log', 'targets.log'):
            raw = self.text(); raw[name] = []
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.analyze(self.render(raw))

    def test_pin_length_extractor_and_stock_drift_rejected(self):
        raw = self.text()
        for i, row in enumerate(raw['profile.tsv']):
            if row.startswith('lab\t'):
                continue
            changed = copy.deepcopy(raw); key, value = row.split('\t'); changed['profile.tsv'][i] = key+'\twrong'
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.analyze(self.render(changed))
        raw['profile.tsv'].append(raw['profile.tsv'][0])
        with self.assertRaises(ValueError):
            self.analyze(self.render(raw))

    def test_patch_coverage_offsets_fuzz_and_guards_rejected(self):
        for name in ('patch-check.log', 'patch-apply.log'):
            for bad in ([], ['patching file a']*255, ['patching file a']*256+['Hunk succeeded with offset 1'],
                        ['patching file a']*256+['fuzz 1'], ['patching file a']*256+['reversed patch']):
                raw = self.text(); raw[name] = bad
                with self.subTest(name=name, bad=bad[-1:]), self.assertRaises(ValueError):
                    self.analyze(self.render(raw))
        raw = self.text(); raw['guard.log'] = ['operation deadline']
        with self.assertRaises(ValueError):
            self.analyze(self.render(raw))

    def test_tree_digest_modes_counts_and_release_immutability_required(self):
        for name in ('release.log', 'extract-patched.log', 'patched.log', 'release-after.log'):
            for key in ('files', 'bytes', 'sha256', 'mode_sha256', 'unbound_sha256', 'unbound_files', 'unbound_bytes'):
                raw = self.text(); s = json.loads(raw[name][0]); s[key] = 0 if isinstance(s[key], int) else '0'*64; raw[name] = [json.dumps(s)]
                with self.subTest(name=name, key=key), self.assertRaises(ValueError):
                    self.analyze(self.render(raw))
        raw = self.text(); raw['patched.log'][0] = raw['patched.log'][0][:-1]+', "files": 658}'
        with self.assertRaises(ValueError):
            self.analyze(self.render(raw))

    def test_cache_identity_and_symlinks_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory); path = cache/'asset'; path.write_bytes(b'public')
            pins = {'assets': {'asset': {'bytes': 6, 'sha256': hashlib.sha256(b'public').hexdigest()}}}
            with patch.object(CACHE, 'PINS', pins):
                CACHE.verify(cache)
                path.write_bytes(b'tamper')
                with self.assertRaises(ValueError): CACHE.verify(cache)
                path.unlink(); path.symlink_to(cache/'missing')
                with self.assertRaises(ValueError): CACHE.verify(cache)

    def test_download_rejects_oversize_and_preserves_existing_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory); pins = {'assets': {'asset': {'bytes': 6, 'sha256': hashlib.sha256(b'public').hexdigest(), 'url': 'https://example.invalid/asset'}}}
            with patch.object(CACHE, 'PINS', pins), patch.object(CACHE, 'CACHE', cache), patch.object(CACHE.urllib.request, 'urlopen', return_value=io.BytesIO(b'oversize')):
                with self.assertRaises(ValueError): CACHE.fetch()
                self.assertFalse((cache/'asset').exists()); self.assertFalse((cache/'asset.download').exists())
                (cache/'asset.download').write_bytes(b'preserve')
                with self.assertRaises(FileExistsError): CACHE.fetch()
                self.assertEqual((cache/'asset.download').read_bytes(), b'preserve')

    def test_failed_download_removes_owned_partial_only(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory); pins = {'assets': {'asset': {'bytes': 6, 'sha256': 'a'*64, 'url': 'https://example.invalid/asset'}}}
            with patch.object(CACHE, 'PINS', pins), patch.object(CACHE, 'CACHE', cache), patch.object(CACHE.urllib.request, 'urlopen', side_effect=OSError('offline')):
                with self.assertRaises(OSError): CACHE.fetch()
                self.assertFalse((cache/'asset.download').exists())

if __name__ == '__main__':
    unittest.main()
