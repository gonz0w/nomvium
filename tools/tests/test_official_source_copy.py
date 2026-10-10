# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic receipts test admission, never establish a native pass."""
import json
import unittest
from pathlib import Path
import test_unbound_build as build_fixtures

REPORT = build_fixtures.source_fixtures.module('official_copy_report', 'official-source-copy-report.py')
FIXTURE = json.loads((Path(__file__).parents[1] / 'official-copy-fixture.json').read_text())


class OfficialCopyTests(unittest.TestCase):
    def raw(self):
        raw = build_fixtures.BuildTests().raw()
        raw.update({k: [] for k in REPORT.BLOCKS})
        lab = '/var/dns-lab-source.abcdefgh'
        profile = {'lab': lab, 'parent': '200', 'reaped': '201', 'mask': '077',
                   'deadline': '180s', 'patch-kind': 'comment-only',
                   'file-limit-blocks': '65536', 'max-log-bytes': '2097152'}
        tools = {'/var/dns-lab-source-input/copier': '9'*64,
                 '/var/dns-lab-source-input/extractor': 'b'*64,
                 '/var/dns-lab-source-input/builder': 'f'*64,
                 '/usr/bin/signify': 'd'*64, '/usr/bin/patch': 'e'*64}
        tools.update({'/usr/sbin/'+b: 'c'*64 for b in REPORT.BUILD.BINARIES})
        tools.update({t: 'd'*64 for t in REPORT.BUILD.TOOLS})
        for t, h in tools.items():
            for cut in ('before', 'after'): profile[cut+':'+t] = h
        raw['official-copy-profile.tsv'] = [k+'\t'+v for k, v in profile.items()]
        raw['copy-patched-after.log'] = raw['patched.log'].copy()
        raw['copy-release-after.log'] = raw['release.log'].copy()
        raw['copy-build-after.tsv'] = raw['build-artifacts.tsv'].copy()
        log = ['=== RUN   TestOfficialSourceCopy', 'OFFICIALPROCESS\t201\t200\t0\t0\t'+lab+'\t33554432']
        for name in REPORT.CASES:
            result = {'Created': False, 'Complete': False, 'OriginalUnchanged': False,
                      'FilesWritten': 0, 'BytesWritten': 0,
                      'Tree': {'Files': 0, 'Bytes': 0, 'SHA256': [0]*32, 'ModeSHA256': [0]*32}}
            if name == 'accepted':
                after = FIXTURE['after']
                result.update(Created=True, Complete=True, OriginalUnchanged=True,
                              FilesWritten=after['files'], BytesWritten=after['bytes'],
                              Tree={'Files': after['files'], 'Bytes': after['bytes'],
                                    'SHA256': list(bytes.fromhex(after['sha256'])),
                                    'ModeSHA256': list(bytes.fromhex(after['mode_sha256']))})
            if name in ('patch-tamper', 'before-create', 'after-four-writes', 'candidate-drift'):
                result['OriginalUnchanged'] = True
            if name == 'after-four-writes': result.update(Created=True, FilesWritten=4, BytesWritten=5000)
            if name == 'candidate-drift': result.update(Created=True, FilesWritten=FIXTURE['after']['files'], BytesWritten=FIXTURE['after']['bytes'])
            log += ['=== RUN   TestOfficialSourceCopy/'+name, 'OFFICIALCOPY\t'+name+'\t'+json.dumps(result)]
        log += ['--- PASS: TestOfficialSourceCopy (1.0s)']
        log += ['    --- PASS: TestOfficialSourceCopy/'+name+' (0.1s)' for name in REPORT.CASES]
        raw['official-copy.log'] = log+['PASS']
        return raw

    def render(self, raw):
        names = REPORT.BUILD.SOURCE.BLOCKS+REPORT.BUILD.BLOCKS+REPORT.BLOCKS
        text = '\n'.join(sum((['BEGIN\t'+k]+raw[k]+['END\t'+k] for k in names), []))+'\n'
        return text+'BUILDPATHS\tABSENT\n'+'\n'.join('RESULT\t'+c+'\tPASS' for c in REPORT.RESULTS)

    def analyze(self, raw=None, text=None):
        return REPORT.analyze(self.render(raw) if text is None else text,
            pins=build_fixtures.CACHE.PINS, fixture=FIXTURE, pins_sha256='a'*64,
            extractor_sha256='b'*64, builder_sha256='f'*64, copier_sha256='9'*64,
            stock_binaries={b: 'c'*64 for b in REPORT.BUILD.BINARIES})

    def mutate_receipt(self, raw, name, change):
        for i, line in enumerate(raw['official-copy.log']):
            prefix = 'OFFICIALCOPY\t'+name+'\t'
            if line.startswith(prefix):
                receipt = json.loads(line.removeprefix(prefix))
                change(receipt)
                raw['official-copy.log'][i] = prefix+json.dumps(receipt)
                return
        self.fail('fixture receipt absent')

    def test_complete_copy_is_not_probe_or_candidate_compile_qualification(self):
        result = self.analyze(self.raw())
        self.assertTrue(result['authenticated_copy_passed'])
        self.assertEqual(result['test_nodes'], 12)
        self.assertFalse(result['probe_placements'])
        self.assertFalse(result['candidate_compiled'])

    def test_failed_skipped_missing_duplicate_or_extra_test_logs_rejected(self):
        for line in ('--- FAIL: TestOfficialSourceCopy (1.0s)', '--- SKIP: TestOfficialSourceCopy (1.0s)',
                     'unreviewed diagnostic', 'PASS', '=== RUN   TestOfficialSourceCopy/accepted'):
            raw = self.raw(); raw['official-copy.log'].append(line)
            with self.subTest(line=line), self.assertRaises(ValueError): self.analyze(raw)
        raw = self.raw(); raw['official-copy.log'] = [l for l in raw['official-copy.log'] if not l.startswith('OFFICIALCOPY\tmode\t')]
        with self.assertRaises(ValueError): self.analyze(raw)
        raw = self.raw(); raw['official-copy.log'].append(next(l for l in raw['official-copy.log'] if l.startswith('OFFICIALCOPY\tmode\t')))
        with self.assertRaises(ValueError): self.analyze(raw)

    def test_provenance_and_reaping_require_both_sides(self):
        for key in ('before:/usr/bin/cc', 'after:/usr/bin/cc', 'after:/usr/sbin/unbound',
                    'after:/var/dns-lab-source-input/copier', 'reaped', 'parent', 'mask', 'patch-kind',
                    'file-limit-blocks', 'max-log-bytes'):
            raw = self.raw(); raw['official-copy-profile.tsv'] = [key+'\tchanged' if l.startswith(key+'\t') else l for l in raw['official-copy-profile.tsv']]
            with self.subTest(key=key), self.assertRaises(ValueError): self.analyze(raw)
        raw = self.raw(); raw['official-copy.log'][1] = raw['official-copy.log'][1].replace('\t0\t0\t', '\t1\t0\t')
        with self.assertRaises(ValueError): self.analyze(raw)
        raw = self.raw(); raw['official-copy.log'][1] = raw['official-copy.log'][1].replace('33554432', '2097152')
        with self.assertRaises(ValueError): self.analyze(raw)

    def test_partial_and_unproven_original_states_cannot_be_promoted(self):
        mutations = [('mode', lambda r: r.update(OriginalUnchanged=True)),
                     ('patch-tamper', lambda r: r.update(OriginalUnchanged=False)),
                     ('before-create', lambda r: r.update(Created=True)),
                     ('after-four-writes', lambda r: r.update(FilesWritten=0)),
                     ('candidate-drift', lambda r: r.update(Complete=True)),
                     ('candidate-drift', lambda r: r['Tree'].update(Files=413))]
        for name, change in mutations:
            raw = self.raw(); self.mutate_receipt(raw, name, change)
            with self.subTest(name=name), self.assertRaises(ValueError): self.analyze(raw)

    def test_complete_candidate_requires_content_modes_types_and_counts(self):
        for change in (lambda r: r['Tree']['SHA256'].__setitem__(0, 0),
                       lambda r: r['Tree']['ModeSHA256'].__setitem__(0, 0),
                       lambda r: r.update(FilesWritten=412), lambda r: r.update(BytesWritten=True),
                       lambda r: r.update(Created=1), lambda r: r['Tree']['SHA256'].__setitem__(0, True),
                       lambda r: r.update(extra='unreviewed')):
            raw = self.raw(); self.mutate_receipt(raw, 'accepted', change)
            with self.subTest(change=change), self.assertRaises(ValueError): self.analyze(raw)

    def test_original_release_build_and_authentication_are_mandatory(self):
        for key in ('copy-patched-after.log', 'copy-release-after.log', 'copy-build-after.tsv',
                    'authenticate.log', 'build-driver.log'):
            raw = self.raw(); raw[key] = ['changed']
            with self.subTest(key=key), self.assertRaises(ValueError): self.analyze(raw)

    def test_framing_cleanup_duplicate_json_and_transport_bounds_rejected(self):
        text = self.render(self.raw())
        for changed in (text.replace('BUILDPATHS\tABSENT', 'BUILDPATHS\tPRESENT'),
                        text.replace('RESULT\tofficial-copy-cleanup\tPASS', ''),
                        text.replace('"Created": true', '"Created": true, "Created": true', 1),
                        text.replace('END\tofficial-copy.log', 'END\twrong.log'),
                        text+'\n'+'x'*(32*1024*1024)):
            with self.assertRaises(ValueError): self.analyze(text=changed)


if __name__ == '__main__':
    unittest.main()
