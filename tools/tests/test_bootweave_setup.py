# SPDX-License-Identifier: BSD-3-Clause
"""Intercepted build-host contracts. No fixture authenticates a release."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

ADAPTER = runpy.run_path(str(Path(__file__).resolve().parents[2] / 'packaging/openbsd/bootweave.py'))
ROOT, NSD = ADAPTER['ROOT'], ADAPTER['NSD']


def digest(data):
    return hashlib.sha256(data).hexdigest()


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.builder = Mock(return_value=(b'site', {'status': 'source-unqualified'}))
        self.packages = {ROOT: b'product', NSD: b'backend'}
        self.pins = {name: digest(data) for name, data in self.packages.items()}
        self.trust = dict.fromkeys(self.packages, 'consumer')
        self.key = ('nomvium-pkg.pub', b'public', digest(b'public'))
        self.args = dict(site_set=self.builder, packages=self.packages, pins=self.pins,
                         authority=self.trust, setup_digest='a'*64, consumer_key=self.key)

    @patch('subprocess.run')
    def test_measured_setup_contract(self, run):
        seen = []

        def verify(argv, **kwargs):
            public, archive = argv[3], argv[5]
            self.assertEqual(argv, ['/usr/bin/signify', '-zV', '-p', public, '-x', archive, '-m', '/dev/null'])
            self.assertEqual(public.read_bytes(), self.key[1])
            self.assertEqual(archive.read_bytes(), self.packages[archive.name])
            self.assertTrue(kwargs['check'])
            self.assertEqual(kwargs['timeout'], 120)
            self.builder.assert_not_called()
            seen.append(archive)
        run.side_effect = verify
        ADAPTER['assemble'](**self.args)
        self.assertEqual([p.name for p in seen], [NSD, ROOT])
        self.assertFalse(any(p.exists() for p in seen))
        self.builder.assert_called_once_with(
            self.packages, self.pins, self.trust, architecture='amd64', root_package=ROOT,
            setup={'package': ROOT, 'arguments': [], 'sha256': 'a'*64,
                   'path': '/usr/local/libexec/nomvium-setup'}, consumer_key=self.key)

    @patch('subprocess.run')
    def test_wrong_inventory_or_authority_never_reaches_verifier(self, run):
        for bad in [dict(packages={**self.packages, ROOT: b'other'}),
                    dict(authority={**self.trust, NSD: 'openbsd'}),
                    dict(packages={ROOT: b'product'}, pins={ROOT: self.pins[ROOT]}, authority={ROOT: 'consumer'}),
                    dict(setup_digest=''), dict(consumer_key=None),
                    dict(consumer_key=('openbsd-80-pkg.pub', *self.key[1:])),
                    dict(consumer_key=(self.key[0], b'substitute', self.key[2]))]:
            with self.assertRaises(ValueError):
                ADAPTER['assemble'](**{**self.args, **bad})
        run.assert_not_called()
        self.builder.assert_not_called()

    @patch('subprocess.run')
    def test_signature_failure_on_either_member_stops_builder(self, run):
        for failure in (subprocess.CalledProcessError(1, 'signify'), subprocess.TimeoutExpired('signify', 120),
                        FileNotFoundError()):
            for before in ([], [None]):
                run.side_effect = before + [failure]
                with self.assertRaises(type(failure)):
                    ADAPTER['assemble'](**self.args)
                self.builder.assert_not_called()

    @patch('subprocess.run')
    def test_stock_media_requires_measured_supervisor_and_same_site(self, run):
        with tempfile.TemporaryDirectory() as private:
            parent = Path(private)

            def prepare(args):
                self.assertEqual(args.supervisor.read_bytes(), b'native')
                self.assertEqual(args.site_archive.read_bytes(), b'site')
                self.assertEqual((args.key_pin, args.manifest_pin), ('b'*64, 'c'*64))
                self.assertEqual(args.parent, parent)
                return parent / 'output'
            kwargs = dict(self.args, prepare=prepare, media=parent/'media', companion_key=parent/'key',
                          stock_script=parent/'install.sub', parent=parent, supervisor=b'native',
                          supervisor_pin=digest(b'native'), companion_pin='b'*64, manifest_pin='c'*64)
            for bad in (dict(supervisor=b'wrong'), dict(manifest_pin=''), dict(companion_pin=''),
                        dict(media=Path('relative'))):
                with self.assertRaises(ValueError):
                    ADAPTER['prepare_installer'](**{**kwargs, **bad})
            run.assert_not_called()
            output, report = ADAPTER['prepare_installer'](**kwargs)
            self.assertEqual(output, parent/'output')
            self.assertEqual(report['status'], 'source-unqualified')
            kwargs['prepare'] = Mock(side_effect=ValueError('signed site mismatch'))
            with self.assertRaisesRegex(ValueError, 'signed site mismatch'):
                ADAPTER['prepare_installer'](**kwargs)
            self.assertEqual(list(parent.iterdir()), [])
