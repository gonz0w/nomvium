# SPDX-License-Identifier: BSD-3-Clause
"""Public builder inputs only. No executable, key or package is trusted here."""
import hashlib
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

ADAPTER = runpy.run_path(str(Path(__file__).resolve().parents[2] / 'packaging/openbsd/bootweave.py'))


class InstallerTests(unittest.TestCase):
    def test_measured_setup_contract(self):
        site_set = Mock()
        name = 'nomvium-0.0.0.tgz'
        inputs = {name: b'public synthetic package'}
        pins = {name: hashlib.sha256(inputs[name]).hexdigest()}
        trust = {name: 'consumer'}
        public = b'synthetic public key'
        key = ('nomvium-pkg.pub', public, hashlib.sha256(public).hexdigest())
        assemble = ADAPTER['assemble']
        assemble(site_set, inputs, pins, trust, setup_digest='a'*64, consumer_key=key)
        site_set.assert_called_once_with(
            inputs, pins, trust, architecture='amd64', root_package=name,
            setup={'package': name, 'arguments': [], 'sha256': 'a'*64,
                   'path': '/usr/local/libexec/nomvium-setup'}, consumer_key=key)
        for packages, domain, pin, consumer in [
                ({name: b'other'}, trust, 'a'*64, key),
                (inputs, {name: 'openbsd'}, 'a'*64, key),
                (inputs, trust, '', key), (inputs, trust, 'a'*64, None),
                (inputs, trust, 'a'*64, (key[0], b'substitute', key[2]))]:
            with self.assertRaises(ValueError):
                assemble(site_set, packages, pins, domain, setup_digest=pin, consumer_key=consumer)
        self.assertEqual(site_set.call_count, 1)
