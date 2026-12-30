# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the lab signing boundary without producing credentials."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('lab_signer', Path(__file__).parents[1] / 'native/companion80.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


class CompanionTests(unittest.TestCase):
    def test_lab_key_retired_on_exception_and_outside_output(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(LAB, 'signify') as signer:
            output = Path(directory)
            with self.assertRaisesRegex(RuntimeError, 'interrupted'):
                with LAB.lab_key(output, 'example') as (secret, public):
                    self.assertFalse(secret.is_relative_to(output))
                    self.assertEqual(secret.parent.stat().st_mode & 0o777, 0o700)
                    self.assertEqual(public, output / 'example.pub')
                    signer.assert_called_once_with(output, '-G', '-n', '-p', public, '-s', secret)
                    secret.write_bytes(b'placeholder')
                    raise RuntimeError('interrupted')
            self.assertFalse(secret.parent.exists())

    def test_changed_empty_and_linked_artifacts_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / 'input'
            alias = artifact.with_name('alias')
            artifact.write_bytes(b'expected')
            alias.symlink_to(artifact)
            pin = LAB.digest(b'expected')
            self.assertEqual(LAB.checked(artifact, pin), b'expected')
            for path, wrong in ((alias, pin), (artifact, 'a'*64)):
                with self.assertRaises(ValueError):
                    LAB.checked(path, wrong)
            artifact.write_bytes(b'')
            with self.assertRaises(ValueError):
                LAB.checked(artifact, LAB.digest(b''))

    def test_changed_stock_builder_stops_before_signing(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(LAB, 'BW', Path(directory)), \
                patch.object(LAB, 'signify') as signer:
            (LAB.BW / 'tools').mkdir()
            (LAB.BW / 'tools/stock_site.py').write_bytes(b'changed')
            with self.assertRaises(ValueError):
                LAB.build(*['a'*64]*4)
            signer.assert_not_called()
