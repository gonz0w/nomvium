# SPDX-License-Identifier: BSD-3-Clause
"""A diagnostic guest result never overrides failed control/teardown evidence."""
import copy
import importlib.util
from pathlib import Path
import unittest

TOOLS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('bootstrap_authority_lab', TOOLS / 'bootstrap-authority-lab.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


class AuthorityCampaignResultTests(unittest.TestCase):
    def test_guest_success_cannot_hide_failed_owner_expiry_or_controller(self):
        complete = {'audit_passed': True, 'owner_returncode': 0,
                    'baseline_unchanged': True, 'source_unchanged': True,
                    'teardown': {'teardown_verified': True, 'bootstrap_bound': True,
                                 'expired': False, 'kill_error': None, 'returncode': -9}}
        self.assertTrue(LAB.campaign_passed(complete))
        for key, value in [('owner_returncode', 1), ('owner_returncode', None),
                           ('owner_returncode', False), ('error', 'interrupted'),
                           ('audit_passed', False), ('source_unchanged', False),
                           ('baseline_unchanged', False)]:
            with self.subTest(key=key, value=value):
                failed = copy.deepcopy(complete)
                failed[key] = value
                self.assertFalse(LAB.campaign_passed(failed))
        for key, value in [('expired', True), ('bootstrap_bound', False),
                           ('teardown_verified', False), ('kill_error', 1), ('returncode', 0)]:
            with self.subTest(key=key, value=value):
                failed = copy.deepcopy(complete)
                failed['teardown'][key] = value
                self.assertFalse(LAB.campaign_passed(failed))
        self.assertFalse(LAB.campaign_passed({}))
