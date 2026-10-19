# SPDX-License-Identifier: BSD-3-Clause
"""The audit must reject missing/ambiguous receipts and never signal targets."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('portable_child_check', Path(__file__).resolve().parents[1] / 'portable-child-check.py')
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


def event(kind, **extra):
    return dict(Event=kind, ID='owned', PID=0, Group=0, **extra)


class PortableChildAuditTests(unittest.TestCase):
    def test_retains_all_direct_descendant_and_guardian_targets(self):
        events = [event('registered'), event('started', **{}),
                  dict(Event='descendant', ID='owned', PID=124, Group=123),
                  dict(Event='terminal', ID='owned', PID=123, Group=123,
                       Absent=True, Reaped=True, WaitOwner='fixture')]
        self.assertEqual(CHECK.ledger_targets(events), ([(123, 123), (124, 123)], 1))
        suite = [event('session-suite-registered'),
                 dict(Event='session-started', ID='owned', PID=200, Group=200),
                 dict(Event='guardian-started', ID='owned', PID=201, Group=200),
                 event('session-suite-terminal', Absent=True)]
        self.assertEqual(CHECK.ledger_targets(suite), ([(200, 200), (201, 200)], 1))

    def test_rejects_missing_ambiguous_unknown_and_unproven_receipts(self):
        for events in ([event('registered')],
                       [event('registered'), event('registered')],
                       [event('not-started')],
                       [event('registered'), event('not-started'), event('not-started')],
                       [event('registered'), event('terminal-unproven')],
                       [event('registered'), event('terminal', Absent=False)],
                       [event('registered'), event('unknown')],
                       [event('registered'), dict(Event='started', ID='owned', PID=1, Group=1)]):
            with self.subTest(events=events), self.assertRaises(ValueError):
                CHECK.ledger_targets(events)
        self.assertEqual(CHECK.ledger_targets([event('registered'), event('not-started')]), ([], 1))

    def test_permission_and_existing_identity_remain_unknown(self):
        for failure in (PermissionError(), None):
            with mock.patch.object(CHECK.os, 'kill', side_effect=failure) as kill:
                self.assertFalse(CHECK.absent(123, 123))
                self.assertTrue(all(call.args[1] == 0 for call in kill.call_args_list))
        with mock.patch.object(CHECK.os, 'kill', side_effect=ProcessLookupError()) as kill:
            self.assertTrue(CHECK.absent(123, 123))
            self.assertEqual(kill.call_args_list, [mock.call(123, 0), mock.call(-123, 0)])
