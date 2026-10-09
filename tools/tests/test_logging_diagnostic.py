# SPDX-License-Identifier: BSD-3-Clause
"""Matched logging experiments retain failures and enforce their native profiles."""
import unittest
from test_authority_diagnostic import D, samples
from test_authority_timing import timing_trace


def logging_trace(arm='log3-first', queries=None, initial_after=''):
    text=timing_trace(queries=queries,initial_after=initial_after)
    return text.replace('arm\tdiagnostic-short-fresh','arm\tdiagnostic-'+arm).replace('verbosity\t3','verbosity\t'+arm[3]).replace(
        'END\tdiagnostic-profile.tsv','logfile\t\nuse-syslog\tno\nEND\tdiagnostic-profile.tsv')


class LoggingDiagnosticTests(unittest.TestCase):
    def test_reversed_repeat_profiles_require_cold_state_and_matched_timers(self):
        for arm in D.LOGGING_ARMS:
            a=D.analyze(logging_trace(arm),'fresh',verbosity=int(arm[3]),logging_arm=arm)
            self.assertTrue(a['continuity_passed'])
            self.assertTrue(a['initial_cold_infrastructure_reset_observed'])
            self.assertEqual(a['client_exchange_us_percentiles']['resolver-tcp6'],dict.fromkeys(('50','95','99','100'),1000))
        with self.assertRaises(ValueError):D.analyze(logging_trace(initial_after='retained entry'),'fresh',logging_arm='log3-first')

    def test_mismatched_instrumentation_or_state_cannot_enter_comparison(self):
        valid=logging_trace('log4-first')
        for broken in (valid.replace('verbosity\t4','verbosity\t3'),valid.replace('use-syslog\tno','use-syslog\tyes'),
                       valid.replace('logfile\t\n','logfile\t/other\n'),valid.replace('outbound-msg-retry\t1','outbound-msg-retry\t5'),
                       valid.replace('discard-timeout\t1900','discard-timeout\t5000')):
            with self.assertRaises(ValueError):D.analyze(broken,'fresh',verbosity=4,logging_arm='log4-first')
        for kwargs in ({'verbosity':3},{'verbosity':4,'timing_profile':'short'},{'verbosity':4,'logging_arm':'log4-unknown'}):
            opts={'logging_arm':'log4-first',**kwargs}
            with self.assertRaises(ValueError):D.analyze(valid,'fresh',**opts)
        with self.assertRaises(ValueError):D.analyze(valid,'repaired',verbosity=4,logging_arm='log4-first')

    def test_transport_failure_and_latency_are_never_removed(self):
        q=samples('fresh');failed=q[-1]
        failed.update(answer='',error='read-length: EOF',wire=None,duration_us=2000000)
        a=D.analyze(logging_trace(queries=q),'fresh',logging_arm='log3-first')
        self.assertFalse(a['continuity_passed']);self.assertEqual(a['unexpected_errors'],1)
        self.assertIn(failed,a['failure_samples'])
        self.assertEqual(a['client_exchange_us_percentiles']['resolver-tcp6']['100'],2000000)

    def test_timeout_reason_and_log_volume_are_observations_not_success(self):
        valid=logging_trace().replace('END\tresolver.log','error: upstream server timeout\nEND\tresolver.log')
        a=D.analyze(valid,'fresh',logging_arm='log3-first')
        self.assertEqual(a['upstream_timeout_decisions'],1)
        self.assertFalse(a['continuity_passed'])
        # A reason count does not replace the query failure gate or admit unbounded logs.
        self.assertEqual(a['queries'],1088)
        huge=logging_trace().replace('END\tresolver.log','x'*16777216+'\nEND\tresolver.log')
        with self.assertRaises(ValueError):D.analyze(huge,'fresh',logging_arm='log3-first')
