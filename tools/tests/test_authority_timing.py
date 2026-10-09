# SPDX-License-Identifier: BSD-3-Clause
"""Keep timer/state comparisons honest about traffic, resets and failures."""
import unittest
from test_authority_diagnostic import D, samples, trace


def timing_trace(profile='short', arm='fresh', queries=None, initial_after='', final_after=''):
    text = trace(arm,queries).replace('arm\tdiagnostic-'+arm,'arm\tdiagnostic-'+profile+'-'+arm)
    if profile == 'bounded':
        text = text.replace('outbound-msg-retry\t1','outbound-msg-retry\t5').replace('infra-cache-max-rtt\t500','infra-cache-max-rtt\t2000')
    text = text.replace('END\tdiagnostic-profile.tsv', 'discard-timeout\t'+('5000' if profile=='bounded' else '1900')+
                        '\nunknown-server-time-limit\t376\nEND\tdiagnostic-profile.tsv')
    text += '\nBEGIN\tdiagnostic-reset.log\nRESET\tinitial\nCONTROL\tbefore\nCONTROL\tafter\n'
    if initial_after:text += initial_after+'\n'
    text += 'RESET\tflush-infra\nCONTROL\tbefore\nCONTROL\tafter\n'
    if final_after:text += final_after+'\n'
    return text+'END\tdiagnostic-reset.log'


class AuthorityTimingTests(unittest.TestCase):
    def test_all_four_profiles_retain_faults_and_coverage(self):
        for profile in ('short','bounded'):
            for arm in ('fresh','repaired'):
                a=D.analyze(timing_trace(profile,arm),arm,timing_profile=profile)
                self.assertEqual(a['queries'],1088)
                self.assertEqual(a['errors'],64 if arm=='repaired' else 0)
                self.assertTrue(a['validated_update_continuity_passed'])
                self.assertTrue(a['initial_cold_infrastructure_reset_observed'])
                self.assertEqual(a['profile']['unknown-server-time-limit'],'376')

    def test_initial_cold_reset_is_required_but_concurrent_repopulation_retained(self):
        with self.assertRaises(ValueError):D.analyze(timing_trace(initial_after='127.0.0.1@15454 retained'),'fresh',timing_profile='short')
        a=D.analyze(timing_trace(final_after='127.0.0.1@15454 repopulated'),'fresh',timing_profile='short')
        self.assertFalse(a['final_post_flush_infrastructure_empty'])
        self.assertEqual(a['final_flush_scope'],'all infrastructure in disposable resolver')

    def test_changed_profile_missing_resets_and_unmatched_verbosity_rejected(self):
        valid=timing_trace('bounded')
        for broken in (valid.replace('discard-timeout\t5000','discard-timeout\t0'),
                       valid.replace('unknown-server-time-limit\t376','unknown-server-time-limit\t1000'),
                       valid.replace('outbound-msg-retry\t5','outbound-msg-retry\t1'),
                       valid.replace('RESET\tinitial','RESET\tother'),
                       valid.replace('RESET\tflush-infra','RESET\tinitial')):
            with self.assertRaises(ValueError):D.analyze(broken,'fresh',timing_profile='bounded')
        with self.assertRaises(ValueError):D.analyze(valid,'fresh',verbosity=4,timing_profile='bounded')
        with self.assertRaises(ValueError):D.analyze(valid,'fresh')

    def test_zero_byte_udp_read_and_later_servfail_stay_failures(self):
        q=samples('repaired');target=next(x for x in q if x['phase']=='update-1' and x['stream']=='resolver-udp4')
        target.update(wire='',error='read udp4: i/o timeout',answer='',duration_us=2000000)
        a=D.analyze(timing_trace('bounded','repaired',q),'repaired',timing_profile='bounded')
        self.assertEqual(a['unexpected_errors'],1)
        self.assertFalse(a['validated_update_continuity_passed'])
        self.assertIn(target,a['failure_samples'])
        tcp=next(x for x in q if x['phase']=='update-1' and x['stream']=='resolver-tcp4')
        tcp.update(wire='',error='read-length: EOF',answer='')
        with self.assertRaises(ValueError):D.analyze(timing_trace('bounded','repaired',q),'repaired',timing_profile='bounded')
