# SPDX-License-Identifier: BSD-3-Clause
"""Observe UDP loss independently without hiding failed client reads."""
import base64
import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from test_retry_report import B64, R, fixture, trace

SPEC = importlib.util.spec_from_file_location('client_capture', Path(__file__).resolve().parents[1]/'client-udp-capture.py')
P = importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(P)


def packet(wire, stream='udp4', response=False, time_us=0, port=42000, endian='<', link=12):
    udp = struct.pack('!4H',15353 if response else port,port if response else 15353,len(wire)+8,0)+wire
    if stream == 'udp4':
        ip = b'\x45\x00'+struct.pack('!H',20+len(udp))+b'\x00\x00\x00\x00\x40\x11\x00\x00'+b'\x7f\x00\x00\x01'*2+udp
        family = 2
    else:
        ip = b'\x60\x00\x00\x00'+struct.pack('!H',len(udp))+b'\x11\x40'+(b'\x00'*15+b'\x01')*2+udp
        family = 24
    frame = struct.pack('>I' if link in (12,108) else endian+'I',family)+ip
    magic = b'\xd4\xc3\xb2\xa1' if endian=='<' else b'\xa1\xb2\xc3\xd4'
    return magic+struct.pack(endian+'HHiIII',2,4,0,0,4096,link)+struct.pack(endian+'4I',1791500400,time_us,len(frame),len(frame))+frame


def discard_fixture(profile='retry-discard-1900', timeouts=True, reply_to_timeout=False):
    b = fixture('retry-5-2000');pcap = None
    b['retry-profile.tsv'][0] = 'arm\t'+profile
    b['retry-profile.tsv'] += ['discard-timeout\t'+profile.split('-')[-1],'unknown-server-time-limit\t376']
    for index, line in enumerate(b['retries.jsonl']):
        s = json.loads(line)
        if not s['stream'].startswith('udp'):continue
        failed = timeouts and s['scenario'] in ('delay-750','blackhole')
        response = s['wire']
        if failed:
            s.update(wire='',answer='',error='read udp: i/o timeout')
            b['retries.jsonl'][index] = json.dumps(s)
        request = packet(base64.b64decode(s['request']),s['stream'],port=42000+index)
        if pcap is None:pcap = request[:24]
        pcap += request[24:]
        if not failed or reply_to_timeout:
            pcap += packet(base64.b64decode(response),s['stream'],response=True,time_us=1000,port=42000+index)[24:]
    b.update({'client-udp.pcap.b64':[B64(pcap)],'client-udp-capture.log':['0 packets dropped by kernel']})
    return b


class ClientCaptureTests(unittest.TestCase):
    def test_native_default_and_bounded_treatment_keep_exact_udp_outcomes(self):
        a = R.analyze(trace(discard_fixture()),'retry-discard-1900')
        self.assertEqual(a['client_udp_capture']['requests'],28)
        self.assertEqual(a['client_udp_capture']['responses'],20)
        self.assertEqual(a['client_udp_capture']['unanswered'],8)
        self.assertEqual(a['scenario_counts']['delay-750']['transport-error'],4)
        self.assertFalse(a['bounded_blackhole_servfail'])
        a = R.analyze(trace(discard_fixture('retry-discard-5000',False)),'retry-discard-5000')
        self.assertEqual(a['client_udp_capture']['responses'],28)
        self.assertTrue(a['bounded_blackhole_servfail'])
        self.assertEqual(a['errors'],16)
        self.assertFalse(a['all_queries_succeeded'])

    def test_captured_reply_does_not_erase_client_timeout(self):
        a = R.analyze(trace(discard_fixture(reply_to_timeout=True)),'retry-discard-1900')
        self.assertEqual(a['client_udp_capture']['transport_failures_with_captured_reply'],8)
        self.assertEqual(a['client_udp_capture']['unanswered'],0)
        self.assertEqual(a['scenario_counts']['blackhole']['transport-error'],4)
        self.assertFalse(a['bounded_blackhole_servfail'])

    def test_missing_requests_replies_dropped_capture_or_changed_options_rejected(self):
        b = discard_fixture(timeouts=False);broken = []
        for option in ('discard-timeout','unknown-server-time-limit'):
            c = copy.deepcopy(b);c['retry-profile.tsv'] = [v if not v.startswith(option+'\t') else option+'\t0' for v in c['retry-profile.tsv']];broken.append(c)
        c = copy.deepcopy(b);c['client-udp-capture.log'] = ['1 packets dropped by kernel'];broken.append(c)
        for kind in ('request','reply','duplicate','port','id','question','family'):
            c = copy.deepcopy(b);cap = bytearray(base64.b64decode(c['client-udp.pcap.b64'][0]))
            first_end = 24+16+struct.unpack('<I',cap[32:36])[0]
            second_end = first_end+16+struct.unpack('<I',cap[first_end+8:first_end+12])[0]
            if kind=='request':del cap[24:first_end]
            elif kind=='reply':del cap[first_end:second_end]
            elif kind=='duplicate':cap += cap[24:first_end]
            elif kind=='port':cap[first_end+16+4+20+2] ^= 1
            elif kind=='id':cap[24+16+4+20+8] ^= 1
            elif kind=='question':cap[24+16+4+20+8+14] ^= 1
            else:struct.pack_into('!I',cap,24+16,24)
            c['client-udp.pcap.b64'] = [B64(cap)];broken.append(c)
        for c in broken:
            with self.assertRaises(ValueError):R.analyze(trace(c),'retry-discard-1900')

    def test_ipv4_ipv6_native_and_portable_headers_are_bounded(self):
        q = R.question('t01.retry.test.');wire = struct.pack('!6H',1,0x100,1,0,0,0)+q
        for stream in ('udp4','udp6'):
            for endian in ('<','>'):
                for link in (0,12,108):
                    cap = packet(wire,stream,endian=endian,link=link)
                    self.assertEqual(P.packets(cap)[0]['stream'],stream)
                    for short in (0,23,25,len(cap)-1):
                        with self.assertRaises(ValueError):P.packets(cap[:short])
        cap = bytearray(packet(wire,'udp6'))
        for position in (24+16+4+6,24+16+4+8,24+16+4+40+4):
            bad = cap[:];bad[position] ^= 1
            with self.assertRaises(ValueError):P.packets(bad)
