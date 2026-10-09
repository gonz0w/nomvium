# SPDX-License-Identifier: BSD-3-Clause
"""Tracing must retain ambiguity, boundary calls and corrupt evidence honestly."""
import base64
import hashlib
import importlib.util
import struct
import unittest
from pathlib import Path
from test_authority_diagnostic import capture
from test_logging_diagnostic import logging_trace
SPEC=importlib.util.spec_from_file_location('syscall',Path(__file__).resolve().parents[1]/'syscall-diagnostic-report.py')
S=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(S)
WIRE=struct.pack('!6H',42,0x8400,1,1,0,0)+S.D.A.CONTINUITY.QUESTION+b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02\x0a'


def header(t,kind,body,pid=123):return f'{pid}/123 unbound 1791500000.{t:06d} {kind} {body}'


def records():
    message=b'debug: serviced query UDP timeout=50 msec\n'
    return [header(50,'CALL','recvmsg(7,0x123,0)'),header(200,'GIO',f'fd 7 read {len(WIRE)} bytes'),
            '\t'+WIRE.hex(' '),header(220,'RET',f'recvmsg {len(WIRE)}'),header(230,'CALL','write(2,0x123,39)'),
            header(240,'GIO',f'fd 2 wrote {len(message)} bytes'),'\t'+message.hex(' '),header(300,'RET',f'write {len(message)}')]


def trace():
    text=logging_trace('log4-first').replace('arm\tdiagnostic-log4-first','arm\tdiagnostic-trace4')
    cap=capture(WIRE,response=True,time_us=100)
    text=text.replace(base64.b64encode(capture()).decode(),base64.b64encode(cap).decode())
    binary=b'unit fixture binary, not native qualification';decoded='\n'.join(records())+'\n'
    profile=['pid\t123','points\tci','max-raw-bytes\t8388608','max-text-bytes\t16777216','max-polls\t100',
             'ktrace-sha256\t'+'a'*64,'kdump-sha256\t'+'b'*64,'stop\tcontroller',f'raw-bytes\t{len(binary)}',
             'raw-sha256\t'+hashlib.sha256(binary).hexdigest(),'text-sha256\t'+hashlib.sha256(decoded.encode()).hexdigest()]
    for key,value in zip(S.D.TRACE_BLOCKS,(profile,[base64.b64encode(binary).decode()],records(),[],[])):
        text+='\nBEGIN\t'+key+'\n'+'\n'.join(value)+('\n' if value else '')+'END\t'+key
    return text


class SyscallDiagnosticTests(unittest.TestCase):
    def test_unique_packet_bytes_prove_a_completed_read_not_callback_timing(self):
        a=S.analyze(trace());self.assertTrue(a['syscall_characterization_complete'])
        self.assertEqual(a['unique_captured_replies_read'][0]['capture_to_read_io_us'],100)
        self.assertEqual(a['observed_udp_timers'][0]['timer_ms'],50)
        self.assertEqual(a['max_stderr_write_call_us'],70)

    def test_repeated_wire_is_ambiguous_and_negative_offset_is_retained(self):
        t=S.decode(records(),123);p=S.D.packets(capture(WIRE,response=True,time_us=300))
        self.assertEqual(S.correlate(t,p)['unique_captured_replies_read'][0]['capture_to_read_io_us'],-100)
        a=S.correlate(t,p+p);self.assertFalse(a['unique_captured_replies_read']);self.assertEqual(a['ambiguous_read_matches'],1)
        a=S.correlate({**t,'io':t['io']+t['io']},p)
        self.assertFalse(a['unique_captured_replies_read']);self.assertEqual(a['ambiguous_read_matches'],2)

    def test_midstream_mismatches_other_pid_and_truncated_io_rejected(self):
        valid=records()
        for broken in ([line.replace('123/123','124/123') for line in valid],valid[:-1]+[header(300,'RET','read 39')],
                       valid[:2]+[valid[2][:-3]]+valid[3:],valid[:4]+[header(225,'RET','recvmsg 1')]+valid[4:],
                       [line.replace('fd 7 read','fd 8 read') for line in valid],['unexpected']+valid):
            with self.assertRaises(ValueError):S.decode(broken,123)

    def test_only_boundary_calls_can_be_unpaired_and_do_not_claim_reads(self):
        valid=[header(1,'RET','kevent 1')]+records()+[header(400,'CALL','kevent(7,0,0)')]
        a=S.decode(valid,123);self.assertEqual((a['initial_returns'],a['terminal_calls']),(1,1))
        with self.assertRaises(ValueError):S.decode(valid[:1]+[header(2,'RET','kevent 1')]+valid[1:],123)
        a=S.decode(records()+[header(400,'CALL','recvmsg(7,0,0)'),header(410,'GIO',f'fd 7 read {len(WIRE)} bytes'),'\t'+WIRE.hex(' ')],123)
        self.assertFalse(a['io'][-1]['completed'])
        self.assertEqual(len(S.correlate(a,S.D.packets(capture(WIRE,response=True)))['unique_captured_replies_read']),1)

    def test_decode_receipts_hashes_and_guards_are_required(self):
        valid=trace()
        for broken in (valid.replace('points\tci','points\tdefault'),valid.replace('pid\t123','pid\t124'),
                       valid.replace('stop\tcontroller','stop\tsize'),valid.replace('max-polls\t100','max-polls\t1000'),
                       valid.replace('BEGIN\ttrace/decode.log\n','BEGIN\ttrace/decode.log\ntruncated\n'),
                       valid.replace('text-sha256\t','text-sha256\t0',1)):
            with self.assertRaises(ValueError):S.analyze(broken)
