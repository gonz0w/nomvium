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


def trace(lines=None):
    if lines is None:lines=records()
    text=logging_trace('log4-first').replace('arm\tdiagnostic-log4-first','arm\tdiagnostic-trace4')
    cap=capture(WIRE,response=True,time_us=100)
    text=text.replace(base64.b64encode(capture()).decode(),base64.b64encode(cap).decode())
    binary=b'unit fixture binary, not native qualification';decoded='\n'.join(lines)+'\n'
    profile=['pid\t123','points\tci','max-raw-bytes\t8388608','max-text-bytes\t16777216','max-polls\t100',
             'ktrace-sha256\t'+'a'*64,'kdump-sha256\t'+'b'*64,'stop\tcontroller',f'raw-bytes\t{len(binary)}',
             'raw-sha256\t'+hashlib.sha256(binary).hexdigest(),'text-sha256\t'+hashlib.sha256(decoded.encode()).hexdigest()]
    for key,value in zip(S.D.TRACE_BLOCKS,(profile,[base64.b64encode(binary).decode()],lines,[],[])):
        text+='\nBEGIN\t'+key+'\n'+'\n'.join(value)+('\n' if value else '')+'END\t'+key
    return text


class SyscallDiagnosticTests(unittest.TestCase):
    def test_io_before_unsuccessful_return_is_retained_without_completed_read(self):
        for result in ('-1 errno 14','RESTART','JUSTRETURN'):
            with self.subTest(result=result):
                failed=records()[:4];failed[3]=header(220,'RET','recvmsg '+result)
                a=S.decode(failed,123)
                self.assertEqual(a['calls'][0]['result'],result)
                self.assertFalse(a['io'][0]['completed'])
                self.assertFalse(S.correlate(a,S.D.packets(capture(WIRE,response=True)))['unique_captured_replies_read'])

    def test_failed_io_receipt_does_not_inflate_successful_write_or_timer_coverage(self):
        message=b'debug: serviced query UDP timeout=500 msec\n'
        failed=[header(1,'CALL',f'write(2,0,{len(message)})'),header(2,'GIO',f'fd 2 wrote {len(message)} bytes'),
                '\t'+message.hex(' '),header(40,'RET','write -1 errno 14')]
        a=S.analyze(trace(failed+records()))
        self.assertEqual(a['stderr_write_calls'],1)
        self.assertEqual(a['observed_udp_timers'],[{'time_us':1791500000000240,'timer_ms':50}])
        receipt=a['unsuccessful_io_returns'][0]
        self.assertEqual((receipt['name'],receipt['result'],receipt['io'][0]['fd']),('write','-1 errno 14',2))
        self.assertEqual(receipt['io'][0]['displayed_sha256'],hashlib.sha256(message).hexdigest())
        self.assertFalse(receipt['io'][0]['completed'])

    def test_invalid_error_results_and_successful_count_mismatch_still_fail(self):
        for result in ('-2 errno 14','-1 errno 0','1 errno 14','-1','1'):
            broken=records()[:4];broken[3]=header(220,'RET','recvmsg '+result)
            with self.subTest(result=result),self.assertRaises(ValueError):S.decode(broken,123)

    def test_boundary_io_and_errors_without_io_are_not_paired_io_failures(self):
        ordinary=[header(1,'CALL','recvfrom(7,0,128,0,0,0)'),header(2,'RET','recvfrom -1 errno 35')]
        boundary=[header(400,'CALL','recvmsg(7,0,0)'),header(410,'GIO',f'fd 7 read {len(WIRE)} bytes'),
                  '\t'+WIRE.hex(' ')]
        a=S.analyze(trace(ordinary+records()+boundary))
        self.assertNotIn('unsuccessful_io_returns',a)
        self.assertEqual(a['edge_terminal_calls'],1)
        self.assertEqual(len(a['unique_captured_replies_read']),1)

    def test_failed_log_bytes_cannot_satisfy_native_coverage(self):
        lines=records();lines[-1]=header(300,'RET','write -1 errno 14')
        with self.assertRaisesRegex(ValueError,'missing reply-read/log-write/timer coverage'):
            S.analyze(trace(lines))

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
