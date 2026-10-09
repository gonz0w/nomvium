# SPDX-License-Identifier: BSD-3-Clause
"""Exact exchanges must not cross reused descriptors or ambiguous wire bytes."""
import importlib.util
import unittest
from pathlib import Path
from test_syscall_diagnostic import WIRE,header
from test_authority_diagnostic import capture

SPEC=importlib.util.spec_from_file_location('exchange',Path(__file__).resolve().parents[1]/'syscall-exchange-report.py')
E=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(E)
QUERY=WIRE[:2]+b'\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'+E.S.D.A.CONTINUITY.QUESTION


def fixture(offset=0,ident=42):
    query=ident.to_bytes(2,'big')+QUERY[2:];reply=ident.to_bytes(2,'big')+WIRE[2:]
    def h(t,kind,body):return header(t+offset,kind,body)
    lines=[h(10,'CALL','socket(2,2,0)'),h(20,'RET','socket 7'),
           h(30,'CALL',f'sendto(7,0,{len(query)},0,0,0)'),h(40,'GIO',f'fd 7 wrote {len(query)} bytes'),
           '\t'+query.hex(' '),h(50,'RET',f'sendto {len(query)}'),
           h(60,'CALL','recvfrom(7,0,128,0,0,0)'),h(80,'GIO',f'fd 7 read {len(reply)} bytes'),
           '\t'+reply.hex(' '),h(90,'RET',f'recvfrom {len(reply)}'),h(100,'CALL','close(7)'),h(110,'RET','close 0')]
    p=E.S.D.packets(capture(query,time_us=offset+45)+capture(reply,response=True,time_us=offset+75)[24:])
    return lines,p


class SyscallExchangeTests(unittest.TestCase):
    def test_failed_io_cannot_borrow_a_completed_match_from_another_lifetime(self):
        first,p=fixture();failed,_=fixture(200)
        failed=[line.replace(f'RET sendto {len(QUERY)}','RET sendto -1 errno 14')
                    .replace(f'RET recvfrom {len(WIRE)}','RET recvfrom -1 errno 14') for line in failed]
        a=E.exchanges(E.decode(first+failed,123),p)
        self.assertEqual(len(a['exchanges']),1)
        self.assertEqual(a['exchanges'][0]['generation'],1)
        self.assertEqual(a['omitted_udp_lifetimes'],1)

    def test_complete_exchange_and_reuse_have_distinct_lifetimes(self):
        first,p=fixture();second,q=fixture(200,43)
        a=E.exchanges(E.S.decode(first+second,123),p+q)
        self.assertEqual([r['generation'] for r in a['exchanges']],[1,2])
        self.assertEqual(a['omitted_udp_lifetimes'],0)
        r=a['exchanges'][0]
        self.assertEqual((r['send_start_to_read_finish_us'],r['packet_exchange_us'],r['reply_capture_to_read_finish_us']),(60,30,15))
        self.assertNotIn('timer_ms',r)

    def test_unclosed_boundary_and_reads_after_reuse_never_join(self):
        lines,p=fixture()
        self.assertEqual(E.exchanges(E.S.decode(lines[:-2],123),p)['omitted_udp_lifetimes'],1)
        # Close before the read, then reallocate the same descriptor. Both
        # lifetimes are incomplete exchanges, despite exact matching wires.
        broken=lines[:6]+[header(51,'CALL','close(7)'),header(52,'RET','close 0'),
                         header(53,'CALL','socket(2,2,0)'),header(54,'RET','socket 7')]+lines[6:]
        a=E.exchanges(E.S.decode(broken,123),p)
        self.assertFalse(a['exchanges']);self.assertEqual(a['omitted_udp_lifetimes'],2)

    def test_duplicates_ports_identity_and_signed_offsets(self):
        lines,p=fixture();t=E.S.decode(lines,123)
        self.assertFalse(E.exchanges(t,p+p)['exchanges'])
        repeated,q=fixture(200)
        self.assertFalse(E.exchanges(E.S.decode(lines+repeated,123),p+q)['exchanges'])
        for changed in ({**p[1],'target':60000},{**p[1],'id':43},{**p[1],'response':False}):
            self.assertFalse(E.exchanges(t,[p[0],changed])['exchanges'])
        a=E.exchanges(t,[{**p[0],'time_us':p[0]['time_us']-100},{**p[1],'time_us':p[1]['time_us']+100}])
        self.assertEqual(a['exchanges'][0]['reply_capture_to_read_finish_us'],-85)

    def test_descriptor_replacement_and_other_threads_are_rejected(self):
        lines,p=fixture()
        for changed in (lines[:2]+[header(21,'CALL','dup2(9,7)'),header(22,'RET','dup2 7')]+lines[2:],
                        lines[:2]+[header(21,'CALL','fcntl(7)'),header(22,'RET','fcntl 0')]+lines[2:],
                        lines[:2]+[header(21,'CALL','socket(2,2,0)'),header(22,'RET','socket 7')]+lines[2:],
                        [line.replace('123/123','123/124') if 'close' in line else line for line in lines]):
            with self.assertRaises(ValueError):E.exchanges(E.S.decode(changed,123),p)

    def test_other_thread_at_attachment_or_detachment_is_also_rejected(self):
        lines,_=fixture()
        for changed in ([header(1,'RET','kevent 1').replace('123/123','123/124')]+lines,
                        lines+[header(120,'CALL','close(9)').replace('123/123','123/124')]):
            with self.assertRaises(ValueError):E.decode(changed,123)

    def test_missing_open_non_udp_and_multiple_sends_are_omitted(self):
        lines,p=fixture()
        self.assertFalse(E.exchanges(E.S.decode(lines[2:],123),p)['exchanges'])
        self.assertFalse(E.exchanges(E.S.decode([line.replace('socket(2,2,0)','socket(2,1,0)') for line in lines],123),p)['exchanges'])
        # Repeat send at increasing timestamps before the first read.
        repeated=[header(51,'CALL',f'sendto(7,0,{len(QUERY)},0,0,0)'),header(52,'GIO',f'fd 7 wrote {len(QUERY)} bytes'),
                  '\t'+QUERY.hex(' '),header(53,'RET',f'sendto {len(QUERY)}')]
        self.assertFalse(E.exchanges(E.S.decode(lines[:6]+repeated+lines[6:],123),p)['exchanges'])
