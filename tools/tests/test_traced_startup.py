# SPDX-License-Identifier: BSD-3-Clause
import copy
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
import test_untraced_startup as base

REPORT=base.base.base.source_fixtures.module('traced_startup_report','traced-startup-report.py')
ROOT=Path(__file__).resolve().parents[2]


class TracedStartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.checker=Path(cls.temp.name)/'checker'
        subprocess.run(['sh','tools/go.sh','build','-o',str(cls.checker),'./tools/unbound-build'],cwd=ROOT,check=True,capture_output=True,timeout=120)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def replay(self,r):
        p=subprocess.run([str(self.checker),'--check-startup-traces'],input=json.dumps(r).encode(),capture_output=True,timeout=10)
        if p.returncode:raise ValueError(p.stderr.decode())
        return json.loads(p.stdout)

    def raw(self):
        raw=base.UntracedStartupTests().raw();r=json.loads(raw['startup-driver.json'][0]);r['Traces']=[]
        for name,value in {'KTR_SYSCALL':'1','KTR_SYSRET':'2','KTR_GENIO':'4','KTR_USER':'9','KTRFAC_ROOT':'0x80000000U','KTRFAC_INHERIT':'0x40000000','KTRFAC_MASK':'0x00ffffff'}.items():raw['diagnostic-header-limits.log'].append('#define '+name+' '+value)
        for block in ('startup-tools-before.tsv','startup-tools-after.tsv'):
            raw[block]+= [p+'\t'+('e' if p.endswith('ktrace.h') else 'a')*64 for p in REPORT.TOOLS]
        for i,value in enumerate(('off','on')):
            pid=700+i;tid=800+i;mode=i+1
            arm=copy.deepcopy(r['Arms'][3+i]);arm['Name']='traced-'+value;arm['PID']=pid
            for k in ('Identity','Fstat'):arm['Observation'][k]=arm['Observation'][k].replace(str(503+i),str(pid))
            arm['Observation']['Fstat']+=f'\n_unbound unbound {pid} 2 4,4 42 100600 w 123'
            before={'Observation':copy.deepcopy(arm['Observation']),'Threads':f'{pid} 99 {tid}','ParentFiles':'root builder 99 11 4,4 42 100600 we 123'}
            attached=copy.deepcopy(before);fields=attached['Observation']['Identity'].split();fields[11]='80000216';attached['Observation']['Identity']=' '.join(fields)
            line=f'NV_UDP_SUMMARY 1 {mode} 0 0 0 0 0 0 0 0\n'.encode()
            h=lambda kind,body:f'  {pid}/{tid} unbound 1791600000.000001 {kind} {body}\n'
            decoded=(h('RET','poll -1 errno 4')+h('CALL',f'write(2,1234,{len(line)})')+h('GIO',f'fd 2 wrote {len(line)} bytes')+'\t'+' '.join(f'{b:02x}'for b in line)+'\n'+h('RET',f'write {len(line)}')+h('CALL','exit(0)')).encode()
            directory=r['Root']+'/trace-'+value;path=directory+'/native.ktrace';native=b'synthetic raw trace'
            helpers=[]
            args=[['/usr/bin/ktrace','-a','-t','cui','-f',path,'-p',str(pid)],['/usr/bin/ktrace','-c','-f',path],['/usr/bin/kdump','-H','-T','-n','-d','-x','-m','128','-t','cui','-f',path]]
            for j,a in enumerate(args):helpers.append({'Args':a,'PID':900+i*3+j,'Exit':0,'Reaped':True,'GroupAbsent':True,'Stdout':base.encoded(decoded if j==2 else b''),'Stderr':None,'Error':''})
            tr={'PID':pid,'TID':tid,'Polls':1,'Mode':mode,'Directory':directory,'RawPath':path,'Before':before,'Attached':attached,'Attempted':True,'Cleared':True,'Passed':True,'Raw':base.encoded(native),'RawAfter':None,'Decoded':base.encoded(decoded),'RawSHA256':hashlib.sha256(native).hexdigest(),'DecodedSHA256':hashlib.sha256(decoded).hexdigest(),'StderrSHA256':hashlib.sha256(REPORT.BASE.binary(arm['Stderr'],2097152)).hexdigest(),'Helpers':helpers,'Error':''}
            r['Arms'].append(arm);r['Traces'].append(tr)
        raw['startup-driver.json']=[json.dumps(r)];return raw

    def analyze(self,raw=None,text=None):
        raw=self.raw() if raw is None else raw
        return REPORT.analyze(REPORT.framed(raw,REPORT.RESULTS,'/var/dns-lab-startup.abcdefgh') if text is None else text,replay=self.replay,pins=base.base.base.CACHE.PINS,pins_sha256='a'*64,extractor_sha256='b'*64,builder_sha256='f'*64,stock_binaries={n:'c'*64 for n in REPORT.BASE.BUILD.BUILD.BINARIES})

    def mutate(self,change):
        raw=self.raw();r=json.loads(raw['startup-driver.json'][0]);change(r);raw['startup-driver.json']=[json.dumps(r)];return raw

    def test_complete_native_receipt_requires_full_checker_replay(self):
        r=self.analyze();self.assertTrue(r['untraced_controls_passed']);self.assertTrue(r['traced_controls_passed']);self.assertEqual(len(r['trace_replay']),2);self.assertEqual(r['trace_replay'][0]['WriteCall'],0);self.assertIn('zero USER is not emitter coverage',r['scope'])

    def test_missing_duplicate_failed_untyped_mode_or_cleanup_reject(self):
        changes=[lambda r:r['Arms'].pop(),lambda r:r['Traces'].pop(),lambda r:r['Traces'].append(r['Traces'][0]),lambda r:r['Arms'][9].update(PID=700),lambda r:r['Arms'][8].update(Exit=-1),lambda r:r['Arms'][8].update(GroupSignalErrno=True),lambda r:r['Arms'][9].update(Value='off')]
        changes += [lambda r,k=k,v=v:r['Traces'][0].update({k:v}) for k,v in [('Mode',True),('TID',0),('Polls',300),('Cleared',False),('Passed',False),('Error','failed'),('RawAfter',base.encoded(b'changed')),('RawPath','/var/replacement')]]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(self.mutate(change))

    def test_native_thread_identity_flags_and_fd_route_are_not_borrowed(self):
        changes=[lambda r:r['Traces'][0]['Before'].update(ParentFiles='root builder 99 11 4,4 42 100600 w 123'),lambda r:r['Traces'][0]['Before'].update(Threads='700 99 800\n700 99 801'),lambda r:r['Traces'][0]['Attached'].update(Threads='700 99 801'),lambda r:r['Traces'][0]['Before'].update(ParentFiles='root builder 99 11 4,4 43 100600 we 123'),lambda r:r['Traces'][0]['Attached']['Observation'].update(Pledge='stdio')]
        for old,new in [('80000216','c0000216'),('59 59 59','0 59 59'),('xx S','changed S')]:
            changes.append(lambda r,a=old,b=new:r['Traces'][0]['Attached']['Observation'].update(Identity=r['Traces'][0]['Attached']['Observation']['Identity'].replace(a,b)))
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(self.mutate(change))

    def test_helper_arguments_output_failures_and_absence_reject(self):
        for change in (lambda r:r['Traces'][0]['Helpers'].pop(),lambda r:r['Traces'][0]['Helpers'][0]['Args'].append('-i'),lambda r:r['Traces'][0]['Helpers'][1].update(Args=['/usr/bin/ktrace','-C']),lambda r:r['Traces'][0]['Helpers'][1].update(GroupAbsent=False),lambda r:r['Traces'][0]['Helpers'][2].update(Stdout=base.encoded(b'filtered')),lambda r:r['Traces'][1]['Helpers'][0].update(PID=900),lambda r:r['Traces'][0]['Helpers'][0].update(Stderr=base.encoded(b'warning'))):
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(self.mutate(change))

    def test_raw_decoded_stderr_digest_and_full_semantic_replay_reject(self):
        for k in ('RawSHA256','DecodedSHA256','StderrSHA256'):
            with self.subTest(k=k),self.assertRaises(ValueError):self.analyze(self.mutate(lambda r:r['Traces'][0].update({k:'a'*64})))
        for old,new in [('write 35','write 34'),('exit(0)','exit(1)'),('700/800','701/800'),('write(2,','write(3,'),('CALL exit(0)','CALL utrace(0,0)')]:
            def change(r):
                t=r['Traces'][0];d=REPORT.BASE.binary(t['Decoded'],16777216).replace(old.encode(),new.encode());self.assertNotEqual(d,REPORT.BASE.binary(t['Decoded'],16777216));t['Decoded']=base.encoded(d);t['DecodedSHA256']=hashlib.sha256(d).hexdigest();t['Helpers'][2]['Stdout']=t['Decoded']
            with self.subTest(old=old),self.assertRaises(ValueError):self.analyze(self.mutate(change))

    def test_tool_header_build_and_original_cleanup_cannot_be_skipped(self):
        for n in ('startup-tools-after.tsv','startup-patched-after.log','startup-release-after.log','startup-control-after.tsv','startup-diagnostic-after.tsv','diagnostic-header-limits.log'):
            raw=self.raw();raw[n].append('drift')
            # Unrecognized header line is not a changed authoritative macro.
            if n=='diagnostic-header-limits.log':raw[n].append('#define KTRFAC_ROOT 0')
            with self.subTest(n=n),self.assertRaises(ValueError):self.analyze(raw)
        raw=self.raw();text=REPORT.framed(raw,REPORT.RESULTS,'/var/dns-lab-startup.abcdefgh')
        for old,new in [('traced-startup-cleanup\tPASS','traced-startup-cleanup\tSKIP'),('traced-startup-controls\tPASS','traced-startup-controls\tFAIL'),('STARTUPROOT\t/var/dns-lab-startup.abcdefgh\tABSENT','STARTUPROOT\t/var/dns-lab-startup.abcdefgh\tPRESENT')]:
            with self.subTest(old=old),self.assertRaises(ValueError):self.analyze(raw,text=text.replace(old,new))


if __name__=='__main__':unittest.main()
