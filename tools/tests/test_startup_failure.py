# SPDX-License-Identifier: BSD-3-Clause
import copy
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import test_traced_startup as fixtures

F=fixtures.base.base.base.source_fixtures.module('failure_report','startup-failure-report.py')
LAB=fixtures.base.base.base.source_fixtures.module('failure_lab_tests','dns-lab.py')


class StartupFailureTests(unittest.TestCase):
    setUpClass=classmethod(fixtures.TracedStartupTests.setUpClass.__func__)
    tearDownClass=classmethod(fixtures.TracedStartupTests.tearDownClass.__func__)

    def raw(self,profile='owned-interruption',empty=False):
        raw=fixtures.TracedStartupTests().raw();r=json.loads(raw['startup-driver.json'][0]);i=0 if profile=='owned-interruption' else 1
        a,tr=r['Arms'][8+i],r['Traces'][i];cause=F.PROFILES[profile][3]
        r['Arms']=r['Arms'][:8]+[a];r['Traces']=[tr]
        r['Error']=cause;a.update(Exit=-1,Signal=9,Error=cause)
        stderr=b'start of service (unbound 1.26.1)\n';a['Stderr']=fixtures.base.encoded(stderr)
        decoded=b'' if empty else f' {tr["PID"]}/{tr["TID"]} unbound 1791600000.000001 RET poll -1 errno 4\n'.encode()
        native=b'synthetic native failure bytes '*4
        tr.update(Passed=False,Error=cause,Raw=fixtures.base.encoded(native),Decoded=fixtures.base.encoded(decoded),RawSHA256=hashlib.sha256(native).hexdigest(),DecodedSHA256=hashlib.sha256(decoded).hexdigest(),StderrSHA256=hashlib.sha256(stderr).hexdigest())
        tr['Helpers'][2]['Stdout']=tr['Decoded']
        trigger={'Profile':profile,'PID':tr['PID'],'TID':tr['TID'],'Signal':9 if i==0 else 0,'AttachmentCompleted':True,'Checkpoint':copy.deepcopy(tr['Attached']),'Threshold':0 if i==0 else 64,'ObservedRawBytes':0 if i==0 else len(native),'SignalSent':i==0,'Triggered':True,'Cause':cause}
        r['Failure']={'Trigger':trigger,'Stderr':a['Stderr'],'RawObservedBytes':len(native),'RawComplete':True,'StderrComplete':True,'DecodeAttempted':True,'DecodedComplete':True}
        raw['startup-driver.json']=[json.dumps(r)];return raw

    def text(self,raw,profile):
        return F.TRACED.framed(raw,F.RESULTS,'/var/dns-lab-startup.abcdefgh')+f'FAILUREDRIVER\t{profile}\t1\nFAILUREPOSTCONDITIONS\t{profile}\tCHECKED\n'

    def replay(self,r):
        p=subprocess.run([str(self.checker),'--check-startup-failure'],input=json.dumps(r).encode(),capture_output=True,timeout=10)
        if p.returncode:raise ValueError(p.stderr.decode())
        return json.loads(p.stdout)

    def analyze(self,raw=None,profile='owned-interruption',text=None,native_exit=1):
        raw=self.raw(profile) if raw is None else raw
        return F.analyze(self.text(raw,profile) if text is None else text,profile=profile,native_exit=native_exit,replay=self.replay,pins=fixtures.base.base.base.CACHE.PINS,pins_sha256='a'*64,extractor_sha256='b'*64,builder_sha256='f'*64,stock_binaries={n:'c'*64 for n in F.BASE.BUILD.BUILD.BINARIES})

    def mutated(self,change,profile='owned-interruption'):
        raw=self.raw(profile);r=json.loads(raw['startup-driver.json'][0]);change(r);raw['startup-driver.json']=[json.dumps(r)];return raw

    def test_both_fixed_failures_and_explicit_empty_decode_preserve_originals(self):
        for p in F.PROFILES:
            for empty in (False,True):
                raw=self.raw(p,empty);before=copy.deepcopy(raw);result=self.analyze(raw,p)
                self.assertTrue(result['failure_postconditions_admitted']);self.assertFalse(result['normal_controls_passed']);self.assertEqual(result['decoder_replay']['Empty'],empty);self.assertEqual(raw,before)
                for normal in (F.BASE.analyze,F.TRACED.analyze):
                    with self.assertRaises(ValueError):normal(self.text(raw,p),replay=self.replay)
                r=json.loads(raw['startup-driver.json'][0]);exports=F.artifact_bytes(r)
                self.assertEqual(exports['trace-0-kdump.log'],F.BASE.binary(r['Traces'][0]['Decoded'],16<<20))
                self.assertIn('trace-0-helper-2-stdout.log',exports);self.assertEqual(exports['failure-captured-stderr.log'],exports['trace-0-stderr.log'])

    def test_unknown_count_mode_success_signal_cause_and_capture_reject(self):
        changes=[lambda r:r.update(Unknown=1),lambda r:r['Arms'].pop(),lambda r:r['Traces'].append(r['Traces'][0]),lambda r:r.update(Error=''),lambda r:r['Arms'][8].update(Exit=0),lambda r:r['Arms'][8].update(Signal=15),lambda r:r['Arms'][8].update(Signal=True),lambda r:r['Arms'][8].update(PID=r['Parent']),lambda r:r['Traces'][0].update(Passed=True),lambda r:r['Traces'][0].update(Error=r['Error']+'\ncleanup failed'),lambda r:r['Failure'].update(Unknown=1),lambda r:r['Failure']['Trigger'].update(AttachmentCompleted=False),lambda r:r['Failure']['Trigger'].update(SignalSent=False),lambda r:r['Failure']['Trigger'].update(PID=777),lambda r:r['Failure']['Trigger'].update(Cause='unrelated error')]
        changes += [lambda r,k=k:r['Failure'].update({k:False}) for k in ('RawComplete','StderrComplete','DecodeAttempted','DecodedComplete')]
        changes += [lambda r,k=k:r['Traces'][0].update({k:'a'*64}) for k in ('RawSHA256','DecodedSHA256','StderrSHA256')]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(self.mutated(change))
        for exit in (0,2,255,True):
            with self.subTest(exit=exit),self.assertRaises(ValueError):self.analyze(native_exit=exit)
        for change in (lambda r:r['Failure']['Trigger'].update(ObservedRawBytes=63),lambda r:r['Failure']['Trigger'].update(ObservedRawBytes=8<<20),lambda r:r['Failure']['Trigger'].update(Threshold=65),lambda r:r['Failure']['Trigger'].update(SignalSent=True)):
            with self.assertRaises(ValueError):self.analyze(self.mutated(change,'sampled-raw-guard'),'sampled-raw-guard')

    def test_checkpoint_helpers_original_bytes_and_baseline_are_independent(self):
        changes=[lambda r:r['Failure']['Trigger'].update(Checkpoint=r['Traces'][0]['Before']),lambda r:r['Failure']['Trigger']['Checkpoint'].update(Threads='700 99 801'),lambda r:r['Failure']['Trigger']['Checkpoint'].update(ParentFiles='root builder 99 11 4,4 43 100600 we 123'),lambda r:r['Traces'][0]['Helpers'][1].update(GroupAbsent=False),lambda r:r['Traces'][0]['Helpers'][2].update(Stdout=fixtures.base.encoded(b'filtered')),lambda r:r['Traces'][0]['Helpers'][0]['Args'].append('-i'),lambda r:r['Traces'][0]['Helpers'][1].update(PID=900),lambda r:r['Failure'].update(Stderr=fixtures.base.encoded(b'borrowed')),lambda r:r['Arms'][0].update(Error='failed baseline'),lambda r:r['Arms'][4].update(Value='off'),lambda r:r['Traces'][0].update(RawAfter=fixtures.base.encoded(b'drift'))]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(self.mutated(change))
        for name in ('startup-tools-after.tsv','startup-patched-after.log','startup-control-after.tsv'):
            raw=self.raw();raw[name].append('drift')
            with self.assertRaises(ValueError):self.analyze(raw)
        raw=self.raw();text=self.text(raw,'owned-interruption')
        for old,new in [('startup-failure-cleanup\tPASS','startup-failure-cleanup\tSKIP'),('FAILUREDRIVER\towned-interruption\t1','FAILUREDRIVER\towned-interruption\t0'),('BUILDPATHS\tABSENT','BUILDPATHS\tPRESENT')]:
            with self.assertRaises(ValueError):self.analyze(raw,text=text.replace(old,new))

    def test_full_failed_decoder_and_duplicate_json_reject(self):
        for body in ('CALL exit(0)','CALL close(2)','USER 128 bytes','CALL fork()','GIO fd 2 wrote 2 bytes'):
            def change(r):
                tr=r['Traces'][0];d=f' 700/800 unbound 1791600000.000001 {body}\n'.encode();tr['Decoded']=fixtures.base.encoded(d);tr['DecodedSHA256']=hashlib.sha256(d).hexdigest();tr['Helpers'][2]['Stdout']=tr['Decoded']
            with self.assertRaises(ValueError):self.analyze(self.mutated(change))
        raw=self.raw();raw['startup-driver.json'][0]=raw['startup-driver.json'][0].replace('"Schema": 1','"Schema": 1, "Schema": 1')
        with self.assertRaises(ValueError):self.analyze(raw)

    def test_partial_exports_are_retained_without_admission(self):
        data=b'x'*64;self.assertEqual(F.export_binary(fixtures.base.encoded(data),64),data)
        with self.assertRaises(ValueError):F.BASE.binary(fixtures.base.encoded(data),64)
        with self.assertRaises(ValueError):F.export_binary(fixtures.base.encoded(data+b'x'),64)
        with self.assertRaises(ValueError):F.export_binary(None,64)

    def test_fixed_native_cli_never_succeeds_on_host_or_accepts_arbitrary_options(self):
        if os.uname().sysname=='OpenBSD':self.skipTest('native root fixture is a separate disposable gate')
        for mode in ('--startup-interruption','--startup-raw-guard'):
            p=subprocess.run([str(self.checker),mode,'/var/dns-lab-source.abcdefgh','/var/dns-lab-startup.abcdefgh'],capture_output=True,timeout=10)
            self.assertEqual(p.returncode,1);self.assertIn('native OpenBSD root fixture only',json.loads(p.stdout)['Error'])
            p=subprocess.run([str(self.checker),mode,'--pid','1'],capture_output=True,timeout=10);self.assertEqual(p.returncode,1)

    def test_vm_absence_rejects_live_unknown_or_reused_identity(self):
        with self.assertRaises(ValueError):F.vm_absent(os.getpid())
        with patch.object(F.os,'kill',side_effect=PermissionError):
            with self.assertRaises(ValueError):F.vm_absent(500)
        with patch.object(F.os,'kill',side_effect=ProcessLookupError),patch.object(F.os,'killpg',side_effect=ProcessLookupError):F.vm_absent(500)
        with self.assertRaises(ValueError):F.vm_absent(True)

    def test_failed_native_adapter_exports_before_returning_nonzero(self):
        raw=self.raw();text=self.text(raw,'owned-interruption')
        with tempfile.TemporaryDirectory() as directory:
            work=Path(directory)
            def execute(args,**kw):
                if args[0]=='sh':Path(args[args.index('-o')+1]).write_bytes(b'cross build fixture')
                elif args[0]=='ssh' and args[-1].startswith('ksh'):
                    self.assertEqual(args[-1],'ksh -s -- --startup-interruption');kw['stdout'].write(text.encode());return subprocess.CompletedProcess(args,1)
                return subprocess.CompletedProcess(args,0,stdout=b'',stderr=b'')
            with patch.object(LAB.SOURCE,'verify',return_value=work),patch.object(LAB.SOURCE,'PINS',{'assets':{}}),patch.object(LAB.subprocess,'run',side_effect=execute):
                result=LAB.unbound_source_guest(work/'ssh.conf',work,'c'*64,build=True,diagnostic_build=True,startup=True,traced=True,failure_profile='owned-interruption')
            self.assertEqual(result['Exit'],1);self.assertEqual(set(result),F.COMMAND_KEYS)
            retained=work/'startup-interruption-evidence';self.assertEqual((retained/'startup-driver.json').read_text(),'\n'.join(raw['startup-driver.json'])+'\n')
            self.assertTrue((retained/'trace-0-helper-2-stdout.log').is_file());self.assertFalse((retained/'partial-export-error.log').exists())
            with self.assertRaises(ValueError):LAB.unbound_source_guest(work/'ssh.conf',work,'c'*64,failure_profile='arbitrary')


    def outer(self,root,empty=False):
        work=root/'.tools/dns-lab-runs/10000000-0000-0000-0000-000000000001';work.mkdir(parents=True)
        raw=self.raw(empty=empty);mode='startup-interruption';text=self.text(raw,'owned-interruption')
        def write(name,data):
            p=work/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
            return hashlib.sha256(data).hexdigest()
        command={'Schema':1,'Profile':'owned-interruption','Exit':1,'Error':'native startup failure fixture returned 1'}
        for k,n,d in [('LogSHA256',mode+'.log',text.encode()),('InputArchiveSHA256','unbound-source-input.tar',b'archive'),('ExtractorSHA256','unbound-source',b'extractor'),('BuilderSHA256','unbound-build',b'builder')]:command[k]=write(n,d)
        native='\n'.join('RESULT\t'+n+'\tPASS' for n in LAB.CASES)+'\n'
        native+='RECEIPT\tos\tOpenBSD 7.9 amd64\nRECEIPT\tkernel\tkernel\nRECEIPT\tkernel-file\t'+'a'*64+'\nRECEIPT\tpatches\t'+','.join(n.removeprefix('syspatch79-').removesuffix('.tgz') for n in LAB.PATCHES.PINS['assets'])+'\nRECEIPT\tmodules\tvalidator iterator\nRECEIPT\tversion\t1.26.1\n'
        native+=''.join('RECEIPT\tbinary\t'+n+'\t'+'c'*64+'\n' for n in ('/usr/sbin/unbound','/usr/sbin/unbound-checkconf','/usr/sbin/unbound-control','/usr/bin/dig'))
        native_sha=write('native.log',native.encode())
        security='\n'.join('RESULT\t'+n+'\tPASS' for n in LAB.SECURITY_CASES)+'\nMETRIC\tupstream-failure-seconds\t1\nNSD version 4.15.2\nSECURITYRECEIPT\tnsd-sha256\t'+'d'*64+'\nSECURITYRECEIPT\tfd-soft-limit\t6144\nSECURITYRECEIPT\tfd-hard-limit\t6144\n'
        security_sha=write('security.log',security.encode());fixture={};write('dns-fixtures/fixture.json',b'{}');archive_sha=write('dns-fixtures.tar',b'fixture archive')
        patch_sha=write('patch.log',b'PATCH\tsignature\tVERIFIED\nPATCH\tinstalled\t34\nPATCH\tpending\t0\n')
        teardown={'pid':500,'returncode':0,'escalated':False,'teardown_verified':True};write('teardown.json',json.dumps(teardown).encode());write('teardown.started.json',b'{"pid":500}')
        for n,lines in raw.items():write(mode+'-evidence/'+n,('\n'.join(lines)+('\n' if lines else '')).encode())
        for n,data in F.artifact_bytes(json.loads(raw['startup-driver.json'][0])).items():write(mode+'-evidence/'+n,data)
        r={'schema':1,'started':'2026-10-12T01:00:00+00:00','finished':'2026-10-12T02:00:00+00:00','run_mode':mode,'scope':'isolated native functional subset; M1 incomplete','source':{},'image_sha256':LAB.PINS['qcow2_sha256'],'profile':{'cpu':2,'ram_mib':2048,'acceleration':'TCG','network':'restricted user network; loopback SSH only'},'passed':False,'commit':'a'*40,'tree':'b'*40,'working_changes':[],'qemu_sha256':'c'*64,'qemu_version':'fixture','bootstrap_revoked':True,'patch_refresh':{'signature_verified':True,'installed':34,'pending':0,'manifest_sha256':LAB.PATCHES.PINS['manifest_sha256'],'public_key_sha256':LAB.PATCHES.PINS['public_key_sha256'],'patch_log_sha256':patch_sha,'reboot_verified':True,'boot_before':'one','boot_after':'two'},'native_log_sha256':native_sha,'cases':LAB.parse_results(native),'receipts':LAB.parse_receipts(native),'security':{'cases':LAB.parse_results(security,LAB.SECURITY_CASES),'security_log_sha256':security_sha,'fixture_archive_sha256':archive_sha,'fixture':fixture,**LAB.security_metadata(security)},'startup_failure_command':command,'native_subset_passed':False,'error':command['Error'],'teardown':teardown,'baseline_unchanged':True,'source_unchanged':True}
        write('report.json',json.dumps(r).encode());return work,r

    def test_outer_original_gates_and_missing_empty_export(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();work,r=self.outer(root,empty=True);original=(work/'report.json').read_bytes()
            real_analyze=F.analyze
            def run():
                with patch.object(F,'ROOT',root),patch.object(F,'load_lab',return_value=LAB),patch.object(F,'source_candidate'),patch.object(F,'vm_absent'),patch.object(F,'replay',side_effect=self.replay),patch.object(LAB.SOURCE,'PINS',fixtures.base.base.base.CACHE.PINS),patch.object(LAB,'digest',return_value='a'*64):
                    # Synthetic receipt input hashes are deliberately fixed;
                    # the real caller/source-candidate checks are tested separately.
                    with patch.object(F,'analyze',side_effect=lambda text,**kw:real_analyze(text,profile='owned-interruption',native_exit=1,replay=self.replay,pins=fixtures.base.base.base.CACHE.PINS,pins_sha256='a'*64,extractor_sha256='b'*64,builder_sha256='f'*64,stock_binaries={n:'c'*64 for n in F.BASE.BUILD.BUILD.BINARIES})):
                        return F.analyze_run(work)
            result=run();self.assertEqual(result['stock_protocol_cases']+result['stock_security_cases'],27);self.assertFalse(result['normal_controls_passed']);self.assertEqual((work/'report.json').read_bytes(),original)
            changes=[lambda x:x.update(passed=True),lambda x:x.update(native_subset_passed=True),lambda x:x.update(source_unchanged=False),lambda x:x.update(bootstrap_revoked=False),lambda x:x.update(working_changes=['dirty']),lambda x:x.update(Unknown=1),lambda x:x['startup_failure_command'].update(Exit=0),lambda x:x['teardown'].update(teardown_verified=False),lambda x:x['patch_refresh'].update(installed=33),lambda x:x['security']['cases'].pop('dnssec-valid')]
            for change in changes:
                x=copy.deepcopy(r);change(x);(work/'report.json').write_text(json.dumps(x))
                with self.subTest(change=change),self.assertRaises(ValueError):run()
            (work/'report.json').write_bytes(original)
            path=work/'startup-interruption-evidence/trace-0-kdump.log';self.assertEqual(path.read_bytes(),b'');path.unlink()
            with self.assertRaises(ValueError):run()
            path.write_bytes(b'filtered')
            with self.assertRaises(ValueError):run()
            path.write_bytes(b'');(work/'native.log').write_bytes(b'changed')
            with self.assertRaises(ValueError):run()

    def test_candidate_source_must_match_current_and_executed_tree(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();path=root/'input.go';path.write_bytes(b'original');sha=hashlib.sha256(b'original').hexdigest()
            lab=SimpleNamespace(source_input_paths=lambda:[path]);r={'source':{'input.go':sha},'commit':'a'*40,'tree':'b'*40}
            with patch.object(F,'ROOT',root):
                path.write_bytes(b'changed')
                with self.assertRaises(ValueError):F.source_candidate(r,lab)
                path.write_bytes(b'original')
                with patch.object(F.subprocess,'check_output',side_effect=[('b'*40+'\n').encode(),b'changed committed bytes']),patch.object(F.subprocess,'run',return_value=subprocess.CompletedProcess([],0)):
                    with self.assertRaises(ValueError):F.source_candidate(r,lab)
                with patch.object(F.subprocess,'check_output',return_value=('c'*40+'\n').encode()):
                    with self.assertRaises(ValueError):F.source_candidate(r,lab)


if __name__=='__main__':unittest.main()
