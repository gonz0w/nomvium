# SPDX-License-Identifier: BSD-3-Clause
import base64
import json
import unittest
import test_diagnostic_build as base

REPORT=base.base.source_fixtures.module('untraced_startup_report','untraced-startup-report.py')


def encoded(data):return base64.b64encode(data).decode()


class UntracedStartupTests(unittest.TestCase):
    def raw(self):
        raw=base.DiagnosticBuildTests().raw();lab='/var/dns-lab-source.abcdefgh';root='/var/dns-lab-startup.abcdefgh'
        tools={**REPORT.BUILD.BUILD.pairs(raw['diagnostic-tools-after.tsv']),**{p:'a'*64 for p in ('/bin/ps','/usr/bin/fstat','/etc/login.conf')}}
        for n in ('startup-tools-before.tsv','startup-tools-after.tsv'):raw[n]=[p+'\t'+h for p,h in tools.items()]
        for a,b in [('startup-patched-after.log','patched.log'),('startup-release-after.log','release.log'),('startup-control-after.tsv','build-artifacts.tsv'),('startup-diagnostic-after.tsv','diagnostic-build-artifacts.tsv')]:raw[a]=raw[b].copy()
        executables={d+'/'+n:('c' if d=='/usr/sbin' else 'a')*64 for d in ('/usr/sbin',lab+'/objects',lab+'/diagnostic-objects')for n in ('unbound','unbound-checkconf','unbound-control')}
        r={'Schema':1,'Parent':99,'UID':59,'GID':59,'Lab':lab,'Root':root,'FDSoft':6144,'FDHard':6144,'Config':encoded(REPORT.config(root)), 'Executables':executables,'Arms':[],'DaemonPathAbsent':True,'Error':''}
        for i,name in enumerate(REPORT.ARMS):
            pid=500+i;valid=i<5;path='/usr/sbin/unbound' if i==0 else lab+'/objects/unbound' if i==1 else lab+'/diagnostic-objects/unbound'
            o={k:'' for k in ('Identity','Command','Pledge','Fstat')}
            if valid:
                o['Identity']=f'{pid} 99 {pid} 59 59 59 59 59 59 59 0 0 xx S'
                o['Command']=path+' -d -c '+root+'/daemon/unbound.conf'
                o['Fstat']='USER CMD PID FD DEV INUM MODE R/W SZ|DV\n'+'\n'.join(f'_unbound unbound {pid} {fd}* {family} {kind} {protocol} {ptr}{address}' for fd,family,kind,protocol,ptr,address in [(3,'internet','stream','tcp','0x1 ','127.0.0.1:15359'),(4,'internet','dgram','udp','','127.0.0.1:15359'),(5,'internet6','stream','tcp','0x2 ','[::1]:15359'),(6,'internet6','dgram','udp','','[::1]:15359')])
                stderr=b'info: start of service (unbound 1.26.1).\ninfo: service stopped (unbound 1.26.1).\n'
                if i>=2:stderr+=f'NV_UDP_SUMMARY 1 {2 if name=="on" else 1} 0 0 0 0 0 0 0 0\n'.encode()
            else:stderr=f'[1791635470] unbound[{pid}:0] fatal error: {REPORT.INVALID}\n'.encode()
            r['Arms'].append({'Name':name,'PID':pid,'Exit':0 if valid else 1,'Present':i>=3,'Value':{'off':'off','on':'on','case':'ON','invalid':'invalid'}.get(name,''),'ExecutableSHA256':executables[path],'GroupSignalErrno':0,'Started':valid,'Reaped':True,'GroupAbsent':True,'Observation':o,'Stderr':encoded(stderr),'Error':''})
        raw['startup-driver.json']=[json.dumps(r)];return raw

    def render(self,raw):
        names=REPORT.BUILD.BUILD.SOURCE.BLOCKS+REPORT.BUILD.BUILD.BLOCKS+REPORT.BUILD.BLOCKS+REPORT.BLOCKS
        return '\n'.join(sum((['BEGIN\t'+n]+raw[n]+['END\t'+n]for n in names),[]))+'\nSTARTUPROOT\t/var/dns-lab-startup.abcdefgh\tABSENT\nBUILDPATHS\tABSENT\n'+'\n'.join('RESULT\t'+n+'\tPASS'for n in REPORT.RESULTS)+'\n'

    def analyze(self,raw=None,text=None):
        return REPORT.analyze(self.render(raw or self.raw()) if text is None else text,pins=base.base.CACHE.PINS,pins_sha256='a'*64,extractor_sha256='b'*64,builder_sha256='f'*64,stock_binaries={n:'c'*64 for n in REPORT.BUILD.BUILD.BINARIES})

    def mutate(self,change):
        raw=self.raw();r=json.loads(raw['startup-driver.json'][0]);change(r);raw['startup-driver.json']=[json.dumps(r)];return raw

    def test_eight_complete_arms_remain_untraced_component(self):
        r=self.analyze();self.assertTrue(r['untraced_controls_passed']);self.assertTrue(r['resolver_executed']);self.assertEqual(set(r['summaries']),{'default','off','on'});self.assertIn('No traced-write',r['scope'])

    def test_missing_duplicate_skipped_or_wrong_mode_arms_reject(self):
        for change in (lambda r:r['Arms'].pop(),lambda r:r['Arms'].append(r['Arms'][0]),lambda r:r['Arms'].__setitem__(1,r['Arms'][0]),lambda r:r['Arms'][5].update(Present=False),lambda r:r['Arms'][4].update(Value='off'),lambda r:r['Arms'][5].update(Started=True),lambda r:r['Arms'][7].update(Exit=0)):
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(self.mutate(change))

    def test_uncertain_cleanup_and_untyped_fields_cannot_pass(self):
        for change in (lambda r:r.update(DaemonPathAbsent=False),lambda r:r.update(Schema=True),lambda r:r.update(FDSoft=6144.0),lambda r:r.update(Error=False),lambda r:r.update(extra='unreviewed'),lambda r:r['Arms'][2].update(Reaped=False),lambda r:r['Arms'][1].update(GroupAbsent=1),lambda r:r['Arms'][0].update(PID=True),lambda r:r['Arms'][0].update(Error='interrupted')):
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(self.mutate(change))

    def test_source_executable_configuration_and_tool_drift_reject(self):
        for change in (lambda r:r.update(Config=encoded(REPORT.config(r['Root']).replace(b'num-threads: 1',b'num-threads: 2'))),lambda r:r['Arms'][4].update(ExecutableSHA256='e'*64),lambda r:r['Executables'].update({'/usr/sbin/unbound':'e'*64}),lambda r:r.update(Root='/var/live'),lambda r:r.update(FDHard=8192)):
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(self.mutate(change))
        for n in ('startup-tools-after.tsv','startup-patched-after.log','startup-release-after.log','startup-control-after.tsv','startup-diagnostic-after.tsv'):
            raw=self.raw();raw[n].append('drift')
            with self.subTest(n=n),self.assertRaises(ValueError):self.analyze(raw)

    def test_partial_duplicate_active_faulted_or_premature_summaries_reject(self):
        for index in (2,3,4):
            for replacement in (b'',b'NV_UDP_SUMMARY 1 1 0 0 0 0 0 0 0 0\n'*2,b'NV_UDP_SUMMARY 1 2 1 1 0 0 0 0 0 0\n',b'NV_UDP_SUMMARY 1 2 0 0 1 0 0 0 0 0\n',b'NV_UDP_SUMMARY 1 2 0 0 0 0 0 0 0 0',b'NV_UDP_SUMMARY 1 2 00 0 0 0 0 0 0 0\n'):
                def change(r):
                    data=base64.b64decode(r['Arms'][index]['Stderr']);data=data[:data.index(b'NV_UDP_')]+replacement;r['Arms'][index]['Stderr']=encoded(data)
                with self.subTest(index=index,replacement=replacement),self.assertRaises(ValueError):self.analyze(self.mutate(change))
        def early(r):
            a=r['Arms'][2];data=base64.b64decode(a['Stderr']);parts=data.splitlines(keepends=True);a['Stderr']=encoded(parts[-1]+b''.join(parts[:-1]))
        with self.assertRaises(ValueError):self.analyze(self.mutate(early))

    def test_invalid_mode_diagnostic_and_observation_cannot_be_forged(self):
        for change in (lambda r:r['Arms'][5].update(Stderr=encoded(b'invalid mode\n')),lambda r:r['Arms'][6]['Observation'].update(Identity='started'),lambda r:r['Arms'][7].update(Stderr=encoded(b'NV_UDP_SUMMARY 1 1 0 0 0 0 0 0 0 0\n')),lambda r:r['Arms'][5].update(Stderr=encoded(b'[1791635470] unbound[1:0] fatal error: '+REPORT.INVALID.encode()+b'\n'))):
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(self.mutate(change))

    def test_ownership_confinement_and_listener_mismatch_reject(self):
        for key,old,new in [('Identity','500 99','500 98'),('Identity','59 59 59','0 59 59'),('Identity','0 0 xx','100000 0 xx'),('Identity','0 0 xx','0 1 xx'),('Identity','xx S','xx Z'),('Fstat','3* internet','3 * internet'),('Fstat','4* internet','3* internet'),('Fstat','internet6','internet'),('Fstat','stream tcp','dgram tcp'),('Fstat','15359','53'),('Fstat','unbound 500','unbound 501'),('Command',' -d ',' --daemon '),('Pledge','','stdio')]:
            def change(r):r['Arms'][0]['Observation'][key]=r['Arms'][0]['Observation'][key].replace(old,new)
            with self.subTest(key=key,new=new),self.assertRaises(ValueError):self.analyze(self.mutate(change))

    def test_frames_results_path_bound_and_duplicate_json_reject(self):
        text=self.render(self.raw())
        for old,new in [('untraced-startup-controls\tPASS','untraced-startup-controls\tFAIL'),('untraced-startup-cleanup\tPASS','untraced-startup-cleanup\tSKIP'),('STARTUPROOT\t/var/dns-lab-startup.abcdefgh\tABSENT','STARTUPROOT\t/var/dns-lab-startup.abcdefgh\tPRESENT'),('END\tstartup-driver.json','END\twrong')]:
            with self.subTest(old=old),self.assertRaises(ValueError):self.analyze(text=text.replace(old,new))
        with self.assertRaises(ValueError):self.analyze(text=text+'RESULT\tuntraced-startup-controls\tPASS\n')
        raw=self.raw();raw['startup-driver.json'][0]=raw['startup-driver.json'][0].replace('"Schema": 1','"Schema": 1, "Schema": 1')
        with self.assertRaises(ValueError):self.analyze(raw)
        with self.assertRaises(ValueError):self.analyze(self.mutate(lambda r:r['Arms'][0].update(Stderr=encoded(b'x'*(2*1024*1024)))))


if __name__=='__main__':unittest.main()
