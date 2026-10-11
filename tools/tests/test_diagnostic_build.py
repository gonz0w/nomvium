# SPDX-License-Identifier: BSD-3-Clause
import copy
import json
import unittest
import test_unbound_build as base

REPORT=base.source_fixtures.module('diagnostic_build_report','diagnostic-build-report.py')


class DiagnosticBuildTests(unittest.TestCase):
    def raw(self):
        raw=base.BuildTests().raw(); lab='/var/dns-lab-source.abcdefgh'
        inventory=json.loads(raw['build-inputs.json'][0]);inventory.append({'path':'/usr/include/sys/ktrace.h','kind':'file','value':'e'*64});raw['build-inputs.json']=[json.dumps(inventory)]
        for n in REPORT.BUILD.BLOCKS:
            rows=raw[n].copy()
            for a,b in [(lab+'/patched/usr.sbin/unbound',lab+'/diagnostic'),(lab+'/objects',lab+'/diagnostic-objects'),(lab+'/tmp',lab+'/diagnostic-tmp')]:
                rows=[r.replace(a,b) for r in rows]
            raw['diagnostic-'+n]=rows
        receipt={'Created':True,'Complete':True,'OriginalUnchanged':True,'FilesWritten':413,'BytesWritten':9624821,'Tree':REPORT.CANDIDATE}
        raw['diagnostic-build-driver.log'].insert(0,'DIAGNOSTICCOPY\t'+json.dumps(receipt))
        raw['diagnostic-build-driver.log'].append('BUILDPROCESS\t200\tABSENT')
        raw['diagnostic-header-limits.log']=['#define KTR_USER_MAXLEN 2048','#define KTR_USER_MAXIDLEN 20']
        raw['diagnostic-release-after.log']=raw['release.log'].copy()
        raw['diagnostic-control-after.tsv']=raw['build-artifacts.tsv'].copy()
        tools={'/var/dns-lab-source-input/builder':'f'*64,'/var/dns-lab-source-input/extractor':'b'*64,
               '/usr/bin/signify':'d'*64,'/usr/bin/patch':'e'*64,
               **{'/usr/sbin/'+n:'c'*64 for n in REPORT.BUILD.BINARIES},**{n:'d'*64 for n in REPORT.BUILD.TOOLS}}
        raw['diagnostic-tools-after.tsv']=[n+'\t'+h for n,h in tools.items()]
        return raw

    def render(self,raw):
        names=REPORT.BUILD.SOURCE.BLOCKS+REPORT.BUILD.BLOCKS+REPORT.BLOCKS
        return '\n'.join(sum((['BEGIN\t'+n]+raw[n]+['END\t'+n] for n in names),[]))+'\nBUILDPATHS\tABSENT\n'+'\n'.join('RESULT\t'+n+'\tPASS' for n in REPORT.RESULTS)

    def analyze(self,raw=None,text=None):
        return REPORT.analyze(self.render(raw) if text is None else text,pins=base.CACHE.PINS,
            pins_sha256='a'*64,extractor_sha256='b'*64,builder_sha256='f'*64,stock_binaries={b:'c'*64 for b in REPORT.BUILD.BINARIES})

    def test_complete_matched_build_is_not_runtime_qualification(self):
        result=self.analyze(self.raw())
        self.assertTrue(result['matched_compilation_passed']);self.assertTrue(result['candidate_compiled'])
        self.assertFalse(result['resolver_executed'])
        self.assertEqual(result['actual_diagnostic_layout']['source'],'/var/dns-lab-source.abcdefgh/diagnostic')

    def test_missing_failed_or_duplicate_controls_and_frames_rejected(self):
        text=self.render(self.raw())
        for old,new in [('RESULT\tdiagnostic-native-build\tPASS','RESULT\tdiagnostic-native-build\tFAIL'),
                        ('RESULT\tdiagnostic-build-cleanup\tPASS',''),('BUILDPATHS\tABSENT','BUILDPATHS\tPRESENT'),
                        ('END\tdiagnostic-build.log','END\twrong.log')]:
            with self.subTest(old=old),self.assertRaises(ValueError):self.analyze(text=text.replace(old,new))
        with self.assertRaises(ValueError):self.analyze(text=text+'\nRESULT\tdiagnostic-native-build\tPASS')

    def test_actual_diagnostic_paths_cannot_be_normalized_from_control_paths(self):
        for key in ('diagnostic-build-profile.tsv','diagnostic-build-flags.log','diagnostic-build.log'):
            raw=self.raw();raw[key]=[r.replace('/diagnostic-objects','/objects').replace('/diagnostic-tmp','/tmp').replace('/diagnostic','/patched/usr.sbin/unbound') for r in raw[key]]
            with self.subTest(key=key),self.assertRaises(ValueError):self.analyze(raw)

    def test_library_tool_source_input_config_and_original_drift_rejected(self):
        for key in ('diagnostic-build-libraries.tsv','diagnostic-build-profile.tsv','diagnostic-build-inputs.json',
                    'diagnostic-config.h','diagnostic-patched-after.log','diagnostic-release-after.log',
                    'diagnostic-control-after.tsv','diagnostic-build-artifacts.tsv','diagnostic-build-driver.log','diagnostic-tools-after.tsv'):
            raw=self.raw();raw[key].append('drift')
            with self.subTest(key=key),self.assertRaises((ValueError,json.JSONDecodeError)):self.analyze(raw)

    def test_copy_receipts_cannot_promote_partial_or_untyped_candidates(self):
        for change in (lambda r:r.update(Complete=False),lambda r:r.update(OriginalUnchanged=False),
                       lambda r:r.update(FilesWritten=True),lambda r:r.update(BytesWritten=1),
                       lambda r:r['Tree']['SHA256'].__setitem__(0,False),lambda r:r['Tree'].update(Bytes=0),
                       lambda r:r.update(extra='unreviewed')):
            raw=self.raw();r=json.loads(raw['diagnostic-build-driver.log'][0].split('\t',1)[1]);change(r)
            raw['diagnostic-build-driver.log'][0]='DIAGNOSTICCOPY\t'+json.dumps(r)
            with self.subTest(change=change),self.assertRaises(ValueError):self.analyze(raw)

    def test_default_hooks_and_matched_flags_are_not_optional(self):
        for old,new in [('CFLAGS="-O2 -pipe  "','CFLAGS="-O2 -pipe -DNV_UDP_TRACE=shim"'),
                        ('--without-pthreads','--with-pthreads'),('LDFLAGS=""','LDFLAGS="-static"')]:
            raw=self.raw();raw['diagnostic-build.log'][0]=raw['diagnostic-build.log'][0].replace(old,new)
            with self.subTest(new=new),self.assertRaises(ValueError):self.analyze(raw)

    def test_header_limits_and_their_process_receipt_are_required(self):
        for rows in ([],['#define KTR_USER_MAXLEN 127','#define KTR_USER_MAXIDLEN 20'],
                     ['#define KTR_USER_MAXLEN 2048','#define KTR_USER_MAXIDLEN 6'],
                     ['#define KTR_USER_MAXLEN 2048','#define KTR_USER_MAXLEN 2048','#define KTR_USER_MAXIDLEN 20'],['compiler warning']):
            raw=self.raw();raw['diagnostic-header-limits.log']=rows
            with self.subTest(rows=rows),self.assertRaises(ValueError):self.analyze(raw)
        raw=self.raw();raw['diagnostic-build-driver.log'].pop()
        with self.assertRaises(ValueError):self.analyze(raw)


if __name__=='__main__':unittest.main()
