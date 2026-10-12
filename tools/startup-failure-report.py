# SPDX-License-Identifier: BSD-3-Clause
"""Separate fixed failure admission; original driver/native/outer reports stay failed."""
import base64
import copy
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('failure_traced', Path(__file__).with_name('traced-startup-report.py'))
TRACED = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TRACED)
BASE = TRACED.BASE
PROFILES = {'owned-interruption': ('startup-interruption', 'off', 1, 'fixed owned child SIGKILL interruption'),
            'sampled-raw-guard': ('startup-raw-guard', 'on', 2, 'fixed sampled raw byte rejection: size >= 64')}
RESULTS = (*BASE.BUILD.RESULTS, 'startup-failure-cleanup')
RECEIPT_KEYS = {'Schema','Parent','UID','GID','Lab','Root','FDSoft','FDHard','Config','Executables','Arms','Traces','Failure','DaemonPathAbsent','Error'}
FAILURE_KEYS = {'Trigger','Stderr','RawObservedBytes','RawComplete','StderrComplete','DecodeAttempted','DecodedComplete'}
TRIGGER_KEYS = {'Profile','PID','TID','Signal','AttachmentCompleted','Checkpoint','Threshold','ObservedRawBytes','SignalSent','Triggered','Cause'}
COMMAND_KEYS = {'Schema','Profile','Exit','LogSHA256','InputArchiveSHA256','ExtractorSHA256','BuilderSHA256','Error'}


def repeats(value, cause):
    # Collector/supervisor aggregation retains repeated original causes. No
    # additional cleanup, deadline, decoder or unrelated error is excused.
    return isinstance(value,str) and bool(value) and value.split('\n') == [cause]*len(value.split('\n'))


def analyze(text, *, profile, native_exit, replay, **kwargs):
    if profile not in PROFILES or type(native_exit) is not int or native_exit != 1 or len(text.encode()) >= 128<<20:
        raise ValueError('failure profile/original native status/transport bound')
    _,value,mode,cause = PROFILES[profile]
    raw = BASE.BUILD.BUILD.SOURCE.C.blocks(text, TRACED.NAMES)
    if [l for l in text.splitlines() if l.startswith('RESULT\t')] != ['RESULT\t'+n+'\tPASS' for n in RESULTS]:
        raise ValueError('failure source/build/cleanup order; no normal control PASS markers')
    if [l for l in text.splitlines() if l.startswith('FAILURE')] != [f'FAILUREDRIVER\t{profile}\t1',f'FAILUREPOSTCONDITIONS\t{profile}\tCHECKED']:
        raise ValueError('original driver failure/postcondition observations')
    r = json.loads('\n'.join(raw['startup-driver.json']),object_pairs_hook=BASE.BUILD.BUILD.SOURCE.mapping)
    if (not isinstance(r,dict) or set(r)!=RECEIPT_KEYS or any(type(r[k]) is not int or r[k]<=0 for k in ('Schema','Parent','UID','GID','FDSoft','FDHard'))
            or r['Schema']!=1 or r['FDSoft']!=6144 or r['FDHard']!=6144 or r['DaemonPathAbsent'] is not True or not repeats(r['Error'],cause)
            or not isinstance(r['Arms'],list) or len(r['Arms'])!=9 or not isinstance(r['Traces'],list) or len(r['Traces'])!=1
            or not isinstance(r['Failure'],dict) or set(r['Failure'])!=FAILURE_KEYS):
        raise ValueError('failed original receipt shape/counts/bounds/cause/cleanup')
    if [l for l in text.splitlines() if l.startswith('BUILDPATHS\t')] != ['BUILDPATHS\tABSENT']:
        raise ValueError('failure build paths remain')
    TRACED.trace_tools(raw)
    build = BASE.admit_inputs(text,raw,r,trace_tools=TRACED.TOOLS,**kwargs)
    summaries,memory = BASE.admit_baseline(r,r['Arms'][:8])
    a,tr,f = r['Arms'][8],r['Traces'][0],r['Failure'];t = f['Trigger']
    if r['Parent'] in {x['PID'] for x in r['Arms'][:8]}:raise ValueError('baseline reused parent PID')
    pids = {x['PID'] for x in r['Arms'][:8]}|{r['Parent']}
    if (not isinstance(a,dict) or set(a)!=set(r['Arms'][3])|{'Signal'} or any(type(a[k]) is not int for k in ('PID','Exit','Signal','GroupSignalErrno'))
            or a['PID']<=0 or a['PID'] in pids or a['Name']!='traced-'+value or a['Present'] is not True or a['Value']!=value
            or a['ExecutableSHA256']!=r['Executables'][r['Lab']+'/diagnostic-objects/unbound'] or a['Exit']!=-1 or a['Signal']!=9
            or a['GroupSignalErrno'] not in (0,3) or any(a[k] is not True for k in ('Started','Reaped','GroupAbsent')) or not repeats(a['Error'],cause)):
        raise ValueError('failure arm mode/actual signal/cause/ownership/cleanup')
    pids.add(a['PID'])
    BASE.observation(a,r['Parent'],r['UID'],r['GID'],r['Lab']+'/diagnostic-objects/unbound',r['Root'])
    directory = r['Root']+'/trace-'+value;path=directory+'/native.ktrace'
    if (not isinstance(tr,dict) or set(tr)!=TRACED.TRACE_KEYS or any(type(tr[k]) is not int for k in ('PID','TID','Polls','Mode'))
            or tr['PID']!=a['PID'] or not 0<tr['TID']<=0x7fffffff or not 0<=tr['Polls']<300 or tr['Mode']!=mode or tr['Directory']!=directory or tr['RawPath']!=path
            or tr['Attempted'] is not True or tr['Cleared'] is not True or tr['Passed'] is not False or not repeats(tr['Error'],cause) or tr['RawAfter'] not in (None,'')):
        raise ValueError('failed trace mode/bounds/original cause/clear')
    if TRACED.snapshots(tr,a,r)!=memory:
        raise ValueError('failure trace differs from baseline profile')
    if (not isinstance(t,dict) or set(t)!=TRIGGER_KEYS or any(type(t[k]) is not int for k in ('PID','TID','Signal','Threshold','ObservedRawBytes'))
            or t['Profile']!=profile or t['PID']!=tr['PID'] or t['TID']!=tr['TID'] or t['AttachmentCompleted'] is not True or t['Triggered'] is not True or t['Cause']!=cause
            or type(f['RawObservedBytes']) is not int or any(f[k] is not True for k in ('RawComplete','StderrComplete','DecodeAttempted','DecodedComplete'))):
        raise ValueError('completed attachment/actual trigger/capture observations')
    # Independently admit the immediate live checkpoint, including its FD route
    # and profile agreement. It cannot be borrowed from Before or another arm.
    checkpoint = copy.deepcopy(tr);checkpoint['Attached']=t['Checkpoint']
    if TRACED.snapshots(checkpoint,a,r)!=memory:
        raise ValueError('failure trigger checkpoint disagreement')
    if profile=='owned-interruption':
        if t['Signal']!=9 or t['SignalSent'] is not True or t['Threshold']!=0 or t['ObservedRawBytes']!=0:
            raise ValueError('fixed successful interruption request')
    elif t['Signal']!=0 or t['SignalSent'] is not False or t['Threshold']!=64 or not 64<=t['ObservedRawBytes']<8<<20 or t['ObservedRawBytes']>f['RawObservedBytes']:
        raise ValueError('actual fixed sampled size rejection')
    data=BASE.binary(tr['Raw'],8<<20);decoded=BASE.binary(tr['Decoded'],16<<20);stderr=BASE.binary(a['Stderr'],2<<20)
    if (not data or f['RawObservedBytes']!=len(data) or BASE.binary(f['Stderr'],2<<20)!=stderr or not stderr.endswith(b'\n')
            or stderr.count(b'start of service (unbound 1.26.1)')!=1 or b'NV_UDP_' in stderr or b'service stopped (' in stderr
            or any(tr[k]!=hashlib.sha256(v).hexdigest() for k,v in [('RawSHA256',data),('DecodedSHA256',decoded),('StderrSHA256',stderr)])):
        raise ValueError('original raw/complete decoder/stderr/hash lineage')
    vectors=[['/usr/bin/ktrace','-a','-t','cui','-f',path,'-p',str(tr['PID'])],['/usr/bin/ktrace','-c','-f',path],['/usr/bin/kdump','-H','-T','-n','-d','-x','-m','128','-t','cui','-f',path]]
    if not isinstance(tr['Helpers'],list) or len(tr['Helpers'])!=3:raise ValueError('failed trace helper count')
    for i,(h,args) in enumerate(zip(tr['Helpers'],vectors)):
        if (not isinstance(h,dict) or set(h)!=TRACED.HELPER_KEYS or h['Args']!=args or type(h['PID']) is not int or h['PID']<=0 or h['PID'] in pids
                or type(h['Exit']) is not int or h['Exit']!=0 or any(h[k] is not True for k in ('Reaped','GroupAbsent')) or h['Error']!='' or h['Stderr'] not in (None,'')
                or (BASE.binary(h['Stdout'],16<<20) if h['Stdout'] is not None else b'')!=(decoded if i==2 else b'')):
            raise ValueError('fixed complete failure helper/output/cleanup')
        pids.add(h['PID'])
    observed=replay(r)
    if (not isinstance(observed,dict) or set(observed)!={'PID','TID','Mode','Headers','Empty'} or any(type(observed[k]) is not int for k in ('PID','TID','Mode','Headers'))
            or observed['PID']!=tr['PID'] or observed['TID']!=tr['TID'] or observed['Mode']!=mode or type(observed['Empty']) is not bool
            or observed['Empty']!=(not decoded) or not 0<=observed['Headers']<=200000 or (observed['Headers']==0)!=(not decoded)):
        raise ValueError('independent bounded failed-decoder replay')
    return {'failure_postconditions_admitted':True,'profile':profile,'normal_controls_passed':False,
            'baseline_summaries':summaries,'matched_compilation_passed':build['matched_compilation_passed'],
            'PID':tr['PID'],'TID':tr['TID'],'observed_raw_bytes':t['ObservedRawBytes'],'retained_raw_bytes':len(data),'decoded_bytes':len(decoded),
            'decoder_replay':observed,'startup_block_sha256':{n:hashlib.sha256(('\n'.join(raw[n])+'\n').encode()).hexdigest() for n in BASE.BLOCKS},
            'scope':'Separate fixed failure postconditions only. Original reports stay failed; no normal ten-control, complete resource/profile, serving or stability acceptance.'}


def export_binary(value, cap):
    if not isinstance(value,str):raise ValueError('untyped failure binary export')
    data=base64.b64decode(value,validate=True)
    # Partial original prefixes exactly at a cap are retained, never admitted.
    if len(data)>cap or base64.b64encode(data).decode()!=value:raise ValueError('failure export cap/canonical bytes')
    return data


def artifact_bytes(receipt):
    if not isinstance(receipt,dict) or not isinstance(receipt.get('Traces',[]),list) or not isinstance(receipt.get('Arms',[]),list):
        raise ValueError('untyped original failure exports')
    out={}
    for i,tr in enumerate(receipt.get('Traces',[])[:1]):
        if not isinstance(tr,dict) or not isinstance(tr.get('Helpers',[]),list):raise ValueError('untyped trace/helper exports')
        for key,suffix,cap in [('Raw','native.ktrace',8<<20),('RawAfter','raw-after.ktrace',8<<20),('Decoded','kdump.log',16<<20)]:
            if tr.get(key) is not None:out[f'trace-{i}-{suffix}']=export_binary(tr[key],cap)
        for j,h in enumerate(tr.get('Helpers',[])[:4]):
            if not isinstance(h,dict):raise ValueError('untyped helper export')
            for key,suffix,cap in [('Stdout','stdout',16<<20),('Stderr','stderr',64<<10)]:
                if key in h:out[f'trace-{i}-helper-{j}-{suffix}.log']=b'' if h[key] is None else export_binary(h[key],cap)
    for i,a in enumerate(receipt.get('Arms',[])[8:9]):
        if not isinstance(a,dict):raise ValueError('untyped stderr export')
        if a.get('Stderr') is not None:out[f'trace-{i}-stderr.log']=export_binary(a['Stderr'],2<<20)
    f=receipt.get('Failure')
    if isinstance(f,dict) and f.get('Stderr') is not None:out['failure-captured-stderr.log']=export_binary(f['Stderr'],2<<20)
    return out


def replay(receipt):
    p=subprocess.run(['sh',str(ROOT/'tools/go.sh'),'run','./tools/unbound-build','--check-startup-failure'],
                     input=json.dumps(receipt).encode(),capture_output=True,cwd=ROOT,timeout=60)
    if p.returncode or len(p.stdout)>=65536 or len(p.stderr)>=65536:raise ValueError('failure decoder replay rejected: '+p.stderr.decode(errors='replace')[:4096])
    return json.loads(p.stdout,object_pairs_hook=BASE.BUILD.BUILD.SOURCE.mapping)


def original_bytes(path, cap):
    if any(p.is_symlink() for p in (path,*path.parents)) or not path.is_file() or path.stat().st_size >= cap:
        raise ValueError('missing, redirected or bounded original: '+path.name)
    return path.read_bytes()


def original_json(path, cap=4<<20):
    return json.loads(original_bytes(path,cap),object_pairs_hook=BASE.BUILD.BUILD.SOURCE.mapping)


def vm_absent(pid):
    if type(pid) is not int or not 1<pid<=0x7fffffff:
        raise ValueError('invalid owned VM identity')
    for observe in (os.kill,os.killpg):
        try:observe(pid,0)
        except ProcessLookupError:continue
        except OSError as error:raise ValueError('VM absence uncertain') from error
        raise ValueError('VM process/group remains or PID reused')


def source_candidate(r, lab):
    source={str(p.relative_to(ROOT)):hashlib.sha256(original_bytes(p,32<<20)).hexdigest() for p in lab.source_input_paths()}
    if source!=r['source'] or any(not isinstance(r[k],str) or not re.fullmatch('[a-f0-9]{40}',r[k]) for k in ('commit','tree')):
        raise ValueError('source inventory/candidate drift')
    def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT,timeout=20)
    if git('rev-parse',r['commit']+'^{tree}').decode().strip()!=r['tree']:
        raise ValueError('candidate tree disagreement')
    subprocess.run(['git','merge-base','--is-ancestor',r['commit'],'HEAD'],cwd=ROOT,check=True,capture_output=True,timeout=20)
    for name,sha in source.items():
        if hashlib.sha256(git('show',r['commit']+':'+name)).hexdigest()!=sha:
            raise ValueError('executed source differs from committed candidate: '+name)
    # The baseline and assets are rechecked, not inferred from reported hashes.
    if lab.digest(lab.verify_image(ROOT/'.tools/openbsd'))!=r['image_sha256']:
        raise ValueError('baseline image drift')
    lab.SOURCE.verify();lab.PATCHES.verify()
    qemu=Path(lab.qemu_command(ROOT/'.tools/openbsd/unused',1,ROOT)[0]).resolve()
    if lab.digest(qemu)!=r['qemu_sha256'] or subprocess.check_output([str(qemu),'--version'],text=True,timeout=10).splitlines()[0]!=r['qemu_version']:
        raise ValueError('host QEMU identity drift')


def load_lab():
    spec=importlib.util.spec_from_file_location('failure_lab',ROOT/'tools/dns-lab.py')
    lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
    return lab


def analyze_run(work):
    lab=load_lab()
    work=Path(work)
    if work.is_symlink() or work.parent.resolve()!= (ROOT/'.tools/dns-lab-runs').resolve() or not re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}',work.name):
        raise ValueError('expected owned lab run UUID directory')
    original=original_bytes(work/'report.json',4<<20)
    r=json.loads(original,object_pairs_hook=BASE.BUILD.BUILD.SOURCE.mapping);profile=next((p for p,v in PROFILES.items() if v[0]==r.get('run_mode')),None)
    keys={'schema','started','run_mode','scope','source','image_sha256','profile','passed','commit','tree','working_changes','qemu_sha256','qemu_version','bootstrap_revoked','patch_refresh','native_log_sha256','cases','receipts','security','startup_failure_command','native_subset_passed','error','teardown','baseline_unchanged','source_unchanged','finished'}
    if (set(r)!=keys or type(r['schema']) is not int or r['schema']!=1 or profile is None or r['passed'] is not False or r['native_subset_passed'] is not False
            or r['working_changes']!=[] or any(r[k] is not True for k in ('bootstrap_revoked','baseline_unchanged','source_unchanged'))
            or r['scope']!='isolated native functional subset; M1 incomplete' or r['image_sha256']!=lab.PINS['qcow2_sha256']
            or any(type(r['profile'].get(k)) is not int for k in ('cpu','ram_mib')) or r['profile']!={'cpu':2,'ram_mib':2048,'acceleration':'TCG','network':'restricted user network; loopback SSH only'}):
        raise ValueError('original failed run/candidate/profile/prerequisites')
    from datetime import datetime
    started,finished=(datetime.fromisoformat(r[k]) for k in ('started','finished'))
    if started.utcoffset() is None or finished.utcoffset() is None or finished<=started:raise ValueError('original run time bounds')
    command=r['startup_failure_command'];mode=PROFILES[profile][0]
    if (not isinstance(command,dict) or set(command)!=COMMAND_KEYS or type(command['Schema']) is not int or command['Schema']!=1 or command['Profile']!=profile
            or type(command['Exit']) is not int or command['Exit']!=1 or command['Error']!='native startup failure fixture returned 1' or r['error']!=command['Error']):
        raise ValueError('original failed native command')
    for key,name,cap in [('LogSHA256',mode+'.log',128<<20),('InputArchiveSHA256','unbound-source-input.tar',256<<20),('ExtractorSHA256','unbound-source',32<<20),('BuilderSHA256','unbound-build',32<<20)]:
        if command[key]!=hashlib.sha256(original_bytes(work/name,cap)).hexdigest():raise ValueError('original command artifact drift: '+name)
    source_candidate(r,lab)
    teardown=original_json(work/'teardown.json');began=original_json(work/'teardown.started.json')
    if (set(teardown)!={'pid','returncode','escalated','teardown_verified'} or teardown!=r['teardown'] or began!={'pid':teardown['pid']}
            or type(teardown['returncode']) is not int or teardown['returncode']!=0 or teardown['escalated'] is not False or teardown['teardown_verified'] is not True):
        raise ValueError('original VM cleanup not verified')
    vm_absent(teardown['pid'])
    patch=r['patch_refresh'];patch_log=original_bytes(work/'patch.log',8<<20)
    if (set(patch)!={'signature_verified','installed','pending','manifest_sha256','public_key_sha256','patch_log_sha256','reboot_verified','boot_before','boot_after'}
            or patch['signature_verified'] is not True or patch['reboot_verified'] is not True or type(patch['installed']) is not int or patch['installed']!=34 or type(patch['pending']) is not int or patch['pending']!=0
            or patch['manifest_sha256']!=lab.PATCHES.PINS['manifest_sha256'] or patch['public_key_sha256']!=lab.PATCHES.PINS['public_key_sha256']
            or patch['patch_log_sha256']!=hashlib.sha256(patch_log).hexdigest() or not patch['boot_before'] or not patch['boot_after'] or patch['boot_before']==patch['boot_after']
            or any(marker not in patch_log for marker in (b'PATCH\tsignature\tVERIFIED',b'PATCH\tinstalled\t34',b'PATCH\tpending\t0'))):
        raise ValueError('original reviewed patch/reboot observations')
    native=original_bytes(work/'native.log',8<<20)
    if r['native_log_sha256']!=hashlib.sha256(native).hexdigest() or lab.parse_results(native.decode())!=r['cases'] or lab.parse_receipts(native.decode())!=r['receipts']:
        raise ValueError('original stock native observations')
    receipts=r['receipts']
    if receipts['version']!='1.26.1' or receipts['patches'].strip(',').split(',')!=[n.removeprefix('syspatch79-').removesuffix('.tgz') for n in lab.PATCHES.PINS['assets']]:
        raise ValueError('original patched resolver baseline')
    security=original_bytes(work/'security.log',8<<20);s=r['security']
    if (set(s)!={'cases','security_log_sha256','fixture_archive_sha256','fixture','nsd_sha256','nsd_version','fd_soft_limit','fd_hard_limit','upstream_failure_seconds'}
            or s['security_log_sha256']!=hashlib.sha256(security).hexdigest() or lab.parse_results(security.decode(),lab.SECURITY_CASES)!=s['cases']
            or any(s[k]!=v for k,v in lab.security_metadata(security.decode()).items())
            or s['fixture_archive_sha256']!=hashlib.sha256(original_bytes(work/'dns-fixtures.tar',8<<20)).hexdigest() or s['fixture']!=original_json(work/'dns-fixtures/fixture.json')):
        raise ValueError('original stock security observations')
    text=original_bytes(work/(mode+'.log'),128<<20).decode()
    raw=BASE.BUILD.BUILD.SOURCE.C.blocks(text,TRACED.NAMES)
    retained=work/(mode+'-evidence')
    if retained.is_symlink() or not retained.is_dir() or (retained/'partial-export-error.log').exists():raise ValueError('missing or failed original export')
    for name,lines in raw.items():
        expected=('\n'.join(lines)+ ('\n' if lines else '')).encode()
        if original_bytes(retained/name,128<<20)!=expected:raise ValueError('retained original block differs: '+name)
    receipt=json.loads('\n'.join(raw['startup-driver.json']),object_pairs_hook=BASE.BUILD.BUILD.SOURCE.mapping)
    artifacts=artifact_bytes(receipt)
    if {p.name for p in retained.iterdir()}!=set(raw)|set(artifacts):raise ValueError('original export inventory differs')
    for name,data in artifacts.items():
        if original_bytes(retained/name,32<<20)!=data:raise ValueError('retained original bytes differ: '+name)
    result=analyze(text,profile=profile,native_exit=command['Exit'],replay=replay,pins=lab.SOURCE.PINS,
        pins_sha256=lab.digest(ROOT/'tools/openbsd-unbound-source.json'),extractor_sha256=command['ExtractorSHA256'],builder_sha256=command['BuilderSHA256'],
        stock_binaries={b:receipts['binaries']['/usr/sbin/'+b] for b in lab.BUILD_REPORT.BINARIES})
    if original_bytes(work/'report.json',4<<20)!=original or original_bytes(work/(mode+'.log'),128<<20).decode()!=text:
        raise ValueError('original report/log changed during analysis')
    return {**result,'run':work.name,'original_report_sha256':hashlib.sha256(original_bytes(work/'report.json',4<<20)).hexdigest(),
            'original_log_sha256':command['LogSHA256'],'commit':r['commit'],'tree':r['tree'],'stock_protocol_cases':len(r['cases']),
            'stock_security_cases':len(s['cases']),'vm_absence_independently_verified':True,'source_image_unchanged':True}


def main():
    os.umask(0o077)
    if len(sys.argv)!=2:raise ValueError('usage: startup-failure-report.py OWNED_RUN_DIRECTORY')
    result=analyze_run(Path(sys.argv[1]));path=Path(sys.argv[1])/'startup-failure-analysis.json'
    data=json.dumps(result,indent=2)+'\n'
    # Repeating analysis recovers the identical result without rewriting originals.
    if path.exists():
        if original_bytes(path,4<<20)!=data.encode():raise ValueError('existing separate analysis differs')
    else:
        with path.open('x') as stream:stream.write(data)
    print(data,end='')


if __name__=='__main__':
    try:main()
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as error:
        print(str(error),file=sys.stderr);sys.exit(1)
