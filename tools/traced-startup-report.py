# SPDX-License-Identifier: BSD-3-Clause
"""Native traced no-query component; retains baseline admission and original bytes."""
import copy
import hashlib
import importlib.util
import json
import re
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('untraced_startup', Path(__file__).with_name('untraced-startup-report.py'))
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
BLOCKS = BASE.BLOCKS
NAMES = BASE.BUILD.BUILD.SOURCE.BLOCKS + BASE.BUILD.BUILD.BLOCKS + BASE.BUILD.BLOCKS + BLOCKS
RESULTS = (*BASE.RESULTS[:5], 'traced-startup-controls', *BASE.RESULTS[5:], 'traced-startup-cleanup')
TOOLS = ('/usr/bin/ktrace', '/usr/bin/kdump', '/usr/include/sys/ktrace.h')
TRACE_KEYS = {'PID','TID','Polls','Mode','Directory','RawPath','Before','Attached','Attempted','Cleared','Passed','Raw','RawAfter','Decoded','RawSHA256','DecodedSHA256','StderrSHA256','Helpers','Error'}
HELPER_KEYS = {'Args','PID','Exit','Reaped','GroupAbsent','Stdout','Stderr','Error'}


def framed(raw, results, root):
    return '\n'.join(sum((['BEGIN\t'+n]+raw[n]+['END\t'+n] for n in NAMES), []))+'\nSTARTUPROOT\t'+root+'\tABSENT\nBUILDPATHS\tABSENT\n'+'\n'.join('RESULT\t'+n+'\tPASS' for n in results)+'\n'


def snapshots(tr, arm, receipt):
    before, attached = tr['Before'], tr['Attached']
    for s, flags in ((before, 0), (attached, 0x80000216)):
        if set(s) != {'Observation','Threads','ParentFiles'} or any(not isinstance(s[k],str) or len(s[k].encode())>=65536 for k in ('Threads','ParentFiles')):
            raise ValueError('trace snapshot shape/bounds')
        tid = s['Threads'].split()
        if ('\n' in s['Threads'] or '\r' in s['Threads'] or tid != [str(tr['PID']),str(receipt['Parent']),str(tr['TID'])]):
            raise ValueError('single owned thread disagreement')
        row = copy.deepcopy(arm);row['Observation'] = copy.deepcopy(s['Observation'])
        fields = row['Observation']['Identity'].split()
        if len(fields)!=14 or not re.fullmatch(r'(?:0x)?[0-9a-fA-F]+',fields[11]) or int(fields[11],16)!=flags:
            raise ValueError('trace flags/inheritance')
        fields[11]='0';row['Observation']['Identity']=' '.join(fields)
        BASE.observation(row,receipt['Parent'],receipt['UID'],receipt['GID'],receipt['Lab']+'/diagnostic-objects/unbound',receipt['Root'])
        child = [l.split() for l in s['Observation']['Fstat'].splitlines() if len(l.split())>=4 and l.split()[2:4]==[str(tr['PID']),'2']]
        if len(child)!=1 or len(child[0])!=9 or child[0][:3]!=['_unbound','unbound',str(tr['PID'])] or not re.fullmatch(r'[0-9]+,[0-9]+',child[0][4]) or not re.fullmatch(r'[1-9][0-9]*',child[0][5]) or child[0][6:8]!=['100600','w']:
            raise ValueError('native stderr FD2 shape')
        parent = [l.split() for l in s['ParentFiles'].splitlines() if len(l.split())==9 and l.split()[2]==str(receipt['Parent']) and l.split()[4:7]==child[0][4:7] and l.split()[7]=='we']
        if len(parent)!=1 or not re.fullmatch(r'[0-9]+',parent[0][3]):raise ValueError('native parent held capture route')
    a,b = before['Observation']['Identity'].split(),attached['Observation']['Identity'].split()
    b[11],b[13]=a[11],a[13]
    if a!=b or before['Observation']['Command']!=attached['Observation']['Command']:
        raise ValueError('pre/post matched profile drift')
    # FD2 native inode/device route must be stable across the two observations.
    rows=lambda s:[l.split()[4:8] for l in s['Observation']['Fstat'].splitlines() if len(l.split())==9 and l.split()[2:4]==[str(tr['PID']),'2']]
    if rows(before)!=rows(attached):raise ValueError('stderr route changed after attach')
    return a[12]


def trace_tools(raw):
    before=BASE.BUILD.BUILD.pairs(raw['startup-tools-before.tsv']);after=BASE.BUILD.BUILD.pairs(raw['startup-tools-after.tsv'])
    if before!=after or any(p not in before or not re.fullmatch(r'[a-f0-9]{64}',before[p]) for p in TOOLS):raise ValueError('trace tool/header drift')
    inv=json.loads('\n'.join(raw['diagnostic-build-inputs.json']))
    header=[x for x in inv if x['path']=='/usr/include/sys/ktrace.h']
    if header!=[{'path':TOOLS[2],'kind':'file','value':before[TOOLS[2]]}]:raise ValueError('installed trace header lineage')
    macros={'KTR_SYSCALL':'1','KTR_SYSRET':'2','KTR_GENIO':'4','KTR_USER':'9','KTRFAC_ROOT':'0x80000000U','KTRFAC_INHERIT':'0x40000000','KTRFAC_MASK':'0x00ffffff'}
    for name,value in macros.items():
        if [l.split()[2:] for l in raw['diagnostic-header-limits.log'] if len(l.split())>=2 and l.split()[1]==name]!=[[value]]:
            raise ValueError('installed trace flag definitions')
    return before


def analyze(text, *, replay, **kwargs):
    if len(text.encode())>=128*1024*1024:raise ValueError('trace transport bound')
    raw=BASE.BUILD.BUILD.SOURCE.C.blocks(text,NAMES)
    if [r for r in text.splitlines() if r.startswith('RESULT\t')]!=['RESULT\t'+n+'\tPASS' for n in RESULTS]:
        raise ValueError('traced result/cleanup order')
    receipt=json.loads('\n'.join(raw['startup-driver.json']),object_pairs_hook=BASE.BUILD.BUILD.SOURCE.mapping)
    if set(receipt)!={'Schema','Parent','UID','GID','Lab','Root','FDSoft','FDHard','Config','Executables','Arms','Traces','DaemonPathAbsent','Error'} or not isinstance(receipt['Arms'],list) or len(receipt['Arms'])!=10 or not isinstance(receipt['Traces'],list) or len(receipt['Traces'])!=2:
        raise ValueError('traced receipt shape/counts')
    if [l for l in text.splitlines() if l.startswith('STARTUPROOT\t')]!=['STARTUPROOT\t'+receipt['Root']+'\tABSENT'] or [l for l in text.splitlines() if l.startswith('BUILDPATHS\t')]!=['BUILDPATHS\tABSENT']:
        raise ValueError('traced outer path cleanup')
    trace_tools(raw)
    normalized=copy.deepcopy(raw);base_receipt=copy.deepcopy(receipt);del base_receipt['Traces'];base_receipt['Arms']=base_receipt['Arms'][:8]
    normalized['startup-driver.json']=[json.dumps(base_receipt)]
    for block in ('startup-tools-before.tsv','startup-tools-after.tsv'):
        normalized[block]=[l for l in normalized[block] if l.split('\t')[0] not in TOOLS]
    baseline=BASE.analyze(framed(normalized,BASE.RESULTS,receipt['Root']),**kwargs)
    pids={r['PID'] for r in receipt['Arms'][:8]}|{receipt['Parent']};helper_pids=set();memory=[];artifacts=[]
    for i,(arm,tr) in enumerate(zip(receipt['Arms'][8:],receipt['Traces'])):
        name='traced-'+('off' if i==0 else 'on');mode=i+1
        if set(arm)!=set(receipt['Arms'][3]) or arm['Name']!=name or type(arm['PID'])is not int or arm['PID']<=0 or arm['PID']in pids or type(arm['Exit'])is not int or arm['Exit']!=0 or arm['Started']is not True or arm['Reaped']is not True or arm['GroupAbsent']is not True or type(arm['GroupSignalErrno'])is not int or arm['GroupSignalErrno']!=0 or arm['Error']!='' or arm['Present']is not True or arm['Value']!=name[7:] or arm['ExecutableSHA256']!=receipt['Executables'][receipt['Lab']+'/diagnostic-objects/unbound']:
            raise ValueError('traced arm mode/exit/identity/cleanup')
        pids.add(arm['PID']);BASE.observation(arm,receipt['Parent'],receipt['UID'],receipt['GID'],receipt['Lab']+'/diagnostic-objects/unbound',receipt['Root'])
        stderr=BASE.binary(arm['Stderr'],2*1024*1024)
        if stderr.count(b'start of service (unbound 1.26.1)')!=1 or stderr.count(b'service stopped (')!=1:raise ValueError('traced startup/shutdown markers')
        directory=receipt['Root']+'/trace-'+arm['Value'];path=directory+'/native.ktrace'
        if set(tr)!=TRACE_KEYS or any(type(tr[k])is not int for k in ('PID','TID','Polls','Mode')) or tr['PID']!=arm['PID'] or not 0<tr['TID']<=0x7fffffff or not 0<=tr['Polls']<300 or tr['Mode']!=mode or tr['Directory']!=directory or tr['RawPath']!=path or any(tr[k]is not True for k in ('Attempted','Cleared','Passed')) or tr['Error']!='' or tr['RawAfter']not in (None,''):
            raise ValueError('trace ownership/bounds/clear/failure')
        memory.append(snapshots(tr,arm,receipt))
        data=BASE.binary(tr['Raw'],8*1024*1024);decoded=BASE.binary(tr['Decoded'],16*1024*1024)
        if not data or not decoded or any(tr[k]!=hashlib.sha256(v).hexdigest() for k,v in (('RawSHA256',data),('DecodedSHA256',decoded),('StderrSHA256',stderr))):raise ValueError('trace original bytes/hash disagreement')
        vectors=[['/usr/bin/ktrace','-a','-t','cui','-f',path,'-p',str(tr['PID'])],['/usr/bin/ktrace','-c','-f',path],['/usr/bin/kdump','-H','-T','-n','-d','-x','-m','128','-t','cui','-f',path]]
        if not isinstance(tr['Helpers'],list) or len(tr['Helpers'])!=3:raise ValueError('trace helper count')
        for j,(h,args) in enumerate(zip(tr['Helpers'],vectors)):
            if set(h)!=HELPER_KEYS or h['Args']!=args or type(h['PID'])is not int or h['PID']<=0 or h['PID']in pids|helper_pids or type(h['Exit'])is not int or h['Exit']!=0 or h['Reaped']is not True or h['GroupAbsent']is not True or h['Error']!='' or h['Stderr']not in (None,'') or (BASE.binary(h['Stdout'],16*1024*1024) if h['Stdout']is not None else b'')!=(decoded if j==2 else b''):
                raise ValueError('fixed trace helper output/exit/cleanup')
            helper_pids.add(h['PID'])
        artifacts.append({'PID':tr['PID'],'TID':tr['TID'],'Mode':mode,'raw_bytes':len(data),'decoded_bytes':len(decoded),'stderr_bytes':len(stderr),**{k:tr[k] for k in ('RawSHA256','DecodedSHA256','StderrSHA256','Polls')},'helper_pids':[h['PID'] for h in tr['Helpers']]})
    baseline_memory=receipt['Arms'][0]['Observation']['Identity'].split()[12]
    if set(memory)!={baseline_memory} or pids&helper_pids:raise ValueError('traced matched profile/PID reuse')
    replayed=replay(receipt)
    if not isinstance(replayed,list) or len(replayed)!=2 or any(set(r)!={'PID','TID','Mode','Calls','WriteCall'} or any(type(v)is not int for v in r.values()) or r['PID']!=a['PID'] or r['TID']!=a['TID'] or r['Mode']!=a['Mode'] or not 0<=r['WriteCall']<r['Calls'] for r,a in zip(replayed,artifacts)):
        raise ValueError('independent complete checker replay')
    return {**baseline,'traced_controls_passed':True,'traces':artifacts,'trace_replay':replayed,
            'startup_block_sha256':{n:hashlib.sha256(('\n'.join(raw[n])+'\n').encode()).hexdigest()for n in BLOCKS},
            'scope':'Eight baseline and two native traced no-query controls. Full raw/decoder/stderr join; zero USER is not emitter coverage. Native injected failures, complete post-start resource limits, packet/serving/capability and stability gates remain open.'}
