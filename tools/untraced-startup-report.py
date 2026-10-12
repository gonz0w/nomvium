# SPDX-License-Identifier: BSD-3-Clause
"""Strict eight-arm untraced startup component; no trace/serving qualification."""
import base64
import hashlib
import importlib.util
import json
import re
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('startup_build', Path(__file__).with_name('diagnostic-build-report.py'))
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)
BLOCKS = ('startup-driver.json', 'startup-tools-before.tsv', 'startup-tools-after.tsv',
          'startup-patched-after.log', 'startup-release-after.log', 'startup-control-after.tsv', 'startup-diagnostic-after.tsv')
RESULTS = (*BUILD.RESULTS[:4], 'untraced-startup-controls', *BUILD.RESULTS[4:], 'untraced-startup-cleanup')
ARMS = ('stock', 'unchanged', 'default', 'off', 'on', 'empty', 'case', 'invalid')
INVALID = 'invalid NOMVIUM_UDP_PROBE: expected off or on'


def config(root):
    return f'''server:
    interface: 127.0.0.1@15359
    interface: ::1@15359
    num-threads: 1
    username: "_unbound"
    chroot: ""
    directory: "{root}/daemon"
    pidfile: ""
    do-daemonize: no
    use-syslog: no
    logfile: ""
    verbosity: 1
    statistics-interval: 0
    module-config: "validator iterator"
    access-control: 0.0.0.0/0 refuse
    access-control: ::0/0 refuse
    access-control: 127.0.0.1/32 allow
    access-control: ::1/128 allow
    local-zone: "." refuse
remote-control:
    control-enable: no
'''.encode()


def binary(data, cap):
    if not isinstance(data, str): raise ValueError('untyped binary output')
    out = base64.b64decode(data, validate=True)
    if len(out) >= cap or base64.b64encode(out).decode() != data: raise ValueError('noncanonical/bounded binary output')
    return out


def observation(row, parent, uid, gid, path, root):
    o = row['Observation']
    if set(o) != {'Identity', 'Command', 'Pledge', 'Fstat'} or any(not isinstance(v, str) or len(v.encode()) >= 65536 for v in o.values()):
        raise ValueError('observation shape/bounds')
    f = o['Identity'].split();pid=row['PID']
    if (len(f) != 14 or f[:10] != [str(pid), str(parent), str(pid), *[str(uid)]*3, *[str(gid)]*4]
            or not re.fullmatch(r'(?:0x)?[0-9a-fA-F]+', f[10]) or int(f[10], 16)&(0x100000|0x1000000|0x200|0x40000)
            or not re.fullmatch(r'(?:0x)?[0-9a-fA-F]+', f[11]) or int(f[11],16)!=0
            or f[13].startswith('Z') or o['Pledge'] or o['Command']!=path+' -d -c '+root+'/daemon/unbound.conf'):
        raise ValueError('owned process/profile mismatch')
    listeners=[];descriptors=set()
    for line in o['Fstat'].splitlines():
        if ' internet' not in line:continue
        fields=line.split()
        if (len(fields)<8 or fields[:3]!=['_unbound','unbound',str(pid)]
                or not re.fullmatch(r'[0-9]+\*',fields[3]) or fields[3]in descriptors
                or fields[6]not in ('udp','tcp')):
            raise ValueError('fstat ownership/descriptor/protocol')
        protocol=fields[6];address=fields[-1]
        if (protocol=='udp' and (len(fields)!=8 or fields[5]!='dgram')
                or protocol=='tcp' and (len(fields)!=9 or fields[5]!='stream' or not re.fullmatch(r'0x[0-9a-fA-F]+',fields[7]))
                or fields[4]!=('internet6' if address.startswith('[')else'internet')):
            raise ValueError('fstat socket shape/family')
        descriptors.add(fields[3]);listeners.append((protocol,address))
    expected={(p,a) for p in ('udp','tcp') for a in ('127.0.0.1:15359','[::1]:15359')}
    if len(listeners)!=4 or set(listeners)!=expected:raise ValueError('owned listener disagreement')
    return f[12]


def admit_inputs(text, raw, r, *, trace_tools=(), **kwargs):
    # Actual source/build PASS markers are retained, not synthesized. This helper
    # validates immutable inputs/postconditions; it never accepts a failed run.
    names=BUILD.BUILD.SOURCE.BLOCKS+BUILD.BUILD.BLOCKS+BUILD.BLOCKS
    filtered='\n'.join(sum((['BEGIN\t'+n]+raw[n]+['END\t'+n]for n in names),[]))+'\n'
    filtered+='\n'.join(r for r in text.splitlines()if r.startswith('BUILDPATHS\t') or r in ['RESULT\t'+n+'\tPASS'for n in BUILD.RESULTS])+'\n'
    build=BUILD.analyze(filtered,**kwargs)
    lab=build['unchanged']['source']['profile']['lab'];root=r['Root']
    if r['Lab']!=lab or not isinstance(root,str) or not re.fullmatch(r'/var/dns-lab-startup\.[a-zA-Z0-9]{8}',root):
        raise ValueError('startup roots')
    if [line for line in text.splitlines() if line.startswith('STARTUPROOT\t')]!=['STARTUPROOT\t'+root+'\tABSENT']:
        raise ValueError('startup outer path remains')
    if binary(r['Config'],8192)!=config(root):raise ValueError('startup config mismatch')
    before={p:h for p,h in BUILD.BUILD.pairs(raw['startup-tools-before.tsv']).items() if p not in trace_tools};after={p:h for p,h in BUILD.BUILD.pairs(raw['startup-tools-after.tsv']).items() if p not in trace_tools}
    if (set(before)!=set(BUILD.BUILD.pairs(raw['diagnostic-tools-after.tsv']))|{'/bin/ps','/usr/bin/fstat','/etc/login.conf'} or after!=before
            or any(before[p]!=h for p,h in BUILD.BUILD.pairs(raw['diagnostic-tools-after.tsv']).items())
            or before['/var/dns-lab-source-input/builder']!=kwargs['builder_sha256'] or any(not re.fullmatch(r'[a-f0-9]{64}',h)for h in before.values())):
        raise ValueError('startup tool/configuration drift')
    for after_key,before_key in [('startup-patched-after.log','patched.log'),('startup-release-after.log','release.log'),
                                 ('startup-control-after.tsv','build-artifacts.tsv'),('startup-diagnostic-after.tsv','diagnostic-build-artifacts.tsv')]:
        if raw[after_key]!=raw[before_key]:raise ValueError('post-startup source/build drift')
    executables={}
    for directory,block in [('/usr/sbin',None),(lab+'/objects','build-artifacts.tsv'),(lab+'/diagnostic-objects','diagnostic-build-artifacts.tsv')]:
        hashes=kwargs['stock_binaries'] if block is None else {line.split('\t')[0]:line.split('\t')[2] for line in raw[block]}
        for name in ('unbound','unbound-checkconf','unbound-control'):executables[directory+'/'+name]=hashes[name]
    if r['Executables']!=executables:raise ValueError('startup executable lineage')
    return build


def admit_baseline(r, arms):
    # Exactly the eight successful baseline arms, with the original failed
    # receipt's Error/trace/trigger left untouched by the separate caller.
    if not isinstance(arms,list) or len(arms)!=8:raise ValueError('missing startup baseline arms')
    executables=r['Executables'];lab=r['Lab'];root=r['Root']
    pids=set();memory=[];summaries={}
    for name,row in zip(ARMS,arms):
        keys={'Name','PID','Exit','GroupSignalErrno','Present','Value','ExecutableSHA256','Started','Reaped','GroupAbsent','Observation','Stderr','Error'}
        if set(row)!=keys or row['Name']!=name or type(row['PID'])is not int or row['PID']<=0 or row['PID']in pids or type(row['Exit'])is not int or type(row['GroupSignalErrno'])is not int or row['GroupSignalErrno']not in (0,1,3):
            raise ValueError('arm identity/duplicates/types')
        pids.add(row['PID']);valid=name not in ARMS[5:]
        path='/usr/sbin/unbound' if name=='stock' else lab+'/objects/unbound' if name=='unchanged' else lab+'/diagnostic-objects/unbound'
        value={'off':'off','on':'on','empty':'','case':'ON','invalid':'invalid'}.get(name,'')
        if (row['Error']!='' or row['Reaped']is not True or row['GroupAbsent']is not True or row['Started']is not valid
                or row['Present']is not(name in ARMS[3:]) or row['Value']!=value or row['ExecutableSHA256']!=executables[path] or row['Exit']!=(0 if valid else 1)):
            raise ValueError('mode/executable/exit/cleanup disagreement')
        stderr=binary(row['Stderr'],2*1024*1024)
        if not stderr or not stderr.endswith(b'\n'):raise ValueError('incomplete stderr')
        if valid:
            memory.append(observation(row,r['Parent'],r['UID'],r['GID'],path,root))
            if stderr.count(b'start of service (unbound 1.26.1)')!=1 or stderr.count(b'service stopped (')!=1:
                raise ValueError('startup/cleanup diagnostics')
            if name in ARMS[:2]:
                if b'NV_UDP_'in stderr:raise ValueError('stock/control summary')
            else:
                line=f'NV_UDP_SUMMARY 1 {2 if name=="on" else 1} 0 0 0 0 0 0 0 0'.encode()
                if stderr.count(b'NV_UDP_')!=1 or stderr.splitlines().count(line)!=1 or stderr.index(line)<stderr.index(b'service stopped ('):raise ValueError('startup summary schema/activity')
                summaries[name]=line.decode()
        else:
            if row['Observation']!={k:'' for k in ('Identity','Command','Pledge','Fstat')} or not re.fullmatch(rb'\[[0-9]+\] unbound\['+str(row['PID']).encode()+rb':0\] fatal error: '+INVALID.encode()+rb'\n',stderr):
                raise ValueError('invalid-mode early rejection')
    if len(set(memory))!=1:raise ValueError('matched observed memory limit')
    return summaries, memory[0]


def analyze(text, **kwargs):
    if len(text.encode())>=128*1024*1024:raise ValueError('startup transport bound')
    raw=BUILD.BUILD.SOURCE.C.blocks(text, BUILD.BUILD.SOURCE.BLOCKS+BUILD.BUILD.BLOCKS+BUILD.BLOCKS+BLOCKS)
    if [r for r in text.splitlines() if r.startswith('RESULT\t')]!=['RESULT\t'+n+'\tPASS' for n in RESULTS]:
        raise ValueError('startup result/cleanup order')
    r=json.loads('\n'.join(raw['startup-driver.json']),object_pairs_hook=BUILD.BUILD.SOURCE.mapping)
    keys={'Schema','Parent','UID','GID','Lab','Root','FDSoft','FDHard','Config','Executables','Arms','DaemonPathAbsent','Error'}
    if set(r)!=keys or any(type(r[k])is not int or r[k]<=0 for k in ('Schema','Parent','UID','GID','FDSoft','FDHard')):
        raise ValueError('startup receipt shape/types')
    if r['Schema']!=1 or r['FDSoft']!=6144 or r['FDHard']!=6144 or r['Error']!='' or r['DaemonPathAbsent'] is not True:
        raise ValueError('startup bounds/failure/path cleanup')
    build=admit_inputs(text,raw,r,**kwargs)
    summaries,_=admit_baseline(r,r['Arms'])
    return {**build,'resolver_executed':True,'untraced_controls_passed':True,'startup':r,'summaries':summaries,
            'startup_block_sha256':{n:hashlib.sha256(('\n'.join(raw[n])+'\n').encode()).hexdigest()for n in BLOCKS},
            'scope':'Eight untraced no-query arms only. Inherited FD limits and ps soft-memory observation; no post-start FD-limit inference. No traced-write/collector, native injected-failure, emission/serving matrix or broader acceptance.'}
