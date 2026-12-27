# SPDX-License-Identifier: BSD-3-Clause
"""Two cold, NIC-free boots of one private OpenBSD filter research disk."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

SPEC = importlib.util.spec_from_file_location('scope', Path(__file__).with_name('scope-lab.py'))
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)
BASE = '6b84df4499dc59f17fb50b222690bb396c2f1fad98361ffb506c86ac46581650'
RECEIPT = 'f565e99ce0d264383cdde21a51a04535d144903694e96bb06c3adbeac3817173'
FILES = {'nomvium-setup': '/usr/local/libexec/nomvium-setup',
         'filter80-boot.sh': '/etc/rc.local',
         'channel-test': '/root/channel-test', 'recovery-test': '/root/recovery-test',
         'nomvium-resolver-owner': '/usr/local/libexec/nomvium-resolver-owner',
         'nomvium-publication-enroll': '/usr/local/libexec/nomvium-publication-enroll',
         'filter-a.rpz': '/var/unbound/nomvium/filter-a.rpz',
         'filter.catalog': '/root/filter.catalog', 'guard.conf': '/root/guard.conf',
         'filter80.sh': '/root/filter80.sh'}


def observations(output, cold):
    text = output.decode('ascii')
    if any(text.splitlines().count(marker) != 1 for marker in
           ['NV_FILES_OK', 'NV_REFUSED', 'NV_SLOTS_OK', 'NV_STOPPED']):
        raise ValueError('missing installed checks')
    if (text.splitlines().count('NV_RETIRED') != int(cold)
            or text.splitlines().count('NV_RELOAD_REFUSED') != int(cold)
            or text.splitlines().count('error failed to read nomvium-rpz-b.') != int(cold)):
        raise ValueError('standby rejection')
    phase = 'NV_MULTIUSER' if cold else 'NV_SITE_BOUND'
    if text.splitlines().count(phase) != 1 or text.index(phase) > text.index('NV_FILES_OK'):
        raise ValueError('missing boot or media proof')
    required = (['TestNativeRecoveryRefusal', 'TestNativeCleanRestart'] if cold else
                ['TestSetupChannel', 'TestNativeSeedInterruption', 'TestNativeFirstLoad'])
    for test in required:
        if text.count('--- PASS: ' + test + ' (') != 1:
            raise ValueError('missing native test')
    if text.splitlines().count('NV_RECOVERY_REFUSED' if cold else 'NV_LOADING') != 1:
        raise ValueError('missing ledger observation')
    expected = [('15455', 'ads', '192.0.2.10'), ('15353', 'ads', 'REFUSED')]
    if cold:
        expected.extend([('15353', 'except', 'REFUSED'), ('15353', 'ads', 'REFUSED')])
        if not (text.index('NV_RELOAD_REFUSED') < text.index('NV_RETIRED')
                < text.index('NV_SLOTS_OK')):
            raise ValueError('recovery sequence')
    expected += [('15353', 'ads', 'NXDOMAIN'), ('15353', 'except', '192.0.2.11'),
                 ('15353', 'private', '192.0.2.12')]
    rows = re.findall(r'^NV_QUERY (\d+) (\w+)\n(.*?)^NV_END$', text, re.M | re.S)
    if text.count('NV_QUERY ') != len(expected) or text.count('NV_END') != len(expected):
        raise ValueError('query count')
    for (port, label, reply), (target, name, want) in zip(rows, expected, strict=True):
        status = re.findall(r'status: (\w+),', reply)
        answers = [line.split() for line in reply.splitlines() if line and not line.startswith(';')]
        good = (status == [want] and not answers)
        if want.startswith('192.'):
            good = (status == ['NOERROR'] and len(answers) == 1 and len(answers[0]) == 5
                    and answers[0][0] == name + '.lab.example.' and answers[0][1].isdigit()
                    and answers[0][2:] == ['IN', 'A', want])
        if (port, label) != (target, name) or not good:
            raise ValueError('unexpected DNS result for ' + name + ' on ' + target)
    return expected


def media(work, report):
    stage = work / 'stage'
    stage.mkdir()
    for role in ['nomvium-setup', 'nomvium-publication-enroll', 'nomvium-resolver-owner']:
        tag = ['-tags=nomvium_publisher'] if role.endswith('enroll') else []
        subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false',
                        *tag, '-o', stage / role, './cmd/' + role], cwd=S.ROOT, check=True,
                       env={**os.environ, 'GOOS': 'openbsd', 'GOARCH': 'amd64',
                            'CGO_ENABLED': '0', 'GOAMD64': 'v1'}, timeout=120)
    for name, package, tags in [('channel-test', './cmd/nomvium-setup', []),
                                ('recovery-test', './internal/adminauth', ['-tags=nomvium_recovery_lab'])]:
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false',
                        *tags, '-o', stage / name, package], cwd=S.ROOT, check=True,
                       env={**os.environ, 'GOOS': 'openbsd', 'GOARCH': 'amd64',
                            'CGO_ENABLED': '0', 'GOAMD64': 'v1'}, timeout=180)
    data = json.loads(S.command('sh', 'tools/go.sh', 'run', './tools/filter-lab'))
    for name in ('filter-a.rpz', 'filter.catalog', 'guard.conf'):
        (stage / name).write_text(data[name], encoding='ascii')
    (stage / 'filter80.sh').write_bytes((S.ROOT / 'tools/native/filter80.sh').read_bytes())
    (stage / 'filter80-boot.sh').write_bytes((S.ROOT / 'tools/native/filter80-boot.sh').read_bytes())
    report['inputs'] = {name: S.digest(stage / name) for name in FILES}
    manifest = stage / 'fixture.sha256'
    manifest.write_text(''.join(f'SHA256 ({path}) = {report["inputs"][name]}\n'
                                for name, path in FILES.items()), encoding='ascii')
    report['manifest'] = S.digest(manifest)
    (work / 'media').mkdir()
    site = [stage / 'filter.catalog', stage / 'filter-a.rpz']
    public = sorted(set(stage.iterdir()) - set(site))
    marker = stage / 'companion'
    marker.write_text(work.name + '\n', encoding='ascii')
    report['site'] = hashlib.sha256(''.join(S.digest(p) + '\n' for p in [marker, *site]).encode()).hexdigest()
    discs = {}
    for name, sources in [('install', public), ('companion', [marker]), ('site', site)]:
        path = work / 'media' / (name + '.iso')
        discs[path] = S.make_iso(path, sources)
    report['media'] = {p.name: pin for p, pin in discs.items()}
    return discs


def arguments(work, sockets, cold):
    disk = work / 'disk.raw'
    args = S.pc(sockets) + ['-nic', 'none', '-drive', f'file={disk},format=raw,if=none,id=target',
                            '-device', 'virtio-blk-pci,drive=target,bootindex=1']
    if not cold:
        args += ['-device', 'virtio-scsi-pci,id=media-scsi']
        for index, name in enumerate(('install', 'companion', 'site')):
            path = work / 'media' / (name + '.iso')
            args += ['-drive', f'file={path},format=raw,media=cdrom,readonly=on,if=none,id=cd{index}',
                     '-device', f'scsi-cd,drive=cd{index},bus=media-scsi.0,scsi-id={index}']
    return args


def automatic_frame(after_login):
    lines = after_login.replace(b'\r', b'').splitlines()
    begin, = [i for i, line in enumerate(lines) if line == b'NV_AUTOMATIC_BEGIN']
    end, = [i for i, line in enumerate(lines) if line.startswith(b'NV_AUTOMATIC_END')]
    if end <= begin or lines[end] != b'NV_AUTOMATIC_END 0':
        raise ValueError('unattended operation failed')
    return b'\n'.join(lines[begin:end])


def exercise(work, sockets, profile, report, deadline, cold):
    name = 'cold' if cold else 'install'
    log = work / name
    log.mkdir()
    owner = report[name] = {}
    with S.guest(log, sockets, arguments(work, sockets, cold), owner, deadline) as (tty, qmp):
        if cold:
            # Default boot. No serial input or mounted media for this lifetime.
            qmp.command('cont')
            tty.expect(b'login:', seconds=480)
            after_login = tty.expect(b'The operating system has halted.', seconds=600)
            raw = automatic_frame(after_login)
            runtime, output = raw.split(b'\nNV_RUNTIME_END\n')
            owner['runtime'] = S.check_runtime(runtime, profile)
            relink, = re.findall(rb'^NV_RELINK ([a-f0-9]{64})$', output, re.M)
            owner['relinked_kernel'] = relink.decode()
            if owner['relinked_kernel'] == profile['kernel']:
                raise ValueError('missing fresh kernel')
        else:
            S.boot(tty, qmp)
            tty.expect(b'Enter pathname of shell or RETURN for sh:', seconds=240)
            tty.send(b'\n')
            tty.expect(b'# ')
            S.shell(tty, '(set -e; fsck -p; mount -uw /; mount -a; ldconfig)', 120)
            # Late device diagnostics can interleave with the serial hashes.
            # Keep the measured frame strict, including the exact line count.
            runtime = S.shell(tty, '(set -e; sleep 8; sha256 -C /var/db/kernel.SHA256 /bsd; echo RUNTIME_BEGIN; '
                              'syspatch -l; echo RUNTIME_FILES; sysctl -n kern.osversion; '
                              'sha256 -q /bsd /usr/sbin/unbound /usr/sbin/unbound-checkconf '
                              '/usr/sbin/unbound-control /usr/sbin/nsd)')
            owner['runtime'] = S.check_runtime(runtime, profile)
            S.shell(tty, '(set -e; mkdir -p /mnt2; mount -t cd9660 -o ro /dev/cd0c /mnt2; '
                        'cp /mnt2/filter80.sh /mnt2/fixture.sha256 /root/)')
            if not all(re.fullmatch('[0-9a-f]{64}', pin) for pin in
                       (report['manifest'], report['inputs']['filter80.sh'], report['site'])):
                raise ValueError('invalid hash')
            S.shell(tty, '(set -e; test "$(sha256 -q /root/filter80.sh)" = ' +
                    report['inputs']['filter80.sh'] + '; test "$(sha256 -q /root/fixture.sha256)" = ' +
                    report['manifest'] + ')')
            output = S.shell(tty, '/bin/sh -e /root/filter80.sh install ' + report['site'], 180)
            tty.send(b'halt\n')
            tty.expect(b'The operating system has halted.', seconds=90)
    owner['console'] = S.digest(log / 'console.log')
    owner['queries'] = observations(output, cold)
    check_ledgers(output, owner, report['install'] if cold else None)


def check_ledgers(output, owner, prior):
    for key, root in [('loading', b'recovery'), ('clean', b'clean')]:
        path = b'/root/nomvium-' + root + b'-lab/var/db/nomvium-filter/filter.state'
        state, = re.findall(rb'^SHA256 \(' + re.escape(path) + rb'\) = ([a-f0-9]{64})$', output, re.M)
        owner[key] = state.decode()
        if prior is not None and prior[key] != owner[key]:
            raise ValueError('ledger changed')
    if owner['loading'] == owner['clean']:
        raise ValueError('indistinguishable ledgers')


def run():
    if sys.platform != 'darwin' or ',' in str(S.ROOT) or S.RUNS.is_symlink():
        raise ValueError('private Mac lab required')
    os.umask(0o077)
    start = S.identity()
    head = start['source'][0]
    S.command('git', 'verify-commit', head)
    S.command('git', 'merge-base', '--is-ancestor', 'origin/main', head)
    S.command(sys.executable, 'tools/check-dco.py', S.command('git', 'rev-parse', 'origin/main').decode().strip(), head)
    base, profile = S.base_image(os.environ['LAB80_IMAGE'], BASE, patched=True)
    if S.digest(base.parent / 'report.json') != RECEIPT:
        raise ValueError('unexpected base receipt')
    prior = json.loads((base.parent / 'report.json').read_bytes())['identity']
    if any(start[key] != prior[key] for key in ('qemu', 'firmware', 'version')):
        raise ValueError('emulator drift')
    preflight = S.command(sys.executable, 'tools/storage_preflight.py', '--image',
                          '--image-budget-bytes', '30000000000', '--image-peak-bytes',
                          '10000000000', '--output', str(Path.home() / '.temper-test-logs-v1'))
    work = S.RUNS / str(uuid.uuid4())
    work.mkdir(mode=0o700)
    print(work, flush=True)
    report = dict(identity=start, base=BASE, storage=preflight.decode(), passed=False)
    disk = work / 'disk.raw'
    deadline = time.monotonic() + 1100
    try:
        discs = media(work, report)
        S.command('cp', '-c', str(base), str(disk))
        if disk.samefile(base) or S.digest(disk) != BASE:
            raise ValueError('clone mismatch')
        disk.chmod(0o600)
        for cold in (False, True):
            with tempfile.TemporaryDirectory(prefix='nvfilter-', dir='/private/tmp') as short:
                exercise(work, Path(short), profile, report, deadline, cold)
            if S.digest(base) != BASE or any(S.digest(p) != pin for p, pin in discs.items()) or S.identity() != start:
                raise ValueError('input drift')
        if time.monotonic() >= deadline:
            raise TimeoutError('lab deadline')
        report['passed'] = True
    except BaseException as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        report['base_unchanged'] = S.digest(base) == BASE
        report['allocated'] = S.STORAGE.allocated_bytes([work])
        report['free'] = S.shutil.disk_usage(work).free
        if report['passed'] and report['base_unchanged']:
            disk.unlink()
            for path in discs:
                path.unlink()
            for name in (*FILES, 'fixture.sha256', 'companion'):
                (work / 'stage' / name).unlink()
        (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    run()
