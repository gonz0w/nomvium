# SPDX-License-Identifier: BSD-3-Clause
"""Mac-only, disposable OpenBSD 8.0/amd64 SCOPE-01 research. No host network."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import base64
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / '.tools/openbsd80'
RUNS = ROOT / '.tools/scope80-runs'
FIRMWARE = Path('/opt/homebrew/share/qemu')
QEMU = Path('/opt/homebrew/bin/qemu-system-x86_64').resolve()
SPEC = importlib.util.spec_from_file_location('construction', ROOT / 'tools/bootstrap-construction-lab.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)
STORAGE_SPEC = importlib.util.spec_from_file_location('storage_guard', ROOT / 'tools/storage_guard.py')
STORAGE = importlib.util.module_from_spec(STORAGE_SPEC)
STORAGE_SPEC.loader.exec_module(STORAGE)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def checked(path, limit):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o400 or not 0 < info.st_size <= limit):
        raise ValueError('invalid lab input: ' + path.name)
    return path


def command(*args, data=None, timeout=120):
    return subprocess.run(args, cwd=ROOT, check=True, input=data, timeout=timeout,
                          stdout=subprocess.PIPE).stdout


def candidate():
    if command('git', 'status', '--porcelain'):
        raise ValueError('use a clean signed checkout')
    return command('git', 'rev-parse', 'HEAD', 'HEAD^{tree}').decode().split()


def make_iso(path, sources):
    command('xorriso', '-as', 'mkisofs', '-quiet', '-R', '-o', str(path), *map(str, sources))
    path.chmod(0o400)
    return digest(path)


def media(work):
    signed = checked(CACHE / 'SHA256.sig', 65536).read_bytes()
    result = json.loads(command('sh', 'tools/go.sh', 'run', './tools/lab80-media', data=signed))
    for name, expected in result['Hashes'].items():
        if digest(checked(CACHE / name, 600_000_000)) != expected:
            raise ValueError('release digest mismatch: ' + name)
    answer = work / 'install.conf'
    answer.write_text(result['Response'], encoding='ascii')
    cd = work / 'media/install.iso'
    cd.parent.mkdir()
    files = [CACHE / name for name in result['Hashes'] if name != 'miniroot80.img']
    return {'release': result['Hashes'], 'response': digest(answer),
            'iso': make_iso(cd, [answer, *files])}


def pc(sockets):
    return [str(QEMU), '-no-user-config', '-nodefaults', '-machine', 'pc', '-accel', 'tcg',
            '-cpu', 'max', '-m', '2048', '-smp', '2', '-display', 'none',
            '-L', str(FIRMWARE), '-bios', str(FIRMWARE / 'bios-256k.bin'),
            '-device', 'VGA', '-monitor', 'none', '-no-reboot', '-S',
            '-qmp', f'unix:{sockets / "qmp"},server=on,wait=off',
            '-chardev', f'socket,id=serial,path={sockets / "serial"},server=on,wait=off',
            '-serial', 'chardev:serial']


def install_args(work, sockets):
    return pc(sockets) + [
        '-nic', 'none',
        '-drive', f'file={work / "disk.raw"},format=raw,if=none,id=target',
        '-device', 'virtio-blk-pci,drive=target,bootindex=2',
        '-drive', f'file={CACHE / "miniroot80.img"},format=raw,if=none,id=installer,readonly=on',
        '-device', 'virtio-blk-pci,drive=installer,bootindex=1',
        *LAB.cdrom_arguments(work, scsi_media=True)]


@contextmanager
def guest(work, sockets, args, report, deadline):
    record = work / 'teardown.json'
    report['argv_sha256'] = hashlib.sha256(json.dumps(args).encode()).hexdigest()
    launched = time.monotonic()
    until = min(deadline, launched + 30)
    if until <= launched:
        raise TimeoutError('VM launch deadline')
    with (work / 'qemu.log').open('xb') as log:
        owner = subprocess.Popen([sys.executable, str(ROOT / 'tools/lab-supervisor.py'),
                                  str(record), '--bootstrap-bound', '--', *args],
                                 stdin=subprocess.PIPE, stdout=log, stderr=log,
                                 env={**os.environ, 'TMPDIR': str(work)})
    try:
        report.update(LAB.OWNER.capture_bootstrap_start(owner, record, launched, until))
        with LAB.connect(sockets / 'serial', owner, until) as tty, \
                LAB.connect(sockets / 'qmp', owner, until) as control, \
                (work / 'console.log').open('xb') as console:
            yield LAB.Serial(tty, deadline, console), LAB.QMP(control, deadline)
    finally:
        LAB.OWNER.collect_bootstrap_teardown(owner, record, report)
        if not LAB.OWNER.bootstrap_owner_report_passed(report):
            raise RuntimeError('VM ownership or teardown unconfirmed')


def install(work, sockets, report, deadline):
    report['media'] = media(work)
    disk = work / 'disk.raw'
    with disk.open('xb') as target:
        target.truncate(LAB.DISK_BYTES)
    report['installer'] = {}
    with guest(work, sockets, install_args(work, sockets), report['installer'], deadline) as (tty, qmp):
        qmp.serial_console(work)
        tty.expect(b'boot>')
        tty.send(b'stty com0 115200\nboot\n')
        tty.expect(b'(S)hell?', seconds=150)
        tty.send(b's\n')
        tty.expect(b'# ')
        tty.send(LAB.MOUNT_COMMAND)
        tty.expect(b'\r\nNOMVIUM_MEDIA_MOUNTED\r\n')
        tty.expect(b'# ')
        tty.send(LAB.INSTALL_COMMAND)
        transcript = tty.expect(b'\r\nNOMVIUM_INSTALL_STATUS:', seconds=1200)
        if (tty.expect(b'\r\n') != b'0' or b'CONGRATULATIONS!' not in transcript
                or b'Relinking to create unique kernel... done.' not in transcript):
            raise ValueError('stock install or relink failed')
        tty.expect(b'# ')
        tty.send(b'halt\n')
        tty.expect(b'The operating system has halted.')
    if disk.stat().st_size != LAB.DISK_BYTES or digest(work / 'media/install.iso') != report['media']['iso']:
        raise ValueError('installation disk or media drift')
    if any(digest(CACHE / name) != value for name, value in report['media']['release'].items()):
        raise ValueError('release input changed')
    disk.chmod(0o400)
    report['disk_sha256'] = digest(disk)



PEERS = ('allowed', 'denied', 'upstream')
LANES = ('udp4', 'tcp4', 'udp6', 'tcp6')
MATRIX = ROOT / 'tools/fixtures/m1-scope/cases.csv'
MATRIX_SHA = '992086dc374e33bda4bcdf0ba3f8d8bab88c5fab17d1e97b68640c76f1829352'


def scope_args(work, sockets, role, disk):
    # The resolver owns one private Unix stream per link. No slirp, bridge,
    # tap, host forwarding, network listener or shared guest filesystem.
    server = role == 'resolver'
    links = PEERS if server else (role,)
    args = pc(sockets / role) + [
        '-drive', f'file={disk},format=raw,if=none,id=target,snapshot=on',
        '-device', 'virtio-blk-pci,drive=target,bootindex=1',
        *LAB.cdrom_arguments(work, scsi_media=True)]
    for peer in links:
        n = PEERS.index(peer) + 1
        path = sockets / f'link{n}'
        args += ['-netdev', f'stream,id=n{n},server={"on" if server else "off"},addr.type=unix,addr.path={path}',
                 '-device', f'virtio-net-pci,romfile=,netdev=n{n},mac=52:54:00:58:0{n}:0{1 if server else 2}',
                 '-object', f'filter-dump,id=d{n},netdev=n{n},file={work / role / (peer + ".pcap")}']
    return args


def base_image(run_id, expected):
    if str(uuid.UUID(run_id)) != run_id or not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('expected installer run UUID and sealed disk SHA-256')
    directory = RUNS / run_id
    if directory.is_symlink():
        raise ValueError('linked installer directory')
    record = json.loads((directory / 'report.json').read_bytes())
    disk = checked(directory / 'disk.raw', LAB.DISK_BYTES)
    if (record['mode'] != 'install' or record['passed'] is not True
            or not LAB.OWNER.bootstrap_owner_report_passed(record['installer'])
            or record['disk_sha256'] != expected or disk.stat().st_size != LAB.DISK_BYTES
            or digest(disk) != expected):
        raise ValueError('unconfirmed installation or changed base')
    return disk


def setup_scope(work, report):
    matrix = MATRIX.read_bytes()
    if hashlib.sha256(matrix).hexdigest() != MATRIX_SHA:
        raise ValueError('scope matrix changed')
    data = work / 'data'
    command('sh', 'tools/go.sh', 'run', './tools/dns-fixture', '--m1-reference', str(data))
    zone = json.loads((data / 'fixture.json').read_bytes())
    for name in ('secure.zone', 'private.zone', 'reverse.zone', 'anchor'):
        if zone['files_sha256'][name] != digest(data / name):
            raise ValueError('fixture digest mismatch')
    report['zones'] = zone
    subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', str(data / 'client'),
                    './tools/scope-client'], cwd=ROOT, check=True, timeout=120,
                   env={**os.environ, 'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'})
    (data / 'cases.csv').write_bytes(matrix)
    shutil.copyfile(ROOT / 'tools/native/scope80.sh', data / 'scope80.sh')
    report['inputs'] = {p.name: digest(p) for p in data.iterdir()}
    (work / 'media').mkdir()
    report['iso'] = make_iso(work / 'media/install.iso', sorted(data.iterdir()))


def shell(tty, program, seconds=30):
    # Every command below is fixed or selected from literal roles, lanes
    # and counters. Never interpret console text as a command.
    tty.send(program.encode('ascii') + b'; echo NV80_STATUS:$?\n')
    output = tty.expect(b'\r\nNV80_STATUS:', seconds=seconds)
    status = tty.expect(b'\r\n')
    if status != b'0':
        raise ValueError('guest operation failed, see private console')
    tty.expect(b'# ')
    return output.replace(b'\r', b'')


def boot(tty, qmp):
    qmp.command('cont')
    tty.expect(b'boot>', seconds=60)
    tty.send(b'boot -s\n')


def configure(tty, role):
    tty.expect(b'Enter pathname of shell or RETURN for sh:', seconds=240)
    tty.send(b'\n')
    tty.expect(b'# ')
    shell(tty, '(set -e; fsck -p; mount -uw /; mount -a; mkdir /mnt2; '
          'mount -t cd9660 -o ro /dev/cd0c /mnt2; /bin/sh /mnt2/scope80.sh ' + role + ')', 120)


def capture(directory, lane, name, output):
    for label, ext in ((b'QUESTION', 'query'), (b'REPLY', 'reply')):
        records = [line[len(label)+1:] for line in output.splitlines() if line.startswith(label + b' ')]
        if len(records) != 1 or len(records[0]) > 87384:
            raise ValueError('missing, duplicate or excessive client record')
        wire = base64.b64decode(records[0], validate=True)
        if not 12 <= len(wire) <= 65535 + 2 * lane.startswith('tcp'):
            raise ValueError('invalid capture size')
        with (directory / f'{lane}-{name}.{ext}').open('xb') as f:
            f.write(wire)


def exercise(work, guests, report):
    messages = work / 'messages'
    messages.mkdir()
    matrix = (work / 'data/cases.csv').read_bytes()
    if hashlib.sha256(matrix).hexdigest() != MATRIX_SHA:
        raise ValueError('matrix drift')
    cases = list(csv.DictReader(matrix.decode('ascii').splitlines()))
    upstream, resolver = guests['upstream'], guests['resolver']
    for port in (15454, 15455):
        shell(upstream, f'nsd -d -c /var/scope/{port}.conf >/var/start{port} 2>&1 </dev/null & '
              f'pid{port}=$!; sleep 2; kill -0 "$pid{port}" || (cat /var/start{port}; false)')
    start = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    report['observations'] = []
    for lane in LANES:
        # A new process for every cold sequence. The readiness check does
        # not query any control or seed cache entries.
        shell(resolver, 'unbound -d -c /var/scope.conf >/var/start 2>&1 </dev/null & '
              'pid=$!; sleep 2; kill -0 "$pid" || (cat /var/start; false)')
        for i, case in enumerate(cases, 1):
            role = case['client']
            if role not in ('allowed', 'denied'):
                raise ValueError('unexpected client')
            row = {'lane': lane, 'case': case['case'], 'role': role, 'start_ns': time.monotonic_ns()}
            report['observations'].append(row)
            result = shell(guests[role], f'/root/client {lane} {role} {i}')
            row['end_ns'] = time.monotonic_ns()
            capture(messages, lane, case['case'], result)
        shell(resolver, 'sleep 1; kill -TERM "$pid" && wait "$pid" && cat /var/start')
    for port in (15454, 15455):
        shell(upstream, f'kill -TERM "$pid{port}" && wait "$pid{port}"')
    end = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    anchor = work / 'data/anchor'
    report['replay'] = json.loads(command('sh', 'tools/go.sh', 'run', './tools/m1-campaign-analysis',
                                         'scope-clients', str(work / 'data/cases.csv'), str(anchor),
                                         report['inputs']['anchor'], start, end, str(messages)))
    if report['replay']['exchanges_checked'] != 48:
        raise ValueError('incomplete client replay')


def frames(path):
    # QEMU filter-dump on this Mac writes little-endian classic Ethernet
    # PCAP. Compare frame multiplicities, not timestamps across VM clocks.
    with path.open('rb') as stream:
        raw = stream.read((4 << 20) + 1)
    if (len(raw) > 4 << 20 or len(raw) <= 24 or
            raw[:24] != struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65536, 1)):
        raise ValueError('unexpected or empty packet capture')
    packets = Counter()
    offset = 24
    for _ in range(4096):
        if offset + 16 > len(raw):
            raise ValueError('short packet record')
        _, us, saved, original = struct.unpack_from('<4I', raw, offset)
        offset += 16
        if us >= 1000000 or not 14 <= saved == original <= 65536 or offset + saved > len(raw):
            raise ValueError('invalid or truncated packet')
        packets[raw[offset:offset+saved]] += 1
        offset += saved
        if offset == len(raw):
            return packets, hashlib.sha256(raw).hexdigest()
    raise ValueError('excessive packet count')


def paired_captures(work):
    result = {}
    for peer in PEERS:
        a, sender = frames(work / 'resolver' / (peer + '.pcap'))
        b, receiver = frames(work / peer / (peer + '.pcap'))
        if a != b:
            raise ValueError('unmatched link captures: ' + peer)
        result[peer] = {'frames': a.total(), 'resolver_sha256': sender, 'peer_sha256': receiver}
    return result


def scope(work, sockets, report, deadline):
    run_id = os.environ['LAB80_IMAGE']
    expected = os.environ['LAB80_SHA256']
    disk = base_image(run_id, expected)
    report.update(image_run=run_id, disk_sha256=expected, guests={})
    setup_scope(work, report)
    try:
        run_guests(work, sockets, report, deadline, disk)
    finally:
        report['disk_after'] = digest(disk)
        report['iso_after'] = digest(work / 'media/install.iso')
        if report['disk_after'] != expected or report['iso_after'] != report['iso']:
            raise ValueError('scope input changed')
    report['captures'] = paired_captures(work)


def run_guests(work, sockets, report, deadline, disk):
    with ExitStack() as stack:
        guests = {}
        for role in ('resolver', *PEERS):
            (work / role).mkdir()
            (sockets / role).mkdir()
            owner = report['guests'][role] = {}
            tty, qmp = stack.enter_context(guest(work / role, sockets / role,
                                               scope_args(work, sockets, role, disk), owner, deadline))
            boot(tty, qmp)
            guests[role] = tty
        # Drain each boot console promptly. Waiting for the prior VM to
        # finish can overflow QEMU's serial buffer on macOS.
        with ThreadPoolExecutor(max_workers=4) as pool:
            pending = [pool.submit(configure, tty, role) for role, tty in guests.items()]
            for task in pending:
                task.result()
        exercise(work, guests, report)
        for tty in guests.values():
            tty.send(b'halt\n')
        for tty in guests.values():
            tty.expect(b'The operating system has halted.', seconds=90)


def finish(work, report):
    try:
        discard_staging(work, report)
    finally:
        report['allocated_output_bytes'] = STORAGE.allocated_bytes([work])
        report['free_bytes'] = shutil.disk_usage(work).free


def discard_staging(work, report):
    # No staging cleanup if we cannot establish that every launched guest
    # is gone. Only consider this run's named temporary media and binary.
    owners = ([report['installer']] if 'installer' in report
              else report.get('guests', {}).values())
    if all(LAB.OWNER.bootstrap_owner_report_passed(owner) for owner in owners):
        for subdir, name in (('media', 'install.iso'), ('data', 'client')):
            parent = work / subdir
            if not parent.exists():
                continue
            with ExitStack() as stack:
                fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
                stack.callback(os.close, fd)
                try:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
                    raise ValueError('unexpected staging file')
                os.unlink(name, dir_fd=fd)
        report['staging'] = 'removed'
    else:
        report['staging'] = 'held pending teardown review'


def identity():
    return {'source': candidate(), 'qemu': digest(QEMU),
            'version': command(str(QEMU), '--version').decode().splitlines()[0],
            'firmware': {name: digest(FIRMWARE / name) for name in
                         ('bios-256k.bin', 'vgabios-stdvga.bin', 'kvmvapic.bin')}}


def run(mode):
    os.umask(0o077)
    if sys.platform != 'darwin' or ',' in str(ROOT) or CACHE.is_symlink() or RUNS.is_symlink():
        raise ValueError('expected private Mac lab paths')
    start = identity()
    head = start['source'][0]
    command('git', 'verify-commit', head)
    base = command('git', 'rev-parse', 'origin/main').decode().strip()
    if base == head:
        base = command('git', 'rev-parse', 'HEAD^').decode().strip()
    command(sys.executable, 'tools/check-dco.py', base, head)
    work = RUNS / str(uuid.uuid4())
    work.mkdir(parents=True, mode=0o700)
    print(work, flush=True)
    report = {'mode': mode, 'identity': start, 'passed': False, 'profile': '8.0 amd64 release TCG, no syspatches'}
    deadline = time.monotonic() + 1700
    try:
        with tempfile.TemporaryDirectory(prefix='nv80-', dir='/private/tmp') as short:
            if mode == 'install':
                install(work, Path(short), report, deadline)
            elif mode == 'scope':
                scope(work, Path(short), report, deadline)
            else:
                raise ValueError('unknown mode')
        if start != identity() or time.monotonic() >= deadline:
            raise ValueError('candidate drift or deadline')
        report['passed'] = True
    except BaseException as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        try:
            finish(work, report)
        except BaseException as error:
            report.update(passed=False, storage_error=str(error))
            raise
        finally:
            (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    if sys.argv[1:] not in (['install'], ['scope']):
        raise SystemExit('expected install or scope')
    run(sys.argv[1])
