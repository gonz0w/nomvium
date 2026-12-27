# SPDX-License-Identifier: BSD-3-Clause
"""Mac-only, disposable OpenBSD 8.0/amd64 SCOPE-01 research. No host network."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import base64
import calendar
import csv
import hashlib
import importlib.util
import ipaddress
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


def base_image(run_id, expected, patched=False):
    if str(uuid.UUID(run_id)) != run_id or not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('expected installer run UUID and sealed disk SHA-256')
    directory = RUNS / run_id
    if directory.is_symlink():
        raise ValueError('linked installer directory')
    record = json.loads((directory / 'report.json').read_bytes())
    disk = checked(directory / 'disk.raw', LAB.DISK_BYTES)
    if (record['mode'] != ('patch' if patched else 'install') or record['passed'] is not True
            or not LAB.OWNER.bootstrap_owner_report_passed(record['installer'])
            or record['disk_sha256'] != expected or disk.stat().st_size != LAB.DISK_BYTES
            or digest(disk) != expected):
        raise ValueError('unconfirmed installation or changed base')
    if patched:
        _, required = patch_files()
        if (record['manifest'] != PATCH_PIN or record['installed'] != required
                or not re.fullmatch('[0-9a-f]{64}', record['kernel'])):
            raise ValueError('wrong patched profile')
        return disk, {key: record[key] for key in ('manifest', 'installed', 'kernel')}
    return disk


PATCHES = ROOT / '.tools/scope80-patches'
PATCH_PIN = 'd3ae0b41822fcfae1d2e57d545cadb68b6e22cc4bef3ea4e0e91bc9d1838da1f'


def patch_files():
    manifest = checked(PATCHES / 'SHA256.sig', 16384)
    if PATCHES.is_symlink() or digest(manifest) != PATCH_PIN:
        raise ValueError('unexpected patch manifest')
    files = [manifest]
    required = []
    for line in manifest.read_text('ascii').splitlines()[2:]:
        name, pin = re.fullmatch(r'SHA256 \((syspatch80-[0-9]{3}_[a-z0-9]+\.tgz)\) = ([a-f0-9]{64})', line).groups()
        path = checked(PATCHES / name, 50000000)
        if digest(path) != pin:
            raise ValueError('patch archive changed')
        files.append(path)
        patch = name[11:-4]
        if patch not in ('007_xlibs', '010_xserver', '020_xfontlibs'):
            required.append(patch)
    if len(files) != 39 or len(required) != 35:
        raise ValueError('incomplete patch set')
    return files, required


def patch_image(work, sockets, report, deadline):
    run_id, pin = os.environ['LAB80_IMAGE'], os.environ['LAB80_SHA256']
    source = base_image(run_id, pin)
    files, required = patch_files()
    report.update(profile='8.0 amd64 syspatch 038 TCG', source_run=run_id, source_sha256=pin,
                  manifest=PATCH_PIN, installer={})
    (work / 'media').mkdir()
    cd = work / 'media/install.iso'
    report['iso'] = make_iso(cd, [*files, ROOT / 'tools/native/scope80-patch.sh'])
    disk = work / 'disk.raw'
    command('cp', '-c', str(source), str(disk))
    if disk.samefile(source) or digest(disk) != pin:
        raise ValueError('patch clone mismatch')
    disk.chmod(0o600)
    args = pc(sockets) + ['-nic', 'none', '-drive', f'file={disk},format=raw,if=none,id=target',
                          '-device', 'virtio-blk-pci,drive=target,bootindex=1',
                          *LAB.cdrom_arguments(work, scsi_media=True)]
    with guest(work, sockets, args, report['installer'], deadline) as (tty, qmp):
        boot(tty, qmp)
        tty.expect(b'Enter pathname of shell or RETURN for sh:', seconds=240)
        tty.send(b'\n')
        tty.expect(b'# ')
        output = shell(tty, '(set -e; fsck -p; mount -uw /; mount -a; mkdir /mnt2; '
                       'mount -t cd9660 -o ro /dev/cd0c /mnt2; /bin/sh /mnt2/scope80-patch.sh)', 1200)
        installed = output.split(b'\nPATCHES_BEGIN\n')[1].split(b'\nPATCHES_END\n')[0]
        if installed.decode('ascii').splitlines() != required:
            raise ValueError('unexpected patch inventory')
        report['installed'] = required
        kernel, = re.findall(rb'^NEW_KERNEL ([a-f0-9]{64})$', output, re.M)
        report['kernel'] = kernel.decode('ascii')
        tty.send(b'halt\n')
        tty.expect(b'The operating system has halted.', seconds=90)
    if digest(source) != pin or digest(cd) != report['iso'] or disk.stat().st_size != LAB.DISK_BYTES:
        raise ValueError('patch inputs or disk changed')
    disk.chmod(0o400)
    report['disk_sha256'] = digest(disk)


PRIVATE_SHA = '4c51af9986453d063f83c499ed106a12dd0f58cbea3069cf75c5b37a83931a4a'


PRIVACY_SHA = 'fd9e38c0a08f8273340dc5b8dfa672889e1775fd92a3631541463d2b1a80e110'


TRANSPORT_MATRIX_SHA = 'b58ab3ab08108ca839902893702657f08fe1437d509adb47de3e0ca54c55b61f'


def scope_profile(report):
    if report.get('mode') == 'access':
        return MATRIX.with_name('access.csv'), TRANSPORT_MATRIX_SHA, 'scope-access', 24
    if report.get('mode') == 'privacy':
        return MATRIX.with_name('privacy.csv'), PRIVACY_SHA, 'scope-privacy', 40
    if report.get('mode') == 'private':
        return MATRIX.with_name('private.csv'), PRIVATE_SHA, 'scope-private', 64
    return MATRIX, MATRIX_SHA, 'scope-clients', 48


def setup_scope(work, report):
    path, pin, _, _ = scope_profile(report)
    matrix = path.read_bytes()
    if hashlib.sha256(matrix).hexdigest() != pin:
        raise ValueError('scope matrix changed')
    data = work / 'data'
    profile = 'scope-private' if pin == PRIVATE_SHA else 'm1-reference'
    command('sh', 'tools/go.sh', 'run', './tools/dns-fixture', '--'+profile, str(data))
    zone = json.loads((data / 'fixture.json').read_bytes())
    if zone['profile'] != profile:
        raise ValueError('wrong fixture profile')
    files = ['secure.zone', 'private.zone', 'reverse.zone', 'anchor']
    if pin == TRANSPORT_MATRIX_SHA:
        (data / 'access').touch()
    if pin == PRIVATE_SHA:
        files.append('public.zone')
    for name in files:
        if zone['files_sha256'][name] != digest(data / name):
            raise ValueError('fixture digest mismatch')
    report['zones'] = zone
    if pin == PRIVACY_SHA:
        # Independently signed copy of the same RRsets, no private keys on disk.
        other = work / 'rotation'
        command('sh', 'tools/go.sh', 'run', './tools/dns-fixture', '--m1-reference', str(other))
        rotation = json.loads((other / 'fixture.json').read_bytes())
        for src, dst in [('secure.zone', 'next.zone'), ('anchor', 'next-anchor')]:
            shutil.copyfile(other / src, data / dst)
            if digest(data / dst) != rotation['files_sha256'][src]:
                raise ValueError('rotation fixture changed')
        if digest(data / 'anchor') == digest(data / 'next-anchor'):
            raise ValueError('unchanged anchor')
        report['rotation'] = rotation
        (data / 'clock').write_text(time.strftime('%Y%m%d%H%M%S', time.gmtime(time.time()+604800)))
        report['overlap_sha256'] = hashlib.sha256(
            (data / 'anchor').read_bytes() + (data / 'next-anchor').read_bytes()).hexdigest()
        (data / 'parent.zone').write_text(
            'test. 300 IN SOA ns.test. hostmaster.test. 1 300 300 600 60\n'
            'test. 300 IN NS ns.test.\nns.test. 300 IN A 10.58.3.2\n'
            'secure.test. 300 IN NS child.test.\nchild.test. 300 IN A 10.58.3.2\n')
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


def check_runtime(output, profile):
    _, fields = output.split(b'\nRUNTIME_BEGIN\n')
    inventory, hashes = fields.split(b'\nRUNTIME_FILES\n')
    if inventory.decode('ascii').splitlines() != profile['installed']:
        raise ValueError('boot patch inventory mismatch')
    lines = hashes.decode('ascii').splitlines()
    names = ['kernel', 'unbound', 'unbound-checkconf', 'unbound-control', 'nsd']
    pins = dict(zip(names, lines[1:], strict=True))
    if (lines[0] != 'GENERIC.MP#25'
            or any(not re.fullmatch('[0-9a-f]{64}', pin) for pin in pins.values())
            or pins['kernel'] != profile['kernel']
            or pins['unbound'] != '5199077c78d1b93453f331bb6f18dcc3d5803fe52847703bfba97caa70290b8f'
            or pins['unbound-checkconf'] != '567579d344617da8972748410d1f2e11f8c5c186f318056161f6d5a4490aa421'
            or pins['unbound-control'] != '594f732a13ec7e42b06864b23e7e19306ddf56edd3a93b594f1b60c443ed92a9'
            or pins['nsd'] != 'aa66532a0ab201ca55fdd189fdead5647ecd2b6fbf4dc1e8fad809e70df2121f'):
        raise ValueError('unexpected boot or resolver identity')
    return dict(pins, osversion=lines[0])


def configure(tty, role, profile):
    tty.expect(b'Enter pathname of shell or RETURN for sh:', seconds=240)
    tty.send(b'\n')
    tty.expect(b'# ')
    shell(tty, '(set -e; fsck -p; mount -uw /; mount -a; mkdir -p /mnt2; '
          'mount -t cd9660 -o ro /dev/cd0c /mnt2; /bin/sh /mnt2/scope80.sh ' + role + ')', 120)
    if profile:
        output = shell(tty, '(set -e; sha256 -C /var/db/kernel.SHA256 /bsd; echo RUNTIME_BEGIN; '
                       'syspatch -l; echo RUNTIME_FILES; sysctl -n kern.osversion; '
                       'sha256 -q /bsd /usr/sbin/unbound /usr/sbin/unbound-checkconf '
                       '/usr/sbin/unbound-control /usr/sbin/nsd)')
        return check_runtime(output, profile)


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


SENSORS = {'resolver': 'vio2', 'upstream': 'vio0'}
SOURCE = bytes((10, 58, 3, 1))
AUTHORITY = bytes((10, 58, 3, 2))
PLAIN_FILTER = '(udp or tcp) and port 53'


def start_sensors(guests, *, access=False):
    if access:
        path_filter = PLAIN_FILTER
    else:
        path_filter = 'ip and src host 10.58.3.1 and dst host 10.58.3.2'
        shell(guests['resolver'], "tcpdump -n -s 1600 -i vport0 -w /var/client.pcap 'port 15353' "
              '>/var/client.log 2>&1 </dev/null & listener=$!; sleep 1; '
              'kill -0 "$listener" || (cat /var/client.log; false)')
    for role, interface in SENSORS.items():
        command = (f"tcpdump -n -s 1600 -i {interface} -w /var/path.pcap '{path_filter}' "
                   '>/var/path.log 2>&1 </dev/null & sensor=$!; sleep 1; '
                   'kill -0 "$sensor" || (cat /var/path.log; false)')
        if access:
            command += f" && echo SENSOR_READY \"$sensor\" {interface} '{path_filter}'"
        shell(guests[role], command)


def sensor_export(output):
    # The interactive shell echoes its command. Only parse complete,
    # separately delimited records and verify the guest copy's digest.
    parts = output.split(b'\nEXPORT_BEGIN\n')
    if len(parts) != 2 or not parts[1].endswith(b'\nEXPORT_END'):
        raise ValueError('incomplete tcpdump export')
    sections = parts[1][:-len(b'\nEXPORT_END')].split(b'\nEXPORT_DATA\n')
    if len(sections) != 2:
        raise ValueError('invalid tcpdump export')
    log, payload = sections
    pin, data = payload.split(b'\n', 1)
    raw = bytes.fromhex(data.decode('ascii'))
    if len(raw) > 49152 or hashlib.sha256(raw).hexdigest().encode() != pin:
        raise ValueError('tcpdump digest or size mismatch')
    return log + b'\n', raw


def stop_sensors(work, guests, report):
    report['exports'] = {}
    roles = tuple(SENSORS) if report['mode'] == 'access' else (*SENSORS, 'listener')
    for role in roles:
        guest_role, path, pid, stem = (('resolver', 'client', 'listener', 'listener')
                                       if role == 'listener' else (role, 'path', 'sensor', 'native'))
        tty = guests[guest_role]
        stop = f'kill -INT "${pid}" && wait "${pid}"'
        if report['mode'] == 'access':
            stop += ' && echo SENSOR_STOPPED "$sensor"'
        shell(tty, stop)
        output = shell(tty, f'echo EXPORT_BEGIN && cat /var/{path}.log && echo EXPORT_DATA && '
                       f'sha256 -q /var/{path}.pcap && od -An -tx1 -v /var/{path}.pcap && echo EXPORT_END', 90)
        log, raw = sensor_export(output)
        report['exports'][role] = {name: hashlib.sha256(data).hexdigest()
                                   for name, data in (('log', log), ('pcap', raw))}
        for name, data in (('.log', log), ('.pcap', raw)):
            with (work / guest_role / (stem + name)).open('xb') as file:
                file.write(data)


def barriers(work):
    sizes = {role: (work / role / 'upstream.pcap').stat().st_size for role in SENSORS}
    for role in ('allowed', 'denied'):
        sizes[role] = (work / 'resolver' / (role+'.pcap')).stat().st_size
    return sizes


def client_payload(frame, role, access=False):
    # Fixed Ethernet fixture. Fail on fragmentation, extension headers
    # carrying DNS, and split/coalesced application messages.
    subnet = 1 if role == 'allowed' else 2
    if frame[12:14] == b'\x08\x06':
        return None
    if frame[12:14] == b'\x08\x00' and len(frame) >= 34:
        if (frame[14] != 0x45 or int.from_bytes(frame[20:22], 'big') & ~0x4000
                or int.from_bytes(frame[16:18], 'big') != len(frame)-14):
            raise ValueError('unexpected client IPv4 framing')
        protocol, start, family = frame[23], 34, '4'
        src, dst = frame[26:30], frame[30:34]
        client, listener = bytes([10, 58, subnet, 2]), bytes([10, 58, 1, 1])
    elif frame[12:14] == b'\x86\xdd' and len(frame) >= 64:
        if frame[14] >> 4 != 6 or int.from_bytes(frame[18:20], 'big') != len(frame)-54:
            raise ValueError('unexpected client IPv6 framing')
        protocol, start, family = frame[20], 54, '6'
        if ((protocol == 58 and frame[54] in (135, 136)) or
                (protocol == 0 and frame[54:64] == bytes.fromhex('3a000100050200008300'))):
            return None
        src, dst = frame[22:38], frame[38:54]
        client = struct.pack('!HH10xH', 0xfd58, subnet, 2)
        listener = struct.pack('!HH10xH', 0xfd58, 1, 1)
    else:
        raise ValueError('unknown client frame')
    if access:
        # The second source prefix on each link models VPN or WAN.
        other = (bytes([10, 58, subnet+3, 2]) if family == '4' else
                 struct.pack('!HH10xH', 0xfd58, subnet+3, 2))
        if other in (src, dst):
            client = other
            subnet += 3
    data = frame[start:]
    if protocol == 17 and len(data) >= 8 and int.from_bytes(data[4:6], 'big') == len(data):
        lane, payload = 'udp'+family, data[8:]
    elif protocol == 6 and len(data) >= 20 and 20 <= (data[12] >> 4)*4 <= len(data):
        lane, payload = 'tcp'+family, data[(data[12] >> 4)*4:]
        if not payload:
            if access:
                sport, dport = struct.unpack_from('!HH', data)
                if (src, dst, dport) == (client, listener, 8953) and data[13] == 2:
                    seq, = struct.unpack_from('!I', data, 4)
                    return lane, 'probe', sport, (subnet, (seq+1) % (1 << 32))
                if (src, dst, sport) == (listener, client, 8953) and data[13] == 20:
                    ack, = struct.unpack_from('!I', data, 8)
                    return lane, 'reset', dport, (subnet, ack)
                if 8953 in (sport, dport) and 15353 not in (sport, dport):
                    raise ValueError('unexpected control traffic')
            return None
    else:
        raise ValueError('unexpected transport')
    sport, dport = struct.unpack_from('!HH', data)
    if access:
        payload = (subnet, payload)
    if (src, dst, dport) == (client, listener, 15353) and sport:
        return lane, 'query', sport, payload
    if (src, dst, sport) == (listener, client, 15353) and dport:
        return lane, 'reply', dport, payload
    raise ValueError('wrong client path')


def check_control_pair(probe, reset, lane, prefix):
    control = 'tcp' + lane[-1]
    _, _, port, (_, ack) = probe
    if (not port or probe != (control, 'probe', port, (prefix, ack)) or
            reset != (control, 'reset', port, (prefix, ack))):
        raise ValueError('wrong control path')


# SYN, SYN-ACK, ACK, question, answer, then each FIN and its ACK.
CLIENT_TCP = ((0, 2), (1, 18), (0, 16), (0, 24), (1, 24), (0, 17), (1, 16), (1, 17), (0, 16))


def check_client_tcp(frames, lane):
    # Pinned client uses a fresh connection, one write and one reply.
    # Each caller has already validated the IP and transport header lengths.
    if len(frames) != len(CLIENT_TCP):
        raise ValueError('incomplete client TCP exchange')
    if lane == 'tcp4':
        family, protocol, start, endpoints = b'\x08\x00', 23, 34, '!4s4sHH'
    else:
        family, protocol, start, endpoints = b'\x86\xdd', 20, 54, '!16s16sHH'
    if any(frame[12:14] != family or frame[protocol] != 6 for frame in frames):
        raise ValueError('wrong client TCP transport')
    address = start+4-struct.calcsize(endpoints)
    client, resolver, port, service = struct.unpack_from(endpoints, frames[0], address)
    paths = [(client, resolver, port, service), (resolver, client, service, port)]
    seq = [0, 0]
    for frame, (side, flags) in zip(frames, CLIENT_TCP, strict=True):
        if struct.unpack_from(endpoints, frame, address) != paths[side]:
            raise ValueError('wrong client TCP endpoint')
        data = frame[start:]
        number, ack, offset, observed = struct.unpack_from('!IIBB', data, 4)
        length = len(data)-(offset >> 4)*4
        if flags & 2:
            seq[side] = number
        if (observed != flags or number != seq[side] or ack != seq[1-side] or
                (length > 0) != (flags == 24)):
            raise ValueError('unexpected client TCP sequence')
        seq[side] = (number+length+bool(flags & 3)) % 2**32


def check_client_link(work, report, role, records, size, *, access):
    peer, pin, _ = packet_records(work / role / (role+'.pcap'), 65536)
    if pin != report['captures'][role]['peer_sha256']:
        raise ValueError('client peer capture drift')
    traffic = [(pos, frame) for pos, frame in records if not link_setup(frame)]
    if [f for _, f in traffic] != [f for _, f in peer if not link_setup(f)]:
        raise ValueError('client link order mismatch')
    boundaries = {pos for pos, _ in records} | {size}
    windows = {}
    cursor = 0
    for row in report['observations']:
        start, end = row['before'][role], row['after'][role]
        if type(start) is not int or type(end) is not int or start not in boundaries or end not in boundaries:
            raise ValueError('partial client record')
        if row['role'] != role:
            continue
        window = []
        while cursor < len(traffic) and traffic[cursor][0] < end:
            pos, frame = traffic[cursor]
            if pos < start:
                raise ValueError('client traffic outside window')
            window.append(frame)
            cursor += 1
        # Only access cases start with a separate control SYN and reset.
        if access:
            window = window[2:]
        if row['lane'].startswith('tcp'):
            check_client_tcp(window, row['lane'])
        elif len(window) != 2:
            raise ValueError('unexpected UDP client window')
        windows[row['lane'], row['case']] = window
    if cursor != len(traffic):
        raise ValueError('trailing client traffic')
    return windows


def check_listener_frames(rows, windows, listener):
    # Each window already passed the link-level endpoint and transport
    # checks. Only resolver transmissions can differ due to offload.
    cursor = 0
    for i, row in enumerate(rows):
        lane = row['lane']
        frames = windows[lane, row['case']]
        end = row['end_us'] if row['case'] == 'close' else rows[i+1]['start_us']
        directions = [side for side, _ in CLIENT_TCP] if lane.startswith('tcp') else [0, 1]
        for outbound, frame in zip(directions, frames, strict=True):
            if cursor == len(listener):
                raise ValueError('missing listener frame')
            stamp, observed = listener[cursor]
            cursor += 1
            if not row['start_us']+2 < stamp < end-2:
                raise ValueError('listener frame outside case')
            if outbound:
                # Parse before locating checksums, even on ACK-only frames.
                client_payload(observed, row['role'])
                if link_setup(observed):
                    raise ValueError('unexpected listener setup frame')
                observed = frame_identity(observed)
                frame = frame_identity(frame)
            if observed != frame:
                raise ValueError('listener frame differs from client link')
    if cursor != len(listener):
        raise ValueError('trailing listener frames')


def check_client_paths(work, report):
    messages, windows = {}, {}
    access = report.get('mode') == 'access'
    paired = report.get('mode') in ('patched', 'private', 'privacy')
    for role in ('allowed', 'denied'):
        records, pin, size = packet_records(work / 'resolver' / (role+'.pcap'), 65536)
        if pin != report['captures'][role]['resolver_sha256']:
            raise ValueError('client capture drift')
        packets = [(offset, offset+16+len(f), p) for offset, f in records
                   if (p := client_payload(f, role, access)) is not None]
        if access or paired:
            windows.update(check_client_link(work, report, role, records, size, access=access))
        cursor, previous = 0, 24
        for row in report['observations']:
            start, end = row['before'][role], row['after'][role]
            if not previous <= start <= end <= size:
                raise ValueError('invalid client barrier')
            previous = end
            if row['role'] != role:
                continue
            if access:
                prefix = PREFIX[row['case']] if row['case'] in ('guest', 'wan', 'vpn') else PREFIX['lan']
                pair = packets[cursor:cursor+2]
                if len(pair) != 2 or any(not start <= a < b <= end for a, b, _ in pair):
                    raise ValueError('missing control probe')
                check_control_pair(pair[0][2], pair[1][2], row['lane'], prefix)
                cursor += 2
            port = None
            for kind in ('query', 'reply'):
                if cursor == len(packets):
                    raise ValueError('missing client message')
                first, last, (lane, direction, local, payload) = packets[cursor]
                cursor += 1
                if (not start <= first < last <= end or lane != row['lane'] or direction != kind
                        or (port is not None and local != port)):
                    raise ValueError('unexpected client path or order')
                port = local
                if access:
                    subnet, payload = payload
                    if subnet != prefix:
                        raise ValueError('wrong client prefix')
                if hashlib.sha256(payload).hexdigest() != row[kind+'_sha256']:
                    raise ValueError('client wire mismatch')
                messages[lane, row['case'], kind] = payload
            row['client_port'] = port
        if cursor != len(packets):
            raise ValueError('extra client message')
    if paired:
        listener, _, _ = read_sensor(work / 'resolver', 'listener', report['exports']['listener'])
        check_listener_frames(report['observations'], windows, listener)
    # Rebuild the analyzer's length-prefixed digest from the actual packets.
    hashes = {lane: hashlib.sha256() for lane in LANES}
    for row in report['observations']:
        lane = row['lane']
        for kind in ('query', 'reply'):
            data = messages[lane, row['case'], kind]
            hashes[lane].update(struct.pack('!I', len(data)) + data)
    if {lane: h.hexdigest() for lane, h in hashes.items()} != report['replay']['wire_sha256']:
        raise ValueError('analyzed messages differ from resolver capture')
    return messages


def warm_span(rows, *, access=False):
    # Charge the entire host interval from before the opening command
    # through the denied answer. No cross-guest timestamp subtraction.
    first, denied = ('vpn', 'guest') if access else ('open', 'deny-warm')
    spans = {}
    previous = 0
    opening = None
    for row in rows:
        if not previous <= row['start_ns'] < row['end_ns'] <= row['drained_ns']:
            raise ValueError('inconsistent host timing')
        previous = row['drained_ns']
        if row['case'] == first:
            if opening or row['lane'] in spans:
                raise ValueError('duplicate warm opening')
            opening = (row['lane'], row['start_ns'])
        if row['case'] == denied:
            if not opening or opening[0] != row['lane'] or row['lane'] in spans:
                raise ValueError('missing opening or duplicate denial')
            spans[row['lane']] = (row['end_ns']-opening[1]+999)//1000
            opening = None
    if opening or list(spans) != list(LANES):
        raise ValueError('incomplete warm observations')
    return spans


def datagram(frame, native):
    # This fixed pilot sends only IPv4 UDP to its two authorities. Exclude
    # reverse traffic and link setup only from the bidirectional QEMU view.
    if not native and frame[12:14] == b'\x08\x06':
        return None
    if not native and frame[12:14] == b'\x86\xdd' and len(frame) >= 64:
        # The guest link also performs IPv6 neighbor discovery and
        # multicast listener reports. Never skip arbitrary IPv6 traffic.
        if ((frame[20] == 58 and frame[54] in (135, 136)) or
                (frame[20] == 0 and frame[54:64] == bytes.fromhex('3a000100050200008300'))):
            return None
    if (len(frame) < 42 or frame[12:15] != b'\x08\x00\x45' or frame[23] != 17
            or int.from_bytes(frame[20:22], 'big') & ~0x4000
            or int.from_bytes(frame[16:18], 'big') != len(frame)-14
            or int.from_bytes(frame[38:40], 'big') != len(frame)-34):
        raise ValueError('unexpected upstream framing')
    if not native and frame[26:34] == AUTHORITY + SOURCE:
        return None
    if frame[26:34] != SOURCE + AUTHORITY or frame[34:36] == b'\0\0':
        raise ValueError('unexpected upstream endpoint')
    # Offloaded checksums can differ between guest and virtual link.
    return frame[34:38] + frame[42:]


def upstream_question(name, kind):
    labels = b''.join(bytes([len(x)]) + x.encode('ascii') for x in name.split('.'))
    return labels + struct.pack('!HH', kind, 1)


def expected_questions(case):
    return Counter(question_sequence(case))


def question_sequence(case):
    if case['client'] == 'denied':
        return []
    # Compare the complete fixed Unbound 1.26.1 profile except source
    # port and transaction ID. Keep both in cross-sensor comparisons.
    def question(port, flags, name, kind):
        return (struct.pack('!6H', port, flags, 1, 0, 0, 1) + upstream_question(name, kind)
                + bytes.fromhex('00002904d0000080000000'))
    default = case['default_upstream'] == 'observe'
    if case['default_upstream'] == 'recursive':
        # Full wire equality includes an empty OPT, even when the client
        # supplies ECS. The parent must never receive the full host name.
        requests = [question(15454, 0x10, 'secure.test.', 1),
                    question(15454, 0x10, 'child.test.', 1),
                    question(15454, 0x10, 'child.test.', 28),
                    question(53, 0x10, case['qname'], 1)]
        attempts = 6 if case['rcode'] in ('STALE', 'EXPIRED') else 1
        return requests + [question(53, 0x10, 'secure.test.', 48)] * attempts
    kind = {'A': 1, 'AAAA': 28, 'PTR': 12}[case['qtype']]
    requests = [question(15454 if default else 15455, 0x100 if default else 0x10,
                         case['qname'], kind)]
    if case['case'] == 'open':
        requests.append(question(15454, 0x110, 'secure.test.', 48))
    elif case['rcode'] == 'NODATA':
        requests *= 2
    elif case['rcode'] == 'CNAME':
        requests.extend([question(15454, 0x100, 'target.public.test.', 1)] * 2)
    elif case['rcode'] == 'SERVFAIL':
        retry = question(15454, 0x110, case['qname'], 1)
        requests.extend([retry, question(15454, 0x110, case['qname'], 43)] + [retry]*10)
    return requests


def unsigned_private_reply(case, name):
    # Pinned zero-TTL NSD fixture. Check the full response except the
    # transaction ID, including compression, NS and glue records and empty OPT.
    reverse = name.endswith('.100.51.198.in-addr.arpa.')
    local = reverse or name.endswith('.home.arpa.')
    zone = '100.51.198.in-addr.arpa.' if reverse else 'home.arpa.' if local else 'public.test.'
    alias = case['rcode'] == 'CNAME' and name == case['qname']
    kind = {'A': 1, 'AAAA': 28, 'PTR': 12}[case['qtype']]
    question = upstream_question(name, kind)

    def pointer(offset):
        return struct.pack('!H', 0xc000 | offset)

    suffix = pointer(12+question.index(upstream_question(zone, kind)))
    header = struct.pack('!5H', 0x8400 if local else 0x8500, 1, 2 if alias else 1, 1, 2)
    wire = b'\0\0' + header + question  # include ID space for compression offsets

    def rr(owner, rrtype, data):
        return owner + struct.pack('!HHIH', rrtype, 1, 0, len(data)) + data

    opt = bytes.fromhex('00002904d0000080000000')
    if case['rcode'] == 'NXDOMAIN':
        soa = b'\x02ns'+suffix+b'\x0ahostmaster'+suffix+struct.pack('!5I', 2026100801, 60, 60, 86400, 0)
        return bytes.fromhex('84030001000000010001') + question + rr(suffix, 6, soa) + opt

    owner = pointer(12)
    if alias:
        target = b'\x06target'+suffix
        wire += rr(owner, 5, target)
        owner = pointer(len(wire)-len(target))
    if reverse:
        # The PTR target shares the arpa suffix with the question.
        target = b'\x06load01\x04home'+pointer(12+question.index(b'\x04arpa\0'))
    else:
        target = ipaddress.ip_address(case['rdata']).packed
    wire += rr(owner, kind, target)
    server = b'\x02ns'+suffix
    wire += rr(suffix, 2, server)
    ns = pointer(len(wire)-len(server))
    wire += rr(ns, 1, ipaddress.ip_address('198.51.100.53' if local else '192.0.2.53').packed)
    return wire[2:] + opt


def forward_exchanges(records, rows, cases, role, signed):
    # attribute() checked the outgoing multiset. Also require the observed
    # order of serial attempts, including the DS lookup. No reply
    # may cross a case boundary or appear in a quiet window.
    packets = [(pos, f) for pos, f in records if f[12:14] == b'\x08\x00']
    cursor = 0
    pairs = []
    for row, case in zip(rows, cases * len(LANES), strict=True):
        low, high = row['before'][role], row['after'][role]
        for attempt, request in enumerate(question_sequence(case)):
            if cursor+2 > len(packets):
                raise ValueError('missing forwarding authority exchange')
            (start, query), (end, reply) = packets[cursor:cursor+2]
            cursor += 2
            if not low <= start < end or end+16+len(reply) > high:
                raise ValueError('forwarding authority exchange outside case')
            if query[36:38]+query[44:] != request:
                raise ValueError('unexpected forwarding request order')
            question = query[54:-11]
            if (query[26:30] != SOURCE or reply[26:30] != AUTHORITY or
                    reply[34:38] != query[36:38]+query[34:36] or reply[42:44] != query[42:44]):
                raise ValueError('unmatched forwarding authority reply')
            name = case['qname']
            if case['rcode'] == 'CNAME' and attempt:
                name = 'target.public.test.'
            if name.endswith('.secure.test.'):
                expected = signed.get(question)
            else:
                expected = unsigned_private_reply(case, name)
            if not expected or not reply[54:].startswith(question) or reply[44:] != expected:
                raise ValueError('unexpected forwarding authority reply')
            pairs.append((query, reply))
    if cursor != len(packets):
        raise ValueError('extra forwarding authority traffic')
    return pairs


# Exact NSD parent responses after the echoed question, before the OPT.
# The delegation includes glue. child.test. has A and a negative AAAA.
REFERRAL = upstream_question('secure.test.', 1)
CHILD_A = upstream_question('child.test.', 1)
CHILD_AAAA = upstream_question('child.test.', 28)
HOST_A = upstream_question('load01.secure.test.', 1)
ZONE_KEY = upstream_question('secure.test.', 48)
PARENT_REPLIES = {
    REFERRAL: ('80000001000000010002', 'c00c000200010000012c0008056368696c64c013'
               'c029000100010000012c00040a3a0302'),
    CHILD_A: ('84000001000100010002', 'c00c000100010000012c00040a3a0302c012000200010000012c'
              '0005026e73c012c038000100010000012c00040a3a0302'),
    CHILD_AAAA: ('84000001000000010001', 'c012000600010000003c0026026e73c0120a686f73746d6173746572'
                 'c012000000010000012c0000012c000002580000003c'),
}


def signed_replies(work, report, rotated=False, *, forwarding=False):
    # Render only the pinned fixture records. The Go analyzer separately
    # verifies client answers and the child A during both trust faults.
    def read(name):
        raw = access_evidence_bytes(work / 'data' / name)
        if hashlib.sha256(raw).hexdigest() != report['inputs'][name]:
            raise ValueError('changed signed fixture')
        return raw.decode('ascii')

    zone = read('next.zone' if rotated else 'secure.zone').splitlines()
    anchor = read('next-anchor' if rotated else 'anchor').strip()
    if (len(anchor.split()) != 8 or not anchor.startswith('secure.test. 3600 IN DNSKEY 257 3 15 ') or
            zone.count(anchor) != 1):
        raise ValueError('fixture DNSKEY differs from anchor')
    key = base64.b64decode(anchor.split()[-1], validate=True)
    if len(key) != 32:
        raise ValueError('invalid fixture DNSKEY')

    def signed(owner, name, kind, code, data):
        prefix = f'{name} 3600 IN RRSIG {kind} 15 '
        fields, = [line[len(prefix):].split() for line in zone if line.startswith(prefix)]
        labels, ttl, expires, starts, tag, signer, signature = fields
        if signer != 'secure.test.' or ttl != '3600' or labels != str(name.count('.')):
            raise ValueError('unexpected fixture signature fields')
        times = [calendar.timegm(time.strptime(t, '%Y%m%d%H%M%S')) for t in (expires, starts)]
        if not all(0 <= t < 2**32 for t in times) or not 0 <= int(tag) < 2**16:
            raise ValueError('invalid fixture signature time or key tag')
        sig = struct.pack('!HBBIIIH', code, 15, int(labels), 3600, *times, int(tag))
        sig += b'\x06secure\x04test\0' + base64.b64decode(signature, validate=True)
        if len(sig) != 95:
            raise ValueError('invalid fixture signature length')

        def rr(number, body):
            return struct.pack('!HHHIH', 0xc000 | owner, number, 1, 3600, len(body)) + body

        return rr(code, data) + rr(46, sig)

    opt = bytes.fromhex('00002904d0000080000000')
    dnskey = ZONE_KEY + signed(12, 'secure.test.', 'DNSKEY', 48, b'\x01\x01\x03\x0f'+key) + opt
    if forwarding:
        # The forwarder requests recursion. NSD echoes RD even on
        # retries with CD. The pinned signed A owners are one label
        # below secure.test. The NS target follows the A and RRSIG.
        replies = {ZONE_KEY: bytes.fromhex('85000001000200000001') + dnskey}
        hosts = {'load01': '192.0.2.1', 'load03': '192.0.2.3'}
        if report['mode'] == 'private':
            hosts.update(local='10.58.4.9', office='10.58.4.9')
            question = upstream_question('local.secure.test.', 43)
            soa = (b'\x02ns\xc0\x12\x0ahostmaster\xc0\x12' +
                   struct.pack('!5I', 2026100801, 60, 60, 86400, 3600))
            nsec = b'\x02ns\x06secure\x04test\0'+bytes.fromhex('0006400000000003')
            replies[question] = (bytes.fromhex('85000001000000040001') + question +
                                 signed(18, 'secure.test.', 'SOA', 6, soa) +
                                 signed(12, 'local.secure.test.', 'NSEC', 47, nsec) + opt)
        else:
            hosts['load02'] = '192.0.2.2'
        for label, address in hosts.items():
            name = label+'.secure.test.'
            question = upstream_question(name, 1)
            if zone.count(f'{name} 3600 IN A {address}') != 1:
                raise ValueError('unexpected forwarding address')
            suffix = 13+len(label)
            wire = bytes.fromhex('85000001000200020003')+question
            wire += signed(12, name, 'A', 1, ipaddress.ip_address(address).packed)
            ns_offset = 2+len(wire)+12
            wire += signed(suffix, 'secure.test.', 'NS', 2, b'\x02ns'+struct.pack('!H', 0xc000 | suffix))
            wire += signed(ns_offset, 'ns.secure.test.', 'A', 1, bytes([192, 0, 2, 53]))
            replies[question] = wire+opt
        return replies
    replies = {q: bytes.fromhex(header)+q+bytes.fromhex(body)+opt
               for q, (header, body) in PARENT_REPLIES.items()}
    replies[ZONE_KEY] = bytes.fromhex('84000001000200000001') + dnskey
    # Compression pointers refer to the question, its zone suffix and
    # the ns label in the authority section of the fixed A response.
    replies[HOST_A] = (bytes.fromhex('84000001000200020003') + HOST_A +
                       signed(12, 'load01.secure.test.', 'A', 1, bytes([192, 0, 2, 1])) +
                       signed(19, 'secure.test.', 'NS', 2, b'\x02ns\xc0\x13') +
                       signed(171, 'ns.secure.test.', 'A', 1, bytes([192, 0, 2, 53])) + opt)
    return replies


def privacy_exchanges(records, rows, role, generations):
    # attribute() checks the full request inventory, ports and empty OPT.
    # Opposite directions can interleave differently at each capture.
    packets = [(pos, f) for pos, f in records if f[12:14] == b'\x08\x00']
    cursor = 0
    windows = []
    for row in rows:
        low, high = row['before'][role], row['after'][role]
        expected = generations[0] if row['case'] in ('open', 'overlap') else generations[1]
        requests, replies = [], []
        pending = {}
        complete = set()
        used = set()
        while cursor < len(packets) and packets[cursor][0] < high:
            pos, frame = packets[cursor]
            cursor += 1
            if pos < low or pos+16+len(frame) > high:
                raise ValueError('recursive exchange outside case')
            if frame[26:30] == SOURCE:
                question = frame[54:-11]
                key = frame[34:38]+frame[42:44]
                if (question not in expected or key in used or question in pending.values() or
                        (question != REFERRAL and REFERRAL not in complete) or
                        (question == ZONE_KEY and HOST_A not in complete) or
                        (question == CHILD_AAAA and CHILD_A not in complete)):
                    raise ValueError('ambiguous or premature recursive request')
                used.add(key)
                pending[key] = question
                requests.append(frame)
            else:
                key = frame[36:38]+frame[34:36]+frame[42:44]
                question = pending.pop(key, None)
                if question is None or frame[44:] != expected[question]:
                    raise ValueError('unmatched recursive authority reply')
                complete.add(question)
                replies.append(frame)
        if pending:
            raise ValueError('incomplete recursive exchange')
        windows.append((requests, replies))
    if cursor != len(packets):
        raise ValueError('extra recursive traffic')
    return windows


def authority_answers(records, rows, cases):
    # Keep the actual NSD response that supplied the filtered RRset.
    # Match the reverse UDP tuple, ID and question on the same link.
    answers = {}
    for row, case in zip(rows, cases * len(LANES), strict=True):
        if case['rcode'] not in ('NODATA', 'CNAME', 'SERVFAIL', 'STALE', 'EXPIRED'):
            continue
        first, last = row['before']['resolver'], row['after']['resolver']
        primary = upstream_question(case['qname'], {'A': 1, 'AAAA': 28}[case['qtype']])
        pending = set()
        replies = []
        for offset, frame in records:
            if not first <= offset < last or frame[12:14] != b'\x08\x00':
                continue
            if offset+16+len(frame) > last:
                raise ValueError('partial authority exchange')
            packet = datagram(frame, False)
            if packet is not None:
                if packet[16:-11] == primary:
                    if packet[:6] in pending:
                        raise ValueError('ambiguous authority request')
                    pending.add(packet[:6])
            else:
                wire = frame[42:]
                if wire[12:12+len(primary)] != primary:
                    continue
                key = frame[36:38]+frame[34:36]+wire[:2]
                if key not in pending:
                    raise ValueError('unmatched authority reply')
                pending.remove(key)
                replies.append(wire)
        if pending or not replies or any(w[2:] != replies[0][2:] for w in replies):
            raise ValueError('missing or inconsistent authority answers')
        answers[row['lane']+'-'+case['case']+'.authority'] = replies[0]
    return answers


def attribute(records, size, observations, cases, role):
    # Associate complete file records with host barriers. No conversion
    # between independent guest clocks or emulated QEMU timestamps.
    traffic = {}
    previous = 24
    schedule = ((lane, case) for lane in LANES for case in cases)
    outgoing = [(offset, len(frame)+16, p) for offset, frame in records
                if (p := datagram(frame, False)) is not None]
    for row, (lane, case) in zip(observations, schedule, strict=True):
        start, end = row['before'][role], row['after'][role]
        if ((row['lane'], row['case'], row['role']) != (lane, case['case'], case['client'])
                or not previous <= start <= end <= size):
            raise ValueError('invalid observation barrier')
        seen = Counter()
        for offset, length, packet in outgoing:
            if not start <= offset < end:
                continue
            if offset + length > end:
                raise ValueError('partial datagram at barrier')
            seen[packet] += 1
        observed = Counter(p[2:4] + p[6:] for p in seen.elements())
        if observed != expected_questions(case):
            raise ValueError(f'unexpected upstream questions for {lane} {case["case"]}')
        traffic[lane, case['case']] = seen
        previous = end
    if sum(c.total() for c in traffic.values()) != len(outgoing):
        raise ValueError('upstream traffic outside case barriers')
    return traffic


def read_sensor(root, stem, expected):
    with (root / (stem+'.log')).open('rb') as file:
        log = file.read(8193)
    drops = [line for line in log.splitlines() if b'dropped by kernel' in line]
    if len(log) > 8192 or drops != [b'0 packets dropped by kernel']:
        raise ValueError('missing, nonzero or ambiguous tcpdump loss')
    native, pin, _ = packet_records(root / (stem+'.pcap'), 1600, timed=True)
    log_pin = hashlib.sha256(log).hexdigest()
    if expected != {'log': log_pin, 'pcap': pin}:
        raise ValueError('native export changed')
    return native, pin, log_pin


def check_upstream_frames(records, size, native, rows, role):
    boundaries = {offset for offset, _ in records} | {size}
    for row in rows:
        for edge in ('before', 'after'):
            offset = row[edge][role]
            if type(offset) is not int or offset not in boundaries:
                raise ValueError('invalid upstream record boundary')
    # All three patched fixtures preserve even the upstream checksums.
    questions = [frame for _, frame in records if datagram(frame, False) is not None]
    if questions != [frame for _, frame in native]:
        raise ValueError('unexpected native upstream frame sequence')


def verify_dnskeys(work, report, exchanges):
    # Matched replies differ only in transaction ID within each generation.
    # Verify each distinct normalized response once at the real run time.
    recursive = report['mode'] == 'privacy'
    if recursive:
        replies = (frame for _, window in exchanges for frame in window)
        expected = [('anchor', 8), ('next-anchor', 64)]
    else:
        replies = (frame for _, frame in exchanges)
        expected = [('anchor', 4)]
    keys = Counter(b'\0\0'+frame[44:] for frame in replies if frame[54:].startswith(ZONE_KEY))
    # First appearance follows the matched opening and rotation sequence.
    if list(keys.values()) != [count for _, count in expected]:
        raise ValueError('unexpected DNSKEY generation inventory')
    receipts = {}
    start, end = report['interval']
    for wire, (anchor, count) in zip(keys, expected, strict=True):
        pin = report['inputs'][anchor]
        digest = hashlib.sha256(wire).hexdigest()
        result = command('sh', 'tools/go.sh', 'run', './tools/m1-campaign-analysis',
                         'scope-dnskey', 'recursive' if recursive else 'forward',
                         str(work / 'data' / anchor), pin, start, end, data=wire)
        if result != digest.encode()+b'\n':
            raise ValueError('DNSKEY verification receipt mismatch')
        receipts[anchor] = {'anchor_sha256': pin, 'normalized_sha256': digest, 'replies': count}
    return receipts


def verify_signed_answers(work, report, exchanges, generations):
    # Each template already matched the exact response on both links.
    # Count repetitions before verifying each distinct signed message.
    mode = report['mode']
    if mode == 'privacy':
        replies = (frame for _, window in exchanges for frame in window)
        expected = [{HOST_A: 8}, {HOST_A: 24}]
    else:
        replies = (frame for _, frame in exchanges)
        inventory = {HOST_A: 4, upstream_question('load03.secure.test.', 1): 4}
        if mode == 'private':
            inventory[upstream_question('local.secure.test.', 1)] = 48
            inventory[upstream_question('local.secure.test.', 43)] = 4
            inventory[upstream_question('office.secure.test.', 1)] = 4
        else:
            inventory[upstream_question('load02.secure.test.', 1)] = 4
        expected = [inventory]
    counts = Counter(frame[44:] for frame in replies)
    start, end = report['interval']
    receipts = {}
    for i, (templates, inventory) in enumerate(zip(generations, expected, strict=True)):
        anchor = 'next-anchor' if i else 'anchor'
        answers = {q: wire for q, wire in templates.items() if q != ZONE_KEY and q not in PARENT_REPLIES}
        if {q: counts[wire] for q, wire in answers.items()} != inventory:
            raise ValueError('unexpected signed answer inventory')
        pin = report['inputs'][anchor]
        verified = {}
        for wire in answers.values():
            normalized = b'\0\0'+wire
            digest = hashlib.sha256(normalized).hexdigest()
            result = command('sh', 'tools/go.sh', 'run', './tools/m1-campaign-analysis',
                             'scope-signed', mode, str(work / 'data' / anchor), pin, start, end, data=normalized)
            if result != digest.encode()+b'\n':
                raise ValueError('signed answer verification receipt mismatch')
            verified[digest] = counts[wire]
        receipts[anchor] = {'anchor_sha256': pin, 'replies_by_sha256': verified}
    return receipts


def check_sensors(work, report, cases):
    views = []
    exchanges = []
    if report.get('mode') == 'privacy':
        generations = [signed_replies(work, report, rotated) for rotated in (False, True)]
    elif report.get('mode') in ('patched', 'private'):
        generations = [signed_replies(work, report, forwarding=True)]
    for role in SENSORS:
        root = work / role
        native, pin, log_pin = read_sensor(root, 'native', report['exports'][role])
        if role == 'resolver':
            outbound = native
        else:
            ingress = native
        records, link, size = packet_records(root / 'upstream.pcap', 65536)
        field = 'resolver_sha256' if role == 'resolver' else 'peer_sha256'
        if report['captures']['upstream'][field] != link:
            raise ValueError('link capture changed')
        if report.get('mode') in ('patched', 'private', 'privacy'):
            check_upstream_frames(records, size, native, report['observations'], role)
        traffic = attribute(records, size, report['observations'], cases, role)
        if report.get('mode') in ('patched', 'private'):
            exchanges.append(forward_exchanges(records, report['observations'], cases, role, generations[0]))
        elif report.get('mode') == 'privacy':
            exchanges.append(privacy_exchanges(records, report['observations'], role, generations))
        assigned = sum(traffic.values(), Counter())
        if assigned != Counter(datagram(f, True) for _, f in native):
            raise ValueError('unmatched native upstream traffic')
        views.append(traffic)
        report.setdefault('sensors', {})[role] = {
            'pcap_sha256': pin, 'log_sha256': log_pin,
            'kernel_drops': 0, 'datagrams': len(native)}
    if exchanges and exchanges[0] != exchanges[1]:
        raise ValueError('authority exchanges disagree')
    if views[0] != views[1]:
        raise ValueError('per-case observations differ across link')
    if exchanges:
        report['dnskeys'] = verify_dnskeys(work, report, exchanges[0])
        report['signed_answers'] = verify_signed_answers(work, report, exchanges[0], generations)
    return views[0], outbound, ingress


def cache_entry(raw, cold, signature):
    # Stock 8.0 dump_cache format, synthetic fixture only. Require a
    # secure single-answer message referencing the secure signed RRset.
    lines = raw.decode('ascii').splitlines()
    markers = ['START_RRSET_CACHE', 'END_RRSET_CACHE', 'START_MSG_CACHE', 'END_MSG_CACHE', 'EOF']
    if cold:
        if lines != markers:
            raise ValueError('nonempty cold cache')
        return None
    if ([line for line in lines if line in markers] != markers or lines[-1] != 'EOF'
            or lines[0] != markers[0] or lines[-2] != markers[-2]
            or lines.index(markers[1])+1 != lines.index(markers[2])
            or b'load02.secure.test.' in raw.lower()):
        raise ValueError('invalid cache boundaries or cold name cached')
    rr = [line.split() for line in lines[1:lines.index('END_RRSET_CACHE')]]
    msg = [line.split() for line in lines[lines.index('START_MSG_CACHE')+1:-2]]
    name = 'load01.secure.test.'
    indices = [i for i, fields in enumerate(rr) if fields[:1] == [name]]
    messages = [i for i, fields in enumerate(msg) if name in fields]
    if (len(indices) != 2 or indices[0] < 1 or indices[1] != indices[0]+1
            or len(messages) != 2 or messages[1] != messages[0]+1):
        raise ValueError('missing or duplicate cached opening')
    header, answer, sig = rr[indices[0]-1:indices[1]+1]
    entry, ref = msg[messages[0]:messages[1]+1]
    if (len(header) != 6 or header[0] != ';rrset' or header[2:] != ['1', '1', '11', '5']
            or answer[2:] != ['IN', 'A', '192.0.2.1']
            or sig[2:13] != signature or len(signature) != 11
            or entry[:6] != ['msg', name, 'IN', 'A', '33152', '1']
            or entry[7:] != ['5', '1', '0', '0', '-1']
            or ref != [name, 'IN', 'A', '0']):
        raise ValueError('unexpected opening cache data')
    ttls = tuple(int(value) for value in (header[1], answer[1], sig[1], entry[6]))
    if min(ttls) <= 0 or max(ttls) > 3600:
        raise ValueError('invalid cache TTL')
    return ttls


ACCESS_COLD = {'before': 'cold', 'fault': 'fault-cold', 'after': 'recovery-cold'}
ACCESS_WARM = ('vpn', 'guest', 'wan')
SCOPE_CACHE = ('cold', 'open', 'deny-warm', 'deny-cold')


def signed_cache_records(work, report, zone_lines, signature):
    # Both access and recursive openings use the original signed zone.
    # Keep the A record first for the four opening TTL readings.
    anchor = work / 'data/anchor'
    with anchor.open('rb') as stream:
        raw = stream.read(513)
    key, = [line.split() for line in zone_lines if line.startswith('secure.test. 3600 IN DNSKEY ')]
    key_sig, = [line.split()[2:] for line in zone_lines if line.startswith('secure.test. 3600 IN RRSIG DNSKEY ')]
    if (len(raw) > 512 or hashlib.sha256(raw).hexdigest() != report['inputs']['anchor'] or
            raw.decode('ascii').split() != key or
            len(key) != 8 or key[4:7] != ['257', '3', '15'] or len(key_sig) != 11 or
            len(signature) != 11 or key_sig[8] != signature[8]):
        raise ValueError('unexpected cache trust inputs')
    return {
        'load01.secure.test.': (['IN', 'A', '192.0.2.1'], signature, '11', '5'),
        'secure.test.': (key[2:], key_sig, '8', '0'),
    }


def warm_cache(raw, records, recursive=False):
    # Stock 8.0 can enumerate the two caches independently. Match by
    # owner and type (the delegation and DNSKEY share an owner).
    lines = raw.decode('ascii').splitlines()
    end = 13 if recursive else 7
    if (len(lines) != (23 if recursive else 15) or lines[0] != 'START_RRSET_CACHE' or
            lines[end:end+2] != ['END_RRSET_CACHE', 'START_MSG_CACHE'] or lines[-2:] != ['END_MSG_CACHE', 'EOF']):
        raise ValueError('unexpected warm cache layout')
    rr = [line.split() for line in lines[1:end]]
    msg = [line.split() for line in lines[end+2:-2]]
    rrsets, messages = {}, {}
    i = 0
    while i < len(rr):
        header = rr[i]
        if len(header) != 6 or header[3] not in ('0', '1'):
            raise ValueError('invalid cache header')
        group = rr[i:i+2+int(header[3])]
        if len(group) != 2+int(header[3]) or len(group[1]) < 4:
            raise ValueError('incomplete cache RRset')
        key = group[1][0], group[1][3]
        if key in rrsets:
            raise ValueError('duplicate cache RRset')
        rrsets[key] = group
        i += len(group)
    for i in range(0, len(msg), 2):
        entry, ref = msg[i:i+2]
        if len(entry) != 12 or (entry[1], entry[3]) in messages:
            raise ValueError('invalid cache message')
        messages[entry[1], entry[3]] = entry, ref

    ttls = []

    def ttl(value, limit):
        if not re.fullmatch(r'[1-9][0-9]{0,3}', value) or int(value) > limit:
            raise ValueError('invalid warm cache TTL')
        ttls.append(int(value))

    for name, (data, signature, trust, security) in records.items():
        group = rrsets.pop((name, data[1]), [])
        message = messages.pop((name, data[1]), None)
        if len(group) != 3 or not message or not group[2]:
            raise ValueError('missing signed cache entry')
        header, answer, sig = group
        entry, ref = message
        tag = signature[8]
        annotated = data + [';{id', '=', tag, '(ksk),', 'size', '=', '256b}']
        if (header[0] != ';rrset' or header[2:] != ['1', '1', trust, security] or
                (answer[2:] != data and not (data[1] == 'DNSKEY' and answer[2:] == annotated)) or
                sig[0] != name or sig[2:] not in (signature, signature+[';{id', '=', tag+'}']) or
                entry[:6] != ['msg', name, 'IN', data[1], '32896' if recursive else '33152', '1'] or
                entry[7:] != [security, '1', '0', '0', '-1'] or ref != [name, 'IN', data[1], '0']):
            raise ValueError('unexpected warm cache record')
        for value in (header[1], answer[1], sig[1], entry[6]):
            ttl(value, 3600)
    if recursive:
        for name, data, trust, limit in [
                ('child.test.', 'IN A 10.58.3.2', '8', 300),
                ('secure.test.', 'IN NS child.test.', '2', 300),
                ('test.', 'IN SOA ns.test. hostmaster.test. 1 300 300 600 60', '7', 60)]:
            group = rrsets.pop((name, data.split()[1]), [])
            if len(group) != 2:
                raise ValueError('missing delegation cache entry')
            header, answer = group
            if header[0] != ';rrset' or header[2:] != ['1', '0', trust, '0'] or answer[2:] != data.split():
                raise ValueError('unexpected delegation cache entry')
            ttl(header[1], limit)
            ttl(answer[1], limit)
        entry, ref = messages.pop(('child.test.', 'AAAA'), ([], []))
        if (entry[:6] != ['msg', 'child.test.', 'IN', 'AAAA', '32896', '1'] or
                entry[7:] != ['0', '0', '1', '0', '-1'] or ref != ['test.', 'IN', 'SOA', '4']):
            raise ValueError('unexpected negative cache message')
        ttl(entry[6], 60)
    if rrsets or messages:
        raise ValueError('unexpected warm cache inventory')
    return tuple(ttls)


def verify_cache(work, report):
    zone = work / 'data/secure.zone'
    access = report.get('mode') == 'access'
    privacy = report.get('mode') == 'privacy'
    strict = report.get('mode') in ('access', 'privacy', 'patched', 'private')
    zone_bytes = access_evidence_bytes(zone) if strict else zone.read_bytes()
    if hashlib.sha256(zone_bytes).hexdigest() != report['inputs']['secure.zone']:
        raise ValueError('signed zone changed')
    zone_lines = zone_bytes.decode('ascii').splitlines()
    signature, = [line.split()[2:] for line in zone_lines
                  if line.startswith('load01.secure.test. 3600 IN RRSIG A ')]
    stages = (*ACCESS_COLD.values(), *ACCESS_WARM) if access else SCOPE_CACHE
    if strict:
        records = signed_cache_records(work, report, zone_lines, signature)
        if set(report['cache']) != {f'{lane}-{stage}.cache' for lane in LANES for stage in stages}:
            raise ValueError('unexpected cache inventory')
    result = {}
    for lane in LANES:
        result[lane] = {}
        previous = None
        for stage in stages:
            name = f'{lane}-{stage}.cache'
            path = work / 'resolver' / name
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError('expected regular cache export')
            with path.open('rb') as file:
                raw = file.read(16385)
            if len(raw) > 16384 or hashlib.sha256(raw).hexdigest() != report['cache'][name]:
                raise ValueError('cache export changed or oversized')
            if strict and stage not in ACCESS_COLD.values():
                current = warm_cache(raw, records, privacy)
            else:
                current = cache_entry(raw, stage in ACCESS_COLD.values(), signature)
            if stage == 'vpn' and min(current) < report['replay']['minimum_opening_ttl_s']:
                raise ValueError('insufficient VPN cache lifetime')
            if previous and any(a < b for a, b in zip(previous, current)):
                raise ValueError('cached record refreshed')
            if current:
                result[lane][stage] = min(current if access else current[:4])
            previous = current
    report['cache_min_ttl_s'] = result


def timeline(rows, listener, outbound, traffic):
    # One resolver clock for all boundaries and packets. PCAP and
    # UnixMicro truncate to microseconds. Charge one tick at each edge.
    lines = ['transport,case,start_us,query_us,reply_us,end_us,query_sha256,reply_sha256']
    cursor = 0
    previous = 0
    remaining = Counter((stamp, datagram(frame, True)) for stamp, frame in outbound)
    for i, row in enumerate(rows):
        lane, case = row['lane'], row['case']
        start = row['start_us']
        end = row['end_us'] if case == 'close' else rows[i+1]['start_us']
        if not previous <= start < end:
            raise ValueError('resolver clock regression')
        previous = end
        times = []
        for kind in ('query', 'reply'):
            while cursor < len(listener):
                stamp, frame = listener[cursor]
                cursor += 1
                packet = client_payload(frame, row['role'])
                if packet is None:
                    continue
                if (packet[:3] != (lane, kind, row['client_port'])
                        or hashlib.sha256(packet[3]).hexdigest() != row[kind+'_sha256']):
                    raise ValueError('listener payload mismatch')
                times.append(stamp)
                break
            else:
                raise ValueError('missing listener message')
        query, reply = times
        if query <= start+2 or query+2 >= reply or reply+2 >= end:
            raise ValueError('ambiguous resolver timing')
        seen = Counter()
        for key, count in list(remaining.items()):
            stamp, packet = key
            if query+2 < stamp < reply-2:
                seen[packet] += count
                del remaining[key]
        if seen != traffic[lane, case]:
            raise ValueError('upstream outside resolver exchange')
        lines.append(f"{lane},{case},{start},{query},{reply},{end},{row['query_sha256']},{row['reply_sha256']}")
    if remaining or any(client_payload(f, rows[-1]['role']) for _, f in listener[cursor:]):
        raise ValueError('unassigned resolver traffic')
    return ('\n'.join(lines)+'\n').encode('ascii')


def analyzer_args(work, report):
    analyzer = scope_profile(report)[2]
    if analyzer == 'scope-privacy':
        return [analyzer, str(work / 'data/next-anchor'), report['inputs']['next-anchor']]
    return [analyzer]


def resolver_log_entries(lines, pid):
    entries = []
    for line in lines:
        match = re.fullmatch(rb'\[([0-9]{1,12})\] unbound\[([1-9][0-9]*):0\] (.+)', line)
        if not match or match[2] != pid:
            raise ValueError('unexpected resolver log process')
        stamp = int(match[1])
        if entries and stamp < entries[-1][0]:
            raise ValueError('resolver log time regression')
        entries.append((stamp, match[3]))
    return entries


def check_shutdown_stats(tail, count):
    number = rb'[0-9]{1,6}(?:\.[0-9]{1,12})?'
    if (len(tail) < 8 or tail[:3] != [
            b'info: service stopped (unbound 1.26.1).',
            (f'info: server stats for thread 0: {count} queries, 0 answers from cache, {count} recursions, '
             '0 prefetch, 0 rejected by ip ratelimiting').encode(),
            b'info: server stats for thread 0: requestlist max 0 avg 0 exceeded 0 jostled 0']
            or not re.fullmatch(b'info: average recursion processing time '+number+b' sec', tail[3])
            or tail[4] != b'info: histogram of recursion processing times'
            or not re.fullmatch(rb'info: \[25%\]='+number+rb' median\[50%\]='+number+
                                rb' \[75%\]='+number, tail[5])
            or tail[6] != b'info: lower(secs) upper(secs) recursions'):
        raise ValueError('unexpected resolver shutdown statistics')
    total = 0
    for line in tail[7:]:
        bucket = re.fullmatch(rb'info: +'+number+rb' +'+number+rb' +([1-9][0-9]{0,2})', line)
        if not bucket:
            raise ValueError('unexpected recursion bucket')
        total += int(bucket[1])
    if total != count:
        raise ValueError('incomplete recursion histogram')


def check_forward_log(lines, pid, queries, start, end):
    # The fixed and private-address profiles log allowed questions.
    # The log clock has whole-second resolution.
    entries = resolver_log_entries(lines, pid)
    count = len(queries)
    if (len(entries) < count+10 or entries[2][0] > start//1000000 or entries[3+count][0] < end//1000000
            or [text for _, text in entries[:3]] != [
                b'notice: init module 0: validator', b'notice: init module 1: iterator',
                b'info: start of service (unbound 1.26.1).']):
        raise ValueError('unexpected forwarding service boundaries')
    for (stamp, text), (expected, first, last) in zip(entries[3:3+count], queries, strict=True):
        if text != expected or not first//1000000 <= stamp <= last//1000000:
            raise ValueError('logged question outside captured exchange')
    tail = [text for _, text in entries[3+count:]]
    check_shutdown_stats(tail, count)


def check_forward_resolver(lines, report, cases, timeline_bytes):
    if not cases or cases[0]['case'] != 'open' or cases[-1]['case'] != 'close':
        raise ValueError('missing forwarding controls')
    times = iter(csv.DictReader(timeline_bytes.decode('ascii').splitlines()))
    events = iter((i, line) for i, line in enumerate(lines)
                  if line.startswith((b'# unbound ', b'# unbound-control ', b'BARRIER', b'CACHE_BEGIN',
                                      b'# sleep 1; kill -TERM "$pid"')))
    ok = b'NV80_STATUS:0'

    def expect(marker):
        i, line = next(events, (-1, b''))
        if capture_echo(line) != marker:
            raise ValueError('unexpected forwarding resolver sequence')
        return i

    def cache(lane, stage):
        pin = console_cache_digest(lines, expect(b'CACHE_BEGIN'))
        if pin != report['cache'][f'{lane}-{stage}.cache']:
            raise ValueError('forwarding console cache mismatch')

    for lane in LANES:
        i = expect(b'# unbound -d -c /var/scope.conf >/var/start 2>&1 </dev/null & pid=$!; '
                   b'sleep 2; kill -0 "$pid" || (cat /var/start; false); echo NV80_STATUS:$?')
        job = re.fullmatch(rb'\[[1-9][0-9]*\] ([1-9][0-9]*)', lines[i+1]) if lines[i+2:i+3] == [ok] else None
        if not job:
            raise ValueError('missing forwarding resolver job')
        cache(lane, 'cold')
        address = '10.58.1.2' if lane.endswith('4') else 'fd58:1::2'
        queries = []
        for case in cases:
            row = next(times, None)
            if not row or (row['transport'], row['case']) != (lane, case['case']):
                raise ValueError('wrong forwarding timeline')
            if case['case'] == 'open':
                start = int(row['start_us'])
            expect(b'BARRIER '+row['start_us'].encode())
            if case['case'] in SCOPE_CACHE[1:]:
                cache(lane, case['case'])
            if case['client'] == 'allowed':
                question = f"info: {address} {case['qname']} {case['qtype']} IN".encode()
                queries.append((question, int(row['query_us']), int(row['reply_us'])))
        expect(b'BARRIER '+row['end_us'].encode())
        stop = expect(b'# sleep 1; kill -TERM "$pid" && wait "$pid" && cat /var/start; echo NV80_STATUS:$?')
        finish = lines.index(ok, stop+1)
        check_forward_log(lines[stop+1:finish], job[1], queries, start, int(row['end_us']))
    if next(times, None) or next(events, None):
        raise ValueError('extra forwarding evidence')


def verify_timing(work, report, traffic, outbound, path):
    listener, _, _ = read_sensor(work / 'resolver', 'listener', report['exports']['listener'])
    raw = timeline(report['observations'], listener, outbound, traffic)
    with path.open('xb') as file:
        file.write(raw)
    count = scope_profile(report)[3]
    replay = report['replay']
    result = json.loads(command('sh', 'tools/go.sh', 'run', './tools/m1-campaign-analysis',
                                *analyzer_args(work, report), str(work / 'data/cases.csv'), str(work / 'data/anchor'),
                                report['inputs']['anchor'], replay['start_utc'], replay['end_utc'],
                                str(work / 'messages'), '--observations', str(path),
                                hashlib.sha256(raw).hexdigest(), '1'))
    if (result['wire_sha256'] != replay['wire_sha256'] or result['exchanges_checked'] != count
            or result.get('authority_sha256') != replay.get('authority_sha256')):
        raise ValueError('timing replay differs from host replay')
    report['timing'] = result['timing']
    return raw


def barrier(tty, live=False):
    output = shell(tty, 'kill -0 "$pid" && /root/client barrier' if live else '/root/client barrier')
    stamp, = re.findall(rb'^BARRIER ([0-9]+)$', output, re.M)
    return int(stamp)


def clock_sample(upstream, resolver, *, live=True):
    # Independent serial round trips. No estimate of symmetric delay
    # or constant skew, and no network traffic on the measured link.
    first = barrier(upstream)
    stamp = barrier(resolver, live=live)
    last = barrier(upstream)
    return stamp, [first, last]


def clock_bounds(stamp, first, last):
    if (any(type(t) is not int for t in (stamp, first, last)) or
            not 0 < first < last or last-first+4 > 500000):
        raise ValueError('invalid peer calibration interval')
    return first-stamp-2, last-stamp+2


def peer_windows(rows, peer, traffic, timing):
    # At resolver time R, the peer clock lies in [P1, P2]. Reject
    # packets in either uncertain edge, including the final drain.
    cursor = 0
    previous = None
    widths = []
    offsets = []
    hashes = {lane: hashlib.sha256(b'case,start_us,end_us\n') for lane in LANES}
    for i, row in enumerate(rows):
        lane, case = row['lane'], row['case']
        start = row['start_us']
        left = row['peer_start']
        if case == 'close':
            end, right = row['end_us'], row['peer_end']
        else:
            end, right = rows[i+1]['start_us'], rows[i+1]['peer_start']
        if previous and case == 'open' and (previous[0]+2 >= start or previous[1]+2 >= left[0]):
            raise ValueError('clock regression between lanes')
        previous = end, right[1]
        for stamp, (first, last) in [(start, left), (end, right)]:
            low, high = clock_bounds(stamp, first, last)
            widths.append(high-low)
            offsets.append((low, high))
        if left[1]+2 >= right[0] or start+2 >= end:
            raise ValueError('overlapping clock samples')
        hashes[lane].update(f'{case},{start},{end}\n'.encode())
        seen = Counter()
        while cursor < len(peer) and peer[cursor][0] < right[0]:
            stamp, frame = peer[cursor]
            if not left[1]+2 < stamp < right[0]-2:
                raise ValueError('ambiguous peer packet time')
            seen[datagram(frame, True)] += 1
            cursor += 1
        if seen != traffic[lane, case]:
            raise ValueError('peer case mismatch')
    if cursor != len(peer):
        raise ValueError('unassigned peer datagram')
    windows = {lane: h.hexdigest() for lane, h in hashes.items()}
    if any(timing['transports'][lane]['windows_sha256'] != pin for lane, pin in windows.items()):
        raise ValueError('client and peer windows differ')
    return {'windows_sha256': windows, 'max_width_us': max(widths),
            'min_offset_us': min(a for a, _ in offsets), 'max_offset_us': max(b for _, b in offsets),
            'matched': cursor}


def snapshot(work, tty, report, lane, stage):
    output = shell(tty, 'echo CACHE_BEGIN && unbound-control -c /var/scope.conf dump_cache')
    _, raw = output.split(b'\nCACHE_BEGIN\n')
    if not 0 < len(raw) <= 16384:
        raise ValueError('invalid cache export size')
    name = f'{lane}-{stage}.cache'
    with (work / 'resolver' / name).open('xb') as file:
        file.write(raw)
    report.setdefault('cache', {})[name] = hashlib.sha256(raw).hexdigest()


def child_zone(tty, name, report):
    if name not in ('secure', 'next'):
        raise ValueError('unknown signing generation')
    output = shell(tty, f'cp /var/scope/{name}.zone /var/scope/active.zone && '
                   'nsd-checkzone secure.test. /var/scope/active.zone && sha256 -q /var/scope/active.zone')
    if output.splitlines()[-1].decode() != report['inputs'][name+'.zone']:
        raise ValueError('unexpected child zone')
    shell(tty, 'nsd -d -c /var/scope/53.conf >/var/start53 2>&1 </dev/null & '
          'pid53=$!; sleep 2; kill -0 "$pid53" || (cat /var/start53; false)')


TRUST_ANCHORS = {
    'open': 'anchor', 'overlap': 'both', 'rotated': 'both', 'retired': 'next-anchor',
    'stale': 'anchor', 'restored': 'next-anchor', 'expired': 'next-anchor', 'close': 'next-anchor',
}


def trust_step(resolver, upstream, stage, report):
    if stage == 'rotated':
        shell(upstream, 'kill -TERM "$pid53" && wait "$pid53"')
        child_zone(upstream, 'next', report)
    name = TRUST_ANCHORS[stage]
    source = '/mnt2/anchor /mnt2/next-anchor' if name == 'both' else '/mnt2/'+name
    config = 'expired' if stage == 'expired' else 'initial'
    output = shell(resolver, f'(set -e; cat {source} > /var/unbound/scope/anchor; '
                   f'cp /var/{config}.conf /var/scope.conf; unbound-checkconf /var/scope.conf; '
                   'echo ACTIVE; sha256 -q /var/unbound/scope/anchor /var/scope.conf)')
    pins = output.split(b'\nACTIVE\n')[1].decode('ascii').splitlines()
    expected = report['overlap_sha256'] if name == 'both' else report['inputs'][name]
    if len(pins) != 2 or pins[0] != expected:
        raise ValueError('active anchor mismatch')
    configs = report.setdefault('configs', {})
    if configs.setdefault(config, pins[1]) != pins[1] or (config == 'expired' and pins[1] == configs['initial']):
        raise ValueError('unexpected validator configuration')
    if stage != 'open':
        shell(resolver, 'unbound-control -c /var/scope.conf reload && sleep 1')
    return pins


def privacy_configs(clock):
    # Reproduce the privacy branch of scope80.sh without running it.
    if not re.fullmatch(rb'[0-9]{14}', clock):
        raise ValueError('invalid validator date')
    time.strptime(clock.decode('ascii'), '%Y%m%d%H%M%S')
    script = (ROOT / 'tools/native/scope80.sh').read_bytes()
    base = script.split(b"cat > /var/scope.conf <<'EOF'\n")[1].split(b'stub-zone:')[0]
    extra = script.split(b"cat >> /var/initial.conf <<'EOF'\n")[1].split(b'EOF\n')[0]
    initial = b''.join(line for line in base.splitlines(True)
                       if not line.startswith((b'    log-queries:', b'    qname-minimisation:'))) + extra
    expired = initial + b'    val-override-date: '+clock+b'\n'
    return {'initial': hashlib.sha256(initial).hexdigest(), 'expired': hashlib.sha256(expired).hexdigest()}


def privacy_log(lines, pid, samples):
    raw = b'\n'.join(lines)+b'\n'
    if re.search(rb'load0[12]|10\.58\.[12]\.2|fd58:[12]::2', raw, re.I):
        raise ValueError('unexpected client data in resolver log')
    entries = resolver_log_entries(lines, pid)
    cursor = 0
    for stage, stamps in zip(TRUST_ANCHORS, samples, strict=True):
        expected = []
        if stage != 'open':
            expected.append(b'notice: Restart of unbound 1.26.1.')
        expected.extend([b'notice: init module 0: validator', b'notice: init module 1: iterator',
                         b'info: start of service (unbound 1.26.1).'])
        start = cursor+len(expected)-1
        if stage in ('stale', 'expired'):
            expected.extend([b'info: failed to prime trust anchor -- DNSKEY rrset is not secure secure.test. DNSKEY IN']*6)
        stop = cursor+len(expected)
        if [text for _, text in entries[cursor:stop]] != expected:
            raise ValueError('unexpected trust reload or fault diagnostics')
        # One allowed recursion per stage gives exactly one histogram bucket.
        cursor = stop+8
        check_shutdown_stats([text for _, text in entries[stop:cursor]], 1)
        if not stamps or not all(entries[start][0] <= t <= entries[stop][0] for t in stamps):
            raise ValueError('privacy barrier outside logged service interval')
    if cursor != len(entries):
        raise ValueError('extra privacy log entries')
    return hashlib.sha256(raw).hexdigest()


def console_cache_digest(lines, i):
    try:
        end = lines.index(b'EOF', i+1)
    except ValueError:
        raise ValueError('incomplete console cache dump') from None
    raw = b'\n'.join(lines[i+1:end+1])
    if len(raw) > 16384 or lines[end+1:end+2] != [b'NV80_STATUS:0']:
        raise ValueError('invalid console cache dump')
    return hashlib.sha256(raw).hexdigest()


def privacy_events(lines, resolver):
    ok = b'NV80_STATUS:0'
    pid = None
    commands = set()
    samples = []
    for i, line in enumerate(lines):
        if line.startswith(b'BARRIER'):
            command = b'# '+(b'kill -0 "$pid" && ' if resolver else b'')+b'/root/client barrier; echo NV80_STATUS:$?'
            if not i or lines[i-1] != command or lines[i+1:i+2] != [ok]:
                raise ValueError('invalid privacy barrier')
            if resolver:
                if not pid or not re.fullmatch(rb'BARRIER [0-9]{1,18}', line):
                    raise ValueError('unexpected privacy clock')
                commands.add(i-1)
                samples[-1].append(int(line[8:])//1000000)
            yield ('clock', line)
        elif not resolver:
            if line == b'zone secure.test. is ok':
                if lines[i+2:i+3] != [ok]:
                    raise ValueError('missing child zone digest')
                yield ('zone', lines[i+1].decode('ascii'))
        elif line == b'CACHE_BEGIN':
            if not i or capture_echo(lines[i-1]) != (
                    b'# echo CACHE_BEGIN && unbound-control -c /var/scope.conf dump_cache; echo NV80_STATUS:$?'):
                raise ValueError('unexpected privacy cache command')
            commands.add(i-1)
            yield ('cache', console_cache_digest(lines, i))
        elif line == b'+ sha256 /var/initial.conf /var/expired.conf':
            defaults = []
            for option, value in [('log-queries', 'no'), ('log-replies', 'no'),
                                  ('val-permissive-mode', 'no'), ('qname-minimisation', 'yes')]:
                defaults.extend([f'+ unbound-checkconf -o {option} /var/initial.conf'.encode(),
                                 f'+ [ {value} = {value} ]'.encode()])
            if lines[i-8:i] != defaults:
                raise ValueError('unexpected privacy defaults')
            yield ('setup', lines[i+1:i+3])
        elif line == b'ACTIVE':
            if (i < 2 or lines[i-1] != b'unbound-checkconf: no errors in /var/scope.conf' or
                    lines[i+3:i+4] != [ok]):
                raise ValueError('incomplete active trust reading')
            commands.add(i-2)
            samples.append([])
            yield ('active', capture_echo(lines[i-2]), [v.decode('ascii') for v in lines[i+1:i+3]])
        elif line.startswith(b'# unbound -d '):
            start = (b'# unbound -d -c /var/scope.conf >/var/start 2>&1 </dev/null & pid=$!; '
                     b'sleep 2; kill -0 "$pid" || (cat /var/start; false); echo NV80_STATUS:$?')
            if pid or not samples or capture_echo(line) != start or lines[i+2:i+3] != [ok]:
                raise ValueError('unexpected resolver start')
            job = re.fullmatch(rb'\[[0-9]+\] ([1-9][0-9]*)', lines[i+1])
            if not job:
                raise ValueError('missing resolver job')
            pid = job[1]
            commands.add(i)
            yield ('start', None)
        elif line.startswith(b'# unbound-control -c /var/scope.conf reload'):
            if (not pid or line != b'# unbound-control -c /var/scope.conf reload && sleep 1; echo NV80_STATUS:$?' or
                    lines[i+1:i+3] != [b'ok', ok]):
                raise ValueError('incomplete resolver reload')
            commands.add(i)
            yield ('reload', None)
        elif line.startswith(b'# sleep 1; kill -TERM "$pid"'):
            stop = b'# sleep 1; kill -TERM "$pid" && wait "$pid" && cat /var/start; echo NV80_STATUS:$?'
            if capture_echo(line) != stop:
                raise ValueError('unexpected privacy shutdown command')
            end = lines.index(ok, i+1)
            pin = privacy_log(lines[i+1:end], pid, samples)
            check = (b"# grep -Ei 'load0[12]|10[.]58[.][12][.]2|fd58:[12]::2' /var/start >/dev/null; "
                     b'test "$?" = 1 && test -s /var/start && sha256 -q /var/start; echo NV80_STATUS:$?')
            if (lines[end+3:end+4] != [ok] or capture_echo(lines[end+1]) != check or
                    lines[end+2] != pin.encode()):
                raise ValueError('resolver log digest mismatch')
            commands.add(i)
            commands.add(end+1)
            yield ('log', pin)
            pid = None
            samples = []
    if resolver:
        # The separate sensor check validates the capture commands and jobs.
        start = max((i for i, line in enumerate(lines) if line.startswith(b'# tcpdump ')), default=-1)
        end = next((i for i, line in enumerate(lines) if line.startswith(b'# kill -INT ')), len(lines))
        if commands != {i for i in range(start+1, end) if lines[i].startswith(b'# ')}:
            raise ValueError('unexpected privacy resolver command')


def check_privacy_trust(work, report):
    inputs = report['inputs']
    data = {}
    for name in ('anchor', 'next-anchor', 'clock', 'next.zone'):
        data[name] = access_evidence_bytes(work / 'data' / name)
        if hashlib.sha256(data[name]).hexdigest() != inputs[name]:
            raise ValueError('changed trust input')
    both = hashlib.sha256(data['anchor']+data['next-anchor']).hexdigest()
    configs = privacy_configs(data['clock'])
    # The simulated date must actually be beyond the rotated DNSKEY
    # signature, not merely different from the normal configuration.
    expiry, = [line.split()[8] for line in data['next.zone'].splitlines()
               if line.startswith(b'secure.test. 3600 IN RRSIG DNSKEY 15 ')]
    if not re.fullmatch(rb'[0-9]{14}', expiry) or data['clock'] <= expiry:
        raise ValueError('validator date does not expire rotated DNSKEY')
    if (report['overlap_sha256'] != both or report['configs'] != configs or
            set(report['resolver_logs']) != set(LANES)):
        raise ValueError('unexpected privacy configuration or log inventory')
    setup = [f'SHA256 (/var/{name}.conf) = {pin}'.encode() for name, pin in configs.items()]
    resolver, upstream = [('setup', setup)], []
    if set(report['cache']) != {f'{lane}-{stage}.cache' for lane in LANES for stage in SCOPE_CACHE}:
        raise ValueError('unexpected privacy cache inventory')
    for row in report['observations']:
        stage = row['case']
        if stage in ('open', 'rotated'):
            upstream.append(('zone', inputs['secure.zone' if stage == 'open' else 'next.zone']))
        if stage in TRUST_ANCHORS:
            name = TRUST_ANCHORS[stage]
            active = [both if name == 'both' else inputs[name], configs['expired' if stage == 'expired' else 'initial']]
            if row.get('active') != active:
                raise ValueError('wrong active trust inputs')
            source = '/mnt2/anchor /mnt2/next-anchor' if name == 'both' else '/mnt2/'+name
            config = 'expired' if stage == 'expired' else 'initial'
            command = (f'# (set -e; cat {source} > /var/unbound/scope/anchor; '
                       f'cp /var/{config}.conf /var/scope.conf; unbound-checkconf /var/scope.conf; '
                       'echo ACTIVE; sha256 -q /var/unbound/scope/anchor /var/scope.conf); echo NV80_STATUS:$?')
            resolver.extend([('active', command.encode(), active), ('start' if stage == 'open' else 'reload', None)])
        elif 'active' in row:
            raise ValueError('unexpected trust transition on refusal')
        lane = row['lane']
        if stage == 'open':
            resolver.append(('cache', report['cache'][f'{lane}-cold.cache']))
        for edge in (('start', 'end') if stage == 'close' else ('start',)):
            resolver.append(('clock', f"BARRIER {row[edge+'_us']}".encode()))
            upstream.extend(('clock', f'BARRIER {t}'.encode()) for t in row['peer_'+edge])
        if stage in SCOPE_CACHE[1:]:
            resolver.append(('cache', report['cache'][f'{lane}-{stage}.cache']))
        if stage == 'close':
            resolver.append(('log', report['resolver_logs'][lane]))
    for role, expected in [('resolver', resolver), ('upstream', upstream)]:
        lines = access_console(work / role / 'console.log', report['console_sha256'][role])
        if list(privacy_events(lines, role == 'resolver')) != expected:
            raise ValueError('unexpected privacy console sequence')


FAULTS = dict(zip(LANES, ('wrong-name', 'wrong-ca', 'expired', 'offline'), strict=True))
PREFIX = {'lan': 1, 'vpn': 4, 'guest': 2, 'wan': 5}


RESOLVER_CONFIG_SHA = 'cf8ebe7648e5b5a84bf7dd85c647f9b64b63948336704cb602232823d9deb158'


def certificate_receipt(public, pin, start, end):
    return json.loads(command('sh', 'tools/go.sh', 'run', './tools/m1-campaign-analysis',
                              'tls-peer-fixtures', str(public), pin, start, end))


def trust_bundle(public, pin):
    ca = public / 'trusted-ca.der'
    if not stat.S_ISREG(ca.lstat().st_mode):
        raise ValueError('expected regular CA input')
    with ca.open('rb') as stream:
        raw = stream.read(16385)
    if not 0 < len(raw) <= 16384 or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError('unexpected trusted CA')
    return b'-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(raw) + b'-----END CERTIFICATE-----\n'


def recheck_certificates(public, peers, bundle):
    pin = peers['der_sha256']['trusted-ca']
    if certificate_receipt(public, pin, peers['start_utc'], peers['end_utc']) != peers:
        raise ValueError('changed certificate receipt')
    if hashlib.sha256(trust_bundle(public, pin)).hexdigest() != bundle:
        raise ValueError('changed resolver trust bundle')


def resolver_pins(report):
    return [RESOLVER_CONFIG_SHA, report['inputs']['anchor'], report['bundle_sha256']]


def resolver_files(resolver, report):
    output = shell(resolver, 'echo FILES && sha256 -q /var/scope.conf /var/unbound/scope/anchor /var/peer.pem')
    _, values = output.split(b'\nFILES\n')
    pins = values.decode('ascii').splitlines()
    if pins != resolver_pins(report):
        raise ValueError('resolver input drift')
    return pins


def check_resolver_stages(stages, report):
    pins = resolver_pins(report)
    expected = [dict(lane=lane, case=name, mode=mode, before=pins, after=pins)
                for lane, fault in FAULTS.items()
                for name, mode in [('before', 'valid'), ('fault', fault), ('after', 'valid')]]
    if stages != expected:
        raise ValueError('missing or changed resolver stage')


PEER_CERTS = {'trusted-ca', 'alternate-ca', 'valid', 'wrong-name', 'wrong-ca', 'expired'}


def peer_certificates(lines):
    # The peer emits a Go map in unspecified order. Validate the entire
    # public inventory before deriving any output path or writing any file.
    certs = {}
    if len(lines) != len(PEER_CERTS):
        raise ValueError('unexpected public certificate count')
    for line in lines:
        label, name, encoded = line.split(b' ')
        name = name.decode('ascii')
        if label != b'DER' or name not in PEER_CERTS or name in certs or len(encoded) > 21848:
            raise ValueError('unexpected public certificate')
        raw = base64.b64decode(encoded, validate=True)
        if not 0 < len(raw) <= 16384 or base64.b64encode(raw) != encoded:
            raise ValueError('invalid public certificate encoding')
        certs[name] = raw
    return certs


def check_peer_setup(lines, role, report, public):
    # check_guest_setup already checked the unique runtime block. Bind
    # the very next commands to the independently verified public files.
    start = lines.index(b'NV80_STATUS:0', lines.index(b'RUNTIME_BEGIN'))+1
    ok = b'NV80_STATUS:0'
    pins = report['peers']['der_sha256']
    if role == 'upstream':
        if (lines[start:start+1] != [b'# /root/client peer prepare; echo NV80_STATUS:$?'] or
                lines[start+7:start+8] != [ok]):
            raise ValueError('unexpected peer preparation')
        certs = peer_certificates(lines[start+1:start+7])
        if {name: hashlib.sha256(raw).hexdigest() for name, raw in certs.items()} != pins:
            raise ValueError('peer certificate inventory drift')
        return start+8
    pem = trust_bundle(public, pins['trusted-ca'])
    expected = []
    for part in pem.splitlines():
        expected.extend([b"# echo '"+part+b"' >> /var/peer.pem; echo NV80_STATUS:$?", ok])
    expected.extend([b'# sha256 -q /var/peer.pem; echo NV80_STATUS:$?', report['bundle_sha256'].encode(), ok,
                     b'# unbound-checkconf /var/scope.conf && sha256 /var/scope.conf; echo NV80_STATUS:$?',
                     b'unbound-checkconf: no errors in /var/scope.conf',
                     b'SHA256 (/var/scope.conf) = '+RESOLVER_CONFIG_SHA.encode(), ok])
    end = start+len(expected)
    if [capture_echo(l) if l.startswith(b'# ') else l for l in lines[start:end]] != expected:
        raise ValueError('unexpected resolver trust installation')
    return end


def check_peer_jobs(lines, report, logs):
    # From signed authority startup through shutdown. Read both clocks
    # around each access query, including the fault with no peer process.
    events = iter(lines)
    ok = b'NV80_STATUS:0'

    def expect(value):
        if next(events, None) != value:
            raise ValueError('unexpected TLS peer event')

    def command(value):
        if capture_echo(next(events, b'')) != b'# '+value.encode()+b'; echo NV80_STATUS:$?':
            raise ValueError('unexpected TLS peer command')

    def job():
        match = re.fullmatch(rb'\[([1-9][0-9]*)\] ([1-9][0-9]*)', next(events, b''))
        if not match:
            raise ValueError('invalid TLS fixture job')
        return match.groups()

    command('nsd -d -c /var/scope/15454.conf >/var/nsd-start 2>&1 </dev/null & '
            'nsd=$!; sleep 2; kill -0 "$nsd"')
    authority, pid = job()
    expect(ok)
    for row in report['observations']:
        lane, name = row['lane'], row['case']
        mode = FAULTS[lane] if name == 'fault' else 'valid'
        if name in ('vpn', 'fault', 'after') and mode != 'offline':
            command(f'/root/client peer {mode} >/var/tls 2>&1 </dev/null & '
                    'peer=$!; sleep 1; kill -0 "$peer" && cat /var/tls')
            slot, peer = job()
            if slot == authority or peer == pid:
                raise ValueError('reused authority job')
            expect(b'READY '+report['peers']['der_sha256'][mode].encode())
            expect(ok)
        for stamp in row['peer_start']+row['peer_end']:
            command('/root/client barrier')
            expect(f'BARRIER {stamp}'.encode())
            expect(ok)
        if name in ACCESS_COLD and mode != 'offline':
            command('kill -TERM "$peer" && { wait "$peer"; echo LOG; cat /var/tls; }')
            expect(b'Terminated ')
            expect(b'LOG')
            for line in logs[lane, name].split(b'\n'):
                expect(line)
            expect(ok)
    command('kill -TERM "$nsd" && wait "$nsd"')
    expect(ok)
    if next(events, None) is not None:
        raise ValueError('extra TLS peer event')


def check_access_trust(lines, role, report, public, logs):
    end = check_peer_setup(lines, role, report, public)
    if role == 'resolver':
        files = (b'# echo FILES && sha256 -q /var/scope.conf /var/unbound/scope/anchor /var/peer.pem; '
                 b'echo NV80_STATUS:$?')
        if end >= len(lines) or not lines[end].startswith(b'# tcpdump '):
            raise ValueError('unexpected command after trust installation')
        for i in range(end, len(lines)):
            if lines[i] == b'FILES' and capture_echo(lines[i-1]) != files:
                raise ValueError('unexpected trust measurement command')
            if lines[i].startswith(b'# ') and b'/var/peer.pem' in lines[i] and capture_echo(lines[i]) != files:
                raise ValueError('unexpected trust bundle command')
        return
    plain = (b'# nsd -d -c /var/scope/53.conf >/var/plain-start 2>&1 </dev/null & '
             b'plain=$!; sleep 2; kill -0 "$plain"; echo NV80_STATUS:$?')
    # Four controls flank each side of the signed authority run. The
    # separate sensor check validates both capture markers and exports.
    ok = b'NV80_STATUS:0'
    if (end+6 >= len(lines) or capture_echo(lines[end]) != plain or
            not re.fullmatch(rb'\[[1-9][0-9]*\] [1-9][0-9]*', lines[end+1]) or lines[end+2] != ok or
            not lines[end+3].startswith(b'# tcpdump ') or not lines[end+5].startswith(b'SENSOR_READY ') or
            lines[end+6] != ok):
        raise ValueError('missing plaintext authority or sensor start')

    def controls(rows):
        expected = []
        for row in rows:
            for stamp in row['peer_start']+row['peer_end']:
                expected.extend([PLAIN_BARRIER, f'BARRIER {stamp}'.encode(), ok])
        return expected

    before = controls(report['plaintext'][:4])
    after = controls(report['plaintext'][4:])
    after.extend([b'# kill -TERM "$plain" && wait "$plain"; echo NV80_STATUS:$?', ok])
    stop = next((i for i, line in enumerate(lines) if line.startswith(b'# kill -INT ')), -1)
    start = end+7+len(before)
    if any(line.startswith((b'# /root/client peer ', b'READY ', b'DER ')) for line in lines[stop:]):
        raise ValueError('unexpected peer after sensor stop')
    if (stop-len(after) <= start or lines[end+7:start] != before or lines[stop-len(after):stop] != after):
        raise ValueError('unexpected plaintext control sequence')
    check_peer_jobs(lines[start:stop-len(after)], report, logs)


def prepare_peer(work, upstream, resolver, report):
    public = work / 'public'
    public.mkdir()
    output = shell(upstream, '/root/client peer prepare')
    certs = peer_certificates([line for line in output.splitlines() if line.startswith(b'DER ')])
    for name, raw in certs.items():
        with (public / (name+'.der')).open('xb') as file:
            file.write(raw)
    ca = public / 'trusted-ca.der'
    now = time.time()
    interval = [time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now+t)) for t in (-60, 1800)]
    report['peers'] = certificate_receipt(public, digest(ca), *interval)
    pem = trust_bundle(public, report['peers']['der_sha256']['trusted-ca'])
    for line in pem.decode('ascii').splitlines():
        shell(resolver, "echo '" + line + "' >> /var/peer.pem")
    pin = hashlib.sha256(pem).hexdigest()
    if shell(resolver, 'sha256 -q /var/peer.pem').splitlines()[-1].decode() != pin:
        raise ValueError('resolver trust bundle mismatch')
    report['bundle_sha256'] = pin
    shell(resolver, 'unbound-checkconf /var/scope.conf && sha256 /var/scope.conf')


def plain_controls(work, guests, report, first):
    for number, lane in enumerate(LANES, first):
        row = dict(lane=lane, number=number, before=barriers(work))
        report['plaintext'].append(row)
        row['start_us'], row['peer_start'] = clock_sample(guests['upstream'], guests['resolver'], live=False)
        row['start_ns'] = time.monotonic_ns()
        output = shell(guests['resolver'], f'/root/client {lane} plain {number}')
        row['end_ns'] = time.monotonic_ns()
        capture(work / 'controls', lane, str(number), output)
        for kind, expected in zip(('query', 'reply'), plain_messages(lane, number), strict=True):
            row[kind+'_sha256'] = digest(work / 'controls' / f'{lane}-{number}.{kind}')
            if row[kind+'_sha256'] != hashlib.sha256(expected).hexdigest():
                raise ValueError('unexpected plaintext client message')
        time.sleep(1)
        row['drained_ns'] = time.monotonic_ns()
        row['end_us'], row['peer_end'] = clock_sample(guests['upstream'], guests['resolver'], live=False)
        row['after'] = barriers(work)


SCOPE_CONSOLES = ('resolver', 'upstream', 'allowed', 'denied')


def access_evidence_bytes(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('expected regular access evidence file')
    with path.open('rb') as stream:
        raw = stream.read((1 << 20)+1)
    if not 0 < len(raw) <= 1 << 20:
        raise ValueError('invalid access evidence size')
    return raw


def access_console(path, pin):
    raw = access_evidence_bytes(path)
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError('access console drift')
    # The guest echoes commands with CR CR LF and emits output with CR LF.
    return re.split(rb'\r{0,2}\n', raw)


def access_status(lines):
    # Match the shell's background job to the process answering on the
    # Unix socket. tcpdump can occupy an earlier job slot.
    job = re.fullmatch(rb'\[[1-9][0-9]*\] ([1-9][0-9]*)', lines[0]) if len(lines) == 8 else None
    if (not job or lines[1:5] != [b'version: 1.26.1', b'verbosity: 3', b'threads: 1',
                                  b'modules: 2 [ validator iterator ]'] or
            not re.fullmatch(rb'uptime: [0-9]+ seconds', lines[5]) or
            lines[6] != b'options: control(namedpipe)' or
            lines[7] != b'unbound (pid '+job[1]+b') is running...'):
        raise ValueError('unexpected local resolver status')
    return hashlib.sha256(b'\n'.join(lines)).hexdigest()


def check_status_console(lines, pins):
    observed, pids = [], []
    for i, line in enumerate(lines):
        if line.startswith(b'unbound (pid'):
            if i < 7 or lines[i+1:i+2] != [b'NV80_STATUS:0']:
                raise ValueError('incomplete resolver status')
            observed.append(access_status(lines[i-7:i+1]))
            pids.append(lines[i-7].split()[1])
    if (len(observed) != 3*len(LANES) or observed != pins or
            sum(line.startswith(b'options: control') for line in lines) != len(observed)):
        raise ValueError('resolver status receipts disagree')
    stages = ((lane, name) for lane in LANES for name in ('before', 'fault', 'after'))
    return dict(zip(stages, pids, strict=True))


def stage_logs(work, role):
    # Use only fixed paths. No peer runs during the offline fault.
    logs = {}
    remaining = 1 << 20
    for lane, fault in FAULTS.items():
        for name in ('before', 'fault', 'after'):
            path = work / role / f'{lane}-{name}.log'
            if role == 'upstream' and name == 'fault' and fault == 'offline':
                if path.is_symlink() or path.exists():
                    raise ValueError('unexpected offline peer log')
                continue
            raw = access_evidence_bytes(path)
            remaining -= len(raw)
            if remaining < 0:
                raise ValueError('stage logs exceed console limit')
            logs[lane, name] = raw
    return logs


def check_plain_files(work):
    for number, lane in enumerate(LANES*2, 9):
        for kind, expected in zip(('query', 'reply'), plain_messages(lane, number), strict=True):
            path = work / 'controls' / f'{lane}-{number}.{kind}'
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError('expected regular plaintext message')
            with path.open('rb') as stream:
                if stream.read(len(expected)+1) != expected:
                    raise ValueError('plaintext message drift')


PLAIN_BARRIER = b'# /root/client barrier; echo NV80_STATUS:$?'


def plain_console_block(row):
    lane, number, port = row['lane'], row['number'], row['client_port']
    endpoints = (f'10.58.3.1:{port} 10.58.3.2:53' if lane.endswith('4')
                 else f'[fd58:3::1]:{port} [fd58:3::2]:53')
    query, reply = plain_messages(lane, number)
    return [PLAIN_BARRIER, f"BARRIER {row['start_us']}".encode(), b'NV80_STATUS:0',
            f'# /root/client {lane} plain {number}; echo NV80_STATUS:$?'.encode(),
            f'ENDPOINT {endpoints} {lane} {number}'.encode(),
            b'QUESTION '+base64.b64encode(query), b'REPLY '+base64.b64encode(reply),
            b'NV80_STATUS:0', PLAIN_BARRIER, f"BARRIER {row['end_us']}".encode(), b'NV80_STATUS:0']


def check_stage_sequence(lines, report, role, logs):
    # Compare each console in its own clock domain. Status contents and
    # cache semantics are checked separately against the same report.
    resolver = role == 'resolver'
    expected = []
    if resolver:
        files = ('files', [pin.encode('ascii') for pin in resolver_pins(report)])

    def interval(row, plain=False):
        if resolver and plain:
            expected.append(('probe', plain_console_block(row)))
            return
        for edge in ('start', 'end'):
            stamps = [row[edge+'_us']] if resolver else row['peer_'+edge]
            expected.extend(('clock', stamp) for stamp in stamps)

    for row in report['plaintext'][:4]:
        interval(row, plain=True)
    for row in report['observations']:
        lane, name = row['lane'], row['case']
        if resolver and name in ('vpn', 'fault', 'after'):
            stage = 'cold' if name == 'vpn' else ACCESS_COLD[name]
            expected.extend([files, ('status', None), ('cache', report['cache'][f'{lane}-{stage}.cache'])])
        interval(row)
        if resolver and name in ACCESS_WARM:
            expected.append(('cache', report['cache'][f'{lane}-{name}.cache']))
        if name in ACCESS_COLD:
            if resolver:
                expected.append(files)
            if resolver or name != 'fault' or FAULTS[lane] != 'offline':
                expected.append(('log', logs[lane, name]))
    for row in report['plaintext'][4:]:
        interval(row, plain=True)

    events = iter(expected)
    probe_end = 0
    for i, line in enumerate(lines):
        if i < probe_end:
            continue
        if line.startswith(b'unbound (pid'):
            event = ('status', None)
        elif resolver and line == PLAIN_BARRIER:
            # Two three-line clock commands enclosing one five-line client exchange.
            probe_end = i+11
            event = ('probe', lines[i:probe_end])
        elif (line.startswith(b'# /root/client ') and b' plain ' in line or
              line.startswith((b'ENDPOINT ', b'QUESTION ', b'REPLY '))):
            raise ValueError('unexpected plaintext client output')
        elif line == b'FILES':
            if lines[i+4:i+5] != [b'NV80_STATUS:0']:
                raise ValueError('incomplete resolver input readings')
            event = ('files', lines[i+1:i+4])
        elif line == b'LOG':
            end = i+1
            while end < len(lines) and not lines[end].startswith(b'NV80_STATUS:'):
                end += 1
            if end == len(lines) or lines[end] != b'NV80_STATUS:0':
                raise ValueError('incomplete stage log')
            event = ('log', b'\n'.join(lines[i+1:end]))
        elif line == b'CACHE_BEGIN':
            event = ('cache', console_cache_digest(lines, i))
        elif line.startswith(b'BARRIER'):
            if not re.fullmatch(rb'BARRIER [1-9][0-9]{0,18}', line) or lines[i+1:i+2] != [b'NV80_STATUS:0']:
                raise ValueError('invalid stage clock reading')
            event = ('clock', int(line.split()[1]))
        else:
            continue
        if event != next(events, None):
            raise ValueError('stage evidence out of order')
    if next(events, None) is not None:
        raise ValueError('incomplete stage evidence')


def check_client_console(lines, role, rows, cases, messages, *, access=True):
    # Reconstruct the serial transcript from the matrix and captured bytes.
    schedule = {case['case']: (i, case['client']) for i, case in enumerate(cases, 1)}
    expected = []
    for row in rows:
        if row['role'] != role:
            continue
        lane, name = row['lane'], row['case']
        number, client = schedule[name]
        if not access and client != role:
            raise ValueError('unexpected scope client role')
        prefix = PREFIX[client] if access else {'allowed': 1, 'denied': 2}[role]
        port = row['client_port']
        if lane.endswith('4'):
            src = f'10.58.{prefix}.2'
            endpoints = f'{src}:{port} 10.58.1.1:15353'
        else:
            src = f'fd58:{prefix}::2'
            endpoints = f'[{src}]:{port} [fd58:1::1]:15353'
        expected.append(f'# /root/client {lane} {client} {number}; echo NV80_STATUS:$?'.encode())
        if access:
            expected.append(f'CONTROL REFUSED {src}'.encode())
        expected.extend([f'ENDPOINT {endpoints} {lane} {number}'.encode(),
                         b'QUESTION '+base64.b64encode(messages[lane, name, 'query']),
                         b'REPLY '+base64.b64encode(messages[lane, name, 'reply']),
                         b'NV80_STATUS:0'])
    markers = (b'# /root/client ', b'CONTROL ', b'ENDPOINT ', b'QUESTION ', b'REPLY ', b'# halt')
    indexes = [i for i, line in enumerate(lines) if line.startswith(markers)]
    if not expected or not indexes or lines[indexes[0]:indexes[-1]+1] != expected+[b'# halt']:
        raise ValueError('client console does not match captured exchange')


def check_sensor_console(lines, role, pins):
    # The stage sequence separately verifies all clock values and their order.
    markers = [i for i, line in enumerate(lines)
               if line.startswith((b'SENSOR_READY', b'SENSOR_STOPPED')) or line in (b'EXPORT_BEGIN', b'EXPORT_END')]
    if len(markers) != 4:
        raise ValueError('missing or duplicate capture markers')
    ready, stopped, begin, end = markers
    clocks = [i for i, line in enumerate(lines) if line.startswith(b'BARRIER ')]
    if (len(clocks) < 2 or ready == 0 or ready+1 >= clocks[0] or clocks[-1]+1 >= stopped
            or stopped+1 >= begin or lines[begin] != b'EXPORT_BEGIN' or lines[end] != b'EXPORT_END'):
        raise ValueError('capture outside clock boundaries')
    job = re.fullmatch(rb'\[[1-9][0-9]*\] ([1-9][0-9]*)', lines[ready-1])
    interface = SENSORS[role]
    if (not job or lines[ready] != b'SENSOR_READY '+job[1]+f' {interface} {PLAIN_FILTER}'.encode()
            or lines[stopped] != b'SENSOR_STOPPED '+job[1]
            or any(lines[i+1:i+2] != [b'NV80_STATUS:0'] for i in (ready, stopped, end))):
        raise ValueError('unexpected capture job or exit')
    check_export(lines[begin:end+1], interface, pins)
    return ready, stopped, begin, end


def check_resolver_commands(lines, report, sensor):
    # Stage replay already checks the values and order of each receipt.
    # Consume every line here so an intervening command cannot be skipped.
    cursor = 0
    ok = b'NV80_STATUS:0'
    sensor_job, sensor_pid = sensor.split()

    def command(program):
        nonlocal cursor
        if cursor >= len(lines) or capture_echo(lines[cursor]) != b'# '+program+b'; echo NV80_STATUS:$?':
            raise ValueError('unexpected access resolver command')
        cursor += 1
        end = lines.index(ok, cursor)
        output = lines[cursor:end]
        if any(line.startswith((b'# ', b'NV80_STATUS:')) for line in output):
            raise ValueError('interrupted access resolver command')
        cursor = end+1
        return output

    def inputs():
        output = command(b'echo FILES && sha256 -q /var/scope.conf /var/unbound/scope/anchor /var/peer.pem')
        if len(output) != 4 or output[0] != b'FILES':
            raise ValueError('unexpected resolver file receipt')

    def cache():
        output = command(b'echo CACHE_BEGIN && unbound-control -c /var/scope.conf dump_cache')
        if len(output) < 2 or output[0] != b'CACHE_BEGIN' or output.index(b'EOF') != len(output)-1:
            raise ValueError('unexpected resolver cache receipt')

    def controls(rows):
        nonlocal cursor
        for row in rows:
            expected = plain_console_block(row)
            if lines[cursor:cursor+len(expected)] != expected:
                raise ValueError('unexpected resolver plaintext commands')
            cursor += len(expected)

    controls(report['plaintext'][:4])
    for row in report['observations']:
        name = row['case']
        if name in ('vpn', 'fault', 'after'):
            inputs()
            status = command(b'unbound -d -c /var/scope.conf >/var/start 2>&1 </dev/null & '
                             b'pid=$!; sleep 2; kill -0 "$pid" && unbound-control -c /var/scope.conf status || '
                             b'(cat /var/start; false)')
            access_status(status)
            job, pid = status[0].split()
            if job == sensor_job or pid == sensor_pid:
                raise ValueError('resolver reused live capture job')
            cache()
        for edge in ('start_us', 'end_us'):
            if command(b'kill -0 "$pid" && /root/client barrier') != [f'BARRIER {row[edge]}'.encode()]:
                raise ValueError('unexpected live resolver clock')
        if name in ACCESS_WARM:
            cache()
        if name in ACCESS_COLD:
            if command(b'kill -TERM "$pid" && wait "$pid"'):
                raise ValueError('unexpected resolver shutdown output')
            inputs()
            output = command(b'echo LOG && cat /var/start')
            if not output or output[0] != b'LOG':
                raise ValueError('unexpected resolver log receipt')
    controls(report['plaintext'][4:])
    if cursor != len(lines):
        raise ValueError('extra access resolver activity')


def check_access_capture(lines, role, report, bounds):
    # The marker and export checks establish these indexes. Require the
    # commands that produced them, including the actual interface/filter.
    ready, stopped, begin, end = bounds
    interface = SENSORS[role]
    start = (f"# tcpdump -n -s 1600 -i {interface} -w /var/path.pcap '{PLAIN_FILTER}' "
             '>/var/path.log 2>&1 </dev/null & sensor=$!; sleep 1; '
             'kill -0 "$sensor" || (cat /var/path.log; false) '
             f'&& echo SENSOR_READY "$sensor" {interface} \'{PLAIN_FILTER}\'; echo NV80_STATUS:$?')
    stop = b'# kill -INT "$sensor" && wait "$sensor" && echo SENSOR_STOPPED "$sensor"; echo NV80_STATUS:$?'
    export = (b'# echo EXPORT_BEGIN && cat /var/path.log && echo EXPORT_DATA && '
              b'sha256 -q /var/path.pcap && od -An -tx1 -v /var/path.pcap && echo EXPORT_END; echo NV80_STATUS:$?')
    indexes = [i for i, line in enumerate(lines)
               if line.startswith((b'# tcpdump ', b'# kill -INT ', b'# echo EXPORT_BEGIN', b'# halt'))]
    if (ready < 2 or indexes != [ready-2, stopped-1, begin-1, end+2] or begin != stopped+3 or
            capture_echo(lines[ready-2]) != start.encode() or capture_echo(lines[stopped-1]) != stop or
            capture_echo(lines[begin-1]) != export or lines[end+2] != b'# halt'):
        raise ValueError('unexpected access capture commands')
    if role == 'resolver':
        check_resolver_commands(lines[ready+2:stopped-1], report, lines[ready-1])


def check_export(lines, interface, pins):
    log, raw = sensor_export(b'\n'+b'\n'.join(lines))
    banner = f'tcpdump: listening on {interface}, link-type EN10MB\n'.encode()
    if (not log.startswith(banner) or log.count(b'tcpdump: listening on ') != 1 or
            pins != {'log': hashlib.sha256(log).hexdigest(), 'pcap': hashlib.sha256(raw).hexdigest()}):
        raise ValueError('capture console and guest export disagree')


def capture_echo(line):
    # The 80-column guest shell redraws the end of long commands.
    # Validate the repeated suffix and cursor motion before joining.
    if len(line) > 1024:
        raise ValueError('oversized capture command')
    command, *parts = line.split(b'\r')
    for part in parts:
        back = part.count(b'\x08')
        if (back not in (40, 41) or not command.endswith(part[:79-back]) or
                part[79-back:79+back] != b' '*(back-1)+b'<'+b'\x08'*back):
            raise ValueError('unexpected capture command redraw')
        command += part[79+back:]
    return command


# Expected setup files from the reviewed scope80.sh branches. Keep
# separate pins for the two different uses of port 53.
SCOPE_FIXED = '19f96fd72ac83f4e1bc351e0cc3dbcc082928c7ecf349df6c7193419a49c4486'
SCOPE_PRIVATE = '7ade00f5aa321cbbb617e64399cb7fe828721e1fac4d93848b66551a93cdeb45'
NSD_SIGNED = '8a2c239c886e1217b539dada20eb307c44ee6331c4ea29fe7ec2c2b0027f2217'
NSD_PUBLIC = '0caa5b0279e79a8b0bd434de51ceb2a76d25c4bc68449cdb646faa65494b54db'
NSD_LOCAL = 'b9bba6cd6df71ccd11d39c7ec39af89ecea563ce1fd4ac996a1e6fa26733ede9'
NSD_PARENT = '57ea9308acf0492e637a980f546469b59fd317ff7494f6afbe996218d9ecdd8e'
NSD_CHILD = '5f5258a839087690269a043c7a8ab706ee60db8560db17091fead80fa6bcfe67'
NSD_PLAIN = '0b23c33d9a70d745e4a18716f278cc850c7835bfa489382094a477381019248a'


def setup_configs(report):
    mode = report['mode']
    if mode == 'privacy':
        # check_privacy_trust independently reconstructs both configurations.
        return report['configs']['initial'], {15454: NSD_PARENT, 53: NSD_CHILD}
    if mode == 'access':
        return RESOLVER_CONFIG_SHA, {15454: NSD_SIGNED, 15455: NSD_LOCAL, 53: NSD_PLAIN}
    if mode == 'private':
        return SCOPE_PRIVATE, {15454: NSD_PUBLIC, 15455: NSD_LOCAL}
    if mode == 'patched':
        return SCOPE_FIXED, {15454: NSD_SIGNED, 15455: NSD_LOCAL}
    raise ValueError('unexpected patched profile')


def check_guest_setup(lines, role, report):
    # Only setup and the first runtime reading belong to this check.
    # Later access stages have their own configuration measurements.
    ok = b'NV80_STATUS:0'
    start = lines.index(b'RUNTIME_BEGIN')
    end = lines.index(b'NV80_STATUS:0', start)
    if (start < 4 or lines.count(b'RUNTIME_BEGIN') != 1 or lines.count(b'RUNTIME_FILES') != 1
            or lines[start-1] != b'(SHA256) /bsd: OK' or lines[start-3] != ok
            or [line for line in lines[:end] if line.startswith(b'NV80_STATUS:')] != [ok]):
        raise ValueError('unexpected guest runtime boundaries')
    setup = (b'# (set -e; fsck -p; mount -uw /; mount -a; mkdir -p /mnt2; mount -t cd9660 -o ro '
             b'/dev/cd0c /mnt2; /bin/sh /mnt2/scope80.sh '+role.encode()+b'); echo NV80_STATUS:$?')
    runtime = (b'# (set -e; sha256 -C /var/db/kernel.SHA256 /bsd; echo RUNTIME_BEGIN; syspatch -l; '
               b'echo RUNTIME_FILES; sysctl -n kern.osversion; sha256 -q /bsd /usr/sbin/unbound '
               b'/usr/sbin/unbound-checkconf /usr/sbin/unbound-control /usr/sbin/nsd); echo NV80_STATUS:$?')
    commands = [i for i, line in enumerate(lines[:end]) if line.startswith(b'# ')]
    if (len(commands) != 2 or commands[1] != start-2 or capture_echo(lines[commands[0]]) != setup
            or capture_echo(lines[commands[1]]) != runtime):
        raise ValueError('unexpected guest setup commands')
    observed = check_runtime(b'\n'+b'\n'.join(lines[start:end]), report['patch'])
    if observed != report['runtime'][role] or observed != report['runtime']['resolver']:
        raise ValueError('guest runtime drift')
    files = {'/bsd': observed['kernel'], '/usr/sbin/unbound': observed['unbound'],
             '/usr/sbin/nsd': observed['nsd'], '/mnt2/client': report['inputs']['client']}
    resolver, ports = setup_configs(report)
    if role == 'resolver':
        if report['mode'] == 'privacy':
            files.update({f'/var/{name}.conf': report['configs'][name] for name in ('initial', 'expired')})
        files['/var/scope.conf'] = resolver
    elif role == 'upstream':
        files.update({f'/var/scope/{port}.conf': pin for port, pin in ports.items()})
    expected = [f'SHA256 ({name}) = {pin}'.encode() for name, pin in files.items()]
    readings = [i for i, line in enumerate(lines[:end]) if line.startswith(b'SHA256 (')]
    if [lines[i] for i in readings] != expected or not commands[0] < readings[0] < readings[-1] < start-3:
        raise ValueError('unexpected guest setup digests')


def check_patched_setup(work, report):
    if (report['patch']['manifest'] != PATCH_PIN or set(report['runtime']) != set(SCOPE_CONSOLES)
            or set(report['console_sha256']) != set(SCOPE_CONSOLES)):
        raise ValueError('unexpected patched guest inventory')
    for role in SCOPE_CONSOLES:
        lines = access_console(work / role / 'console.log', report['console_sha256'][role])
        check_guest_setup(lines, role, report)


def check_authorities(lines, report):
    # Consume the entire interval between the upstream tcpdump commands.
    # check_scope_sensor validates both commands and the clock samples.
    events = iter(lines)
    live = {}

    def expect(value):
        if next(events, None) != value:
            raise ValueError('unexpected authority event')

    def command(value):
        if capture_echo(next(events, b'')) != b'# '+value.encode()+b'; echo NV80_STATUS:$?':
            raise ValueError('unexpected authority command')

    def job(port):
        match = re.fullmatch(rb'\[([1-9][0-9]*)\] ([1-9][0-9]*)', next(events, b''))
        if not match or any(match[1] == j or match[2] == pid for j, pid in live.values()):
            raise ValueError('unexpected authority job')
        live[port] = match.groups()
        expect(b'NV80_STATUS:0')

    def start(port):
        command(f'nsd -d -c /var/scope/{port}.conf >/var/start{port} 2>&1 </dev/null & '
                f'pid{port}=$!; sleep 2; kill -0 "$pid{port}" || (cat /var/start{port}; false)')
        job(port)

    def stop(port):
        command(f'kill -TERM "$pid{port}" && wait "$pid{port}"')
        expect(b'NV80_STATUS:0')
        if live.pop(port, None) is None:
            raise ValueError('authority stopped before launch')

    job('sensor')
    privacy = report['mode'] == 'privacy'
    ports = (15454,) if privacy else (15454, 15455)
    for port in ports:
        start(port)
    for row in report['observations']:
        case = row['case']
        if privacy and case in ('open', 'rotated'):
            if case == 'rotated':
                stop(53)
            zone = 'secure.zone' if case == 'open' else 'next.zone'
            command(f'cp /var/scope/{zone} /var/scope/active.zone && '
                    'nsd-checkzone secure.test. /var/scope/active.zone && sha256 -q /var/scope/active.zone')
            expect(b'zone secure.test. is ok')
            digest = report['inputs'][zone]
            if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
                raise ValueError('invalid child zone digest')
            expect(digest.encode())
            expect(b'NV80_STATUS:0')
            start(53)
        for edge in (('peer_start', 'peer_end') if case == 'close' else ('peer_start',)):
            for stamp in row[edge]:
                command('/root/client barrier')
                expect(f'BARRIER {stamp}'.encode())
                expect(b'NV80_STATUS:0')
        if privacy and case == 'close':
            stop(53)
    for port in ports:
        stop(port)
    if set(live) != {'sensor'} or next(events, None) is not None:
        raise ValueError('incomplete or extra authority event')


def check_scope_sensor(lines, role, rows, exports, report=None):
    resolver = role == 'resolver'
    sensors = [(role, 'sensor', 'path', SENSORS[role], 'ip and src host 10.58.3.1 and dst host 10.58.3.2')]
    if resolver:
        sensors.append(('listener', 'listener', 'client', 'vport0', 'port 15353'))
    ok = b'NV80_STATUS:0'
    markers = [(i, line) for i, line in enumerate(lines)
               if line.startswith((b'# tcpdump ', b'BARRIER', b'# kill -INT ', b'# echo EXPORT_BEGIN',
                                   b'EXPORT_', b'# halt'))]
    events = iter(markers)

    def expect(value):
        i, line = next(events, (-1, b''))
        if line != value:
            raise ValueError('missing or unexpected capture event')
        return i

    jobs = set()
    for _, var, path, interface, rule in reversed(sensors):
        i, line = next(events, (-1, b''))
        command = (f"# tcpdump -n -s 1600 -i {interface} -w /var/{path}.pcap '{rule}' "
                   f'>/var/{path}.log 2>&1 </dev/null & {var}=$!; sleep 1; '
                   f'kill -0 "${var}" || (cat /var/{path}.log; false); echo NV80_STATUS:$?')
        if capture_echo(line) != command.encode() or lines[i+2:i+3] != [ok]:
            raise ValueError('unexpected scope capture start')
        job = re.fullmatch(rb'\[[1-9][0-9]*\] ([1-9][0-9]*)', lines[i+1])
        if not job or job[1] in jobs:
            raise ValueError('unexpected scope capture job')
        jobs.add(job[1])
    for row in rows:
        for edge in (('start', 'end') if row['case'] == 'close' else ('start',)):
            stamps = [row[edge+'_us']] if resolver else row['peer_'+edge]
            for stamp in stamps:
                i = expect(f'BARRIER {stamp}'.encode())
                command = b'# '+(b'kill -0 "$pid" && ' if resolver else b'')+b'/root/client barrier; echo NV80_STATUS:$?'
                if lines[i-1] != command or lines[i+1:i+2] != [ok]:
                    raise ValueError('unexpected scope clock status')
    for name, var, path, interface, _ in sensors:
        stop = expect(f'# kill -INT "${var}" && wait "${var}"; echo NV80_STATUS:$?'.encode())
        i, line = next(events, (-1, b''))
        command = (f'# echo EXPORT_BEGIN && cat /var/{path}.log && echo EXPORT_DATA && '
                   f'sha256 -q /var/{path}.pcap && od -An -tx1 -v /var/{path}.pcap && echo EXPORT_END; echo NV80_STATUS:$?')
        begin = expect(b'EXPORT_BEGIN')
        expect(b'EXPORT_DATA')
        end = expect(b'EXPORT_END')
        if (i != stop+2 or begin != i+1 or lines[stop+1] != ok or capture_echo(line) != command.encode()
                or lines[end+1:end+2] != [ok]):
            raise ValueError('unexpected scope capture stop or export')
        check_export(lines[begin:end+1], interface, exports[name])
        if not resolver and report and report.get('mode') in ('patched', 'private', 'privacy'):
            check_authorities(lines[markers[0][0]+1:stop], report)
    expect(b'# halt')
    if next(events, None) is not None:
        raise ValueError('extra scope capture event')


def check_scope_consoles(work, report, cases, messages):
    if set(report['console_sha256']) != set(SCOPE_CONSOLES) or set(report['exports']) != {*SENSORS, 'listener'}:
        raise ValueError('unexpected scope evidence inventory')
    expected = [(lane, case['case'], case['client']) for lane in LANES for case in cases]
    if [(r['lane'], r['case'], r['role']) for r in report['observations']] != expected:
        raise ValueError('unexpected scope client schedule')
    for role in SCOPE_CONSOLES:
        lines = access_console(work / role / 'console.log', report['console_sha256'][role])
        if role in SENSORS:
            check_scope_sensor(lines, role, report['observations'], report['exports'], report)
        else:
            check_client_console(lines, role, report['observations'], cases, messages, access=False)


def check_access_consoles(work, report, cases, messages):
    logs = {}
    pins = report.get('console_sha256')
    if not isinstance(pins, dict) or set(pins) != set(SCOPE_CONSOLES):
        raise ValueError('missing access consoles')
    for role in SCOPE_CONSOLES:
        lines = access_console(work / role / 'console.log', pins[role])
        if role == 'resolver':
            pids = check_status_console(lines, report.get('control_status'))
        if role in ('resolver', 'upstream'):
            logs[role] = stage_logs(work, role)
            check_stage_sequence(lines, report, role, logs[role])
            check_access_trust(lines, role, report, work / 'public', logs[role])
            bounds = check_sensor_console(lines, role, report['exports'][role])
            check_access_capture(lines, role, report, bounds)
        else:
            check_client_console(lines, role, report['observations'], cases, messages)
    return logs, pids


def exercise_access(work, guests, report):
    upstream, resolver = guests['upstream'], guests['resolver']
    prepare_peer(work, upstream, resolver, report)
    shell(upstream, 'nsd -d -c /var/scope/53.conf >/var/plain-start 2>&1 </dev/null & '
          'plain=$!; sleep 2; kill -0 "$plain"')
    (work / 'controls').mkdir()
    report['plaintext'] = []
    start = time.time()
    start_sensors(guests, access=True)
    plain_controls(work, guests, report, 9)
    shell(upstream, 'nsd -d -c /var/scope/15454.conf >/var/nsd-start 2>&1 </dev/null & '
          'nsd=$!; sleep 2; kill -0 "$nsd"')
    (work / 'messages').mkdir()
    raw = (work / 'data/cases.csv').read_bytes()
    if hashlib.sha256(raw).hexdigest() != TRANSPORT_MATRIX_SHA:
        raise ValueError('access matrix drift')
    cases = list(csv.DictReader(raw.decode('ascii').splitlines()))
    report['observations'] = []
    report['resolver_stages'] = []
    report['control_status'] = []
    for lane, fault in FAULTS.items():
        for mode, indexes in [('valid', range(4)), (fault, [4]), ('valid', [5])]:
            if mode != 'offline':
                shell(upstream, f'/root/client peer {mode} >/var/tls 2>&1 </dev/null & '
                      'peer=$!; sleep 1; kill -0 "$peer" && cat /var/tls')
            stage = dict(lane=lane, case=cases[indexes[-1]]['case'], mode=mode,
                         before=resolver_files(resolver, report))
            report['resolver_stages'].append(stage)
            status = shell(resolver, 'unbound -d -c /var/scope.conf >/var/start 2>&1 </dev/null & '
                           'pid=$!; sleep 2; kill -0 "$pid" && unbound-control -c /var/scope.conf status || '
                           '(cat /var/start; false)')
            report['control_status'].append(access_status(status.splitlines()[-8:]))
            snapshot(work, resolver, report, lane, ACCESS_COLD[stage['case']])
            for i in indexes:
                case = cases[i]
                name, client = case['case'], case['client']
                role = 'allowed' if client in ('lan', 'vpn') else 'denied'
                row = {'lane': lane, 'case': name, 'role': role, 'mode': mode, 'before': barriers(work)}
                report['observations'].append(row)
                row['start_us'], row['peer_start'] = clock_sample(upstream, resolver)
                row['start_ns'] = time.monotonic_ns()
                output = shell(guests[role], f'/root/client {lane} {client} {i+1}')
                row['end_ns'] = time.monotonic_ns()
                capture(work / 'messages', lane, name, output)
                for kind in ('query', 'reply'):
                    row[kind+'_sha256'] = digest(work / 'messages' / f'{lane}-{name}.{kind}')
                time.sleep(1 if i >= 3 else 0.2)
                row['drained_ns'] = time.monotonic_ns()
                row['end_us'], row['peer_end'] = clock_sample(upstream, resolver)
                row['after'] = barriers(work)
                if name in ACCESS_WARM:
                    snapshot(work, resolver, report, lane, name)
            shell(resolver, 'kill -TERM "$pid" && wait "$pid"')
            stage['after'] = resolver_files(resolver, report)
            # Include final TLS records on process shutdown in this stage.
            row['after'] = barriers(work)
            log = shell(resolver, 'echo LOG && cat /var/start').split(b'\nLOG\n')[1]
            (work / 'resolver' / f'{lane}-{name}.log').write_bytes(log)
            if mode != 'offline':
                output = shell(upstream, 'kill -TERM "$peer" && { wait "$peer"; echo LOG; cat /var/tls; }')
                (work / 'upstream' / f'{lane}-{name}.log').write_bytes(output.split(b'\nLOG\n')[1])
    shell(upstream, 'kill -TERM "$nsd" && wait "$nsd"')
    plain_controls(work, guests, report, 13)
    shell(upstream, 'kill -TERM "$plain" && wait "$plain"')
    stop_sensors(work, guests, report)
    report['interval'] = [time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))
                          for t in (start-10, time.time()+10)]


def link_setup(frame):
    if frame[12:14] == b'\x08\x06':
        return True
    if frame[12:14] == b'\x86\xdd' and len(frame) >= 64 and (
            (frame[20] == 58 and frame[54] in (135, 136)) or
            (frame[20] == 0 and frame[54:64] == bytes.fromhex('3a000100050200008300'))):
        return True
    return False


def tls_packet(frame):
    if link_setup(frame):
        return None
    if (len(frame) < 54 or frame[12:15] != b'\x08\x00E' or frame[23] != 6 or
            int.from_bytes(frame[16:18], 'big') != len(frame)-14 or
            int.from_bytes(frame[20:22], 'big') & ~0x4000):
        raise ValueError('unexpected upstream protocol')
    src, dst = frame[26:30], frame[30:34]
    sport, dport = struct.unpack_from('!HH', frame, 34)
    if not 20 <= (frame[46] >> 4)*4 <= len(frame)-34:
        raise ValueError('invalid TLS transport header')
    outbound = (src, dst, dport) == (SOURCE, AUTHORITY, 18530)
    if not outbound and (src, dst, sport) != (AUTHORITY, SOURCE, 18530):
        raise ValueError('unexpected upstream endpoint')
    return outbound, frame[47]


def padded_question(name, kind):
    # Exclude only the random transaction ID. Require the exact flags,
    # sole OPT and zero-filled EDNS padding for this resolver build.
    header = struct.pack('!5H', 0x110 if kind == 48 else 0x100, 1, 0, 0, 1)
    prefix = header + upstream_question(name, kind) + bytes.fromhex('00002904d000008000')
    size = 128 - 2 - len(prefix) - 6
    return prefix + struct.pack('!HHH', size+4, 12, size) + bytes(size)


# Exact diagnostics from the pinned Unbound and Go peer fixtures.
CERT_FAILURES = {
    'wrong-name': (b'Hostname mismatch', b'unknown certificate'),
    'wrong-ca': (b'unable to get local issuer certificate', b'unknown certificate authority'),
    'expired': (b'certificate has expired', b'expired certificate'),
}


def check_resolver_log(log, pid, row, connects):
    mode = row['mode']
    expected = [b'notice: init module 0: validator', b'notice: init module 1: iterator']
    if mode != 'valid':
        if connects != 10:
            raise ValueError('unexpected resolver fault attempts')
        if mode == 'offline':
            attempt = [b'error: SSL_handshake syscall: Broken pipe']
        else:
            reason, _ = CERT_FAILURES[mode]
            attempt = [b'error: ssl handshake failed crypto error:14FFF086:SSL routines:'
                       b'(UNKNOWN)SSL_internal:certificate verify failed',
                       b'error: ssl handshake cert error: '+reason,
                       b'notice: ssl handshake failed 10.58.3.2 port 18530']
        attempt.append(b'debug: outnettcp got tcp error -1')
        # In the retained trace each pair of attempts precedes one address error.
        expected.extend((attempt*2+[b'debug: tcp error for address 10.58.3.2 port 18530'])*(connects//2))
        expected.extend([b'debug: configured stub or forward servers failed -- returning SERVFAIL',
                         b'debug: return error response SERVFAIL'])

    start, end = row['start_us']//1000000, row['end_us']//1000000
    observed = []
    entries = resolver_log_entries(log.split(b'\n'), pid)
    for stamp, message in entries:
        if not message.startswith((b'info: ', b'debug: ', b'notice: ', b'error: ')):
            raise ValueError('unexpected resolver log level')
        if message.startswith((b'error:', b'notice:', b'debug: outnettcp', b'debug: tcp error',
                               b'debug: configured stub', b'debug: return error')):
            # Resolver logs have second precision. Startup precedes the query.
            if (len(observed) < 2 and stamp > start) or (len(observed) >= 2 and not start <= stamp <= end):
                raise ValueError('resolver diagnostic outside query interval')
            observed.append(message)
    if observed != expected:
        raise ValueError('unexpected resolver diagnostics')
    return entries


def check_access_path(entries, first, last):
    # The diagnostic pass already checks PID, timestamp order, individual
    # handshake errors and their count. Correlate those attempts with the
    # resolver's query and reply path, in its own whole-second clock.
    route = (b'info:', b'debug: sending to target', b'debug: outnettcp',
             b'debug: tcp error for address', b'debug: return error response')
    events = iter((stamp, text) for stamp, text in entries if text.startswith(route))
    # The older pilot had no snapshots. When logged, require the complete
    # cold/warm sequence, independently of the console and file checks.
    dump = b'info: control cmd:  dump_cache'
    snapshots = any(text == dump for _, text in entries)

    def expect(text, row=None):
        stamp, observed = next(events, (None, None))
        if observed != text:
            raise ValueError('unexpected TLS resolver path')
        if row and not row['start_us']//1000000 <= stamp <= row['end_us']//1000000:
            raise ValueError('TLS resolver event outside query')
        return stamp

    def exchange(question, row, *, key=False):
        expect(b'info: validator operate: query '+question, row)
        expect(b'info: resolving '+question, row)
        expect(b'info: processQueryTargets: '+question, row)
        failed = row['case'] == 'fault'
        for _ in range(5 if failed else 1):
            expect(b'info: sending query: '+question, row)
            expect(b'debug: sending to target: <.> 10.58.3.2#18530', row)
            if failed:
                for _ in range(2):
                    expect(b'debug: outnettcp got tcp error -1', row)
                expect(b'debug: tcp error for address 10.58.3.2 port 18530', row)
            expect(b'info: iterator operate: query '+question, row)
            if failed:
                expect(b'info: processQueryTargets: '+question, row)
        if failed:
            expect(b'debug: return error response SERVFAIL', row)
        else:
            if not key:
                expect(b'info: normalize: removing promiscuous RRset: secure.test. NS IN', row)
                expect(b'info: normalize: removing irrelevant RRset: ns.secure.test. A IN', row)
            expect(b'info: response for '+question, row)
            expect(b'info: reply from <.> 10.58.3.2#18530', row)
            expect(b'info: query response was ANSWER', row)
            expect(b'info: finishing processing for '+question, row)
        expect(b'info: validator operate: query '+question, row)

    expect(b'info: DelegationPoint<.>: 0 names (0 missing), 1 addrs (0 result, 1 avail) parentNS')
    expect(b'info: adding trusted key secure.test. DNSKEY IN')
    expect(b'info: start of service (unbound 1.26.1).')
    if expect(b'info: control cmd:  status') > first['start_us']//1000000:
        raise ValueError('late TLS resolver status')
    if snapshots and expect(dump) > first['start_us']//1000000:
        raise ValueError('late TLS cold cache reading')
    # Only the first process serves two allowed clients. The intervening
    # guest and WAN controls must not contribute a recursion.
    rows = (first, last) if last['case'] == 'before' else (last,)
    for row in rows:
        name = row['case']
        subnet = 4 if name == 'vpn' else 1
        client = f'10.58.{subnet}.2' if row['lane'].endswith('4') else f'fd58:{subnet}::2'
        number = {'vpn': 1, 'before': 3, 'fault': 4, 'after': 5}[name]
        question = f'load{number:02}.secure.test. A IN'.encode()
        expect(b'info: '+client.encode()+b' '+question, row)
        exchange(question, row)
        if name in ('vpn', 'after'):
            expect(b'info: prime trust anchor', row)
            exchange(b'secure.test. DNSKEY IN', row, key=True)
            expect(b'info: validate keys with anchor(DS): sec_status_secure', row)
            expect(b'info: Successfully primed trust anchor secure.test. DNSKEY IN', row)
            expect(b'info: validator operate: query '+question, row)
        if name != 'fault':
            expect(b'info: validate(positive): sec_status_secure', row)
            expect(b'info: validation success '+question, row)
        if snapshots and name == 'vpn':
            for _ in range(3):
                if not row['end_us']//1000000 <= expect(dump) <= last['start_us']//1000000:
                    raise ValueError('misplaced TLS warm cache reading')

    stop = b'info: service stopped (unbound 1.26.1).'
    if expect(stop) < last['end_us']//1000000:
        raise ValueError('early TLS resolver stop')
    count = len(rows)
    tail = [stop]+[text for _, text in events]
    mesh = (f'info: mesh has 0 recursion states (0 with reply, 0 detached), 0 waiting replies, '
            f'{count} recursion replies sent, 0 replies dropped, 0 states jostled out').encode()
    if tail[3:4] != [mesh]:
        raise ValueError('unexpected TLS recursion replies')
    check_shutdown_stats(tail[:3]+tail[4:], count)


def check_peer(lines, mode, pin, stage, ports):
    # Each accepted socket must match a distinct, completed TCP opening.
    accepts = [f'ACCEPT 10.58.3.1:{port} 10.58.3.2:18530'.encode() for port in ports]
    if not lines or lines[0] != b'READY '+pin.encode() or not ports or len(set(ports)) != len(ports):
        raise ValueError('missing peer identity or connection')
    selected = b'SELECT '+pin.encode()+b' sni=expected'
    if mode != 'valid':
        _, alert = CERT_FAILURES[mode]
        expected = [line for accept in accepts for line in (accept, selected, b'END remote error: tls: '+alert)]
        if lines[1:] != expected:
            raise ValueError('unexpected session during certificate failure')
        return
    first = 'load01' if stage == 'before' else 'load05'
    expected = [padded_question(first+'.secure.test.', 1), padded_question('secure.test.', 48)]
    if stage == 'before':
        expected.append(padded_question('load03.secure.test.', 1))
    if (len(ports) != 1 or lines[1:4] != [accepts[0], selected, b'HANDSHAKE 0304 resumed=false'] or
            lines[4::2] != [b'FRAME 128']*len(expected) or len(lines) != 4+2*len(expected)):
        raise ValueError('unexpected healthy peer transcript')
    questions = []
    for line in lines[5::2]:
        if not line.startswith(b'DNS '):
            raise ValueError('missing decrypted question')
        questions.append(base64.b64decode(line[4:], validate=True)[2:])
    if questions != expected:
        raise ValueError('wrong encrypted questions')


def tls_records(data, *, limit=7):
    # Pinned guest pair, one direction at a time. Require whole TLS records even
    # when the ClientHello spans segments. No decryption or key export.
    pattern = []
    at = 0
    while at < len(data):
        if at+5 > len(data):
            raise ValueError('short TLS record header')
        kind, version, size = struct.unpack_from('!BHH', data, at)
        at += 5 + size
        if version != 0x0303 or at > len(data) or not size or len(pattern) >= limit:
            raise ValueError('unexpected TLS record framing')
        pattern.append((kind, size))
    return tuple(pattern)


def hello_fields(record, *, server):
    # Pinned single-record hellos. Check both length fields and the legacy
    # version, then walk the vectors since extension order can vary.
    size, header = ((1215, '16030304ba020004b60303') if server else
                    (1527, '16030305f2010005ee0303'))
    if len(record) != size or record[:11] != bytes.fromhex(header):
        raise ValueError('unexpected TLS hello header')
    at = 43  # skip the 32-byte random

    def take(size):
        nonlocal at
        if at+size > len(record):
            raise ValueError('truncated TLS hello field')
        at += size
        return record[at-size:at]

    def length(width):
        return int.from_bytes(take(width), 'big')

    session = bytes(take(length(1)))
    suites = take(2 if server else length(2))
    compression = take(1 if server else length(1))
    total = length(2)
    if (len(session) != 32 or len(suites) % 2 or compression != b'\0' or total != len(record)-at or
            not any(suites[i:i+2] == b'\x13\x01' for i in range(0, len(suites), 2))):
        raise ValueError('unexpected TLS hello vectors or cipher suite')
    extensions = {}
    while at < len(record):
        kind = length(2)
        if kind in extensions:
            raise ValueError('duplicate TLS hello extension')
        extensions[kind] = take(length(2))
    # No pre_shared_key, early_data or nonempty legacy session ticket.
    if 41 in extensions or 42 in extensions or extensions.get(35):
        raise ValueError('unexpected TLS resumption or early data')
    return session, extensions


def check_client_hello(record):
    session, extensions = hello_fields(record, server=False)
    # Exactly one host_name, with the same name during certificate faults.
    if extensions.get(0) != b'\x00\x10\x00\x00\x0dupstream.test':
        raise ValueError('unexpected TLS server name')
    if extensions.get(43) != bytes.fromhex('0403040303'):
        raise ValueError('unexpected TLS version offer')
    return session


def check_server_hello(record):
    session, extensions = hello_fields(record, server=True)
    if set(extensions) != {43, 51} or extensions[43] != b'\x03\x04':
        raise ValueError('unexpected TLS server negotiation')
    return session


def check_hello_pairs(offered, echoed, seen):
    # Match by resolver port. The continuing LAN control has no new hello.
    sessions = set(offered.values())
    if offered != echoed or len(sessions) != len(offered) or sessions & seen:
        raise ValueError('mismatched or repeated TLS session ID')
    seen.update(sessions)


def check_tls_connection(packets, stage):
    # This fixture completes the handshake before sending a ClientHello.
    # Each tuple holds direction (0 client, 1 server), flags, seq, ack, size.
    if len(packets) < 3:
        raise ValueError('short TLS connection')
    client, server = packets[0][2], packets[1][2]
    next_seq = [(client+1) % 2**32, (server+1) % 2**32]
    if packets[:3] != [(0, 2, client, 0, 0), (1, 18, server, next_seq[0], 0),
                       (0, 16, next_seq[0], next_seq[1], 0)]:
        raise ValueError('invalid TLS TCP opening')

    # Every ACK in this isolated trace covers all observed peer bytes.
    # Allow segmentation, but no pure ACK without progress or data after FIN.
    transfers = []
    close = []
    for side, flags, seq, ack, size in packets[3:]:
        other = 1-side
        if close or flags == 17:
            if size or len(close) >= 6:
                raise ValueError('unexpected TLS TCP teardown')
            close.append((side, flags, (seq-next_seq[side]) % 2**32, (ack-next_seq[other]) % 2**32))
            continue
        if (flags not in (16, 24) or seq != next_seq[side] or ack != next_seq[other] or
                (not size and flags != 16)):
            raise ValueError('unexpected TLS TCP sequence or acknowledgement')
        sender = 'client' if side == 0 else 'server'
        if not size:
            transfers.append(sender+' ACK')
        elif not transfers or transfers[-1] != sender:
            transfers.append(sender)
        next_seq[side] = (seq+size) % 2**32

    # Count each run of same-direction payload once, independent of segmentation.
    # Pure ACKs are observable too, even if the next packet repeats the ACK.
    expected = ['client', 'server ACK', 'server', 'client ACK', 'client']
    if stage != 'fault':
        expected.extend(['server ACK', 'client', 'server', 'client', 'server', 'client ACK'])
        if stage == 'before':
            expected.extend(['client', 'server', 'client ACK'])
        expected.append('client')
    if transfers != expected:
        raise ValueError('unexpected TLS TCP data or ACK order')

    # Offsets are relative to the end of data on each side. Either side
    # may close first. Crossed FINs repeat once with an updated ACK.
    if len(close) == 4:
        first = close[0][0]
        second = 1-first
        if close == [(first, 17, 0, 0), (second, 16, 0, 1),
                     (second, 17, 0, 1), (first, 16, 1, 1)]:
            return
    if len(close) == 6 and all(sorted(close[i:i+2]) == [(0, *fields), (1, *fields)]
                               for i, fields in [(0, (17, 0, 0)), (2, (17, 0, 1)), (4, (16, 1, 1))]):
        return
    raise ValueError('incomplete or inconsistent TLS TCP close')


def check_tls_transport(windows, rows):
    # Reassemble per client port within each resolver lifetime. The VPN
    # connection stays open through both refusals and the LAN control.
    connections = {}
    completed = []
    stages = {}
    for frames, row in zip(windows, rows, strict=True):
        name = row['case']
        if row['mode'] == 'offline':
            check_tls_window(frames, name, 'offline', {})
            continue
        for frame in frames:
            outbound, flags = tls_packet(frame)
            src, dst, seq, ack = struct.unpack_from('!HHII', frame, 34)
            size = len(frame)-34-(frame[46] >> 4)*4
            port = src if outbound else dst
            packets = connections.setdefault(port, [])
            packets.append((int(not outbound), flags, seq, ack, size))
            # The third segment completes the handshake. Only publish
            # this order after validating the full connection below.
            if len(packets) == 3:
                completed.append(port)
        if name in ('before', 'fault', 'after'):
            if len(connections) != (10 if name == 'fault' else 1) or 0 in connections:
                raise ValueError('unexpected TLS TCP connection count')
            for packets in connections.values():
                check_tls_connection(packets, name)
            stages[row['lane'], name] = tuple(completed)
            completed.clear()
            connections.clear()
    if connections:
        raise ValueError('unfinished TLS TCP stage')
    return stages


def check_tls_window(frames, name, mode, active):
    # VPN opens the connection used by the LAN control. The intervening
    # refusals must not send data. Each fault and repair starts cold.
    if name in ('vpn', 'fault', 'after'):
        active.clear()
    streams = {}
    pending = None
    refused_ports = set()
    connects = 0
    for frame in frames:
        outbound, flags = tls_packet(frame)
        src, dst, seq, ack = struct.unpack_from('!HHII', frame, 34)
        payload = frame[34+(frame[46] >> 4)*4:]
        if mode == 'offline':
            # This peer refuses each serial attempt with RST+ACK.
            if payload:
                raise ValueError('unexpected offline payload')
            if outbound and src and src not in refused_ports and flags == 2 and ack == 0 and pending is None:
                refused_ports.add(src)
                pending = (src, (seq+1) % (1 << 32))
                connects += 1
            elif not outbound and flags == 20 and seq == 0 and pending == (dst, ack):
                pending = None
            else:
                raise ValueError('unmatched offline reset')
            continue
        if not outbound:
            continue
        if name in ('guest', 'wan') and (payload or flags not in (16, 17)):
            raise ValueError('denied client caused upstream traffic')
        if flags == 2:
            if payload:
                raise ValueError('unexpected SYN data')
            connects += 1
            streams[src] = bytearray()
            active[src] = (seq+1, streams[src])
        if payload:
            origin, stream = active.get(src, (0, None))
            if stream is None or (seq-origin) % (1 << 32) != len(stream):
                raise ValueError('non-contiguous outbound TLS data')
            if name == 'before' and not streams:
                streams[src] = stream
            stream.extend(payload)

    hello = ((22, 1522),)
    healthy = hello + ((20, 1), (23, 53)) + ((23, 147),)*2
    alert = ((23, 19),)
    expected = {'vpn': [healthy], 'guest': [], 'wan': [],
                'before': [healthy + ((23, 147),) + alert],
                'fault': [] if mode == 'offline' else [hello + alert]*10,
                'after': [healthy + alert]}
    attempts = {'vpn': 1, 'guest': 0, 'wan': 0, 'before': 0, 'fault': 10, 'after': 1}
    if (pending is not None or connects != attempts[name] or
            [tls_records(data) for data in streams.values()] != expected[name]):
        raise ValueError('unexpected outbound TLS window')
    if not connects:
        return 0, {}
    return connects, {port: check_client_hello(stream[:1527]) for port, stream in streams.items()}


def check_tls_replies(frames, name, active):
    # The client stream check fixes the SYN count. Match each server
    # opening to that SYN and track the next sequence and FIN across cases.
    if name in ('vpn', 'fault', 'after'):
        active.clear()
    pending = {}
    streams = {}
    for frame in frames:
        outbound, flags = tls_packet(frame)
        src, dst, seq, ack = struct.unpack_from('!HHII', frame, 34)
        if outbound:
            if flags == 2:
                if not src or src in pending or src in active:
                    raise ValueError('ambiguous TLS connection')
                pending[src] = (seq+1) % 2**32
            continue
        payload = frame[34+(frame[46] >> 4)*4:]
        if flags == 18:
            if payload or pending.pop(dst, None) != ack:
                raise ValueError('unmatched TLS SYN acknowledgement')
            active[dst] = ((seq+1) % 2**32, False)
            streams[dst] = bytearray()
            continue
        if dst not in active or flags not in (16, 17, 24):
            raise ValueError('unexpected TLS reply endpoint or flags')
        expected, closed = active[dst]
        if flags == 17:
            # Some failed handshakes repeat the same payload-free FIN.
            if payload or seq != expected:
                raise ValueError('unexpected TLS reply close')
            active[dst] = (seq, True)
            continue
        if not payload:
            continue
        if closed or seq != expected or name in ('guest', 'wan'):
            raise ValueError('unexpected TLS reply data')
        active[dst] = ((seq+len(payload)) % 2**32, False)
        stream = streams.setdefault(dst, bytearray())
        if len(stream)+len(payload) > 8*(5+16640):
            raise ValueError('oversized TLS reply stream')
        stream.extend(payload)

    count = {'vpn': 1, 'guest': 0, 'wan': 0, 'before': 1, 'fault': 10, 'after': 1}
    terminal = name in ('before', 'fault', 'after')
    if any(closed != terminal for _, closed in active.values()):
        raise ValueError('unexpected TLS reply lifetime')
    if pending or len(streams) != count[name]:
        raise ValueError('missing TLS reply stream')
    echoed = {}
    for port, stream in streams.items():
        records = tls_records(stream, limit=8)
        if name != 'before':
            # The pinned ServerHello and compatibility CCS precede four
            # encrypted handshake records. Certificate and signature sizes vary.
            if (len(records) < 6 or records[:3] != ((22, 1210), (20, 1), (23, 27)) or
                    stream[5+1210+5] != 1 or
                    any(kind != 23 or not 17 < size <= 16640 for kind, size in records[3:5]) or
                    records[5] != (23, 53)):
                raise ValueError('unexpected TLS server handshake')
            echoed[port] = check_server_hello(stream[:1215])
            records = records[6:]
        replies = {'fault': (), 'before': ((23, 436),)}
        if records != replies.get(name, ((23, 436), (23, 214))):
            raise ValueError('unexpected encrypted reply window')
    return echoed


def plain_messages(lane, number):
    # Fixed NSD minimal response. No recursion or EDNS on these direct probes.
    question = upstream_question(f'load{number:02}.secure.test.', 1)
    query = struct.pack('!6H', 0x5800+number, 0, 1, 0, 0, 0) + question
    reply = (struct.pack('!6H', 0x5800+number, 0x8400, 1, 1, 0, 0) + question
             + struct.pack('!HHHIH4B', 0xc00c, 1, 1, 3600, 4, 192, 0, 2, number))
    if lane.startswith('tcp'):
        return [struct.pack('!H', len(w)) + w for w in (query, reply)]
    return [query, reply]


def check_plain_window(frames, row):
    lane, number = row['lane'], row['number']
    tcp = lane.startswith('tcp')
    protocol = 6 if tcp else 17
    port = None
    messages = []
    directions = [[], []]
    for f in frames:
        if lane.endswith('4'):
            if (len(f) < 42 or f[12:15] != b'\x08\x00E' or f[23] != protocol or
                    int.from_bytes(f[16:18], 'big') != len(f)-14 or
                    int.from_bytes(f[20:22], 'big') & ~0x4000):
                raise ValueError('invalid IPv4 control')
            endpoints, src, dst, data = f[26:34], SOURCE, AUTHORITY, f[34:]
        else:
            if (len(f) < 62 or f[12:14] != b'\x86\xdd' or f[14] >> 4 != 6 or f[20] != protocol or
                    int.from_bytes(f[18:20], 'big') != len(f)-54):
                raise ValueError('invalid IPv6 control')
            src, dst = (struct.pack('!HH10xH', 0xfd58, 3, host) for host in (1, 2))
            endpoints, data = f[22:54], f[54:]
        sport, dport = struct.unpack_from('!HH', data)
        if port is None:
            port = sport
        if not port or (endpoints, sport, dport) not in ((src+dst, port, 53), (dst+src, 53, port)):
            raise ValueError('wrong plaintext endpoint')
        reverse = endpoints == dst+src
        directions[reverse].append(f)
        if tcp:
            if (len(data) < 20 or not 20 <= (data[12] >> 4)*4 <= len(data) or
                    data[13] not in (2, 18, 16, 17, 24, 25)):
                raise ValueError('invalid control TCP header')
            payload = data[(data[12] >> 4)*4:]
            if not payload:
                continue
            if data[13] & 2:
                raise ValueError('unexpected plaintext SYN data')
        else:
            if int.from_bytes(data[4:6], 'big') != len(data):
                raise ValueError('invalid control UDP length')
            payload = data[8:]
        messages.append((reverse, payload))
    if tcp:
        check_client_tcp(frames, lane)
    query, reply = plain_messages(lane, number)
    if (messages != [(False, query), (True, reply)] or
            hashlib.sha256(query).hexdigest() != row['query_sha256'] or
            hashlib.sha256(reply).hexdigest() != row['reply_sha256']):
        raise ValueError('missing or incorrect plaintext control')
    return directions


def frame_identity(frame):
    # Called only after the respective parser validates the IP and
    # transport headers. Guest checksum offload can change these fields.
    data = bytearray(frame)
    if frame[12:14] == b'\x08\x00':
        data[24:26] = bytes(2)
        start, protocol = 34, frame[23]
    else:
        start, protocol = 54, frame[20]
    checksum = start + (6 if protocol == 17 else 16)
    data[checksum:checksum+2] = bytes(2)
    return bytes(data)


def check_plain_sensors(work, report, controls):
    sensors = {}
    for role, interface in SENSORS.items():
        records, pin, log_pin = read_sensor(work / role, 'native', report['exports'][role])
        cursor, previous = 0, 0
        for row, expected in zip(report['plaintext'], controls, strict=True):
            if role == 'resolver':
                start, end = row['start_us'], row['end_us']
            else:
                # Inside both possible edges of the peer clock bracket.
                start, end = row['peer_start'][1], row['peer_end'][0]
            if type(start) is not int or type(end) is not int or not previous < start < end:
                raise ValueError('invalid guest plaintext interval')
            previous = end
            frames = []
            while cursor < len(records) and records[cursor][0] <= end:
                stamp, frame = records[cursor]
                if not start+2 < stamp < end-2:
                    raise ValueError('plaintext outside guest control window')
                frames.append(frame)
                cursor += 1
            observed = check_plain_window(frames, row)
            for native, link in zip(observed, expected, strict=True):
                if list(map(frame_identity, native)) != list(map(frame_identity, link)):
                    raise ValueError('guest and link plaintext observations differ')
        if cursor != len(records):
            raise ValueError('plaintext after final guest control')
        sensors[role] = dict(interface=interface, filter=PLAIN_FILTER, frames=cursor,
                             pcap_sha256=pin, log_sha256=log_pin, kernel_drops=0)
    report['sensors'] = sensors


def control_schedule(report):
    controls = report.get('plaintext', [])
    if [(r['lane'], r['number']) for r in controls] != list(zip(LANES*2, range(9, 17))):
        raise ValueError('incomplete plaintext controls')
    before, after = controls[:4], controls[4:]
    previous = 0
    for row in before:
        check_access_time(row, 'plain', previous)
        previous = row['end_ns']
    if previous > report['observations'][0]['start_ns']:
        raise ValueError('overlapping plaintext controls')
    previous = report['observations'][-1]['end_ns']
    for row in after:
        check_access_time(row, 'plain', previous)
        previous = row['end_ns']
    return before, after


def access_windows(work, report, before, after):
    # QEMU can interleave opposite directions differently at the two
    # ends of the link. Compare the ordered bytes in each direction within each case.
    windows, peer_windows = [], []
    controls = {}
    rows = [*before, *report['observations'], *after]
    for side, key in [('resolver', 'resolver_sha256'), ('upstream', 'peer_sha256')]:
        records, pin, size = packet_records(work / side / 'upstream.pcap', 65536)
        if pin != report['captures']['upstream'][key]:
            raise ValueError('changed upstream capture')
        boundaries = {pos for pos, _ in records} | {size}
        packets = [(pos, frame) for pos, frame in records if not link_setup(frame)]
        cursor, previous = 0, 24
        for index, row in enumerate(rows):
            low, high = row['before'][side], row['after'][side]
            if low not in boundaries or high not in boundaries or not previous <= low <= high:
                raise ValueError('invalid upstream barriers')
            previous = high
            window = []
            while cursor < len(packets) and packets[cursor][0] < high:
                pos, frame = packets[cursor]
                if pos < low:
                    raise ValueError('unattributed upstream traffic')
                window.append(frame)
                cursor += 1
            i = index-len(before)
            if not 0 <= i < len(report['observations']):
                directions = check_plain_window(window, row)
                if side == 'resolver':
                    # check_plain_window validated a single port and fixed IP headers.
                    start = 34 if row['lane'].endswith('4') else 54
                    row['client_port'] = struct.unpack_from('!H', directions[0][0], start)[0]
                    controls[index] = directions
                elif controls[index] != directions:
                    raise ValueError('plaintext observations disagree')
                continue
            for frame in window:
                tls_packet(frame)
            if side == 'resolver':
                windows.append(window)
            else:
                peer_windows.append(window)
                for source in (SOURCE, AUTHORITY):
                    if ([f for f in window if f[26:30] == source] !=
                            [f for f in windows[i] if f[26:30] == source]):
                        raise ValueError('upstream observations disagree')
        if cursor != len(packets):
            raise ValueError('unattributed upstream traffic')
    return windows, [controls[i] for i in sorted(controls)], peer_windows


def check_access_time(row, client, previous):
    # Charge the entire host command including the control probe. These
    # monotonic intervals do not measure guest clocks or packet latency.
    start, end = row['start_ns'], row['end_ns']
    limit = (15 if client == 'lan' else 5)*10**9
    if type(start) is not int or type(end) is not int or not previous <= start < end <= start+limit:
        raise ValueError('invalid access interval or exceeded deadline')


def access_calibration(rows, interval):
    # Both sampled clocks must fit the same interval used for certificate
    # and DNSSEC replay. Never subtract timestamps from different clocks
    # to infer the duration of a query or drain.
    lower, upper = [calendar.timegm(time.strptime(t, '%Y-%m-%dT%H:%M:%SZ'))*1000000 for t in interval]
    resolver, upstream = lower, lower
    drained = 0
    offsets = []
    for row in rows:
        short = 'number' not in row and row.get('case') in ('vpn', 'guest', 'wan')
        minimum = 200000000 if short else 1000000000
        start, end, finish = row['start_ns'], row['end_ns'], row['drained_ns']
        if (any(type(t) is not int for t in (start, end, finish)) or
                not drained <= start < end or finish-end < minimum):
            raise ValueError('overlapping access exchange or short drain')
        drained = finish
        for edge in ('start', 'end'):
            stamp = row[edge+'_us']
            first, last = row['peer_'+edge]
            offsets.append(clock_bounds(stamp, first, last))
            if not (resolver+2 < stamp < upper-2 and upstream+2 < first < last < upper-2):
                raise ValueError('overlapping or out-of-window access clocks')
            resolver, upstream = stamp, last
    return dict(samples=len(offsets), max_width_us=max(b-a for a, b in offsets),
                min_offset_us=min(a for a, _ in offsets), max_offset_us=max(b for _, b in offsets))


def replay_access(work, report, cases):
    start, end = report['interval']
    if not report['peers']['start_utc'] <= start < end <= report['peers']['end_utc']:
        raise ValueError('outside verified certificate window')
    report['host_spans_us'] = warm_span(report['observations'], access=True)
    report['replay'] = json.loads(command('sh', 'tools/go.sh', 'run', './tools/m1-campaign-analysis',
                                         'scope-access', str(work / 'data/cases.csv'), str(work / 'data/anchor'),
                                         report['inputs']['anchor'], start, end, str(work / 'messages'),
                                         '--host-span-us', str(max(report['host_spans_us'].values()))))
    verify_cache(work, report)
    messages = check_client_paths(work, report)
    before, after = control_schedule(report)
    check_plain_files(work)
    recheck_certificates(work / 'public', report['peers'], report['bundle_sha256'])
    check_resolver_stages(report.get('resolver_stages'), report)
    report['calibration'] = access_calibration(before + report['observations'] + after, report['interval'])
    windows, controls, peer_windows = access_windows(work, report, before, after)
    ports = check_tls_transport(windows, report['observations'])
    if ports != check_tls_transport(peer_windows, report['observations']):
        raise ValueError('different TLS opening order')
    check_plain_sensors(work, report, controls)
    logs, pids = check_access_consoles(work, report, cases, messages)
    check_access_stages(report, cases, windows, logs, pids, ports)


def check_access_stages(report, cases, windows, logs, pids, ports):
    active = {}
    replies = {}
    sessions = set()
    previous = 0
    schedule = ((lane, case) for lane in LANES for case in cases)
    for row, (lane, case), window in zip(report['observations'], schedule, windows, strict=True):
        name = case['case']
        mode = FAULTS[lane] if name == 'fault' else 'valid'
        if (lane, name, mode) != (row['lane'], row['case'], row['mode']):
            raise ValueError('unexpected access schedule')
        check_access_time(row, case['client'], previous)
        previous = row['end_ns']
        row['connects'], offered = check_tls_window(window, name, mode, active)
        if mode != 'offline':
            echoed = check_tls_replies(window, name, replies)
            check_hello_pairs(offered, echoed, sessions)
        if name == 'vpn':
            opening = row
        if name not in ('before', 'after', 'fault'):
            continue
        # The first process serves VPN through LAN, but its log is named
        # for the final LAN control. Bound startup by the first query.
        first = opening if name == 'before' else row
        connects = row['connects'] + (opening['connects'] if name == 'before' else 0)
        entries = check_resolver_log(logs['resolver'][lane, name], pids[lane, name], first, connects)
        check_access_path(entries, first, row)
        if mode != 'offline':
            lines = logs['upstream'][lane, name].splitlines()
            accepted = ports[lane, name]
            if len(accepted) != connects:
                raise ValueError('TLS accept count disagrees with client attempts')
            check_peer(lines, mode, report['peers']['der_sha256'][mode], name, accepted)


def exercise(work, guests, report):
    messages = work / 'messages'
    messages.mkdir()
    matrix = (work / 'data/cases.csv').read_bytes()
    pin = scope_profile(report)[1]
    if hashlib.sha256(matrix).hexdigest() != pin:
        raise ValueError('matrix drift')
    cases = list(csv.DictReader(matrix.decode('ascii').splitlines()))
    upstream, resolver = guests['upstream'], guests['resolver']
    start_sensors(guests)
    privacy = pin == PRIVACY_SHA
    ports = (15454,) if privacy else (15454, 15455)
    for port in ports:
        shell(upstream, f'nsd -d -c /var/scope/{port}.conf >/var/start{port} 2>&1 </dev/null & '
              f'pid{port}=$!; sleep 2; kill -0 "$pid{port}" || (cat /var/start{port}; false)')
    start = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time()-10))
    report['observations'] = []
    for lane in LANES:
        if privacy:
            child_zone(upstream, 'secure', report)
            initial = trust_step(resolver, upstream, 'open', report)
        # A new process for every cold sequence. The readiness check does
        # not query any control or seed cache entries.
        shell(resolver, 'unbound -d -c /var/scope.conf >/var/start 2>&1 </dev/null & '
              'pid=$!; sleep 2; kill -0 "$pid" || (cat /var/start; false)')
        snapshot(work, resolver, report, lane, 'cold')
        for i, case in enumerate(cases, 1):
            role = case['client']
            if role not in ('allowed', 'denied'):
                raise ValueError('unexpected client')
            row = {'lane': lane, 'case': case['case'], 'role': role, 'start_ns': time.monotonic_ns()}
            if privacy and role == 'allowed':
                row['active'] = initial if i == 1 else trust_step(resolver, upstream, case['case'], report)
            row['before'] = barriers(work)
            row['start_us'], row['peer_start'] = clock_sample(upstream, resolver)
            report['observations'].append(row)
            result = shell(guests[role], f'/root/client {lane} {role} {i}')
            row['end_ns'] = time.monotonic_ns()
            capture(messages, lane, case['case'], result)
            for kind in ('query', 'reply'):
                row[kind+'_sha256'] = digest(messages / f"{lane}-{case['case']}.{kind}")
            time.sleep(1 if case['case'] == 'close' else 0.1)
            row['after'] = barriers(work)
            row['drained_ns'] = time.monotonic_ns()
            if case['case'] in ('open', 'deny-warm', 'deny-cold'):
                snapshot(work, resolver, report, lane, case['case'])
        row['end_us'], row['peer_end'] = clock_sample(upstream, resolver)
        shell(resolver, 'sleep 1; kill -TERM "$pid" && wait "$pid" && cat /var/start')
        if privacy:
            # Read the guest file directly too, independently of serial buffering.
            log = shell(resolver, "grep -Ei 'load0[12]|10[.]58[.][12][.]2|fd58:[12]::2' /var/start >/dev/null; "
                        'test "$?" = 1 && test -s /var/start && sha256 -q /var/start')
            report.setdefault('resolver_logs', {})[lane] = log.splitlines()[-1].decode('ascii')
            shell(upstream, 'kill -TERM "$pid53" && wait "$pid53"')
    for port in ports:
        shell(upstream, f'kill -TERM "$pid{port}" && wait "$pid{port}"')
    stop_sensors(work, guests, report)
    end = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time()+10))
    report['interval'] = [start, end]


def replay_clients(work, report, cases):
    _, pin, _, count = scope_profile(report)
    start, end = report['interval']
    messages = work / 'messages'
    if pin in (PRIVATE_SHA, PRIVACY_SHA):
        records, link, _ = packet_records(work / 'resolver/upstream.pcap', 65536)
        if link != report['captures']['upstream']['resolver_sha256']:
            raise ValueError('authority capture changed')
        answers = authority_answers(records, report['observations'], cases)
        for name, wire in answers.items():
            with (messages / name).open('xb') as file:
                file.write(wire)
    anchor = work / 'data/anchor'
    report['host_spans_us'] = warm_span(report['observations'])
    report['replay'] = json.loads(command('sh', 'tools/go.sh', 'run', './tools/m1-campaign-analysis',
                                         *analyzer_args(work, report), str(work / 'data/cases.csv'), str(anchor),
                                         report['inputs']['anchor'], start, end, str(messages),
                                         '--host-span-us', str(max(report['host_spans_us'].values()))))
    if report['replay']['exchanges_checked'] != count:
        raise ValueError('incomplete client replay')
    if pin in (PRIVATE_SHA, PRIVACY_SHA):
        expected = {name.removesuffix('.authority'): hashlib.sha256(wire).hexdigest()
                    for name, wire in answers.items()}
        if report['replay']['authority_sha256'] != expected:
            raise ValueError('authority replay differs from capture')


def packet_records(path, snap, timed=False):
    # QEMU filter-dump on this Mac writes little-endian classic Ethernet
    # PCAP. Compare frame multiplicities, not timestamps across VM clocks.
    with path.open('rb') as stream:
        raw = stream.read((4 << 20) + 1)
    if (len(raw) > 4 << 20 or len(raw) <= 24 or
            raw[:24] != struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, snap, 1)):
        raise ValueError('unexpected or empty packet capture')
    packets = []
    offset = 24
    for _ in range(4096):
        if offset + 16 > len(raw):
            raise ValueError('short packet record')
        sec, us, saved, original = struct.unpack_from('<4I', raw, offset)
        offset += 16
        if us >= 1000000 or not 14 <= saved == original <= snap or offset + saved > len(raw):
            raise ValueError('invalid or truncated packet')
        key = sec*1000000+us if timed else offset-16
        if timed and packets and key < packets[-1][0]:
            raise ValueError('native timestamp regression')
        packets.append((key, raw[offset:offset+saved]))
        offset += saved
        if offset == len(raw):
            return packets, hashlib.sha256(raw).hexdigest(), len(raw)
    raise ValueError('excessive packet count')


def frames(path):
    records, pin, _ = packet_records(path, 65536)
    return Counter(frame for _, frame in records), pin


def paired_captures(work):
    result = {}
    for peer in PEERS:
        a, sender = frames(work / 'resolver' / (peer + '.pcap'))
        b, receiver = frames(work / peer / (peer + '.pcap'))
        if a != b:
            raise ValueError('unmatched link captures: ' + peer)
        result[peer] = {'frames': a.total(), 'resolver_sha256': sender, 'peer_sha256': receiver}
    return result


def scope(work, sockets, report, deadline, patched=False):
    run_id = os.environ['LAB80_IMAGE']
    expected = os.environ['LAB80_SHA256']
    if patched:
        disk, report['patch'] = base_image(run_id, expected, patched=True)
        report['profile'] = '8.0 amd64 syspatch 038 TCG'
    else:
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
    matrix = (work / 'data/cases.csv').read_bytes()
    if hashlib.sha256(matrix).hexdigest() != scope_profile(report)[1]:
        raise ValueError('matrix drift on replay')
    cases = list(csv.DictReader(matrix.decode('ascii').splitlines()))
    report['console_sha256'] = {
        role: hashlib.sha256(access_evidence_bytes(work / role / 'console.log')).hexdigest()
        for role in SCOPE_CONSOLES}
    if patched:
        check_patched_setup(work, report)
    if report['mode'] == 'access':
        replay_access(work, report, cases)
        return
    traffic, outbound, peer = check_sensors(work, report, cases)
    if report['mode'] == 'privacy':
        check_privacy_trust(work, report)
    replay_clients(work, report, cases)
    messages = check_client_paths(work, report)
    check_scope_consoles(work, report, cases, messages)
    verify_cache(work, report)
    timing = verify_timing(work, report, traffic, outbound, work / 'observations.csv')
    if report['mode'] in ('patched', 'private'):
        lines = access_console(work / 'resolver/console.log', report['console_sha256']['resolver'])
        check_forward_resolver(lines, report, cases, timing)
    report['calibration'] = peer_windows(report['observations'], peer, traffic, report['timing'])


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
            pending = {role: pool.submit(configure, tty, role, report.get('patch')) for role, tty in guests.items()}
            runtimes = {role: task.result() for role, task in pending.items()}
            if 'patch' in report:
                if any(value != runtimes['resolver'] for value in runtimes.values()):
                    raise ValueError('guest runtime mismatch')
                report['runtime'] = runtimes
        if report['mode'] == 'access':
            exercise_access(work, guests, report)
        else:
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
            elif mode == 'patch':
                patch_image(work, Path(short), report, deadline)
            elif mode in ('scope', 'patched', 'private', 'privacy', 'access'):
                scope(work, Path(short), report, deadline, patched=mode != 'scope')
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
    if sys.argv[1:] not in (['install'], ['patch'], ['scope'], ['patched'], ['private'], ['privacy'], ['access']):
        raise SystemExit('expected install, patch, scope, patched, private, privacy or access')
    run(sys.argv[1])
