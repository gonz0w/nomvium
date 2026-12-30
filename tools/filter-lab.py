# SPDX-License-Identifier: BSD-3-Clause
"""Three cold, NIC-free boots of one private OpenBSD filter research disk."""
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import struct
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
         'stock-setup.sh': '/root/stock-setup.sh',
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
                ['TestSetupChannel', 'TestOriginalEndpoint', 'TestConsoleMustMatchLaunch',
                 'TestNativeSeedInterruption', 'TestNativeFirstLoad'])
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


STOCK_REVISION = '304b6dc2c058af43d89306082c9a69433e8d03cd'
STOCK_TEMPLATE = '9a9aacc2d18b3332f8a52a5d94023ca4c0657cf166348a329da25bb62927096f'


def setup_unit(template, member_hash):
    """Extract only reviewed functions for a component test, never bw_bootstrap."""
    if hashlib.sha256(template).hexdigest() != STOCK_TEMPLATE or not re.fullmatch('[a-f0-9]{64}', member_hash):
        raise ValueError('unreviewed stock setup input')
    source = template.decode('ascii')
    unit = source[:source.index('bw_bootstrap()')]
    archive = '/var/db/bootweave/packages/nomvium-lab-0.0.0.tgz'
    unit = (unit.replace('@PACKAGES@', "'" + archive + "'")
            .replace('@CHECKSUMS@', '"SHA256 (' + archive + ') = $checksum"'))
    unit = (unit.replace('@SETUP_SHA256@', member_hash)
            .replace('@SETUP_PACKAGE@', 'nomvium-lab-0.0.0')
            .replace('@SETUP_ARGUMENTS@', ''))
    return unit + r'''
if [ "$#" = 2 ] && [ "$1" = packages ]; then
    # Separate one-shot lab phase before any channel or controller key exists.
    [ "${#2}" = 64 ] || exit 75
    case "$2" in *[!0-9a-f]*) exit 75 ;; esac
    bw_prepare || exit 75
    checksum=0000000000000000000000000000000000000000000000000000000000000000
    if bw_packages; then exit 75; fi
    [ ! -e /usr/local/libexec/nomvium-lab-consumer ] || exit 75
    echo NV_STOCK_PIN_REFUSED
    checksum=$2
    bw_packages || exit 75
    if bw_prepare; then exit 75; fi
    echo NV_STOCK_REPLAY_REFUSED
    exit 0
fi
[ "$#" = 0 ] || exit 75
setup_path=/usr/local/libexec/nomvium-lab-consumer
setup_package=nomvium-lab-0.0.0
setup_sha256=0000000000000000000000000000000000000000000000000000000000000000
target=$(/usr/bin/stat -f '%d:%i' <&3 7<&-) && bw_target 7<&- || exit 71
if bw_setup_identity 7<&- >/dev/null; then exit 72; fi
echo NV_STOCK_NEGATIVE
bw_setup || exit 73
bw_target 7<&- || exit 74
echo NV_STOCK_POSTCHECK
'''


NATIVE_DISK = S.ROOT / '.tools/native-build80/work.raw'
NATIVE_ROLES = ('nomvium-setup', 'nomvium-publication-enroll', 'nomvium-resolver-owner')


def native_inputs(value):
    # The controller supplies its measurements outside the guest image.
    if not re.fullmatch(r'[0-9a-f]{64}(:[0-9a-f]{64}){4}', value):
        raise ValueError('expected build disk, signed output inventory and three role hashes')
    disk, inventory, *images = value.split(':')
    if (NATIVE_DISK.parent.is_symlink() or S.checked(NATIVE_DISK, 6 << 30).stat().st_size != 6 << 30
            or S.digest(NATIVE_DISK) != disk):
        raise ValueError('unconfirmed native build disk')
    return dict(disk=disk, inventory=inventory, images=dict(zip(NATIVE_ROLES, images, strict=True)))


RELAY_REVISION = 'c36a475b25be77452093d051419259f13fd1e27f'
RELAY_SOURCE = '11a932df0b9472fc18a23f6ccfae8207947c7cf4329d27ee8bc17445ba81c7a2'
RELAY_BINARY = "5a0d88108ff44ac05986a98eae8bbb358529d7437ea92e76bb94650b3964cc37"


def stage_relay(value, stage):
    path = S.ROOT / '.tools/relay80/relay-probe'
    if (value != '1' or path.parent.is_symlink()
            or S.digest(S.ROOT / 'tools/native/filter80-relay.c') != RELAY_SOURCE):
        raise ValueError('unconfirmed relay selection or source')
    data = S.checked(path, 1 << 20).read_bytes()
    if hashlib.sha256(data).hexdigest() != RELAY_BINARY:
        raise ValueError('wrong relay probe')
    (stage / 'relay-probe').write_bytes(data)
    return dict(revision=RELAY_REVISION, source=RELAY_SOURCE, binary=RELAY_BINARY)


def relay_endpoint(line, root):
    tag, separator, target = line.partition(b' ')
    if not separator or target != root:
        raise ValueError('wrong relay target')
    return request_nonce(tag)


def media(work, report):
    stage = work / 'stage'
    stage.mkdir()
    for role in NATIVE_ROLES:
        if 'native' in report:
            continue
        tag = ['-tags=nomvium_publisher'] if role.endswith('enroll') else []
        subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false',
                        *tag, '-o', stage / role, './cmd/' + role], cwd=S.ROOT, check=True,
                       env={**os.environ, 'GOOS': 'openbsd', 'GOARCH': 'amd64',
                            'CGO_ENABLED': '0', 'GOAMD64': 'v1'}, timeout=120)
    for name, package, tags in [('channel-test', './cmd/nomvium-setup', ['-tags=nomvium_recovery_lab']),
                                ('recovery-test', './internal/adminauth', ['-tags=nomvium_recovery_lab'])]:
        if name == 'channel-test':
            key = request_nonce(report['launch_anchor'].encode('ascii')).hex()
            tags += ['-ldflags', '-X github.com/gonz0w/nomvium/cmd/nomvium-setup.labLaunchKey=' + key]
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false',
                        *tags, '-o', stage / name, package], cwd=S.ROOT, check=True,
                       env={**os.environ, 'GOOS': 'openbsd', 'GOARCH': 'amd64',
                            'CGO_ENABLED': '0', 'GOAMD64': 'v1'}, timeout=180)
    if report['launch_anchor'].encode('ascii') not in (stage / 'channel-test').read_bytes():
        raise ValueError('consumer missing pinned launch key')
    data = json.loads(S.command('sh', 'tools/go.sh', 'run', './tools/filter-lab'))
    for name in ('filter-a.rpz', 'filter.catalog', 'guard.conf'):
        (stage / name).write_text(data[name], encoding='ascii')
    (stage / 'filter80.sh').write_bytes((S.ROOT / 'tools/native/filter80.sh').read_bytes())
    (stage / 'filter80-boot.sh').write_bytes((S.ROOT / 'tools/native/filter80-boot.sh').read_bytes())
    revision = STOCK_REVISION
    if 'LAB80_RELAY' in os.environ:
        report['relay'] = stage_relay(os.environ['LAB80_RELAY'], stage)
        revision = RELAY_REVISION
    template = S.command('git', '-C', os.environ['BOOTWEAVE_CHECKOUT'], 'show',
                         revision + ':installer/stock/install.site')
    (stage / 'stock-setup.sh').write_text(setup_unit(template, S.digest(stage / 'channel-test')), encoding='ascii')
    report['stock_template'] = STOCK_TEMPLATE
    images = report.get('native', {}).get('images', {})
    report['inputs'] = {name: images[name] if name in images else S.digest(stage / name) for name in FILES}
    manifest = stage / 'fixture.sha256'
    manifest.write_text(''.join(f'SHA256 ({path}) = {report["inputs"][name]}\n'
                                for name, path in FILES.items()), encoding='ascii')
    report['manifest'] = S.digest(manifest)
    (work / 'media').mkdir()
    site = [stage / 'filter.catalog', stage / 'filter-a.rpz']
    public = sorted(set(stage.iterdir()) - set(site))
    marker = stage / 'companion'
    marker.write_text(work.name + '\n', encoding='ascii')
    report['instance'] = S.digest(marker)
    report['site'] = hashlib.sha256(''.join(S.digest(p) + '\n' for p in [marker, *site]).encode()).hexdigest()
    discs = {}
    for name, sources in [('install', public), ('companion', [marker]), ('site', site)]:
        path = work / 'media' / (name + '.iso')
        discs[path] = S.make_iso(path, sources)
    report['media'] = {p.name: pin for p, pin in discs.items()}
    return discs


def arguments(work, sockets, cold, native=False):
    disk = work / 'disk.raw'
    args = S.pc(sockets) + ['-nic', 'none', '-drive', f'file={disk},format=raw,if=none,id=target',
                            '-device', 'virtio-blk-pci,drive=target,bootindex=1']
    if not cold:
        if native:
            args += ['-drive', f'file={NATIVE_DISK},format=raw,if=none,id=build,readonly=on',
                     '-device', 'virtio-blk-pci,drive=build,bootindex=2']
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


def request_nonce(raw):
    if not re.fullmatch(rb'[0-9a-f]{64}', raw) or raw == b'0' * 64:
        raise ValueError('invalid setup challenge')
    return bytes.fromhex(raw.decode('ascii'))


def binding_input(report, runtime, root):
    device, inode = root
    if not all(0 < n < 2**64 for n in root):
        raise ValueError('invalid target')
    hashes = [report['instance'], runtime['kernel'], report['inputs']['channel-test'],
              report['inputs']['stock-setup.sh']]
    return b''.join(request_nonce(h.encode('ascii')) for h in hashes) + struct.pack('>QQ', device, inode)


def check_package(output):
    expected = [b'NV_PACKAGE_CREATED', b'NV_PACKAGE_WRONG_KEY_REFUSED', b'NV_PACKAGE_VERIFIED',
                b'NV_STOCK_PIN_REFUSED', b'NV_STOCK_REPLAY_REFUSED', b'NV_PACKAGE_INSTALLED']
    if [line for line in output.splitlines() if line.startswith((b'NV_PACKAGE_', b'NV_STOCK_'))] != expected:
        raise ValueError('missing or unordered native package checks')


def issuer_bytes(producer, count):
    received = bytearray()
    until = time.monotonic() + 10
    while len(received) < count:
        remaining = until - time.monotonic()
        if remaining <= 0 or not select.select([producer.stdout], [], [], remaining)[0]:
            raise TimeoutError('issuer response')
        part = os.read(producer.stdout.fileno(), count - len(received))
        if not part:
            raise ValueError('short issuer response')
        received.extend(part)
    return bytes(received)


@contextmanager
def launch_issuer(work, report):
    with tempfile.TemporaryDirectory(dir=work) as scratch:
        binary = Path(scratch) / 'producer'
        subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', binary, './tools/filter-lab'],
                       check=True, timeout=120, cwd=S.ROOT)
        with subprocess.Popen([binary, 'issue'], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as producer:
            try:
                report['launch_anchor'] = issuer_bytes(producer, 32).hex()
                yield producer
            finally:
                if producer.poll() is None:
                    producer.kill()
                    producer.wait(timeout=10)


def bind_install(tty, work, report, runtime, producer):
    # The controller controls this exact single-user session. Independently
    # verify the entry before starting it or releasing the one-use key.
    identities = S.shell(tty, "(set -e; echo BIND_FILES; stat -f '%d %i' /; "
                         "sha256 -q /root/stock-setup.sh /usr/local/libexec/nomvium-lab-consumer /root/channel-test)")
    _, records = identities.split(b'\nBIND_FILES\n')
    root, launcher, setup, parent = records.splitlines()
    if (launcher.decode() != report['inputs']['stock-setup.sh'] or parent != setup
            or setup.decode() != report['inputs']['channel-test']
            or not re.fullmatch(rb'[0-9]{1,20} [0-9]{1,20}', root)):
        raise ValueError('wrong setup or target')
    assignment = binding_input(report, runtime, tuple(map(int, root.split())))
    with (work / 'attempt').open('xb') as attempt:
        attempt.write(hashlib.sha256(assignment).digest())
        attempt.flush()
        os.fsync(attempt.fileno())
    relay = 'relay' in report
    if relay:
        S.shell(tty, '(set -e; test ! -e /root/relay-probe; test ! -L /root/relay-probe; '
                'install -m 0500 /mnt2/relay-probe /root/relay-probe; '
                'test "$(sha256 -q /root/relay-probe)" = ' + RELAY_BINARY + ')')
        entry = b'/root/relay-probe'
    else:
        entry = b"/root/channel-test -test.run '^TestNativeBoundInstall$' -test.v -test.timeout 90s"
    tty.send(b"stty -echo && " + entry + b"; status=$?; stty echo || exit 1; echo NV_ISSUED:$status\n")
    prefix = b'BW_' if relay else b'NV_'
    tty.expect(prefix + b'LAUNCH_ENDPOINT ', seconds=20)
    line = tty.expect(b'\r\n')
    endpoint = relay_endpoint(line, root) if relay else request_nonce(line)
    initial = tty.expect(prefix + b'LAUNCH_CHALLENGE ', seconds=40)
    if initial.replace(b'\r', b'').splitlines().count(b'NV_STOCK_NEGATIVE') != 1:
        raise ValueError('stock setup negative check missing')
    challenge = request_nonce(tty.expect(b'\r\n'))
    producer.stdin.write(assignment + endpoint + challenge)
    producer.stdin.flush()
    reply = issuer_bytes(producer, 96)
    tty.send(reply.hex().encode() + b'\n')
    tty.expect(b'NV_PIN_READY\r\n', seconds=30)
    tty.send(reply[64:].hex().encode() + b'\n')
    tty.expect(b'NV_CHALLENGE ', seconds=30)
    nonce = request_nonce(tty.expect(b'\r\n'))
    signature, _ = producer.communicate(nonce, timeout=10)
    if producer.returncode != 0 or len(signature) != 64:
        raise ValueError('issuer refusal')
    tty.send(signature.hex().encode() + b'\n')
    output = tty.expect(b'\r\nNV_ISSUED:', seconds=60).replace(b'\r', b'')
    if (tty.expect(b'\r\n') != b'0' or output.splitlines().count(b'NV_BOUND_COMPLETE') != 1
            or output.splitlines().count(b'NV_STOCK_POSTCHECK') != 1
            or output.index(b'NV_STOCK_POSTCHECK') > output.index(b'NV_BOUND_COMPLETE')
            or output.count(b'--- PASS: TestNativeBoundInstall (') != int(not relay)):
        raise ValueError('bound installation failed')
    tty.expect(b'# ')
    report['launch_endpoint'] = endpoint.hex()
    report['bound'] = True
    report['assignment'] = hashlib.sha256(assignment).hexdigest()


def exercise(work, sockets, profile, report, deadline, name, producer):
    cold = name != 'install'
    log = work / name
    log.mkdir()
    owner = report[name] = {}
    with S.guest(log, sockets, arguments(work, sockets, cold, 'native' in report), owner, deadline) as (tty, qmp):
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
                       (report['manifest'], report['inputs']['filter80.sh'], report['inputs']['stock-setup.sh'], report['site'])):
                raise ValueError('invalid hash')
            S.shell(tty, '(set -e; test "$(sha256 -q /root/filter80.sh)" = ' +
                    report['inputs']['filter80.sh'] + '; test "$(sha256 -q /root/fixture.sha256)" = ' +
                    report['manifest'] + '; test "$(sha256 -q /mnt2/stock-setup.sh)" = ' +
                    report['inputs']['stock-setup.sh'] + ')')
            command = '/bin/sh -e /root/filter80.sh install ' + report['site']
            if 'native' in report:
                command += ' ' + report['native']['inventory']
            output = S.shell(tty, command, 420)
            if output.splitlines().count(b'NV_NATIVE_INSTALLED') != int('native' in report):
                raise ValueError('native package result mismatch')
            check_package(output)
            bind_install(tty, work, report, owner['runtime'], producer)
            output += b'\n' + S.shell(tty, '/bin/sh -e /root/filter80.sh placed', 180)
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
    deadline = time.monotonic() + 1700
    try:
        if 'LAB80_NATIVE' in os.environ:
            report['native'] = native_inputs(os.environ['LAB80_NATIVE'])
        with launch_issuer(work, report) as producer:
            discs = media(work, report)
            S.command('cp', '-c', str(base), str(disk))
            if disk.samefile(base) or S.digest(disk) != BASE:
                raise ValueError('clone mismatch')
            disk.chmod(0o600)
            for name in ('install', 'cold', 'relinked'):
                if name == 'relinked':
                    profile = dict(profile, kernel=report['cold']['relinked_kernel'])
                with tempfile.TemporaryDirectory(prefix='nvfilter-', dir='/private/tmp') as short:
                    exercise(work, Path(short), profile, report, deadline, name, producer)
                if S.digest(base) != BASE or any(S.digest(p) != pin for p, pin in discs.items()) or S.identity() != start:
                    raise ValueError('input drift')
                if 'native' in report and S.digest(NATIVE_DISK) != report['native']['disk']:
                    raise ValueError('native input drift')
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
            if 'relay' in report:
                (work / 'stage/relay-probe').unlink()
            for name in (*FILES, 'fixture.sha256', 'companion'):
                if name not in report.get('native', {}).get('images', {}):
                    (work / 'stage' / name).unlink()
        (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    run()
