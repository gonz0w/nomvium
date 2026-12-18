# SPDX-License-Identifier: BSD-3-Clause
"""Mac-only, disposable OpenBSD 8.0/amd64 SCOPE-01 research. No host network."""
from contextlib import ExitStack, contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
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
            '-cpu', 'max', '-m', '2048', '-smp', '2', '-display', 'none', '-nic', 'none',
            '-device', 'VGA', '-monitor', 'none', '-no-reboot', '-S',
            '-qmp', f'unix:{sockets / "qmp"},server=on,wait=off',
            '-chardev', f'socket,id=serial,path={sockets / "serial"},server=on,wait=off',
            '-serial', 'chardev:serial']


def install_args(work, sockets):
    return pc(sockets) + [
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
    (work / 'media/install.iso').unlink()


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
    command(sys.executable, 'tools/check-dco.py', command('git', 'rev-parse', 'origin/main').decode().strip(), head)
    work = RUNS / str(uuid.uuid4())
    work.mkdir(parents=True, mode=0o700)
    print(work, flush=True)
    report = {'mode': mode, 'identity': start, 'passed': False, 'profile': '8.0 amd64 release TCG, no syspatches'}
    deadline = time.monotonic() + 1700
    try:
        with tempfile.TemporaryDirectory(prefix='nv80-', dir='/private/tmp') as short:
            if mode == 'install':
                install(work, Path(short), report, deadline)
            else:
                raise ValueError('unknown mode')
        if start != identity() or time.monotonic() >= deadline:
            raise ValueError('candidate drift or deadline')
        report['passed'] = True
    except BaseException as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    if sys.argv[1:] != ['install']:
        raise SystemExit('expected install')
    run(sys.argv[1])
