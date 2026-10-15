# SPDX-License-Identifier: BSD-3-Clause
"""Official-media-only disposable installation; no native execution authority.

The fixed serial/QMP program is development research, never an operator command
API. No NIC, SSH, guest egress, host filesystem share or project compiler exists.
"""
import datetime
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('construction_inputs', ROOT / 'tools/bootstrap-authority-inputs.py')
INPUTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INPUTS)
DISK_BYTES = 8 << 30
MAX_CONSOLE_BYTES = 16 << 20
INSTALL_COMMAND = b'cp /mnt2/install.conf /tmp/nomvium-install.conf && /install -af /tmp/nomvium-install.conf; echo NOMVIUM_INSTALL_STATUS:$?\n'
MOUNT_COMMAND = b'mount -t cd9660 -o ro /dev/cd0c /mnt2 && ls -lan /mnt2 && echo NOMVIUM_MEDIA_MOUNTED\n'


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        while b := f.read(128 << 10): h.update(b)
    return h.hexdigest()


def construction_passed(report):
    t = report.get('teardown', {})
    created, finished = t.get('created_monotonic'), t.get('finished_monotonic')
    measured = (type(created) in (int, float) and type(finished) in (int, float)
                and math.isfinite(created) and math.isfinite(finished)
                and 0 <= finished - created <= 1800)
    return (measured and not report.get('error') and report.get('install_status') == '0'
            and report.get('installer_completed') is True and report.get('guest_halted') is True
            and report.get('installer_relink_completed') is True
            and report.get('media_unchanged') is True and report.get('source_unchanged') is True
            and report.get('candidate_unchanged') is True
            and report.get('firmware_unchanged') is True and report.get('qemu_unchanged') is True
            and type(report.get('owner_returncode')) is int and report['owner_returncode'] == 0
            and t.get('bootstrap_bound') is True and t.get('expired') is False
            and t.get('kill_error') is None and t.get('returncode') == -9
            and t.get('teardown_verified') is True)


class Channel:
    def __init__(self, connection, deadline):
        self.connection, self.deadline = connection, deadline
        self.connection.settimeout(0.25)
        self.buffer = b''
        self.total = 0

    def check(self):
        if time.monotonic() >= self.deadline: raise TimeoutError('original construction VM deadline')

    def receive(self, limit):
        self.check()
        try: data = self.connection.recv(limit)
        except socket.timeout: return b''
        if not data: raise EOFError('owned VM channel ended')
        return data


class QMP(Channel):
    def __init__(self, connection, deadline):
        super().__init__(connection, deadline)
        self.sequence = 0
        if 'QMP' not in self.message(): raise ValueError('missing QMP greeting')
        self.command('qmp_capabilities')

    def message(self):
        while b'\n' not in self.buffer:
            self.buffer += self.receive(65536)
            if len(self.buffer) > 65536: raise ValueError('QMP frame bound')
        line, self.buffer = self.buffer.split(b'\n', 1)
        return json.loads(line)

    def command(self, name, arguments=None):
        # Only this fixed construction program supplies commands/arguments.
        self.check()
        self.sequence += 1
        request = {'execute': name, 'id': self.sequence}
        if arguments is not None: request['arguments'] = arguments
        self.connection.sendall(json.dumps(request).encode() + b'\n')
        for _ in range(128):
            reply = self.message()
            if reply.get('id') == self.sequence:
                if 'error' in reply: raise ValueError('QMP operation failed: ' + str(reply['error']))
                return reply['return']
        raise ValueError('QMP event bound')

    def serial_console(self, work):
        # Read the fixed PC firmware text display only, never kernel structures.
        # Pause the stock bootloader at its actual prompt, then select com0 using
        # fixed virtual-key events. The signed miniroot bytes remain untouched.
        self.command('cont')
        until = min(self.deadline, time.monotonic() + 60)
        screen = work / 'firmware-vga.bin'
        while time.monotonic() < until:
            self.command('pmemsave', {'val': 0xb8000, 'size': 4000, 'filename': str(screen)})
            data = screen.read_bytes()
            if len(data) != 4000: raise ValueError('firmware display bound')
            if b'boot>' in data[::2]:
                events = []
                for c in 'set tty com0\n':
                    key = {' ': 'spc', '\n': 'ret'}.get(c, c)
                    for down in (True, False):
                        events.append({'type': 'key', 'data': {'down': down, 'key': {'type': 'qcode', 'data': key}}})
                for offset in range(0, len(events), 2):
                    self.command('input-send-event', {'events': events[offset:offset + 2]})
                    time.sleep(0.03)
                return
            time.sleep(0.1)
        raise TimeoutError('stock bootloader prompt unavailable')


class Serial(Channel):
    def __init__(self, connection, deadline, log):
        super().__init__(connection, deadline)
        self.log = log

    def expect(self, needle, seconds=60):
        self.check()
        until = min(self.deadline, time.monotonic() + seconds)
        while needle not in self.buffer:
            if time.monotonic() >= until: raise TimeoutError('fixed construction console stage bound')
            data = self.receive(65536)
            self.total += len(data)
            if self.total > MAX_CONSOLE_BYTES: raise ValueError('construction console bound')
            self.log.write(data)
            self.log.flush()
            self.buffer += data
            if len(self.buffer) > 256 << 10: self.buffer = self.buffer[-(128 << 10):]
        self.check()
        if time.monotonic() >= until: raise TimeoutError('fixed construction console stage bound')
        before, self.buffer = self.buffer.split(needle, 1)
        return before

    def send(self, data):
        self.check()
        self.connection.sendall(data)


def connect(path, owner, deadline):
    while time.monotonic() < deadline:
        if owner.poll() is not None: raise RuntimeError('independent construction owner ended')
        try:
            meta = path.lstat()
            if not stat.S_ISSOCK(meta.st_mode) or meta.st_uid != os.geteuid():
                raise ValueError('private construction socket profile')
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try: s.connect(str(path))
            except BaseException: s.close(); raise
            return s
        except (FileNotFoundError, ConnectionRefusedError): time.sleep(0.1)
    raise TimeoutError('construction control socket unavailable')


def cdrom_arguments(work, scsi_media=False, patched=False):
    if type(scsi_media) is not bool or type(patched) is not bool:
        raise ValueError('fixed read-only media selector')
    name = 'patch.iso' if patched else 'install.iso'
    image = f'file={work / "media" / name},format=raw,media=cdrom,readonly=on'
    if scsi_media:
        return ['-device', 'virtio-scsi-pci,id=media-scsi',
                '-drive', image + ',if=none,id=media-cd',
                '-device', 'scsi-cd,drive=media-cd,bus=media-scsi.0']
    return ['-drive', image + ',if=ide,index=2']


def qemu_command(qemu, work, sockets, modern_cpu=False, scsi_media=False):
    if type(modern_cpu) is not bool: raise ValueError('fixed construction CPU selector')
    if type(scsi_media) is not bool: raise ValueError('fixed read-only media selector')
    # Explicit interfaces prevent a default NIC, host mount, writable boot media
    # or ambient QEMU configuration. Only disk.raw may be written by the guest.
    return [str(qemu), '-no-user-config', '-nodefaults', '-machine', 'pc', '-accel', 'tcg',
            '-m', '2048', '-smp', '2', '-display', 'none', '-nic', 'none',
            *(['-cpu', 'max'] if modern_cpu else []),
            '-L', str(work / 'firmware'), '-bios', str(work / 'firmware/bios-256k.bin'),
            '-device', f'VGA,romfile={work / "firmware/vgabios-stdvga.bin"}',
            '-monitor', 'none', '-no-reboot', '-S',
            '-qmp', f'unix:{sockets / "qmp"},server=on,wait=off',
            '-chardev', f'socket,id=serial,path={sockets / "serial"},server=on,wait=off',
            '-serial', 'chardev:serial',
            '-drive', f'file={work / "disk.raw"},format=raw,if=none,id=target',
            '-device', 'virtio-blk-pci,drive=target,bootindex=2',
            '-drive', f'file={work / "media/miniroot79.img"},format=raw,if=none,id=installer,readonly=on',
            '-device', 'virtio-blk-pci,drive=installer,bootindex=1',
            *cdrom_arguments(work, scsi_media)]


def run(completion=None, enclosing_deadline=None, modern_cpu=False, scsi_media=False):
    if type(modern_cpu) is not bool: raise ValueError('fixed construction CPU selector')
    if type(scsi_media) is not bool: raise ValueError('fixed read-only media selector')
    if sys.argv[1:]: raise ValueError('bootstrap-construction-lab.py takes no target/command arguments')
    if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
        raise ValueError('construction needs a clean signed candidate')
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    base = subprocess.check_output(['git', 'rev-parse', 'origin/main'], cwd=ROOT, text=True).strip()
    subprocess.run(['git', '-c', 'gpg.ssh.allowedSignersFile=.tools/allowed_signers', 'verify-commit', head], cwd=ROOT, check=True)
    subprocess.run([sys.executable, 'tools/check-dco.py', base, head], cwd=ROOT, check=True)
    work = ROOT / '.tools/bootstrap-construction-runs' / str(uuid.uuid4())
    work.mkdir(parents=True, mode=0o700)
    print(f'Official installation construction: {work}', flush=True)
    with (work / 'verify.log').open('wb') as log:
        subprocess.run(['make', 'verify'], cwd=ROOT, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=600)
    os.umask(0o077)
    prepared = subprocess.run(['sh', 'tools/go.sh', 'run', './tools/bootstrap-authority-review', '--prepare-media',
          str(INPUTS.CACHE), str(ROOT / '.tools/openbsd-unbound-source/openbsd-79-base.pub'),
          str(ROOT / '.tools/openbsd-patches/openbsd-79-syspatch.pub'), str(work / 'media')],
          cwd=ROOT, capture_output=True, timeout=135)
    (work / 'media.json').write_bytes(prepared.stdout)
    (work / 'media.stderr').write_bytes(prepared.stderr)
    if prepared.returncode: raise RuntimeError('official media preparation failed; original output retained')
    media = json.loads(prepared.stdout)
    if not media['report']['signature_verified'] or media['report']['assets'] != 79 or media['report']['native_admission']:
        raise ValueError('incomplete official input authentication')
    media_hashes = {p.name: digest(p) for p in (work / 'media').iterdir()}
    if media_hashes != {'install.iso': media['installer_media_sha256'], 'miniroot79.img': media['installer_boot_sha256']}:
        raise ValueError('prepared media mismatch')
    with (work / 'disk.raw').open('xb') as disk: disk.truncate(DISK_BYTES)
    qemu = Path(shutil.which('qemu-system-x86_64') or '').resolve(strict=True)
    tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).split(b'\0')
    source = {os.fsdecode(p): digest(ROOT / os.fsdecode(p)) for p in tracked if p}
    firmware = work / 'firmware'
    firmware.mkdir(mode=0o700)
    for name in ('bios-256k.bin', 'vgabios-stdvga.bin', 'kvmvapic.bin'):
        shutil.copyfile(Path('/opt/homebrew/share/qemu') / name, firmware / name)
        (firmware / name).chmod(0o400)
    firmware_hashes = {p.name: digest(p) for p in firmware.iterdir()}
    if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT) or head != subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip():
        raise ValueError('candidate changed during construction preflight')
    report = {'scope': 'official stock installation artifact only; no native bootstrap admission',
              'commit': head, 'tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=ROOT, text=True).strip(),
              'started': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'media': media,
              'cpu_model': 'max' if modern_cpu else 'machine-default',
              'media_bus': 'virtio-scsi' if scsi_media else 'ide',
              'qemu_sha256': digest(qemu), 'qemu_version': subprocess.check_output([str(qemu), '--version'], text=True).splitlines()[0],
              'source': source, 'firmware': firmware_hashes, 'native_admission': False, 'passed': False}
    owner = None
    with tempfile.TemporaryDirectory(prefix='nomvium-construct-', dir='/private/tmp') as short:
        sockets = Path(short)
        try:
            deadline = time.monotonic() + 1700
            if enclosing_deadline is not None:
                deadline = min(deadline, enclosing_deadline)
            if deadline - time.monotonic() < 60:
                raise TimeoutError("enclosing construction deadline exhausted before VM birth")
            with (work / 'qemu.log').open('wb') as log:
                owner = subprocess.Popen([sys.executable, str(ROOT / 'tools/lab-supervisor.py'), str(work / 'teardown.json'),
                         '--bootstrap-bound', '--', *qemu_command(qemu, work, sockets, modern_cpu, scsi_media)],
                         stdin=subprocess.PIPE, stdout=log, stderr=log)
            # This controller deadline predates VM birth and cannot extend the
            # owner's independently fixed 1800-second ceiling; reserve cleanup.
            with connect(sockets / 'serial', owner, min(deadline, time.monotonic() + 30)) as serial_socket, \
                    connect(sockets / 'qmp', owner, min(deadline, time.monotonic() + 30)) as qmp_socket, \
                    (work / 'console.log').open('wb') as console:
                serial = Serial(serial_socket, deadline, console)
                qmp = QMP(qmp_socket, deadline)
                qmp.serial_console(work)
                serial.expect(b'boot>')
                serial.send(b'stty com0 115200\nboot\n')
                serial.expect(b'(S)hell?')
                serial.send(b's\n')
                serial.expect(b'# ')
                serial.send(MOUNT_COMMAND)
                serial.expect(b'\r\nNOMVIUM_MEDIA_MOUNTED\r\n')
                serial.expect(b'# ')
                serial.send(INSTALL_COMMAND)
                serial.expect(b'\r\nNOMVIUM_INSTALL_STATUS:', seconds=1200)
                status = serial.expect(b'\r\n')
                report['install_status'] = status.decode('ascii')
                if status != b'0': raise ValueError('stock installer returned failure')
                observed = (work / 'console.log').read_bytes()
                report['installer_completed'] = b'CONGRATULATIONS! Your OpenBSD install has been successfully completed!' in observed
                report['installer_relink_completed'] = b'Relinking to create unique kernel... done.' in observed
                if not report['installer_completed'] or not report['installer_relink_completed']:
                    raise ValueError('stock installer completion/kernel relink missing')
                serial.expect(b'# ')
                serial.send(b'halt\n')
                serial.expect(b'The operating system has halted.')
                report['guest_halted'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = type(error).__name__ + ': ' + str(error)
        finally:
            if owner is not None:
                owner.communicate(timeout=25)
                report['owner_returncode'] = owner.returncode
                receipt = work / 'teardown.json'
                report['teardown'] = json.loads(receipt.read_text()) if receipt.exists() else {}
            report['media_unchanged'] = media_hashes == {p.name: digest(p) for p in (work / 'media').iterdir()}
            report['candidate_unchanged'] = not subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT) and head == subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
            report['firmware_unchanged'] = firmware_hashes == {p.name: digest(p) for p in firmware.iterdir()}
            report['qemu_unchanged'] = report['qemu_sha256'] == digest(qemu)
            report['source_unchanged'] = all(digest(ROOT / p) == h for p, h in source.items())
            report['passed'] = construction_passed(report)
            if report['passed']:
                report['disk_bytes'] = (work / 'disk.raw').stat().st_size
                if report['disk_bytes'] != DISK_BYTES:
                    report['passed'] = False
                    report['error'] = 'installed disk size changed'
                else:
                    report['disk_sha256'] = digest(work / 'disk.raw')
                    (work / 'disk.raw').chmod(0o400)
            report['finished'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(json.dumps({k: report.get(k) for k in ('passed', 'native_admission', 'error', 'finished')}, indent=2), flush=True)
    if report['passed'] and completion is not None:
        completion.append((work, report))  # Input artifact data only; no live native authority.
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(run())
