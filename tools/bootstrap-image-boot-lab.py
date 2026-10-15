# SPDX-License-Identifier: BSD-3-Clause
"""Fresh official construction, offline applicable patches and observed reboot.

Input artifacts carry data lineage only; no VM/PID/profile/clock/entry permission
survives a VM. The parent deadline includes both independently owned VMs.
"""
import datetime
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('image_construction', ROOT / 'tools/bootstrap-construction-lab.py')
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)
PATCH_COMMAND = (b'(set -e; fsck -p; mount -uw /; mount -a; mkdir /mnt2; '
                 b'mount -t cd9660 -o ro /dev/cd0c /mnt2; '
                 b'/bin/sh /mnt2/image-stage.sh patch); echo NOMVIUM_STAGE_STATUS:$?\n')


def clone_input(source, target, size, expected, check):
    """Bounded sparse clone from an actually produced, held private input file."""
    fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as src:
        before = os.fstat(src.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o400 or before.st_size != size):
            raise ValueError('constructed input profile')
        h = hashlib.sha256()
        with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as dst:
            count = 0
            while block := src.read(128 << 10):
                check()
                count += len(block)
                if count > size: raise ValueError('constructed input byte bound')
                h.update(block)
                if block == bytes(len(block)): dst.seek(len(block), os.SEEK_CUR)
                else: dst.write(block)
            dst.truncate(size)
            dst.flush()
            os.fsync(dst.fileno())
        if count != size or h.hexdigest() != expected:
            raise ValueError('constructed input content')
        if not C.INPUTS.same(before, os.fstat(src.fileno())) or not C.INPUTS.same(before, source.lstat()):
            raise ValueError('constructed input route drift')
    check()
    if C.digest(target) != expected: raise ValueError('constructed clone readback')
    check()


def lines(frame, count):
    result = frame.replace(b'\r', b'').strip().decode('ascii').splitlines()
    if len(result) != count or any(not line or len(line) > 512 for line in result):
        raise ValueError('boot observation framing')
    return result


def boot_observations(preboot, observed):
    before = lines(preboot, 2)
    after = lines(observed, 7)
    if before[0] == after[0]: raise ValueError('reboot boot-time observation unchanged')
    if not after[1].startswith('GENERIC.MP#'): raise ValueError('unexpected kernel configuration observation')
    for digest in [before[1], *after[2:]]:
        if re.fullmatch('[0-9a-f]{64}', digest) is None: raise ValueError('boot observation digest')
    if before[1] != after[2] or after[2] != after[3]:
        raise ValueError('selected/pre-KARL booted image observation mismatch')
    return {'boot_before': before[0], 'boot_after': after[0], 'osversion': after[1],
            'selected_sha256': before[1], 'bsd_booted_sha256': after[2], 'pre_karl_bsd_sha256': after[3],
            'loader_sha256': after[4], 'libc_sha256': after[5], 'libcrypto_sha256': after[6]}


def chain_passed(report):
    t = report.get('teardown', {})
    start, finish = t.get('created_monotonic'), t.get('finished_monotonic')
    bounded = (type(start) in (int, float) and type(finish) in (int, float)
               and math.isfinite(start) and math.isfinite(finish) and 0 <= finish - start <= 1800)
    return (bounded and not report.get('error') and report.get('origin_passed') is True
            and report.get('patch_status') == '0' and report.get('reboot_observed') is True
            and report.get('guest_halted') is True and report.get('inputs_unchanged') is True
            and report.get('candidate_unchanged') is True and report.get('aggregate_bound') is True
            and type(report.get('owner_returncode')) is int and report['owner_returncode'] == 0
            and t.get('bootstrap_bound') is True and t.get('expired') is False
            and t.get('kill_error') is None and t.get('returncode') == -9 and t.get('teardown_verified') is True)


def command(qemu, work, sockets):
    result = C.qemu_command(qemu, work, sockets)
    # The fresh clone boots directly; no installer drive remains. Reboot is an
    # explicit fixed phase under the same actual QEMU owner and original budget.
    result.remove('-no-reboot')
    index = result.index('-drive', result.index('-device', result.index('-drive')) + 1)
    del result[index:]
    result += ['-drive', f'file={work / "media/patch.iso"},format=raw,media=cdrom,readonly=on,if=ide,index=2']
    return result


def run():
    if sys.argv[1:]: raise ValueError('bootstrap-image-boot-lab.py takes no target/command arguments')
    started = time.monotonic()
    deadline = started + 1700
    def check():
        if time.monotonic() >= deadline: raise TimeoutError('original complete image-construction deadline')
    completion = []
    if C.run(completion, deadline): return 1
    origin, produced = completion[0]
    work = origin / 'boot-chain'
    work.mkdir(mode=0o700)
    print(f'Official image boot chain: {work}', flush=True)
    check()
    clone_input(origin / 'disk.raw', work / 'disk.raw', C.DISK_BYTES, produced['disk_sha256'], check)
    prepared = subprocess.run(['sh', 'tools/go.sh', 'run', './tools/bootstrap-authority-review', '--prepare-patch-media',
           str(C.INPUTS.CACHE), str(ROOT / '.tools/openbsd-unbound-source/openbsd-79-base.pub'),
           str(ROOT / '.tools/openbsd-patches/openbsd-79-syspatch.pub'), str(work / 'media')],
           cwd=ROOT, capture_output=True, timeout=135)
    (work / 'media.json').write_bytes(prepared.stdout)
    (work / 'media.stderr').write_bytes(prepared.stderr)
    if prepared.returncode: raise RuntimeError('patch media preparation failed')
    media = json.loads(prepared.stdout)
    if not media['report']['signature_verified'] or media['report']['native_admission']:
        raise ValueError('incomplete patch media authentication')
    for source in (origin / 'firmware').iterdir():
        (work / 'firmware').mkdir(exist_ok=True, mode=0o700)
        shutil.copyfile(source, work / 'firmware' / source.name)
        (work / 'firmware' / source.name).chmod(0o400)
    qemu = Path(shutil.which('qemu-system-x86_64')).resolve(strict=True)
    inputs = [qemu, work / 'media/patch.iso', origin / 'disk.raw', *(work / 'firmware').iterdir()]
    identities = {str(p): C.digest(p) for p in inputs}
    if identities[str(qemu)] != produced['qemu_sha256'] or C.digest(work / 'media/patch.iso') != media['patch_media_sha256']:
        raise ValueError('image-chain input drift before launch')
    head = produced['commit']
    if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT): raise ValueError('dirty image-chain candidate')
    report = {'commit': head, 'tree': produced['tree'], 'origin_passed': produced['passed'],
              'origin_disk_sha256': produced['disk_sha256'], 'media': media,
              'scope': 'offline stock image patch/reboot observations; no native bootstrap admission',
              'started': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'native_admission': False, 'passed': False, 'input_sha256': identities}
    owner = None
    with tempfile.TemporaryDirectory(prefix='nomvium-boot-', dir='/private/tmp') as short:
        sockets = Path(short)
        try:
            check()
            with (work / 'qemu.log').open('wb') as log:
                owner = subprocess.Popen([sys.executable, str(ROOT / 'tools/lab-supervisor.py'), str(work / 'teardown.json'),
                    '--bootstrap-bound', '--', *command(qemu, work, sockets)], stdin=subprocess.PIPE, stdout=log, stderr=log)
            with C.connect(sockets / 'serial', owner, min(deadline, time.monotonic() + 30)) as serial_socket, \
                    C.connect(sockets / 'qmp', owner, min(deadline, time.monotonic() + 30)) as qmp_socket, \
                    (work / 'console.log').open('wb') as log:
                serial, qmp = C.Serial(serial_socket, deadline, log), C.QMP(qmp_socket, deadline)
                qmp.command('cont')
                serial.expect(b'boot>')
                serial.send(b'boot -s\n')
                serial.expect(b'Enter pathname of shell or RETURN for sh:', seconds=240)
                serial.send(b'\n')
                serial.expect(b'# ')
                serial.send(PATCH_COMMAND)
                serial.expect(b'\r\nNOMVIUM_STAGE_STATUS:', seconds=900)
                status = serial.expect(b'\r\n')
                report['patch_status'] = status.decode('ascii')
                if status != b'0': raise ValueError('offline patch stage failed')
                transcript = (work / 'console.log').read_bytes().replace(b'\r', b'')
                start_marker,end_marker=b'\nNOMVIUM_PREBOOT_BEGIN\n',b'\nNOMVIUM_PREBOOT_END\n'
                if transcript.count(start_marker)!=1 or transcript.count(end_marker)!=1:
                    raise ValueError('preboot observation markers')
                preboot=transcript.split(start_marker)[1].split(end_marker)[0]
                serial.expect(b'# ')
                serial.send(b'reboot\n')
                serial.expect(b'\r\nNOMVIUM_OBSERVED_BEGIN\r\n', seconds=420)
                observed = serial.expect(b'NOMVIUM_OBSERVED_END')
                report['observations'] = boot_observations(preboot, observed)
                report['reboot_observed'] = True
                serial.expect(b'NOMVIUM_OBSERVATION_COMPLETE')
                serial.expect(b'The operating system has halted.')
                report['guest_halted'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = type(error).__name__ + ': ' + str(error)
        finally:
            if owner is not None:
                owner.communicate(timeout=25)
                report['owner_returncode'] = owner.returncode
                path = work / 'teardown.json'
                report['teardown'] = json.loads(path.read_text()) if path.exists() else {}
            report['inputs_unchanged'] = identities == {str(p): C.digest(p) for p in inputs}
            report['candidate_unchanged'] = (not subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT)
                   and head == subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
                   and all(C.digest(ROOT / p) == h for p, h in produced['source'].items()))
            report['aggregate_elapsed_seconds'] = time.monotonic() - started
            report['aggregate_bound'] = report['aggregate_elapsed_seconds'] < 1800
            report['passed'] = chain_passed(report)
            if report['passed']:
                check()
                report['disk_sha256'] = C.digest(work / 'disk.raw')
                check()
                (work / 'disk.raw').chmod(0o400)
            report['finished'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(json.dumps({k: report.get(k) for k in ('passed', 'native_admission', 'error')}, indent=2), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(run())
