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
import uuid

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('image_construction', ROOT / 'tools/bootstrap-construction-lab.py')
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)
PATCH_COMMAND = (b'(set -e; fsck -p; mount -uw /; mount -a; mkdir /mnt2; '
                 b'mount -t cd9660 -o ro /dev/cd0c /mnt2; '
                 b'/bin/sh /mnt2/image-stage.sh patch); echo NOMVIUM_STAGE_STATUS:$?\n')
REVIEWED_SOURCES = (
    'include/sha2.h', 'lib/libc/hash/Makefile.inc', 'lib/libc/hash/SHA256Init.3', 'lib/libc/hash/sha2.c',
    'gnu/usr.bin/clang/clang/Makefile', 'gnu/usr.bin/clang/lld/Makefile',
    'sys/kern/kern_event.c', 'sys/kern/kern_exec.c', 'sys/kern/kern_exit.c',
    'sys/kern/kern_prot.c', 'sys/kern/kern_sysctl.c',
    'sys/sys/event.h', 'sys/sys/proc.h', 'sys/sys/siginfo.h', 'sys/sys/sysctl.h',
    'sys/sys/types.h', 'sys/sys/ucred.h', 'sys/sys/wait.h',
)


def source_lineage_observation(value, expected):
    """Data equality to fresh host reconstruction; never runtime permission."""
    keys = {'files', 'patches', 'hunks', 'bytes', 'sha256', 'excluded', 'reviewed',
            'native_admission', 'signed_headers_compared'}
    if type(value) is not dict or type(expected) is not dict or set(value) != keys or set(expected) != keys:
        raise ValueError('missing/source lineage schema')
    for result in (value, expected):
        for name, minimum, maximum in [('files', 18, 1024), ('patches', 31, 31),
                                       ('hunks', 31, 310000), ('bytes', 1, 128 << 20),
                                       ('signed_headers_compared', 8, 8)]:
            if type(result.get(name)) is not int or not minimum <= result[name] <= maximum:
                raise ValueError('source lineage count/bound')
        if (result['native_admission'] is not False
                or result['excluded'] != ['001_xserver.patch.sig', '020_xserver.patch.sig', '032_xserver.patch.sig']
                or type(result['reviewed']) is not dict or set(result['reviewed']) != set(REVIEWED_SOURCES)
                or any(type(h) is not str or re.fullmatch('[0-9a-f]{64}', h) is None
                       for h in [result['sha256'], *result['reviewed'].values()])):
            raise ValueError('source lineage scope/digests')
    if value != expected: raise ValueError('native/host source lineage disagreement')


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


def construction_observation(frame, boot, expected):
    """Compare a bounded native diagnostic, never deserialize execution authority."""
    if len(frame) > 65536: raise ValueError('construction audit output bound')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result: raise ValueError('duplicate construction audit field')
            result[key] = value
        return result
    def invalid_constant(value): raise ValueError('nonfinite construction audit number')
    result = json.loads(frame.decode('ascii'), object_pairs_hook=unique, parse_constant=invalid_constant)
    def integer(value, minimum, maximum):
        return type(value) is int and minimum <= value <= maximum
    if (type(result) is not dict or result.get('error') or result.get('mode') != 'native-construction-read-only-audit'
            or result.get('installed_keys') is not True or result.get('installed_compared') is not False
            or not integer(result.get('elapsed_ns'), 1, 120_000_000_000)
            or not integer(result.get('installed_objects'), 1, 20000)
            or result['installed_objects'] != expected['installed_objects']):
        raise ValueError('incomplete native construction audit')
    bundle = result.get('report', {})
    pins = C.INPUTS.load_pins()
    if type(bundle) is not dict: raise ValueError('construction audit bundle type')
    if (bundle.get('signature_verified') is not True or bundle.get('native_admission') is not False
            or type(bundle.get('assets')) is not int or bundle['assets'] != 79
            or type(bundle.get('bytes')) is not int or bundle['bytes'] != sum(p['bytes'] for p in pins.values())
            or any(type(bundle.get(k)) is not int or bundle[k] != 34 for k in ('source_patches', 'binary_patches'))
            or bundle.get('digests') != {name: p['sha256'] for name, p in pins.items()}):
        raise ValueError('construction audit signed bundle disagreement')
    source_lineage_observation(bundle.get('source_lineage'), expected.get('source_lineage'))
    observed = result.get('construction_observation', {})
    if type(observed) is not dict: raise ValueError('construction observation type')
    if (observed.get('direct_inputs_compared') is not True or observed.get('native_admission') is not False
            or observed.get('writer_approved') is not False
            or not integer(observed.get('regular_files_compared'), 1, 20000)
            or observed['regular_files_compared'] != expected['direct_regular_files']):
        raise ValueError('construction audit direct comparisons incomplete')
    generated = observed.get('generated_unqualified')
    wanted = {'usr/libexec/ld.so': boot['loader_sha256'], 'usr/lib/libc.so.103.0': boot['libc_sha256'],
              'usr/lib/libcrypto.so.57.2': boot['libcrypto_sha256']}
    if type(generated) is not list or len(generated) != 3: raise ValueError('generated audit inventory')
    seen = set()
    for g in generated:
        if type(g) is not dict: raise ValueError('generated observation type')
        name = g.get('path')
        if name not in wanted or name in seen: raise ValueError('generated audit route')
        seen.add(name)
        if (g.get('observed_sha256') != wanted[name]
                or (type(g.get('signed_sha256')) is not str or re.fullmatch('[0-9a-f]{64}', g['signed_sha256']) is None)
                or not integer(g.get('observed_bytes'), 1, 64 << 20)
                or not integer(g.get('signed_bytes'), 1, 64 << 20)
                or g.get('signed_asset') not in pins or type(g.get('matches_signed_bytes')) is not bool
                or any(type(g.get(k)) is not int or g[k] != v for k, v in {'uid': 0, 'gid': 7, 'mode': 0o444, 'links': 1}.items())):
            raise ValueError('generated candidate observation disagreement')
        equal = g['signed_bytes'] == g['observed_bytes'] and g['signed_sha256'] == g['observed_sha256']
        if g['matches_signed_bytes'] != equal: raise ValueError('generated signed equality claim')
    return result


def chain_controls_passed(report):
    if type(report.get('construction_audit_required', False)) is not bool: return False
    t = report.get('teardown', {})
    start, finish = t.get('created_monotonic'), t.get('finished_monotonic')
    bounded = (type(start) in (int, float) and type(finish) in (int, float)
               and math.isfinite(start) and math.isfinite(finish) and 0 <= finish - start <= 1800)
    audit_passed = (report.get('construction_audit_passed') is True
                    and report.get('cpu_model') == 'max' and report.get('media_bus') == 'virtio-scsi')
    return (bounded and (report.get('construction_audit_required') is not True or audit_passed)
            and not report.get('error') and report.get('origin_passed') is True
            and report.get('patch_status') == '0' and report.get('reboot_observed') is True
            and report.get('guest_halted') is True and report.get('inputs_unchanged') is True
            and report.get('candidate_unchanged') is True and report.get('aggregate_bound') is True
            and type(report.get('owner_returncode')) is int and report['owner_returncode'] == 0
            and t.get('bootstrap_bound') is True and t.get('expired') is False
            and t.get('kill_error') is None and t.get('returncode') == -9 and t.get('teardown_verified') is True)


def chain_passed(report):
    elapsed = report.get('aggregate_elapsed_seconds')
    return (chain_controls_passed(report) and report.get('disk_sealed') is True
            and type(elapsed) in (int, float) and math.isfinite(elapsed) and 0 <= elapsed < 1700)


def finalize_chain(report, work, started, deadline, trace):
    """Seal only an eligible chain, retaining failure even at the last boundary."""
    def check():
        if time.monotonic() >= deadline: raise C.ConstructionDeadline('controller')
    report['passed'] = False
    report['disk_sealed'] = False
    try:
        if chain_controls_passed(report):
            with trace.stage('final-disk-seal'):
                check()
                report['disk_sha256'] = C.digest(work / 'disk.raw', check)
                check()
                (work / 'disk.raw').chmod(0o400)
                check()
                report['disk_sealed'] = True
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
    finally:
        report['aggregate_elapsed_seconds'] = time.monotonic() - started
        report['aggregate_bound'] = report['aggregate_elapsed_seconds'] < 1800
        report['construction_bound'] = 0 <= report['aggregate_elapsed_seconds'] < 1700
        if not report['construction_bound'] and not report.get('error'):
            report['error'] = 'ConstructionDeadline: original complete image-construction deadline'
        report['passed'] = chain_passed(report)


def command(qemu, work, sockets, modern_cpu=False, scsi_media=False):
    result = C.qemu_command(qemu, work, sockets, modern_cpu, scsi_media)
    # The fresh clone boots directly; no installer drive remains. Reboot is an
    # explicit fixed phase under the same actual QEMU owner and original budget.
    result.remove('-no-reboot')
    index = result.index('-drive', result.index('-device', result.index('-drive')) + 1)
    del result[index:]
    result += C.cdrom_arguments(work, scsi_media, patched=True)
    return result


def run(construction_audit=False):
    if sys.argv[1:]: raise ValueError('bootstrap-image-boot-lab.py takes no target/command arguments')
    started = time.monotonic()
    deadline = started + 1700
    # Independent append-only diagnostics survive preparation failures, before a
    # boot-chain report or even a VM exists. Neither this log nor its clock data
    # is consumed by any admission or pass predicate.
    trace_dir = ROOT / '.tools/bootstrap-construction-traces' / str(uuid.uuid4())
    trace_dir.mkdir(parents=True, mode=0o700)
    with (trace_dir / 'stages.jsonl').open('x', encoding='utf-8') as stream:
        os.chmod(stream.name, 0o600)
        trace = C.StageTrace(stream, started, deadline)
        trace.write({'schema': 1, 'scope': 'host construction diagnostics only', 'native_admission': False,
                     'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                     'tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=ROOT, text=True).strip()})
        print(f'Construction stage diagnostics: {stream.name}', flush=True)
        with trace.stage('complete-construction'):
            result = run_chain(construction_audit, started, deadline, trace)
        trace.write({'event': 'controller-return', 'returncode': result, 'native_admission': False})
        return result


def run_chain(construction_audit, started, deadline, trace):
    def check():
        if time.monotonic() >= deadline: raise C.ConstructionDeadline('controller')
    completion = []
    with trace.stage('official-installation'):
        if C.run(completion, deadline, modern_cpu=construction_audit, scsi_media=construction_audit, trace=trace): return 1
    origin, produced = completion[0]
    if construction_audit and (produced.get('cpu_model') != 'max' or produced.get('media_bus') != 'virtio-scsi'):
        raise ValueError('source audit construction profile disagreement')
    work = origin / 'boot-chain'
    work.mkdir(mode=0o700)
    print(f'Official image boot chain: {work}', flush=True)
    check()
    with trace.stage('sealed-input-clone'):
        clone_input(origin / 'disk.raw', work / 'disk.raw', C.DISK_BYTES, produced['disk_sha256'], check)
    prepare_mode = '--prepare-patch-media'
    suffix = [str(work / 'media')]
    if construction_audit:
        audit_image = work / 'source-bound-audit'
        with trace.stage('auditor-cross-build'):
            subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', str(audit_image), './tools/bootstrap-authority-review'],
                           cwd=ROOT, check=True, timeout=120,
                           env=os.environ | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'})
        prepare_mode = '--prepare-audit-media'
        suffix = [str(audit_image), *suffix]
    check()
    with trace.stage('patch-media-authentication'):
        prepared = subprocess.run(['sh', 'tools/go.sh', 'run', './tools/bootstrap-authority-review', prepare_mode,
               str(C.INPUTS.CACHE), str(ROOT / '.tools/openbsd-unbound-source/openbsd-79-base.pub'),
               str(ROOT / '.tools/openbsd-patches/openbsd-79-syspatch.pub'), *suffix],
               cwd=ROOT, capture_output=True, timeout=135)
    (work / 'media.json').write_bytes(prepared.stdout)
    (work / 'media.stderr').write_bytes(prepared.stderr)
    if prepared.returncode: raise RuntimeError('patch media preparation failed')
    media = json.loads(prepared.stdout)
    if not media['report']['signature_verified'] or media['report']['native_admission']:
        raise ValueError('incomplete patch media authentication')
    if construction_audit:
        source_lineage_observation(media.get('audit_media', {}).get('source_lineage'),
                                   media['report'].get('source_lineage'))
    for source in (origin / 'firmware').iterdir():
        (work / 'firmware').mkdir(exist_ok=True, mode=0o700)
        shutil.copyfile(source, work / 'firmware' / source.name)
        (work / 'firmware' / source.name).chmod(0o400)
    qemu = Path(shutil.which('qemu-system-x86_64')).resolve(strict=True)
    inputs = [qemu, work / 'media/patch.iso', origin / 'disk.raw', *(work / 'firmware').iterdir()]
    with trace.stage('boot-input-hashes'):
        identities = {str(p): C.digest(p) for p in inputs}
    media_sha256 = media['audit_media']['sha256'] if construction_audit else media['patch_media_sha256']
    if construction_audit and (media['audit_media']['files'] != 85 or C.digest(audit_image) != media['audit_media']['audit_image_sha256']):
        raise ValueError('audit cross-build/media mismatch')
    if identities[str(qemu)] != produced['qemu_sha256'] or C.digest(work / 'media/patch.iso') != media_sha256:
        raise ValueError('image-chain input drift before launch')
    head = produced['commit']
    if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT): raise ValueError('dirty image-chain candidate')
    report = {'commit': head, 'tree': produced['tree'], 'origin_passed': produced['passed'],
              'origin_disk_sha256': produced['disk_sha256'], 'media': media,
              'scope': ('offline stock image patch/reboot and selected installed-input diagnostics' if construction_audit
                        else 'offline stock image patch/reboot observations') + '; no native bootstrap admission',
              'started': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'native_admission': False, 'passed': False, 'input_sha256': identities,
              'construction_audit_required': construction_audit, 'cpu_model': produced['cpu_model'],
              'media_bus': produced['media_bus'], 'stage_trace': trace.stream.name}
    owner = None
    with tempfile.TemporaryDirectory(prefix='nomvium-boot-', dir='/private/tmp') as short:
        sockets = Path(short)
        try:
            check()
            with (work / 'qemu.log').open('wb') as log:
                owner = subprocess.Popen([sys.executable, str(ROOT / 'tools/lab-supervisor.py'), str(work / 'teardown.json'),
                    '--bootstrap-bound', '--', *command(qemu, work, sockets, modern_cpu=construction_audit,
                                                        scsi_media=construction_audit)], stdin=subprocess.PIPE, stdout=log, stderr=log)
            with C.connect(sockets / 'serial', owner, min(deadline, time.monotonic() + 30)) as serial_socket, \
                    C.connect(sockets / 'qmp', owner, min(deadline, time.monotonic() + 30)) as qmp_socket, \
                    (work / 'console.log').open('wb') as log:
                serial, qmp = C.Serial(serial_socket, deadline, log, trace), C.QMP(qmp_socket, deadline)
                qmp.command('cont')
                serial.expect(b'boot>', stage='patch-bootloader')
                serial.send(b'boot -s\n')
                serial.expect(b'Enter pathname of shell or RETURN for sh:', seconds=240, stage='patch-single-user-boot')
                serial.send(b'\n')
                serial.expect(b'# ')
                serial.send(PATCH_COMMAND.replace(b'image-stage.sh patch)', b'image-stage.sh patch-audit)') if construction_audit else PATCH_COMMAND)
                serial.expect(b'\r\nNOMVIUM_STAGE_STATUS:', seconds=900, stage='offline-patch-and-audit-input-copy')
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
                serial.expect(b'\r\nNOMVIUM_OBSERVED_BEGIN\r\n', seconds=420, stage='patched-reboot-observation')
                observed = serial.expect(b'NOMVIUM_OBSERVED_END')
                report['observations'] = boot_observations(preboot, observed)
                report['reboot_observed'] = True
                if construction_audit:
                    serial.expect(b'\r\nNOMVIUM_CONSTRUCTION_AUDIT_BEGIN\r\n', seconds=135, stage='native-source-audit')
                    audit_frame = serial.expect(b'NOMVIUM_CONSTRUCTION_AUDIT_END', seconds=135, stage='native-audit-frame')
                    (work / 'audit.json').write_bytes(audit_frame)
                    serial.expect(b'\r\nNOMVIUM_AUDIT_STATUS:')
                    audit_status = serial.expect(b'\r\n')
                    report['construction_audit_status'] = audit_status.decode('ascii')
                    if audit_status != b'0': raise ValueError('native construction audit failed; original output retained')
                    report['construction_audit'] = construction_observation(audit_frame, report['observations'], media['audit_media'])
                    report['construction_audit_passed'] = True
                serial.expect(b'NOMVIUM_OBSERVATION_COMPLETE')
                serial.expect(b'The operating system has halted.', stage='patched-guest-halt')
                report['guest_halted'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = type(error).__name__ + ': ' + str(error)
        finally:
            if owner is not None:
                cleanup_started = time.monotonic()
                try:
                    owner.communicate(timeout=25)
                finally:
                    trace.write({'event': 'owner-cleanup-wait-ended', 'stage': 'patch-owner-cleanup',
                                 'elapsed_seconds': time.monotonic() - trace.started,
                                 'duration_seconds': time.monotonic() - cleanup_started,
                                 'owner_returncode': owner.poll()})
                report['owner_returncode'] = owner.returncode
                path = work / 'teardown.json'
                report['teardown'] = json.loads(path.read_text()) if path.exists() else {}
            with trace.stage('boot-chain-drift-checks'):
                report['inputs_unchanged'] = identities == {str(p): C.digest(p) for p in inputs}
                report['candidate_unchanged'] = (not subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT)
                       and head == subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
                       and all(C.digest(ROOT / p) == h for p, h in produced['source'].items()))
            report['aggregate_elapsed_seconds'] = time.monotonic() - started
            report['aggregate_bound'] = report['aggregate_elapsed_seconds'] < 1800
            finalize_chain(report, work, started, deadline, trace)
            report['finished'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(json.dumps({k: report.get(k) for k in ('passed', 'native_admission', 'error')}, indent=2), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(run())
