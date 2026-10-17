# SPDX-License-Identifier: BSD-3-Clause
"""Fixed read-only native input audit in one independently bounded disposable VM.

This does not install the cold bootstrap entry, authorize a compiler or qualify
kernel/profile/clock/owner/runtime admission. Its receipt cannot be replayed as one.
"""
import datetime
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
OWNER_SPEC = importlib.util.spec_from_file_location('bootstrap_host_owner', ROOT / 'tools/lab-supervisor.py')
OWNER = importlib.util.module_from_spec(OWNER_SPEC)
OWNER_SPEC.loader.exec_module(OWNER)
SPEC = importlib.util.spec_from_file_location('authority_lab_base', ROOT / 'tools/dns-lab.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


def campaign_passed(report):
    """Require successful control/cleanup as well as the read-only guest facts."""
    teardown = report.get('teardown', {})
    return (report.get('audit_passed') is True and not report.get('error')
            and type(report.get('owner_returncode')) is int and report['owner_returncode'] == 0
            and OWNER.bootstrap_teardown_passed(teardown)
            and report.get('baseline_unchanged') is True and report.get('source_unchanged') is True)


def run():
    if sys.argv[1:]:
        raise ValueError('bootstrap-authority-lab.py takes no target or command arguments')
    if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True).strip():
        raise ValueError('native audit requires a clean signed candidate')
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    subprocess.run(['git', '-c', 'gpg.ssh.allowedSignersFile=.tools/allowed_signers',
                    'verify-commit', head], cwd=ROOT, check=True)
    base = subprocess.check_output(['git', 'rev-parse', 'origin/main'], cwd=ROOT, text=True).strip()
    subprocess.run([sys.executable, 'tools/check-dco.py', base, head], cwd=ROOT, check=True)
    work = ROOT / '.tools/dns-lab-runs' / str(uuid.uuid4())
    work.mkdir(parents=True, mode=0o700)
    with (work / 'verify.log').open('wb') as log:
        subprocess.run(['make', 'verify'], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                       check=True, timeout=600)
    os.umask(0o077)
    image = LAB.verify_image(ROOT / '.tools/openbsd')
    LAB.PATCHES.verify()
    inputs = LAB.source_input_paths() + list((ROOT / 'tools/internal/bootstrapauthority').glob('*.go'))
    inputs += [ROOT / p for p in ('tools/bootstrap-authority-lab.py', 'tools/bootstrap-authority-inputs.py',
               'tools/bootstrap-authority-review/main.go', 'tools/internal/bootstrapauthority/inputs.json')]
    source = {str(p.relative_to(ROOT)): LAB.digest(p) for p in sorted(set(inputs))}
    binary = work / 'authority-audit-openbsd'
    subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', str(binary),
                    './tools/bootstrap-authority-review'], cwd=ROOT, check=True, timeout=120,
                   env=os.environ | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'})
    bundle = ROOT / '.tools/bootstrap-authority-inputs/bundle'
    pins = json.loads((ROOT / 'tools/internal/bootstrapauthority/inputs.json').read_text())
    if sorted(p.name for p in bundle.iterdir()) != sorted(pins['assets']):
        raise ValueError('native input bundle inventory mismatch')
    archive = work / 'authority-inputs.tar'
    with tarfile.open(archive, 'w') as tar:
        for name, pin in sorted(pins['assets'].items()):
            p = bundle / name
            if p.is_symlink() or p.stat().st_size != pin['bytes'] or LAB.digest(p) != pin['sha256']:
                raise ValueError('native input bundle bytes changed')
            info = tar.gettarinfo(p, arcname=name)
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            info.mode = 0o600
            with p.open('rb') as stream:
                tar.addfile(info, stream)
    report = {'scope': 'read-only native public-input/installed-file audit; bootstrap admission unavailable',
              'commit': head, 'tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=ROOT, text=True).strip(),
              'started': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'binary_sha256': LAB.digest(binary), 'archive_sha256': LAB.digest(archive),
              'qemu_sha256': LAB.digest(Path(LAB.qemu_command(image, 1, work)[0]).resolve()),
              'qemu_version': subprocess.check_output([LAB.qemu_command(image, 1, work)[0], '--version'],text=True).splitlines()[0],
              'source': source, 'native_admission': False, 'passed': False}
    with socket.socket() as port_reservation:
        port_reservation.bind(('127.0.0.1', 0))
        port = port_reservation.getsockname()[1]
    config = work / 'ssh.conf'
    bootstrap = ROOT / '.tools/openbsd/openbsd-7.9-host.id_rsa'
    LAB.ssh_config(config, port, bootstrap, work)
    supervisor = None
    try:
        with (work / 'qemu.log').open('wb') as log:
            supervisor = subprocess.Popen([sys.executable, str(ROOT / 'tools/lab-supervisor.py'),
                str(work / 'teardown.json'), '--bootstrap-bound', '--',
                *LAB.qemu_command(image, port, work)], stdin=subprocess.PIPE, stdout=log, stderr=log)
        print(f'Native read-only audit: {work}', flush=True)
        boot_until = time.monotonic() + 300
        while time.monotonic() < boot_until:
            if supervisor.poll() is not None:
                raise RuntimeError('independent VM owner stopped')
            ready = LAB.connection(config, 'uname -srm', timeout=10)
            if ready.returncode == 0:
                if ready.stdout.strip() != b'OpenBSD 7.9 amd64':
                    raise ValueError('unexpected native fixture')
                break
            time.sleep(2)
        else:
            raise TimeoutError('native audit boot bound')
        key = work / 'fixture.key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                       check=True, capture_output=True, timeout=15)
        rotated = LAB.connection(config, 'umask 077; mkdir -p /root/.ssh; cat > /root/.ssh/authorized_keys',
                                 data=key.with_suffix('.key.pub').read_bytes())
        if rotated.returncode:
            raise RuntimeError('disposable fixture key rotation failed')
        LAB.ssh_config(config, port, key, work)
        hardened = LAB.connection(config, 'sh -s', data=LAB.SSH_HARDEN)
        if hardened.returncode:
            raise RuntimeError('disposable fixture hardening failed')
        LAB.wait_private_access(config)
        old = work / 'bootstrap-rejection.conf'
        LAB.ssh_config(old, port, bootstrap, work)
        LAB.verify_rejection(LAB.connection(old, 'true'))
        report['bootstrap_key_revoked'] = True
        report['patches'] = LAB.patch_guest(config, work)
        owner = json.loads((work / 'teardown.started.json').read_text())
        if not owner['bootstrap_bound'] or owner['deadline_monotonic'] - time.monotonic() < 1250:
            raise TimeoutError('full remaining guest/transfer/teardown allowance unavailable')
        uploaded = LAB.connection(config, 'umask 077; cat > /var/dns-lab-bootstrap-audit; chmod 500 /var/dns-lab-bootstrap-audit',
                                  data=binary.read_bytes(), timeout=30)
        if uploaded.returncode:
            raise RuntimeError('audit binary transfer failed')
        with archive.open('rb') as stream:
            transferred = subprocess.run(['ssh', '-F', str(config), 'fixture',
                'umask 077; mkdir /var/dns-lab-bootstrap-input; tar -xpf - -C /var/dns-lab-bootstrap-input'],
                stdin=stream, capture_output=True, timeout=120)
        (work / 'transfer.stderr').write_bytes(transferred.stderr)
        if transferred.returncode:
            raise RuntimeError('native authority bundle transfer failed')
        if owner['deadline_monotonic'] - time.monotonic() < 1100:
            raise TimeoutError('guest and host teardown allowance consumed by transfer')
        print('Installed-key signature and installed-file comparison started.', flush=True)
        observed = LAB.connection(config, '/var/dns-lab-bootstrap-audit --native-audit', timeout=135)
        (work / 'audit.json').write_bytes(observed.stdout)
        (work / 'audit.stderr').write_bytes(observed.stderr)
        report['audit_returncode'] = observed.returncode
        report['audit_sha256'] = LAB.digest(work / 'audit.json')
        report['audit_stderr_sha256'] = LAB.digest(work / 'audit.stderr')
        if observed.stdout:
            report['audit'] = json.loads(observed.stdout)
        if observed.returncode or not report.get('audit', {}).get('installed_compared'):
            raise RuntimeError('native audit failed; original output retained')
        if report['audit']['report']['native_admission']:
            raise ValueError('read-only audit invented native admission')
        report['audit_passed'] = True
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = str(error)
    finally:
        if supervisor is not None:
            supervisor.communicate(timeout=25)
            report['owner_returncode'] = supervisor.returncode
            receipt = work / 'teardown.json'
            report['teardown'] = json.loads(receipt.read_text()) if receipt.exists() else {'teardown_verified': False}
        report['baseline_unchanged'] = LAB.digest(image) == LAB.PINS['qcow2_sha256']
        report['source_unchanged'] = source == {str(p.relative_to(ROOT)): LAB.digest(p) for p in sorted(set(inputs))}
        report['passed'] = campaign_passed(report)
        report['finished'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps({k: report[k] for k in ('passed', 'native_admission', 'finished')}, indent=2), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(run())
