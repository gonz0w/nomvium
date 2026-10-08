# SPDX-License-Identifier: BSD-3-Clause
"""Development-only restricted OpenBSD lab. Never targets a supplied SSH host."""
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / 'tools/openbsd-image.json').read_text())
CASES = ('udp4', 'tcp4', 'udp6', 'tcp6', 'aaaa', 'alias', 'negative', 'reverse',
         'invalid-preserves', 'reload', 'rollback')
SSH_HARDEN = b'''set -eu
umask 077
cat > /etc/ssh/sshd_config.dns-lab <<'EOF'
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AuthenticationMethods publickey
AuthorizedKeysFile .ssh/authorized_keys
AuthorizedKeysCommand none
AllowUsers root
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
EOF
sshd -t -f /etc/ssh/sshd_config.dns-lab
cp /etc/ssh/sshd_config.dns-lab /etc/ssh/sshd_config
rcctl reload sshd
rm -f /root/.ssh/id_rsa /root/.ssh/id_rsa.pub
'''


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify_image(cache):
    expected = {name: value['sha256'] for name, value in PINS['assets'].items()}
    image = cache / f"openbsd-{PINS['release']}.qcow2"
    expected[image.name] = PINS['qcow2_sha256']
    for name, checksum in expected.items():
        path = cache / name
        if path.is_symlink() or not path.is_file() or digest(path) != checksum:
            raise ValueError(f'unverified fixture: {name}')
    return image


def qemu_command(image, port, work):
    return [shutil.which('qemu-system-x86_64') or 'qemu-system-x86_64',
            '-machine', 'pc,accel=tcg,hpet=off,smm=off', '-cpu', 'max',
            '-smp', '2', '-m', '2048', '-snapshot', '-display', 'none',
            '-monitor', 'none', '-serial', f'file:{work / "serial.log"}',
            '-rtc', 'base=utc,clock=host', '-netdev',
            'user,id=net0,net=192.168.122.0/24,host=192.168.122.1,'
            'dns=192.168.122.3,dhcpstart=192.168.122.254,ipv6=off,restrict=on,'
            f'hostfwd=tcp:127.0.0.1:{port}-192.168.122.254:22',
            '-device', 'virtio-net-pci,netdev=net0',
            '-device', 'virtio-balloon-pci', '-object', 'rng-builtin,id=rng0',
            '-device', 'virtio-rng-pci,rng=rng0',
            '-drive', f'file={image},format=qcow2,if=virtio']


def ssh_config(path, port, key, work):
    path.write_text(f'''Host fixture
    HostName 127.0.0.1
    User root
    Port {port}
    IdentityFile "{key}"
    IdentitiesOnly yes
    IdentityAgent none
    StrictHostKeyChecking accept-new
    UserKnownHostsFile "{work / 'known_hosts'}"
    BatchMode yes
    ConnectTimeout 5
    LogLevel ERROR
''')
    path.chmod(0o600)


def parse_results(output):
    results = {}
    for line in output.splitlines():
        if not line.startswith('RESULT\t'):
            continue
        parts = line.split('\t')
        if (len(parts) != 3 or parts[1] not in CASES or parts[1] in results
                or parts[2] != 'PASS'):
            raise ValueError('invalid native result')
        results[parts[1]] = parts[2]
    if set(results) != set(CASES):
        raise ValueError('missing native results')
    return results


def verify_rejection(response):
    if response.returncode != 255 or b'Permission denied (publickey)' not in response.stderr:
        raise RuntimeError('public bootstrap rejection not proven')


def parse_receipts(output):
    receipts = {}
    binaries = {}
    for line in output.splitlines():
        if not line.startswith('RECEIPT\t'):
            continue
        parts = line.split('\t')
        if len(parts) == 4 and parts[1] == 'binary':
            if parts[2] in binaries or not re.fullmatch('[0-9a-f]{64}', parts[3]):
                raise ValueError('invalid binary receipt')
            binaries[parts[2]] = parts[3]
        elif len(parts) == 3 and parts[1] in (
                'os', 'kernel', 'kernel-file', 'patches', 'modules', 'version'):
            if parts[1] in receipts:
                raise ValueError('duplicate native receipt')
            receipts[parts[1]] = parts[2]
        else:
            raise ValueError('unknown native receipt')
    if (set(receipts) != {'os', 'kernel', 'kernel-file', 'patches', 'modules', 'version'}
            or receipts['os'] != 'OpenBSD 7.9 amd64'
            or not re.fullmatch('[0-9a-f]{64}', receipts['kernel-file'])
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', receipts['version'])
            or not receipts['kernel'] or not receipts['modules']
            or set(binaries) != {'/usr/sbin/unbound', '/usr/sbin/unbound-checkconf',
                                 '/usr/sbin/unbound-control', '/usr/bin/dig'}):
        raise ValueError('incomplete native receipts')
    receipts['binaries'] = binaries
    return receipts


def connection(config, command, data=None, timeout=15):
    return subprocess.run(['ssh', '-F', str(config), 'fixture', command],
                          input=data, capture_output=True, timeout=timeout)


def run():
    os.umask(0o077)
    cache = ROOT / '.tools/openbsd'
    image = verify_image(cache)
    work = ROOT / '.tools/dns-lab-runs' / str(uuid.uuid4())
    work.mkdir(parents=True, mode=0o700)
    inputs = [ROOT / 'tools' / name for name in
              ('dns-lab.py', 'lab-supervisor.py', 'openbsd-image.json',
               'native/unbound-smoke.sh')]
    source = {str(path.relative_to(ROOT)): digest(path) for path in inputs}
    report = {'schema': 1, 'started': datetime.now(timezone.utc).isoformat(),
              'scope': 'isolated native functional subset; M1 incomplete',
              'source': source, 'image_sha256': PINS['qcow2_sha256'],
              'profile': {'cpu': 2, 'ram_mib': 2048, 'acceleration': 'TCG',
                          'network': 'restricted user network; loopback SSH only'},
              'passed': False}
    report['commit'] = subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    report['tree'] = subprocess.check_output(
        ['git', 'rev-parse', 'HEAD^{tree}'], cwd=ROOT, text=True).strip()
    report['working_changes'] = subprocess.check_output(
        ['git', 'status', '--porcelain'], cwd=ROOT, text=True).splitlines()
    report['qemu_sha256'] = digest(Path(qemu_command(image, 1, work)[0]).resolve())
    report['qemu_version'] = subprocess.check_output(
        [qemu_command(image, 1, work)[0], '--version'], text=True).splitlines()[0]
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    config = work / 'ssh.conf'
    bootstrap = cache / f"openbsd-{PINS['release']}-host.id_rsa"
    ssh_config(config, port, bootstrap, work)
    supervisor = None
    try:
        with (work / 'qemu.log').open('wb') as log:
            supervisor = subprocess.Popen(
                [sys.executable, str(ROOT / 'tools/lab-supervisor.py'),
                 str(work / 'teardown.json'), '--', *qemu_command(image, port, work)],
                stdin=subprocess.PIPE, stdout=log, stderr=log)
        print(f'Lab run: {work}\nWaiting for isolated OpenBSD boot...', flush=True)
        deadline = time.monotonic() + 1200
        while time.monotonic() < deadline:
            if supervisor.poll() is not None:
                raise RuntimeError('QEMU exited before readiness; see private qemu.log')
            ready = connection(config, 'uname -srm', timeout=10)
            if ready.returncode == 0:
                if ready.stdout.decode().strip() != 'OpenBSD 7.9 amd64':
                    raise ValueError('unexpected native OS')
                break
            time.sleep(5)
        else:
            raise TimeoutError('native boot exceeded 1200 seconds')
        key = work / 'fixture.key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                       check=True, capture_output=True, timeout=15)
        rotated = connection(config, 'umask 077; mkdir -p /root/.ssh; '
                             'cat > /root/.ssh/authorized_keys',
                             data=key.with_suffix('.key.pub').read_bytes())
        if rotated.returncode:
            raise RuntimeError('fixture credential rotation failed')
        ssh_config(config, port, key, work)
        if connection(config, 'true').returncode:
            raise RuntimeError('rotated fixture credential rejected')
        hardened = connection(config, 'sh -s', data=SSH_HARDEN)
        if hardened.returncode:
            raise RuntimeError('fixture SSH hardening failed')
        if connection(config, 'true').returncode:
            raise RuntimeError('private fixture access rejected after SSH hardening')
        old_config = work / 'bootstrap-rejection.conf'
        ssh_config(old_config, port, bootstrap, work)
        verify_rejection(connection(old_config, 'true'))
        if connection(config, 'true').returncode:
            raise RuntimeError('private access unavailable during revocation check')
        report['bootstrap_revoked'] = True
        print('Native guest ready; public bootstrap credential revoked.', flush=True)
        native = connection(config, 'sh -s', data=inputs[-1].read_bytes(), timeout=180)
        (work / 'native.log').write_bytes(native.stdout + native.stderr)
        report['native_log_sha256'] = digest(work / 'native.log')
        if native.returncode:
            raise RuntimeError(f'native fixture failed ({native.returncode}); see native.log')
        report['cases'] = parse_results(native.stdout.decode())
        report['receipts'] = parse_receipts(native.stdout.decode())
        report['native_subset_passed'] = True
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = str(error)
    finally:
        if supervisor is not None:
            supervisor.communicate(timeout=20)
            teardown = work / 'teardown.json'
            if teardown.is_file():
                report['teardown'] = json.loads(teardown.read_text())
            else:
                report['teardown'] = {'teardown_verified': False,
                                      'error': 'missing supervisor receipt'}
        report['baseline_unchanged'] = digest(image) == PINS['qcow2_sha256']
        report['source_unchanged'] = source == {
            str(path.relative_to(ROOT)): digest(path) for path in inputs}
        report['passed'] = bool(report.get('native_subset_passed')
                                and report.get('teardown', {}).get('teardown_verified')
                                and report['baseline_unchanged'] and report['source_unchanged'])
        report['finished'] = datetime.now(timezone.utc).isoformat()
        (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(run())
