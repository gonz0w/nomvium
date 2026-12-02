# SPDX-License-Identifier: BSD-3-Clause
"""Development-only restricted OpenBSD lab. Never targets a supplied SSH host."""
import hashlib
import base64
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / 'tools/openbsd-image.json').read_text())
PATCH_SPEC = importlib.util.spec_from_file_location('openbsd_patches', ROOT / 'tools/openbsd-patches.py')
PATCHES = importlib.util.module_from_spec(PATCH_SPEC)
PATCH_SPEC.loader.exec_module(PATCHES)
CONTINUITY_SPEC = importlib.util.spec_from_file_location('continuity_report', ROOT / 'tools/continuity-report.py')
CONTINUITY = importlib.util.module_from_spec(CONTINUITY_SPEC)
CONTINUITY_SPEC.loader.exec_module(CONTINUITY)
FLIGHT_SPEC = importlib.util.spec_from_file_location('flight_report', ROOT / 'tools/flight-report.py')
FLIGHT = importlib.util.module_from_spec(FLIGHT_SPEC)
FLIGHT_SPEC.loader.exec_module(FLIGHT)
AUTHORITY_SPEC = importlib.util.spec_from_file_location('authority_report', ROOT / 'tools/authority-report.py')
AUTHORITY = importlib.util.module_from_spec(AUTHORITY_SPEC)
AUTHORITY_SPEC.loader.exec_module(AUTHORITY)
DIAGNOSTIC_SPEC = importlib.util.spec_from_file_location('authority_diagnostic_report', ROOT / 'tools/authority-diagnostic-report.py')
DIAGNOSTIC = importlib.util.module_from_spec(DIAGNOSTIC_SPEC)
DIAGNOSTIC_SPEC.loader.exec_module(DIAGNOSTIC)
RETRY_SPEC = importlib.util.spec_from_file_location('retry_report', ROOT / 'tools/retry-report.py')
RETRY = importlib.util.module_from_spec(RETRY_SPEC)
RETRY_SPEC.loader.exec_module(RETRY)
NSD_HELD_SPEC = importlib.util.spec_from_file_location('nsd_held_report', ROOT / 'tools/nsd-held-report.py')
NSD_HELD = importlib.util.module_from_spec(NSD_HELD_SPEC)
NSD_HELD_SPEC.loader.exec_module(NSD_HELD)
RECORD_SPEC = importlib.util.spec_from_file_location('record_collision_report', ROOT / 'tools/record-collision-report.py')
RECORD = importlib.util.module_from_spec(RECORD_SPEC)
RECORD_SPEC.loader.exec_module(RECORD)
SYSCALL_SPEC = importlib.util.spec_from_file_location('syscall_diagnostic_report', ROOT / 'tools/syscall-diagnostic-report.py')
SYSCALL = importlib.util.module_from_spec(SYSCALL_SPEC)
SYSCALL_SPEC.loader.exec_module(SYSCALL)
NSD_CAP_SPEC = importlib.util.spec_from_file_location('nsd_cap_report', ROOT / 'tools/nsd-cap-report.py')
NSD_CAP = importlib.util.module_from_spec(NSD_CAP_SPEC)
NSD_CAP_SPEC.loader.exec_module(NSD_CAP)
NSD_DRAIN_SPEC = importlib.util.spec_from_file_location('nsd_drain_report', ROOT / 'tools/nsd-drain-report.py')
NSD_DRAIN = importlib.util.module_from_spec(NSD_DRAIN_SPEC)
NSD_DRAIN_SPEC.loader.exec_module(NSD_DRAIN)
USERTRACE_SPEC = importlib.util.spec_from_file_location('usertrace_report', ROOT / 'tools/usertrace-report.py')
USERTRACE = importlib.util.module_from_spec(USERTRACE_SPEC)
USERTRACE_SPEC.loader.exec_module(USERTRACE)
SOURCE_SPEC = importlib.util.spec_from_file_location('unbound_source', ROOT / 'tools/openbsd-unbound-source.py')
SOURCE = importlib.util.module_from_spec(SOURCE_SPEC)
SOURCE_SPEC.loader.exec_module(SOURCE)
SOURCE_REPORT_SPEC = importlib.util.spec_from_file_location('unbound_source_report', ROOT / 'tools/unbound-source-report.py')
SOURCE_REPORT = importlib.util.module_from_spec(SOURCE_REPORT_SPEC)
SOURCE_REPORT_SPEC.loader.exec_module(SOURCE_REPORT)
BUILD_REPORT_SPEC = importlib.util.spec_from_file_location('unbound_build_report', ROOT / 'tools/unbound-build-report.py')
BUILD_REPORT = importlib.util.module_from_spec(BUILD_REPORT_SPEC)
BUILD_REPORT_SPEC.loader.exec_module(BUILD_REPORT)
DIAGNOSTIC_BUILD_SPEC = importlib.util.spec_from_file_location('diagnostic_build_report', ROOT / 'tools/diagnostic-build-report.py')
DIAGNOSTIC_BUILD = importlib.util.module_from_spec(DIAGNOSTIC_BUILD_SPEC)
DIAGNOSTIC_BUILD_SPEC.loader.exec_module(DIAGNOSTIC_BUILD)
STARTUP_SPEC = importlib.util.spec_from_file_location('startup_report', ROOT / 'tools/untraced-startup-report.py')
STARTUP = importlib.util.module_from_spec(STARTUP_SPEC)
STARTUP_SPEC.loader.exec_module(STARTUP)
TRACED_SPEC = importlib.util.spec_from_file_location('traced_startup_report', ROOT / 'tools/traced-startup-report.py')
TRACED = importlib.util.module_from_spec(TRACED_SPEC)
TRACED_SPEC.loader.exec_module(TRACED)
FAILURE_SPEC = importlib.util.spec_from_file_location('startup_failure_report', ROOT / 'tools/startup-failure-report.py')
FAILURE = importlib.util.module_from_spec(FAILURE_SPEC)
FAILURE_SPEC.loader.exec_module(FAILURE)
SERVING_REPORT_SPEC = importlib.util.spec_from_file_location('unbound_serving_report', ROOT / 'tools/unbound-serving-report.py')
SERVING_REPORT = importlib.util.module_from_spec(SERVING_REPORT_SPEC)
SERVING_REPORT_SPEC.loader.exec_module(SERVING_REPORT)
COPY_SPEC = importlib.util.spec_from_file_location('research_copy_report', ROOT / 'tools/research-copy-report.py')
COPY = importlib.util.module_from_spec(COPY_SPEC)
COPY_SPEC.loader.exec_module(COPY)
UNSIGNED_SPEC = importlib.util.spec_from_file_location('unsigned_diagnostic_report', ROOT / 'tools/unsigned-diagnostic-report.py')
UNSIGNED = importlib.util.module_from_spec(UNSIGNED_SPEC)
UNSIGNED_SPEC.loader.exec_module(UNSIGNED)
OFFICIAL_SPEC = importlib.util.spec_from_file_location('official_source_copy_report', ROOT / 'tools/official-source-copy-report.py')
OFFICIAL = importlib.util.module_from_spec(OFFICIAL_SPEC)
OFFICIAL_SPEC.loader.exec_module(OFFICIAL)
EMITTER_SPEC = importlib.util.spec_from_file_location('udp_emitter_report', ROOT / 'tools/udp-emitter-report.py')
EMITTER = importlib.util.module_from_spec(EMITTER_SPEC)
EMITTER_SPEC.loader.exec_module(EMITTER)
CASES = ('udp4', 'tcp4', 'udp6', 'tcp6', 'aaaa', 'alias', 'negative', 'reverse',
         'invalid-preserves', 'reload', 'rollback')
SECURITY_CASES = ('dnssec-valid', 'dnssec-tcp', 'dnssec-ipv6', 'dnssec-bogus',
                  'dnssec-expired', 'dnssec-future', 'dnssec-unsigned', 'dnssec-negative',
                  'dnssec-nodata', 'dnssec-tcp-fallback', 'dnssec-wrong-anchor',
                  'dnssec-trust-restored', 'dnssec-clock-override', 'upstream-cache',
                  'upstream-unavailable', 'upstream-recovered')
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


def parse_results(output, expected=CASES):
    results = {}
    for line in output.splitlines():
        if not line.startswith('RESULT\t'):
            continue
        parts = line.split('\t')
        if (len(parts) != 3 or parts[1] not in expected or parts[1] in results
                or parts[2] != 'PASS'):
            raise ValueError('invalid native result')
        results[parts[1]] = parts[2]
    if set(results) != set(expected):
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


def wait_private_access(config):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if connection(config, 'true', timeout=10).returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError('private fixture access did not recover after SSH reload')


def patch_guest(config, work):
    cache = PATCHES.verify()
    archive = work / 'patch-mirror.tar'
    with tarfile.open(archive, 'w') as bundle:
        for name in PATCHES.expected_files():
            bundle.add(cache / name, arcname='syspatch/7.9/amd64/' + name, recursive=False)
    print('Transferring pinned patch mirror; guest egress remains disabled.', flush=True)
    with archive.open('rb') as stream:
        transferred = subprocess.run(
            ['ssh', '-F', str(config), 'fixture',
             'set -eu; mkdir -p /var/dns-lab-mirror; chmod 755 /var/dns-lab-mirror; '
             'tar -xpf - -C /var/dns-lab-mirror; chmod -R a+rX /var/dns-lab-mirror'],
            stdin=stream, capture_output=True, timeout=600)
    if transferred.returncode:
        raise RuntimeError('patch mirror transfer failed')
    print('Native signify verification and syspatch installation started.', flush=True)
    log = work / 'patch.log'
    with log.open('wb') as output:
        patched = subprocess.run(['ssh', '-F', str(config), 'fixture', 'sh -s'],
                                 input=(ROOT / 'tools/native/patch-openbsd.sh').read_bytes(),
                                 stdout=output, stderr=subprocess.STDOUT, timeout=2400)
    if patched.returncode or any(marker not in log.read_bytes() for marker in (
            b'PATCH\tsignature\tVERIFIED', b'PATCH\tinstalled\t34', b'PATCH\tpending\t0')):
        raise RuntimeError(f'native patch installation failed ({patched.returncode}); see patch.log')
    before = connection(config, 'sysctl -n kern.boottime')
    if before.returncode:
        raise RuntimeError('pre-reboot boot receipt unavailable')
    reboot = connection(config, "nohup sh -c 'sleep 2; reboot' >/var/dns-lab-reboot.log "
                        "2>&1 </dev/null &")
    if reboot.returncode:
        raise RuntimeError('fixture reboot scheduling failed')
    print('Verified patches installed; waiting for a new native boot.', flush=True)
    deadline = time.monotonic() + 1200
    while time.monotonic() < deadline:
        boot = connection(config, 'sysctl -n kern.boottime', timeout=10)
        if boot.returncode == 0 and boot.stdout != before.stdout:
            if connection(config, 'uname -srm').stdout.decode().strip() != 'OpenBSD 7.9 amd64':
                raise ValueError('post-reboot OS mismatch')
            print('New boot verified; resolver qualification starting.', flush=True)
            return {'signature_verified': True, 'installed': 34, 'pending': 0,
                    'manifest_sha256': PATCHES.PINS['manifest_sha256'],
                    'public_key_sha256': PATCHES.PINS['public_key_sha256'],
                    'patch_log_sha256': digest(log), 'reboot_verified': True,
                    'boot_before': before.stdout.decode().strip(),
                    'boot_after': boot.stdout.decode().strip()}
        time.sleep(5)
    raise TimeoutError('patched fixture reboot deadline exceeded')


def security_metadata(text):
    metrics = {}
    receipts = {}
    for line in text.splitlines():
        if line.startswith('METRIC\t'):
            parts = line.split('\t')
            if (len(parts) != 3 or parts[1] != 'upstream-failure-seconds'
                    or parts[1] in metrics or not re.fullmatch('[0-9]+', parts[2])):
                raise ValueError('invalid native metric')
            metrics[parts[1]] = int(parts[2])
        elif line.startswith('SECURITYRECEIPT\t'):
            parts = line.split('\t')
            if (len(parts) != 3 or parts[1] not in ('nsd-sha256', 'fd-soft-limit', 'fd-hard-limit')
                    or parts[1] in receipts):
                raise ValueError('invalid native security receipt')
            receipts[parts[1]] = parts[2]
    versions = re.findall(r'^NSD version ([0-9]+\.[0-9]+\.[0-9]+)$', text, re.MULTILINE)
    if (set(metrics) != {'upstream-failure-seconds'} or metrics['upstream-failure-seconds'] > 12
            or set(receipts) != {'nsd-sha256', 'fd-soft-limit', 'fd-hard-limit'}
            or not re.fullmatch('[0-9a-f]{64}', receipts['nsd-sha256'])
            or any(not re.fullmatch(r'[0-9]+|unlimited', receipts[name])
                   for name in ('fd-soft-limit', 'fd-hard-limit'))
            or versions != ['4.15.2']):
        raise ValueError('missing or invalid native security metadata')
    return {'nsd_sha256': receipts['nsd-sha256'], 'nsd_version': versions[0],
            'fd_soft_limit': receipts['fd-soft-limit'], 'fd_hard_limit': receipts['fd-hard-limit'],
            'upstream_failure_seconds': metrics['upstream-failure-seconds']}


def prepare_security_guest(config, work):
    fixtures = work / 'dns-fixtures'
    subprocess.run(['sh', str(ROOT / 'tools/go.sh'), 'run', './tools/dns-fixture', str(fixtures)],
                   check=True, cwd=ROOT, capture_output=True, timeout=120)
    archive = work / 'dns-fixtures.tar'
    with tarfile.open(archive, 'w') as bundle:
        for path in sorted(fixtures.iterdir()):
            bundle.add(path, arcname=path.name, recursive=False)
    with archive.open('rb') as stream:
        transfer = subprocess.run(['ssh', '-F', str(config), 'fixture',
                                   'set -eu; mkdir /var/dns-lab-fixtures; '
                                   'tar -xpf - -C /var/dns-lab-fixtures'],
                                  stdin=stream, capture_output=True, timeout=60)
    if transfer.returncode:
        raise RuntimeError('synthetic DNS fixture transfer failed')


def unsigned_guest(config, work):
    prepare_security_guest(config, work)
    log = work / 'unsigned-diagnostic.log'
    print('Native unsigned-child characterization: three fresh resolver states.', flush=True)
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s'],
                                input=(ROOT / 'tools/native/dns-unsigned-diagnostic.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=420)
    if tested.returncode:
        raise RuntimeError(f'unsigned characterization collection failed ({tested.returncode}); see {log.name}')
    fixture = json.loads((work / 'dns-fixtures/fixture.json').read_text())
    analyzed = UNSIGNED.analyze(log.read_text(), fixture, (work / 'dns-fixtures/anchor').read_text())
    return {**analyzed, 'diagnostic_log_sha256': digest(log),
            'fixture_archive_sha256': digest(work / 'dns-fixtures.tar'), 'fixture': fixture}


def security_guest(config, work, prepared=False):
    if not prepared:
        prepare_security_guest(config, work)
    fixtures = work / 'dns-fixtures'
    archive = work / 'dns-fixtures.tar'
    print('Controlled native DNSSEC and upstream-failure experiments started.', flush=True)
    log = work / 'security.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s'],
                                input=(ROOT / 'tools/native/dns-security.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=300)
    if tested.returncode:
        raise RuntimeError(f'native security experiments failed ({tested.returncode}); see security.log')
    text = log.read_text()
    cases = parse_results(text, SECURITY_CASES)
    return {'cases': cases, 'security_log_sha256': digest(log),
            'fixture_archive_sha256': digest(archive),
            'fixture': json.loads((fixtures / 'fixture.json').read_text()),
            **security_metadata(text)}


def build_probe(config, work):
    probe = work / 'dns-lab-probe'
    environment = {**os.environ, 'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
    subprocess.run(['sh', str(ROOT / 'tools/go.sh'), 'build', '-trimpath', '-o', str(probe),
                    './tools/dns-probe'], env=environment, cwd=ROOT, check=True,
                   capture_output=True, timeout=180)
    transfer = connection(config, 'set -eu; umask 077; cat > /var/dns-lab-probe; '
                          'chmod 700 /var/dns-lab-probe', data=probe.read_bytes(), timeout=60)
    if transfer.returncode:
        raise RuntimeError('continuous probe transfer failed')
    return probe


def flight_guest(config, work, probe):
    print('Repeated held TCP queries across native update paths started.', flush=True)
    log = work / 'flight.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s -- flight'],
                                input=(ROOT / 'tools/native/dns-continuity.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=600)
    if tested.returncode:
        raise RuntimeError(f'held-query fixture failed ({tested.returncode}); see flight.log')
    text = log.read_text()
    return {'cases': parse_results(text, FLIGHT.CASES),
            'flight_log_sha256': digest(log), 'probe_sha256': digest(probe), **FLIGHT.analyze(text)}


def record_guest(config, work, probe):
    directory = work / 'record-corpus'
    directory.mkdir(mode=0o700)
    for name, value in RECORD.corpus().items():
        (directory / name).write_text(value)
    archive = work / 'record-corpus.tar'
    with tarfile.open(archive, 'w', format=tarfile.USTAR_FORMAT) as bundle:
        for path in sorted(directory.iterdir()):bundle.add(path, arcname=path.name, recursive=False)
    transferred = connection(config, 'set -eu; umask 077; mkdir /var/dns-lab-records; '
                             'tar -xf - -C /var/dns-lab-records', data=archive.read_bytes(), timeout=60)
    if transferred.returncode:raise RuntimeError('record corpus transfer failed')
    for name, destination in (('dns-authority.sh', '/var/dns-lab-authority'),
                              ('dns-record-collisions.sh', '/var/dns-lab-record-collisions')):
        transferred = connection(config, 'set -eu; umask 077; cat > '+destination+'; chmod 600 '+destination,
                                 data=(ROOT / 'tools/native' / name).read_bytes(), timeout=60)
        if transferred.returncode:raise RuntimeError('record fixture transfer failed')
    print('Native record collisions, replacements and publication cuts started.', flush=True)
    log = work / 'record-collisions.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s -- record-collisions'],
                                input=(ROOT / 'tools/native/dns-continuity.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=600)
    if tested.returncode:raise RuntimeError(f'native record fixture failed ({tested.returncode}); see {log.name}')
    text=log.read_text()
    return {'cases':parse_results(text, RECORD.CASES), 'log_sha256':digest(log),
            'probe_sha256':digest(probe), 'corpus_sha256':digest(archive), **RECORD.analyze(text)}


def nsd_held_guest(config, work, probe):
    for name, destination in (('dns-authority.sh', '/var/dns-lab-authority'),
                              ('dns-nsd-held.sh', '/var/dns-lab-nsd-held')):
        transferred = connection(config, 'set -eu; umask 077; cat > '+destination+'; chmod 600 '+destination,
                                 data=(ROOT / 'tools/native' / name).read_bytes(), timeout=60)
        if transferred.returncode:
            raise RuntimeError('NSD held fixture transfer failed')
    print('Native held NSD connections and publication recovery started.', flush=True)
    log = work / 'nsd-held.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s -- nsd-held'],
                                input=(ROOT / 'tools/native/dns-continuity.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=600)
    if tested.returncode:
        raise RuntimeError(f'native NSD held fixture failed ({tested.returncode}); see nsd-held.log')
    text = log.read_text()
    return {'cases': parse_results(text, NSD_HELD.CASES), 'log_sha256': digest(log),
            'probe_sha256': digest(probe), **NSD_HELD.analyze(text)}


def replay_startup_traces(receipt):
    # Same pinned checker re-admits complete native decoder/stderr bytes on the
    # host. This consistency replay does not replace native tool/file provenance.
    tested = subprocess.run(['sh', str(ROOT / 'tools/go.sh'), 'run', './tools/unbound-build', '--check-startup-traces'],
        input=json.dumps(receipt).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=ROOT, timeout=60)
    if tested.returncode or len(tested.stdout) >= 65536 or len(tested.stderr) >= 65536:
        raise ValueError('host startup trace replay failed: '+tested.stderr.decode(errors='replace')[:4096])
    return json.loads(tested.stdout)


def unbound_source_guest(config, work, stock_sha256, *, build=False, serving=False, stock_binaries=None, official_copy=False, diagnostic_build=False, startup=False, traced=False, failure_profile=None):
    if failure_profile is not None and (failure_profile not in FAILURE.PROFILES or not traced):
        raise ValueError('fixed startup failure requires traced controls')
    if traced and not startup: raise ValueError("tracing requires startup controls")
    if startup and not diagnostic_build:
        raise ValueError('startup requires matched diagnostic builds')
    if diagnostic_build and (not build or serving or official_copy):
        raise ValueError('diagnostic compilation requires unchanged build without serving/copy modes')
    cache = SOURCE.verify()
    extractor = work / 'unbound-source'
    subprocess.run(['sh', str(ROOT / 'tools/go.sh'), 'build', '-trimpath', '-o', str(extractor), './tools/unbound-source'],
                   env={**os.environ, 'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'},
                   check=True, cwd=ROOT, capture_output=True, timeout=180)
    builder = work / 'unbound-build'
    if build:
        subprocess.run(['sh', str(ROOT / 'tools/go.sh'), 'build', '-trimpath', '-o', str(builder), './tools/unbound-build'],
                       env={**os.environ, 'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'},
                       check=True, cwd=ROOT, capture_output=True, timeout=180)
    copier = work / 'official-source-copy-tests'
    if official_copy:
        if not build or serving:
            raise ValueError('official copy requires private build without serving')
        subprocess.run(['sh', str(ROOT / 'tools/go.sh'), 'test', '-c', '-trimpath', '-o', str(copier), './tools/research-patch'],
                       env={**os.environ, 'GOOS':'openbsd', 'GOARCH':'amd64', 'CGO_ENABLED':'0'},
                       check=True, cwd=ROOT, capture_output=True, timeout=180)
    archive = work / 'unbound-source-input.tar'
    with tarfile.open(archive, 'w') as bundle:
        for name in SOURCE.PINS['assets']:
            bundle.add(cache / name, arcname=name, recursive=False)
        bundle.add(ROOT / 'tools/openbsd-unbound-source.json', arcname='pins.json', recursive=False)
        bundle.add(extractor, arcname='extractor', recursive=False)
        if build:
            bundle.add(builder, arcname='builder', recursive=False)
            bundle.add(ROOT / 'tools/native/unbound-build-cap.sh', arcname='build-stage.sh', recursive=False)
        if official_copy:
            bundle.add(copier, arcname='copier', recursive=False)
        if serving:
            for name, target in (('unbound-smoke.sh', 'protocol.sh'), ('dns-security.sh', 'security.sh'), ('serving-fixture.sh', 'serving-fixture.sh')):
                bundle.add(ROOT / 'tools/native' / name, arcname=target, recursive=False)
    with archive.open('rb') as stream:
        transferred = subprocess.run(['ssh', '-F', str(config), 'fixture',
            'set -eu; umask 077; mkdir /var/dns-lab-source-input; tar -xf - -C /var/dns-lab-source-input; chmod 700 /var/dns-lab-source-input/extractor'+('; chmod 700 /var/dns-lab-source-input/builder' if build else '')+('; chmod 700 /var/dns-lab-source-input/copier' if official_copy else '')],
            stdin=stream, capture_output=True, timeout=600)
    (work / 'source-transfer.log').write_bytes(transferred.stdout + transferred.stderr)
    if transferred.returncode:
        raise RuntimeError('source input transfer failed')
    print('Native installed-key authentication, source reconstruction'+(' and stock/rebuilt serving' if serving else ' and private compilation' if build else '')+' started.', flush=True)
    failure_mode = FAILURE.PROFILES[failure_profile][0] if failure_profile else None
    log = work / (failure_mode+'.log' if failure_mode else 'traced-startup.log' if traced else 'untraced-startup.log' if startup else 'diagnostic-build.log' if diagnostic_build else 'official-source-copy.log' if official_copy else 'unbound-serving.log' if serving else 'unbound-build.log' if build else 'unbound-source.log')
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s -- --'+failure_mode if failure_mode else 'ksh -s -- --traced-startup' if traced else 'ksh -s -- --untraced-startup' if startup else 'ksh -s -- --diagnostic-build' if diagnostic_build else 'ksh -s -- --copy' if official_copy else 'ksh -s -- --serve' if serving else 'ksh -s -- --build' if build else 'ksh -s'],
            input=(ROOT / 'tools/native/unbound-source-cap.sh').read_bytes(), stdout=output,
            stderr=subprocess.STDOUT, timeout=10800 if diagnostic_build else 7200 if build else 1500)
    if log.stat().st_size >= (128 if diagnostic_build else 32 if build else 8)*1024*1024:
        raise ValueError('source transport bound')
    text = log.read_text()
    raw = CONTINUITY.blocks(text, SOURCE_REPORT.BLOCKS + (BUILD_REPORT.BLOCKS if build else ()) + (SERVING_REPORT.BLOCKS if serving else ()) + (OFFICIAL.BLOCKS if official_copy else ()) + (DIAGNOSTIC_BUILD.BLOCKS if diagnostic_build else ()) + (STARTUP.BLOCKS if startup else ()))
    retained = work / (failure_mode+'-evidence' if failure_mode else 'traced-startup-evidence' if traced else 'untraced-startup-evidence' if startup else 'diagnostic-build-evidence' if diagnostic_build else 'official-source-copy-evidence' if official_copy else 'unbound-serving-evidence' if serving else 'unbound-build-evidence' if build else 'unbound-source-evidence')
    retained.mkdir(mode=0o700)
    for name, lines in raw.items():
        retained.joinpath(name).write_text('\n'.join(lines) + ('\n' if lines else ''))
    if traced:
        # Preserve partial originals before any native/analyzer rejection. Receipt
        # JSON always remains retained even if individual binary decoding fails.
        try:
            captured = json.loads('\n'.join(raw['startup-driver.json']))
            if failure_profile:
                for name,data in FAILURE.artifact_bytes(captured).items():
                    retained.joinpath(name).write_bytes(data)
            for i, tr in enumerate(captured.get('Traces', [])[:0 if failure_profile else 2]):
                for key, suffix, cap in [('Raw','native.ktrace',8<<20),('RawAfter','raw-after.ktrace',8<<20),('Decoded','kdump.log',16<<20)]:
                    if tr.get(key) is not None:
                        retained.joinpath(f'trace-{i}-'+suffix).write_bytes(STARTUP.binary(tr[key],cap))
            for i, arm in enumerate(captured.get('Arms', [])[8:8 if failure_profile else 10]):
                if arm.get('Stderr') is not None:
                    retained.joinpath(f'trace-{i}-stderr.log').write_bytes(STARTUP.binary(arm['Stderr'],2<<20))
        except (ValueError, KeyError, TypeError) as error:
            retained.joinpath('partial-export-error.log').write_text(str(error)+'\n')
    if failure_profile:
        return {'Schema':1,'Profile':failure_profile,'Exit':tested.returncode,
                'LogSHA256':digest(log),'InputArchiveSHA256':digest(archive),
                'ExtractorSHA256':digest(extractor),'BuilderSHA256':digest(builder),
                'Error':f'native startup failure fixture returned {tested.returncode}'}
    if tested.returncode:
        raise RuntimeError(f'native source/build capability failed ({tested.returncode}); see {log.name}')
    if diagnostic_build:
        return {'log_sha256': digest(log), 'input_archive_sha256': digest(archive),
                **(TRACED.analyze if traced else STARTUP.analyze if startup else DIAGNOSTIC_BUILD.analyze)(text, pins=SOURCE.PINS, pins_sha256=digest(ROOT / 'tools/openbsd-unbound-source.json'),
                    extractor_sha256=digest(extractor), builder_sha256=digest(builder), stock_binaries=stock_binaries, **({"replay": replay_startup_traces} if traced else {}))}
    if official_copy:
        return {'log_sha256': digest(log), 'input_archive_sha256': digest(archive),
                **OFFICIAL.analyze(text, pins=SOURCE.PINS, fixture=json.loads((ROOT / 'tools/official-copy-fixture.json').read_text()),
                    pins_sha256=digest(ROOT / 'tools/openbsd-unbound-source.json'), extractor_sha256=digest(extractor),
                    builder_sha256=digest(builder), copier_sha256=digest(copier), stock_binaries=stock_binaries)}
    if serving:
        return {'log_sha256': digest(log), 'input_archive_sha256': digest(archive),
                **SERVING_REPORT.analyze(text, secure_zone=work / 'dns-fixtures' / 'secure.zone',
                    corpus={p.name: digest(p) for p in (work / 'dns-fixtures').iterdir()},
                    pins=SOURCE.PINS, pins_sha256=digest(ROOT / 'tools/openbsd-unbound-source.json'),
                    extractor_sha256=digest(extractor), builder_sha256=digest(builder), stock_binaries=stock_binaries)}
    if build:
        return {'log_sha256': digest(log), 'input_archive_sha256': digest(archive),
                **BUILD_REPORT.analyze(text, pins=SOURCE.PINS,
                    pins_sha256=digest(ROOT / 'tools/openbsd-unbound-source.json'),
                    extractor_sha256=digest(extractor), builder_sha256=digest(builder), stock_binaries=stock_binaries)}
    return {'log_sha256': digest(log), 'input_archive_sha256': digest(archive),
            **SOURCE_REPORT.analyze(text, pins=SOURCE.PINS,
                pins_sha256=digest(ROOT / 'tools/openbsd-unbound-source.json'),
                extractor_sha256=digest(extractor), stock_sha256=stock_sha256)}


def research_copy_guest(config, work, stock):
    executable = work / 'research-copy-tests'
    env = dict(os.environ, GOOS='openbsd', GOARCH='amd64', CGO_ENABLED='0')
    subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-o', str(executable),
                    './tools/research-patch'], cwd=ROOT, env=env, check=True, timeout=120)
    identity = digest(executable)
    transferred = connection(config,
        'set -eu; umask 077; cat > /var/dns-lab-research-copy-tests; chmod 700 /var/dns-lab-research-copy-tests',
        data=executable.read_bytes(), timeout=60)
    if transferred.returncode:
        raise RuntimeError('research copy executable transfer failed')
    print('Native synthetic owned-copy filesystem qualification started (022, 077).', flush=True)
    log = work / 'research-copy.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s -- '+identity],
            input=(ROOT / 'tools/native/research-copy-cap.sh').read_bytes(),
            stdout=output, stderr=subprocess.STDOUT, timeout=480)
    if log.stat().st_size > 9*1024*1024:
        raise ValueError('oversized research copy capability')
    text = log.read_text()
    # The full log survives malformed framing; export framed partial logs before rejection.
    raw = CONTINUITY.blocks(text, COPY.BLOCKS)
    retained = work / 'research-copy'
    retained.mkdir(mode=0o700)
    for name, lines in raw.items():
        retained.joinpath(name).write_text('\n'.join(lines)+('\n' if lines else ''))
    if tested.returncode:
        raise RuntimeError(f'native research copy capability failed ({tested.returncode}); see research-copy.log')
    if digest(executable) != identity:
        raise ValueError('host research copy executable changed')
    return {'cases': parse_results(text, COPY.CASES), 'log_sha256': digest(log),
            **COPY.analyze(text, executable=identity, stock=stock)}


def emitter_guest(config, work, stock):
    source = ROOT / 'tools/native/udp-emitter-native.c'
    header = ROOT / 'tools/native/udp-probe-emitter.h'
    for path, destination in ((source, '/var/dns-lab-emitter.c'),
                              (header, '/var/dns-lab-emitter.h')):
        transferred = connection(config, 'set -eu; umask 077; cat > '+destination+'; chmod 600 '+destination,
                                 data=path.read_bytes(), timeout=60)
        if transferred.returncode:
            raise RuntimeError('native emitter input transfer failed')
    print('Native isolated default-hook emitter controls started.', flush=True)
    log = work / 'emitter.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s'],
                                input=(ROOT / 'tools/native/udp-emitter-cap.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=180)
    if log.stat().st_size >= 64*1024*1024:
        raise ValueError('oversized native emitter transport; partial log retained')
    text = log.read_text()
    raw = CONTINUITY.blocks(text, EMITTER.BLOCKS)
    retained = work / 'emitter'
    retained.mkdir(mode=0o700)
    # Retain complete or partial frames before any native/host result rejection.
    for name, lines in raw.items():
        retained.joinpath(name).write_text('\n'.join(lines)+('\n' if lines else ''))
    for arm in EMITTER.ARMS:
        retained.joinpath(arm+'.native.ktrace').write_bytes(
            base64.b64decode(''.join(raw[arm+'.native.ktrace.b64']), validate=True))
    if tested.returncode:
        raise RuntimeError(f'native emitter controls failed ({tested.returncode}); see emitter.log')
    return {'cases': parse_results(text, EMITTER.CASES), 'log_sha256': digest(log),
            **EMITTER.analyze(text, source=digest(source), header=digest(header), stock=stock)}


def usertrace_guest(config, work):
    source = ROOT / 'tools/native/usertrace-probe.c'
    transferred = connection(config, 'set -eu; umask 077; cat > /var/dns-lab-usertrace.c; chmod 600 /var/dns-lab-usertrace.c',
                             data=source.read_bytes(), timeout=60)
    if transferred.returncode:
        raise RuntimeError('usertrace capability source transfer failed')
    print('Native standalone confined usertrace capability started.', flush=True)
    log = work / 'usertrace.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s'],
                                input=(ROOT / 'tools/native/usertrace-cap.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=180)
    if log.stat().st_size > 40*1024*1024:
        raise ValueError('oversized native usertrace capability')
    text = log.read_text()
    raw = CONTINUITY.blocks(text, USERTRACE.BLOCKS)
    retained = work / 'usertrace'
    retained.mkdir(mode=0o700)
    # Preserve compiler/ownership/partial raw evidence before native or host rejection.
    for name, lines in raw.items():
        retained.joinpath(name).write_text('\n'.join(lines)+('\n' if lines else ''))
    retained.joinpath('native.ktrace').write_bytes(base64.b64decode(''.join(raw['native.ktrace.b64']), validate=True))
    if tested.returncode:
        raise RuntimeError(f'native usertrace capability failed ({tested.returncode}); see usertrace.log')
    return {'cases': parse_results(text, USERTRACE.CASES), 'log_sha256': digest(log),
            **USERTRACE.analyze(text, expected_source=digest(source))}


def nsd_drain_guest(config, work, probe):
    for name, destination in (('dns-authority.sh', '/var/dns-lab-authority'),
                              ('dns-nsd-drain.sh', '/var/dns-lab-nsd-drain')):
        transferred = connection(config, 'set -eu; umask 077; cat > '+destination+'; chmod 600 '+destination,
                                 data=(ROOT / 'tools/native' / name).read_bytes(), timeout=60)
        if transferred.returncode:
            raise RuntimeError('NSD drain fixture transfer failed')
    print('Native 48-trial owned-worker TCP publication experiment started.', flush=True)
    log = work / 'nsd-drain.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s -- nsd-drain'],
                                input=(ROOT / 'tools/native/dns-continuity.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=600)
    if tested.returncode:
        raise RuntimeError(f'native NSD drain fixture failed ({tested.returncode}); see nsd-drain.log')
    if log.stat().st_size > 40*1024*1024:
        raise ValueError('oversized native TCP drain trace')
    text = log.read_text()
    raw = CONTINUITY.blocks(text, NSD_DRAIN.BLOCKS)
    # Retain native binary/text before host analysis; rejection cannot erase collection.
    for seq in range(1,49):
        trial = work / 'nsd-drain' / str(seq)
        trial.mkdir(parents=True, mode=0o700)
        trial.joinpath('native.ktrace').write_bytes(base64.b64decode(''.join(raw[f'nsd-drain/{seq}/native.ktrace.b64']), validate=True))
        trial.joinpath('kdump.log').write_text('\n'.join(raw[f'nsd-drain/{seq}/kdump.log'])+'\n')
    return {'cases': parse_results(text, NSD_DRAIN.CASES), 'log_sha256': digest(log),
            'probe_sha256': digest(probe), **NSD_DRAIN.analyze(text)}


def nsd_cap_guest(config, work, probe):
    for name, destination in (('dns-authority.sh', '/var/dns-lab-authority'),
                              ('dns-nsd-cap.sh', '/var/dns-lab-nsd-cap')):
        transferred = connection(config, 'set -eu; umask 077; cat > '+destination+'; chmod 600 '+destination,
                                 data=(ROOT / 'tools/native' / name).read_bytes(), timeout=60)
        if transferred.returncode:
            raise RuntimeError('NSD capability fixture transfer failed')
    print('Native owned-worker TCP capability started.', flush=True)
    log = work / 'nsd-cap.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s -- nsd-cap'],
                                input=(ROOT / 'tools/native/dns-continuity.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=600)
    if tested.returncode:
        raise RuntimeError(f'native NSD capability fixture failed ({tested.returncode}); see nsd-cap.log')
    if log.stat().st_size > 40*1024*1024:
        raise ValueError('oversized native TCP capability trace')
    text = log.read_text()
    raw = CONTINUITY.blocks(text, NSD_CAP.BLOCKS)
    (work / 'nsd-cap.ktrace').write_bytes(base64.b64decode(''.join(raw['nsd-cap.ktrace.b64']), validate=True))
    (work / 'nsd-cap-kdump.log').write_text('\n'.join(raw['nsd-cap-kdump.log'])+'\n')
    return {'cases': parse_results(text, NSD_CAP.CASES), 'log_sha256': digest(log),
            'probe_sha256': digest(probe), **NSD_CAP.analyze(text)}


def authority_guest(config, work, probe):
    transferred = connection(config, 'set -eu; umask 077; cat > /var/dns-lab-authority; '
                             'chmod 600 /var/dns-lab-authority',
                             data=(ROOT / 'tools/native/dns-authority.sh').read_bytes(), timeout=60)
    if transferred.returncode:
        raise RuntimeError('authority fixture transfer failed')
    print('Private NSD publication and resolver-cache experiments started.', flush=True)
    log = work / 'authority.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s -- authority'],
                                input=(ROOT / 'tools/native/dns-continuity.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=600)
    if tested.returncode:
        raise RuntimeError(f'native authority fixture failed ({tested.returncode}); see authority.log')
    text = log.read_text()
    return {'cases': parse_results(text, AUTHORITY.CASES), 'authority_log_sha256': digest(log),
            'probe_sha256': digest(probe), **AUTHORITY.analyze(text)}


def continuity_guest(config, work, probe, zone_sha256):
    print('Native service-class and controller-continuity experiments started.', flush=True)
    log = work / 'continuity.log'
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s'],
                                input=(ROOT / 'tools/native/dns-continuity.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=360)
    if tested.returncode:
        raise RuntimeError(f'native continuity experiments failed ({tested.returncode}); see continuity.log')
    text = log.read_text()
    return {'cases': parse_results(text, CONTINUITY.CASES),
            'continuity_log_sha256': digest(log), 'probe_sha256': digest(probe),
            **CONTINUITY.analyze(text, denial_fixture=(work / 'dns-fixtures' / 'secure.zone', zone_sha256))}


def diagnostic_guest(config, work, probe, arm, collect_only=False):
    if arm not in ('fresh', 'repaired')+DIAGNOSTIC.TIMING_ARMS+DIAGNOSTIC.LOGGING_ARMS+DIAGNOSTIC.TRACE_ARMS:
        raise ValueError('unknown diagnostic arm')
    for name in ('dns-authority.sh', 'dns-authority-diagnostic.sh'):
        destination = '/var/dns-lab-authority' if name == 'dns-authority.sh' else '/var/dns-lab-authority-diagnostic'
        transferred = connection(config, 'set -eu; umask 077; cat > '+destination+'; chmod 600 '+destination,
                                 data=(ROOT / 'tools/native' / name).read_bytes(), timeout=60)
        if transferred.returncode:
            raise RuntimeError('diagnostic fixture transfer failed')
    print('Native private authority diagnostic arm: '+arm, flush=True)
    log = work / ('diagnostic-'+arm+'.log')
    with log.open('wb') as output:
        tested = subprocess.run(['ssh', '-F', str(config), 'fixture', 'ksh -s -- diagnostic-'+arm],
                                input=(ROOT / 'tools/native/dns-continuity.sh').read_bytes(),
                                stdout=output, stderr=subprocess.STDOUT, timeout=600)
    if tested.returncode:
        raise RuntimeError(f'native diagnostic arm {arm} failed ({tested.returncode}); see {log.name}')
    if log.stat().st_size>(64 if arm in DIAGNOSTIC.TRACE_ARMS else 32)*1024*1024:raise ValueError('oversized native diagnostic trace')
    text = log.read_text()
    if collect_only:
        return {'cases':parse_results(text,DIAGNOSTIC.CASES),'diagnostic_log_sha256':digest(log),'probe_sha256':digest(probe)}
    analyzed = DIAGNOSTIC.analyze(text, arm)
    raw = DIAGNOSTIC.A.CONTINUITY.blocks(text, DIAGNOSTIC.BLOCKS)
    capture = work / ('diagnostic-'+arm+'.pcap')
    capture.write_bytes(base64.b64decode(''.join(raw['diagnostic.pcap.b64']), validate=True))
    return {'cases': parse_results(text, DIAGNOSTIC.CASES), 'diagnostic_log_sha256': digest(log),
            'pcap_sha256': digest(capture), 'probe_sha256': digest(probe), **analyzed}


def retry_guest(config, work, probe, profile):
    if profile not in RETRY.PROFILES+RETRY.DISCARD_PROFILES:raise ValueError('unknown retry profile')
    transferred = connection(config, 'set -eu; umask 077; cat > /var/dns-lab-retry; chmod 600 /var/dns-lab-retry',
                             data=(ROOT / 'tools/native/dns-retry.sh').read_bytes(), timeout=60)
    if transferred.returncode:raise RuntimeError('retry fixture transfer failed')
    print('Native controlled retry profile: '+profile, flush=True)
    log = work / (profile+'.log')
    with log.open('wb') as output:
        tested = subprocess.run(['ssh','-F',str(config),'fixture','ksh -s -- '+profile],
                                input=(ROOT/'tools/native/dns-continuity.sh').read_bytes(),
                                stdout=output,stderr=subprocess.STDOUT,timeout=600)
    if tested.returncode:raise RuntimeError(f'native retry profile {profile} failed ({tested.returncode}); see {log.name}')
    if log.stat().st_size>32*1024*1024:raise ValueError('oversized native retry trace')
    return {'cases':parse_results(log.read_text(),RETRY.CASES),'retry_log_sha256':digest(log),'probe_sha256':digest(probe)}


def source_input_paths():
    inputs = [ROOT / 'tools' / name for name in
              ('dns-lab.py', 'startup-failure-report.py', 'lab-supervisor.py', 'openbsd-image.json',
               'openbsd-patches.py', 'openbsd-patches.json', 'native/patch-openbsd.sh',
               'native/unbound-smoke.sh', 'native/dns-security.sh',
               'native/dns-unsigned-diagnostic.sh', 'unsigned-diagnostic-report.py',
               'dns-fixture/main.go', 'dns-fixture/reference.go', 'native/dns-continuity.sh',
               'dns-probe/main.go', 'dns-probe/flight.go', 'dns-probe/nsd_held.go',
               'native/dns-nsd-held.sh', 'nsd-held-report.py',
               'dns-probe/nsd_cap.go', 'native/dns-nsd-cap.sh', 'nsd-cap-report.py',
               'dns-probe/nsd_drain.go', 'native/dns-nsd-drain.sh', 'nsd-drain-report.py',
               'unbound-source/main.go', 'openbsd-unbound-source.py', 'openbsd-unbound-source.json',
               'native/unbound-source-cap.sh', 'unbound-source-report.py',
               'native/unbound-build-cap.sh', 'unbound-build/main.go', 'unbound-build/serving.go', 'unbound-build-report.py',
               'unbound-build/diagnostic.go', 'diagnostic-build-report.py', 'unbound-build/startup.go', 'unbound-build/startup_trace.go', 'unbound-build/startup_replay.go', 'traced-startup-report.py', 'untraced-startup-report.py', 'research-patch/verify_tree.go',
               'research-patch/callback.go', 'research-patch/reply.go', 'research-patch/send.go', 'research-patch/socket.go',
               'research-patch/response.go', 'research-patch/pending.go', 'research-patch/initial_timer.go', 'research-patch/service.go',
               'research-patch/fixtures/udp-callback.patch', 'research-patch/fixtures/udp-reply.patch', 'research-patch/fixtures/udp-send.patch',
               'research-patch/fixtures/udp-socket.patch', 'research-patch/fixtures/udp-response.patch', 'research-patch/fixtures/udp-pending.patch',
               'research-patch/fixtures/udp-initial-timer.patch', 'research-patch/fixtures/udp-service.patch',
               'native/serving-fixture.sh', 'unbound-serving-report.py',
               'research-patch/check.go', 'research-patch/check_test.go', 'research-patch/copy.go', 'research-patch/copy_test.go',
               'native/research-copy-cap.sh', 'research-copy-report.py',
               'research-patch/official_copy_test.go', 'official-copy-fixture.json', 'official-source-copy-report.py',
               'native/udp-probe-emitter.h', 'native/udp-emitter-native.c', 'native/udp-emitter-cap.sh', 'udp-emitter-report.py',
               'native/usertrace-probe.c', 'native/usertrace-cap.sh', 'usertrace-report.py',
               'native/dns-record-collisions.sh', 'record-collision-report.py', 'continuity-report.py', 'flight-report.py',
               'native/dns-authority.sh', 'authority-report.py',
               'native/dns-authority-diagnostic.sh', 'authority-diagnostic-report.py',
               'syscall-diagnostic-report.py',
               'dns-probe/retry.go', 'native/dns-retry.sh', 'retry-report.py', 'client-udp-capture.py')]
    inputs += [ROOT / name for name in ('go.mod', '.go-version', 'tools/go.sh', 'tools/go-artifacts.json')]
    inputs += sorted((ROOT / 'tools/udp-probe-record').glob('*.go'))
    inputs += sorted(p for p in (ROOT / 'tools/unbound-build').glob('*.go') if not p.name.endswith('_test.go'))
    return sorted(set(inputs))


def run():
    if sys.argv[1:] not in ([], ['--startup-interruption'], ['--startup-raw-guard'], ['--traced-startup'], ['--untraced-startup'], ['--diagnostic-build'], ['--udp-emitter-cap'], ['--official-source-copy'], ['--unsigned-diagnostic'], ['--authority-diagnostic'], ['--retry-diagnostic'], ['--udp-discard-diagnostic'], ['--authority-timing-diagnostic'], ['--logging-diagnostic'], ['--syscall-diagnostic'], ['--nsd-held'], ['--nsd-cap'], ['--nsd-drain'], ['--record-collisions'], ['--usertrace-cap'], ['--research-copy-cap'], ['--unbound-source-cap'], ['--unbound-build-cap'], ['--unbound-serving-cap']):
        raise SystemExit('usage: dns-lab.py [--startup-interruption | --startup-raw-guard | --traced-startup | --untraced-startup | --diagnostic-build | --udp-emitter-cap | --official-source-copy | --unsigned-diagnostic | --authority-diagnostic | --retry-diagnostic | --udp-discard-diagnostic | --authority-timing-diagnostic | --logging-diagnostic | --syscall-diagnostic | --nsd-held | --nsd-cap | --nsd-drain | --record-collisions | --usertrace-cap | --research-copy-cap | --unbound-source-cap | --unbound-build-cap | --unbound-serving-cap]')
    failure_profile = next((p for p,v in FAILURE.PROFILES.items() if sys.argv[1:]==['--'+v[0]]),None)
    traced = bool(failure_profile) or sys.argv[1:] == ['--traced-startup']
    startup = traced or sys.argv[1:] == ['--untraced-startup']
    diagnostic_build = startup or sys.argv[1:] == ['--diagnostic-build']
    emitter_cap = sys.argv[1:] == ['--udp-emitter-cap']
    official_copy = sys.argv[1:] == ['--official-source-copy']
    unsigned = sys.argv[1:] == ['--unsigned-diagnostic']
    serving_cap = sys.argv[1:] == ['--unbound-serving-cap']
    build_cap = sys.argv[1:] == ['--unbound-build-cap']
    source_cap = sys.argv[1:] == ['--unbound-source-cap']
    copy_cap = sys.argv[1:] == ['--research-copy-cap']
    usertrace = sys.argv[1:] == ['--usertrace-cap']
    records = sys.argv[1:] == ['--record-collisions']
    nsd_cap = sys.argv[1:] == ['--nsd-cap']
    nsd_drain = sys.argv[1:] == ['--nsd-drain']
    nsd_held = sys.argv[1:] == ['--nsd-held']
    timing = sys.argv[1:] == ['--authority-timing-diagnostic']
    logging = sys.argv[1:] == ['--logging-diagnostic']
    tracing = sys.argv[1:] == ['--syscall-diagnostic']
    diagnostic = sys.argv[1:] == ['--authority-diagnostic'] or timing or logging or tracing
    discard = sys.argv[1:] == ['--udp-discard-diagnostic']
    retry = sys.argv[1:] == ['--retry-diagnostic'] or discard
    retry_profiles = RETRY.DISCARD_PROFILES if discard else RETRY.PROFILES
    os.umask(0o077)
    cache = ROOT / '.tools/openbsd'
    image = verify_image(cache)
    PATCHES.verify()
    if source_cap or build_cap or serving_cap or official_copy or diagnostic_build:
        SOURCE.verify()
    work = ROOT / '.tools/dns-lab-runs' / str(uuid.uuid4())
    work.mkdir(parents=True, mode=0o700)
    inputs = source_input_paths()
    source = {str(path.relative_to(ROOT)): digest(path) for path in inputs}
    report = {'schema': 1, 'started': datetime.now(timezone.utc).isoformat(),
              'run_mode': FAILURE.PROFILES[failure_profile][0] if failure_profile else 'traced-startup' if traced else 'untraced-startup' if startup else 'diagnostic-build' if diagnostic_build else 'udp-emitter-cap' if emitter_cap else 'official-source-copy' if official_copy else 'unsigned-diagnostic' if unsigned else 'research-copy-cap' if copy_cap else 'unbound-serving-cap' if serving_cap else 'unbound-build-cap' if build_cap else 'unbound-source-cap' if source_cap else 'usertrace-cap' if usertrace else 'nsd-drain' if nsd_drain else 'nsd-cap' if nsd_cap else 'record-collisions' if records else 'nsd-held' if nsd_held else 'syscall-diagnostic' if tracing else 'logging-diagnostic' if logging else 'authority-timing-diagnostic' if timing else 'udp-discard-diagnostic' if discard else 'retry-diagnostic' if retry else 'authority-diagnostic' if diagnostic else 'functional-subset',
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
        wait_private_access(config)
        old_config = work / 'bootstrap-rejection.conf'
        ssh_config(old_config, port, bootstrap, work)
        verify_rejection(connection(old_config, 'true'))
        if connection(config, 'true').returncode:
            raise RuntimeError('private access unavailable during revocation check')
        report['bootstrap_revoked'] = True
        print('Native guest ready; public bootstrap credential revoked.', flush=True)
        report['patch_refresh'] = patch_guest(config, work)
        native = connection(config, 'sh -s', data=(ROOT / 'tools/native/unbound-smoke.sh').read_bytes(), timeout=180)
        (work / 'native.log').write_bytes(native.stdout + native.stderr)
        report['native_log_sha256'] = digest(work / 'native.log')
        if native.returncode:
            raise RuntimeError(f'native fixture failed ({native.returncode}); see native.log')
        report['cases'] = parse_results(native.stdout.decode())
        report['receipts'] = parse_receipts(native.stdout.decode())
        installed = report['receipts']['patches'].strip(',').split(',')
        expected = [name.removeprefix('syspatch79-').removesuffix('.tgz')
                    for name in PATCHES.PINS['assets']]
        if installed != expected or report['receipts']['version'] != '1.26.1':
            raise ValueError('patched resolver receipts do not match reviewed baseline')
        if unsigned:
            report['unsigned_diagnostic'] = unsigned_guest(config, work)
        report['security'] = security_guest(config, work, prepared=unsigned)
        if not diagnostic_build and not emitter_cap and not official_copy and not unsigned and not copy_cap and not usertrace and not source_cap and not build_cap and not serving_cap:
            probe = build_probe(config, work)
        if emitter_cap:
            report['udp_emitter'] = emitter_guest(config, work,
                {b: report['receipts']['binaries']['/usr/sbin/'+b] for b in EMITTER.BINARIES})
            report['native_subset_passed'] = report['udp_emitter']['default_hooks_passed']
        elif failure_profile:
            report['startup_failure_command'] = unbound_source_guest(config, work, report['receipts']['binaries']['/usr/sbin/unbound'],
                build=True, diagnostic_build=True, startup=True, traced=True, failure_profile=failure_profile,
                stock_binaries={b:report['receipts']['binaries']['/usr/sbin/'+b] for b in BUILD_REPORT.BINARIES})
            report['native_subset_passed'] = False
            report['error'] = report['startup_failure_command']['Error']
        elif diagnostic_build:
            report['diagnostic_build'] = unbound_source_guest(config, work, report['receipts']['binaries']['/usr/sbin/unbound'],
                build=True, diagnostic_build=True, startup=startup, traced=traced, stock_binaries={b:report['receipts']['binaries']['/usr/sbin/'+b] for b in BUILD_REPORT.BINARIES})
            report['native_subset_passed'] = report['diagnostic_build']['traced_controls_passed' if traced else 'untraced_controls_passed' if startup else 'matched_compilation_passed']
        elif official_copy:
            report['official_source_copy'] = unbound_source_guest(config, work, report['receipts']['binaries']['/usr/sbin/unbound'],
                build=True, official_copy=True, stock_binaries={b:report['receipts']['binaries']['/usr/sbin/'+b] for b in BUILD_REPORT.BINARIES})
            report['native_subset_passed'] = report['official_source_copy']['authenticated_copy_passed']
        elif unsigned:
            report['native_subset_passed'] = (report['unsigned_diagnostic']['characterization_complete']
                                              and report['unsigned_diagnostic']['target_behavior_passed'])
        elif copy_cap:
            report['research_copy'] = research_copy_guest(config, work,
                {b: report['receipts']['binaries']['/usr/sbin/'+b] for b in COPY.BINARIES})
            report['native_subset_passed'] = report['research_copy']['synthetic_filesystem_passed']
        elif serving_cap:
            report['unbound_serving'] = unbound_source_guest(config, work, report['receipts']['binaries']['/usr/sbin/unbound'],
                build=True, serving=True, stock_binaries={b: report['receipts']['binaries']['/usr/sbin/'+b] for b in BUILD_REPORT.BINARIES})
            report['native_subset_passed'] = report['unbound_serving']['serving_comparison_passed']
        elif build_cap:
            report['unbound_build'] = unbound_source_guest(config, work, report['receipts']['binaries']['/usr/sbin/unbound'],
                build=True, stock_binaries={b: report['receipts']['binaries']['/usr/sbin/'+b] for b in BUILD_REPORT.BINARIES})
            report['native_subset_passed'] = report['unbound_build']['compilation_passed']
        elif source_cap:
            report['unbound_source'] = unbound_source_guest(config, work, report['receipts']['binaries']['/usr/sbin/unbound'])
            report['native_subset_passed'] = report['unbound_source']['source_preparation_passed']
        elif usertrace:
            report['usertrace'] = usertrace_guest(config, work)
            report['native_subset_passed'] = report['usertrace']['capability_passed']
        elif nsd_drain:
            report['nsd_drain'] = nsd_drain_guest(config, work, probe)
            report['native_subset_passed'] = (report['nsd_drain']['prompt_publication_admission_coverage']
                                             and report['nsd_drain']['prompt_control_continuity']
                                             and report['nsd_drain']['prompt_publication_continuity'])
        elif nsd_cap:
            report['nsd_cap'] = nsd_cap_guest(config, work, probe)
            report['native_subset_passed'] = report['nsd_cap']['unfinished_answer_coverage']
        elif records:
            report['record_collisions'] = record_guest(config, work, probe)
            report['native_subset_passed'] = report['record_collisions']['continuity_passed'] and report['record_collisions']['native_conflict_rejection_passed']
        elif nsd_held:
            report['nsd_held'] = nsd_held_guest(config, work, probe)
            report['native_subset_passed'] = report['nsd_held']['connection_continuity_passed']
        elif retry:
            report['retry_diagnostic'] = {}
            for profile in retry_profiles:
                report['retry_diagnostic'][profile] = retry_guest(config,work,probe,profile)
            # Collect independently owned native profiles before host analysis;
            # an analyzer rejection still fails the report and retains all raw arms.
            for profile in retry_profiles:
                text = (work/(profile+'.log')).read_text()
                analyzed = RETRY.analyze(text,profile)
                raw = CONTINUITY.blocks(text,RETRY.BLOCKS+RETRY.CLIENT_BLOCKS if discard else RETRY.BLOCKS)
                capture = work/(profile+'.pcap')
                capture.write_bytes(base64.b64decode(''.join(raw['diagnostic.pcap.b64']),validate=True))
                report['retry_diagnostic'][profile].update(pcap_sha256=digest(capture),**analyzed)
                if discard:
                    capture = work/(profile+'-client-udp.pcap')
                    capture.write_bytes(base64.b64decode(''.join(raw['client-udp.pcap.b64']),validate=True))
                    report['retry_diagnostic'][profile]['client_pcap_sha256'] = digest(capture)
            report['native_subset_passed'] = all(a['all_queries_succeeded'] for a in report['retry_diagnostic'].values())
        elif diagnostic:
            report['authority_diagnostic'] = {}
            if timing or logging or tracing:
                arms = DIAGNOSTIC.TRACE_ARMS if tracing else DIAGNOSTIC.LOGGING_ARMS if logging else DIAGNOSTIC.TIMING_ARMS
                for arm in arms:
                    report['authority_diagnostic'][arm] = diagnostic_guest(config,work,probe,arm,collect_only=True)
                for arm in arms:
                    text = (work/('diagnostic-'+arm+'.log')).read_text()
                    if tracing:
                        analyzed = SYSCALL.analyze(text)
                    elif logging:
                        analyzed = DIAGNOSTIC.analyze(text,'fresh',verbosity=int(arm[3]),logging_arm=arm)
                    else:
                        profile, state = arm.split('-')
                        analyzed = DIAGNOSTIC.analyze(text,state,timing_profile=profile)
                    raw = CONTINUITY.blocks(text,DIAGNOSTIC.BLOCKS+('diagnostic-reset.log',)+(DIAGNOSTIC.TRACE_BLOCKS if tracing else ()))
                    capture = work/('diagnostic-'+arm+'.pcap')
                    capture.write_bytes(base64.b64decode(''.join(raw['diagnostic.pcap.b64']),validate=True))
                    if tracing:
                        (work/'resolver.ktrace').write_bytes(base64.b64decode(''.join(raw['trace/native.ktrace.b64']),validate=True))
                        (work/'resolver-kdump.log').write_text('\n'.join(raw['trace/kdump.log'])+'\n')
                    report['authority_diagnostic'][arm].update(pcap_sha256=digest(capture),**analyzed)
            else:
                for arm in ('fresh', 'repaired'):
                    report['authority_diagnostic'][arm] = diagnostic_guest(config, work, probe, arm)
            report['native_subset_passed'] = all(a['continuity_passed'] for a in report['authority_diagnostic'].values())
        else:
            report['authority'] = authority_guest(config, work, probe)
            report['held_tcp'] = flight_guest(config, work, probe)
            report['continuity'] = continuity_guest(
                config, work, probe, report['security']['fixture']['files_sha256']['secure.zone'])
            report['native_subset_passed'] = report['held_tcp']['continuity_passed'] and report['authority']['continuity_passed']
        if not report['native_subset_passed'] and not failure_profile:
            report['error'] = ('unsigned-child target observations include retained failures; characterization is separate' if unsigned else
                              'NSD prompt publication/control admission or continuity is unqualified; retained delayed errors are separate' if nsd_drain else
                              'diagnostic queries include retained errors; not stability qualification' if diagnostic or retry else
                               'native continuity gates failed; inspect retained raw connection/query failures')
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = str(error)
    finally:
        if supervisor is not None:
            supervisor.communicate(timeout=20)
            report['supervisor_returncode'] = supervisor.returncode
            teardown = work / 'teardown.json'
            if teardown.is_file():
                report['teardown'] = json.loads(teardown.read_text())
            else:
                report['teardown'] = {'teardown_verified': False,
                                      'error': 'missing supervisor receipt'}
        report['baseline_unchanged'] = digest(image) == PINS['qcow2_sha256']
        report['source_unchanged'] = source == {
            str(path.relative_to(ROOT)): digest(path) for path in inputs}
        report['passed'] = bool(report.get('native_subset_passed') and 'error' not in report
                                and report.get('supervisor_returncode') == 0
                                and report.get('teardown', {}).get('teardown_verified')
                                and report['baseline_unchanged'] and report['source_unchanged'])
        report['finished'] = datetime.now(timezone.utc).isoformat()
        (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(run())
