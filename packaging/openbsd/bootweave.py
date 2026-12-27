# SPDX-License-Identifier: BSD-3-Clause
"""Build-host adapter for Bootweave's pinned stock site and ramdisk tools."""
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace

ROOT = 'nomvium-0.0.0.tgz'
NSD = 'nomvium-nsd-4.15.2p0.tgz'
SETUP = '/usr/local/libexec/nomvium-setup'


def _pin(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)


def _authenticated(packages, key):
    # Use only captured bytes and fixed names. No key lookup from archive comments.
    with tempfile.TemporaryDirectory(dir='/tmp') as private:
        public = Path(private) / 'consumer.pub'
        public.write_bytes(key)
        for member in (NSD, ROOT):
            archive = Path(private) / member
            archive.write_bytes(packages[member])
            subprocess.run(['/usr/bin/signify', '-zV', '-p', public, '-x', archive, '-m', '/dev/null'],
                           check=True, timeout=120, env={'LC_ALL': 'C'}, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def assemble(site_set, packages, pins, authority, *, setup_digest, consumer_key):
    """Authenticate the complete fixed package set before the trusted builder parses it."""
    if (not _pin(setup_digest) or not isinstance(consumer_key, tuple) or len(consumer_key) != 3):
        raise ValueError('setup measurement and independent package key required')
    name, key, digest = consumer_key
    if (not isinstance(name, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,48}-pkg\.pub', name)
            or name.startswith('openbsd') or type(key) is not bytes or not key
            or len(key) > 1024 or hashlib.sha256(key).hexdigest() != digest):
        raise ValueError('consumer public key pin mismatch')
    packages, pins, authority = dict(packages), dict(pins), dict(authority)
    if (authority != {ROOT: 'consumer', NSD: 'consumer'}
            or set(packages) != set(pins) or set(packages) != set(authority)
            or any(type(data) is not bytes or not data
                   or hashlib.sha256(data).hexdigest() != pins[member]
                   for member, data in packages.items())):
        raise ValueError('unbound package inventory')
    _authenticated(packages, key)
    setup = dict(package=ROOT, path=SETUP, sha256=setup_digest, arguments=[])
    return site_set(packages, pins, authority, architecture='amd64', root_package=ROOT,
                    setup=setup, consumer_key=consumer_key)


def prepare_installer(site_set, prepare, packages, pins, authority, *, setup_digest, consumer_key,
                      media, companion_key, companion_pin, manifest_pin, stock_script,
                      supervisor, supervisor_pin, parent):
    """Bind Bootweave's signed media to this exact site and reviewed native supervisor.

    The trusted build owner supplies both pinned Bootweave functions and
    independent pins. A prepared tree confers no permission to boot or write wd0.
    """
    if (not all(_pin(pin) for pin in (companion_pin, manifest_pin, supervisor_pin))
            or any(not isinstance(path, Path) or not path.is_absolute()
                   for path in (media, companion_key, stock_script, parent))
            or type(supervisor) is not bytes or not supervisor
            or hashlib.sha256(supervisor).hexdigest() != supervisor_pin):
        raise ValueError('missing installer authority')
    site, report = assemble(site_set, packages, pins, authority, setup_digest=setup_digest,
                            consumer_key=consumer_key)
    with tempfile.TemporaryDirectory(dir=parent) as private:
        binary = Path(private) / 'stock-supervisor'
        archive = Path(private) / 'site80.tgz'
        binary.write_bytes(supervisor)
        archive.write_bytes(site)
        output = prepare(SimpleNamespace(media=media, key=companion_key, key_pin=companion_pin,
                                         manifest_pin=manifest_pin, stock_script=stock_script,
                                         supervisor=binary, site_archive=archive, parent=parent))
    return output, report
