# SPDX-License-Identifier: BSD-3-Clause
"""Pinned development source cache; authentication happens in the owned guest."""
import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / 'tools/openbsd-unbound-source.json').read_text())
CACHE = ROOT / '.tools/openbsd-unbound-source'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify(cache=CACHE):
    if cache.is_symlink():
        raise ValueError('symlinked source cache')
    for name, pin in PINS['assets'].items():
        path = cache / name
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != pin['bytes']
                or digest(path) != pin['sha256']):
            raise ValueError('unverified source asset: ' + name)
    return cache


def fetch():
    os.umask(0o077)
    if CACHE.is_symlink():
        raise ValueError('symlinked source cache')
    CACHE.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name, pin in PINS['assets'].items():
        path = CACHE / name
        if path.is_symlink():
            raise ValueError('symlinked source asset')
        if path.is_file() and path.stat().st_size == pin['bytes'] and digest(path) == pin['sha256']:
            continue
        temporary = CACHE / (name + '.download')
        # Exclusive staging prevents following or overwriting stale entries.
        created = False
        try:
            with temporary.open('xb') as output:
                created = True
                with urllib.request.urlopen(pin['url'], timeout=60) as response:
                    count = 0
                    while block := response.read(1024 * 1024):
                        count += len(block)
                        if count > pin['bytes'] or count > 512 * 1024 * 1024:
                            raise ValueError('source download size bound')
                        output.write(block)
            if count != pin['bytes'] or digest(temporary) != pin['sha256']:
                raise ValueError('source download identity mismatch')
            temporary.replace(path)
        finally:
            # Never delete a pre-existing staging file or symlink.
            if created and temporary.is_file() and not temporary.is_symlink():
                temporary.unlink()
    verify()
    print('Source cache pins verified; native installed-key authentication still required.')


if __name__ == '__main__':
    if sys.argv[1:] == ['fetch']:
        fetch()
    elif sys.argv[1:] == ['verify']:
        verify()
        print('Source cache digests and lengths match reviewed pins.')
    else:
        sys.exit('usage: openbsd-unbound-source.py fetch|verify')
