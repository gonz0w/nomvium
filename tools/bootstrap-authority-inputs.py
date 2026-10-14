# SPDX-License-Identifier: BSD-3-Clause
"""Acquire checksum-pinned public research inputs; no signature/native admission."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / '.tools/bootstrap-authority-inputs/bundle'
PINS_PATH = ROOT / 'tools/internal/bootstrapauthority/inputs.json'
ACQUISITION_SECONDS = 1800


def checked_url(url):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != 'https' or parsed.hostname not in ('cdn.openbsd.org', 'ftp.openbsd.org')
            or parsed.port not in (None, 443) or parsed.username or parsed.password
            or parsed.query or parsed.fragment or not parsed.path.startswith('/pub/OpenBSD/')):
        raise ValueError('unreviewed public input URL')
    return url


class OfficialRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, checked_url(newurl))


def load_pins():
    pins = json.loads(PINS_PATH.read_text())
    if pins['release'] != '7.9' or pins['architecture'] != 'amd64' or len(pins['assets']) != 76:
        raise ValueError('unexpected acquisition inventory')
    for name, pin in pins['assets'].items():
        if (not name or Path(name).name != name or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-' for c in name)
                or name in ('.', '..') or not 1 <= pin['bytes'] <= 512 << 20
                or len(pin['sha256']) != 64 or any(c not in '0123456789abcdef' for c in pin['sha256'])):
            raise ValueError('invalid public input pin')
        checked_url(pin['url'])
    return pins['assets']


def directory(path, create=True):
    if path.is_symlink():
        raise ValueError('symlinked acquisition namespace')
    if create:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o700:
        raise ValueError('acquisition namespace ownership/mode')


def same(a, b):
    return all(getattr(a, field) == getattr(b, field) for field in
               ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns'))


def verify_asset(fd, name, pin, check):
    check()
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size != pin['bytes']):
        raise ValueError('public asset profile/length: ' + name)
    asset = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    with os.fdopen(asset, 'rb') as stream:
        if not same(before, os.fstat(stream.fileno())):
            raise ValueError('public asset open drift')
        digest = hashlib.sha256()
        count = 0
        while block := stream.read(128 << 10):
            check()
            count += len(block)
            if count > pin['bytes']:
                raise ValueError('public asset read bound')
            digest.update(block)
        after = os.fstat(stream.fileno())
        route = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (count != pin['bytes'] or digest.hexdigest() != pin['sha256']
                or not same(before, after) or not same(after, route)):
            raise ValueError('public asset bytes/route: ' + name)
    check()


def cache_names(fd, pins):
    with os.scandir(fd) as entries:
        names = set()
        for entry in entries:
            names.add(entry.name)
            if len(names) > len(pins) or entry.name not in pins:
                raise ValueError('unknown acquisition cache member')
    return names


def acquire(cache, pins, fetch=False, opener=None, check=None):
    # CLI calls use fixed cache/pins. Test fixtures replace data/transport only;
    # this host acquisition helper never authenticates a signature or grants use.
    end = time.monotonic() + ACQUISITION_SECONDS
    if check is None:
        def check():
            if time.monotonic() >= end:
                raise TimeoutError('public input acquisition deadline')
    check()
    directory(cache, create=fetch)
    downloads = cache.parent / 'downloads'
    if fetch:
        directory(downloads)
    opener = opener or urllib.request.build_opener(OfficialRedirect()).open
    fd = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        held = os.fstat(fd)
        if held.st_uid != os.geteuid() or stat.S_IMODE(held.st_mode) != 0o700:
            raise ValueError('opened acquisition namespace profile')
        names = cache_names(fd, pins)
        for name, pin in sorted(pins.items()):
            check()
            if name not in names:
                if not fetch:
                    raise ValueError('missing public input: ' + name)
                # Keep partial downloads outside the exact-inventory bundle.
                # Interrupted leftovers cannot be mistaken for sealed inputs.
                with tempfile.NamedTemporaryFile(dir=downloads, prefix='asset-') as output:
                    digest, count = hashlib.sha256(), 0
                    with opener(checked_url(pin['url']), timeout=30) as response:
                        while block := response.read(min(128 << 10, pin['bytes'] - count + 1)):
                            check()
                            count += len(block)
                            if count > pin['bytes']:
                                raise ValueError('public download length bound')
                            digest.update(block)
                            output.write(block)
                    if count != pin['bytes'] or digest.hexdigest() != pin['sha256']:
                        raise ValueError('public download identity mismatch')
                    output.flush()
                    os.fsync(output.fileno())
                    check()
                    # Atomic exclusive publication: never overwrite a cache
                    # entry created by another process or repair bad old bytes.
                    os.link(output.name, name, dst_dir_fd=fd, follow_symlinks=False)
                names.add(name)
            verify_asset(fd, name, pin, check)
            route = cache.lstat()
            current = os.fstat(fd)
            if (route.st_dev, route.st_ino) != (held.st_dev, held.st_ino) or not same(route, current):
                raise ValueError('acquisition namespace drift')
        if names != set(pins) or cache_names(fd, pins) != names:
            raise ValueError('incomplete or changed acquisition inventory')
        check()
    finally:
        os.close(fd)
    return len(pins)


if __name__ == '__main__':
    if sys.argv[1:] not in (['fetch'], ['verify']):
        sys.exit('usage: bootstrap-authority-inputs.py fetch|verify')
    count = acquire(CACHE, load_pins(), fetch=sys.argv[1] == 'fetch')
    print(f'{count} public asset lengths/digests verified; signature/installed/native authority remains separate.')
