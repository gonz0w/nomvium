# SPDX-License-Identifier: BSD-3-Clause
"""Host-only release-source review. Never authenticates installed native inputs."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile
import time

USERLAND = ('fb305c553059b48e8ee64539f392b783cb38a67865823f6f6a94f3b220a1268b', 204451355)
KERNEL = ('c9ef294021ef7aafd5f18ffe8ebfed63394e5a86d65d7436d6db78551f9d57f1', 68411189)
USERLAND_FILES = (
    'include/sha2.h', 'lib/libc/hash/Makefile.inc',
    'lib/libc/hash/SHA256Init.3', 'lib/libc/hash/sha2.c',
    'gnu/usr.bin/clang/clang/Makefile', 'gnu/usr.bin/clang/lld/Makefile',
)
KERNEL_FILES = (
    'sys/kern/kern_event.c', 'sys/kern/kern_exec.c', 'sys/kern/kern_exit.c',
    'sys/kern/kern_prot.c', 'sys/kern/kern_sysctl.c', 'sys/sys/event.h',
    'sys/sys/proc.h', 'sys/sys/siginfo.h', 'sys/sys/sysctl.h',
    'sys/sys/types.h', 'sys/sys/ucred.h', 'sys/sys/wait.h',
)
MAX_ARCHIVE = 512 << 20
MAX_EXPANDED = 2 << 30
MAX_MEMBERS = 200000
MAX_FILE = 256 << 10
MAX_SELECTED = 4 << 20


class BoundedReader(io.RawIOBase):
    def __init__(self, stream, cap, check):
        self.stream, self.cap, self.check, self.count = stream, cap, check, 0

    def read(self, size=-1):
        self.check()
        size = min(64 << 10, size if size >= 0 else 64 << 10, self.cap - self.count + 1)
        data = self.stream.read(size)
        self.count += len(data)
        if self.count > self.cap:
            raise ValueError('expanded source archive bound')
        self.check()
        return data


def identity(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_nlink,
            s.st_mtime_ns, s.st_ctime_ns)


def canonical(name):
    if name.startswith('./'):
        name = name[2:]
    if (not name or name.startswith('/') or '\\' in name or
            any(ord(c) < 32 or ord(c) > 126 for c in name) or
            str(PurePosixPath(name)) != name or '..' in PurePosixPath(name).parts):
        raise ValueError('noncanonical source member')
    return name


def review_archive(path, pin, selected, *, now=time.monotonic):
    """No extraction, execution, installed-key checks, or caller-selected CLI pins."""
    path = Path(path)
    expected, size = pin
    if len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected) or not 0 < size <= MAX_ARCHIVE:
        raise ValueError('invalid reviewed source pin')
    names = set(selected)
    if not names or len(names) != len(selected) or len(names) > 32 or any(canonical(n) != n for n in names):
        raise ValueError('invalid fixed selection')
    start = last = now()
    if start <= 0:
        raise ValueError('invalid review clock')

    def check():
        nonlocal last
        current = now()
        if current <= 0 or current < last or current - start >= 30:
            raise ValueError('source review monotonic deadline')
        last = current

    def digest(stream):
        stream.seek(0)
        h, count = hashlib.sha256(), 0
        while data := stream.read(1 << 20):
            check()
            count += len(data)
            if count > size:
                raise ValueError('source archive byte bound')
            h.update(data)
        if count != size or h.hexdigest() != expected:
            raise ValueError('source archive pin mismatch')
        stream.seek(0)

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        initial = os.fstat(source.fileno())
        if not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or initial.st_size != size:
            raise ValueError('unsafe source archive route/type/size/link')
        digest(source)
        found, count, total = {}, 0, 0
        with gzip.GzipFile(fileobj=source) as expanded:
            limited = BoundedReader(expanded, MAX_EXPANDED, check)
            with tarfile.open(fileobj=limited, mode='r|') as archive:
                for member in archive:
                    check()
                    count += 1
                    if count > MAX_MEMBERS:
                        raise ValueError('source member inventory bound')
                    # Ignore unselected members without extracting or following
                    # links. Selected aliases are canonicalized before duplicate
                    # detection, and must be complete ordinary bounded files.
                    try:
                        name = canonical(member.name)
                    except ValueError:
                        raise ValueError('invalid archive member name') from None
                    if name not in names:
                        continue
                    if name in found or not member.isreg() or member.sparse is not None or not 0 < member.size <= MAX_FILE:
                        raise ValueError('selected source type/duplicate/size')
                    total += member.size
                    if total > MAX_SELECTED:
                        raise ValueError('selected source aggregate bound')
                    data = archive.extractfile(member).read(member.size + 1)
                    if len(data) != member.size:
                        raise ValueError('incomplete selected source')
                    found[name] = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
            # Consume trailing compressed data too: tar end markers must not
            # conceal a truncated/corrupt gzip trailer or a second oversized member.
            while limited.read(64 << 10):
                pass
            expanded_count = limited.count
        if set(found) != names:
            raise ValueError('missing fixed source selection')
        digest(source)  # Content drift cannot hide behind a same-size inode.
        if identity(os.fstat(source.fileno())) != identity(initial) or identity(path.lstat()) != identity(initial):
            raise ValueError('source archive content/route/metadata drift')
        check()
    return {'archive_sha256': expected, 'archive_bytes': size, 'members': count,
            'expanded_bytes': expanded_count, 'selected_bytes': total,
            'files': dict(sorted(found.items())), 'held_unchanged': True,
            'installed_native_authenticated': False, 'native_executed': False}


def main(args):
    if len(args) != 2:
        raise ValueError('usage: review-bootstrap-sources.py USERLAND_ARCHIVE KERNEL_ARCHIVE')
    return {'scope': 'host release digest/source review only',
            'userland': review_archive(args[0], USERLAND, USERLAND_FILES),
            'kernel': review_archive(args[1], KERNEL, KERNEL_FILES)}


if __name__ == '__main__':
    try:
        print(json.dumps(main(sys.argv[1:]), indent=2))
    except (OSError, ValueError, tarfile.TarError, EOFError) as error:
        sys.exit(str(error))
