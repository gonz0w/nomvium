# SPDX-License-Identifier: BSD-3-Clause
"""Offline, interactive-only OpenBSD 8.0 amd64 installer lab overlay."""
import hashlib
import os
from pathlib import Path
import platform
import stat
import sys

ORIGINAL = '9e0244de4115a571aa91ea81c340f09d916f3467cda8d055033ec09bcc769d60'
CHILD = '35e2a5bcfcad22a0ab04f00b37b6daadb8144cfddbf44daadd657da2f287f14e'
RELAY = 'fe48063dfcc4d9863f2f787f1763ecd4d0a113eaac8b2d5f254f8bf35ad209de'
# Two 24 KiB console table writes plus scratch space on the measured 8.0 image.
RESERVE = 64 * 1024


def require(ok):
    if not ok:
        raise ValueError('unexpected installer lab ramdisk')


def inventory(root):
    for directory in (root, root / 'bootweave'):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022 and info.st_uid == 0)
    device = root.stat().st_dev
    for name, pin in [('install.sub', ORIGINAL), ('bootweave/install', CHILD),
                      ('bootweave/stock-supervisor', RELAY)]:
        path = root / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
                and info.st_dev == device and info.st_mode & 0o100 and not info.st_mode & 0o022)
        require(hashlib.sha256(path.read_bytes()).hexdigest() == pin)
    links = {'install': 'bootweave/stock-supervisor', 'upgrade': 'install.sub', 'autoinstall': 'install.sub'}
    for name, target in links.items():
        require(os.readlink(root / name) == target)


def check_space(blocks, unit):
    require(blocks > 0 and unit > 0 and blocks * unit >= RESERVE)


def prepare():
    root = Path('/build/prep/ram')
    require(platform.system() == 'OpenBSD' and platform.release() == '8.0'
            and platform.machine() == 'amd64' and os.getuid() == os.geteuid() == 0)
    require(root.resolve(strict=True) == root and root.is_mount() and Path.cwd() == root.parent)
    mount = Path('/dev/vnd0a').lstat()
    require(stat.S_ISBLK(mount.st_mode) and mount.st_rdev == root.stat().st_dev)
    inventory(root)
    # Only the private install-only copy. Remove both unsupported selectors
    # before retiring their unmodified script. Never patch the staged child.
    for name in ('upgrade', 'autoinstall', 'install.sub'):
        (root / name).unlink()
    os.sync()
    space = os.statvfs(root)
    check_space(space.f_bfree, space.f_frsize)
    print('RAMDISK_FREE_BYTES', space.f_bfree * space.f_frsize)


if __name__ == '__main__':
    require(len(sys.argv) == 1 and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
    prepare()
