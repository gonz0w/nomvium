# SPDX-License-Identifier: BSD-3-Clause
"""Offline, disposable OpenBSD builder only. No release signing keys."""
import os
from pathlib import Path
import platform
import runpy
import sys
import tempfile

HOME = Path('/build/builder')
STOCK = HOME / 'verified'
OLD = HOME / 'nv/packaging/openbsd'
ROOT = 'nomvium-lab-0.0.0.tgz'
PRODUCT = 'nomvium-0.0.0.tgz'
BACKEND = 'nomvium-nsd-4.15.2p0.tgz'
ENTRY = '/usr/local/libexec/nomvium-lab-consumer'


def assemble(archive_pin, member_pin):
    helpers = runpy.run_path(str(Path(__file__).with_name('companion80.py')))
    checked, digest = helpers['checked'], helpers['digest']
    signify, lab_key = helpers['signify'], helpers['lab_key']
    for name, pin in helpers['STOCK'].items():
        checked(STOCK / name, pin)
    supervisor = checked(STOCK / 'bin/stock-relay',
                         'fe48063dfcc4d9863f2f787f1763ecd4d0a113eaac8b2d5f254f8bf35ad209de')
    unsigned = {
        BACKEND: checked(OLD / 'nsd/.source-package' / BACKEND,
                         '4e70eea46bf86bb072f787e1737a9ddd88a706dec74770f2e9dec7d39cac3731'),
        PRODUCT: checked(OLD / '.source-package' / PRODUCT,
                         'e93ff7c286a874d51e67f7aeaad68f4f136cddd420a2c0652594904ecae57d51'),
        ROOT: checked(HOME / 'custody' / ROOT, archive_pin),
    }
    if any((STOCK / path).exists() for path in ('tools/__init__.py', 'tools/__pycache__')):
        raise ValueError('expected clean builder modules')
    sys.path.insert(0, str(STOCK))
    from tools.stock_site import site_set
    output = HOME / 'custody/signed'
    output.mkdir(mode=0o700)
    companion = output / 'bootweave'
    companion.mkdir()
    packages = {}
    with tempfile.TemporaryDirectory(dir=HOME) as scratch, lab_key(output, 'nomvium-lab-pkg') as (secret, public):
        for name, data in unsigned.items():
            archive = Path(scratch) / name
            archive.write_bytes(data)
            signify(output, '-zS', '-s', secret, '-m', archive, '-x', name)
            signify(output, '-zV', '-p', public, '-x', name, '-m', '/dev/null')
            packages[name] = (output / name).read_bytes()
    key = public.read_bytes()
    setup = dict(package=ROOT, path=ENTRY, sha256=member_pin, arguments=[])
    site, report = site_set(packages, {k: digest(v) for k, v in packages.items()},
                            dict.fromkeys(packages, 'consumer'), architecture='amd64',
                            root_package=ROOT, setup=setup, consumer_key=(public.name, key, digest(key)))
    if report['packing_list_closure']['dependency_order'] != [BACKEND, PRODUCT, ROOT]:
        raise ValueError('missing dependency')
    (companion / 'stock-supervisor').write_bytes(supervisor)
    (companion / 'site80.tgz').write_bytes(site)
    names = ['stock-supervisor', 'site80.tgz']
    with lab_key(output, 'nomvium-lab-companion') as (secret, anchor):
        manifest = secret.parent / 'SHA256'
        manifest.write_text(''.join('SHA256 (' + n + ') = ' + digest((companion / n).read_bytes()) +
                                    '\n' for n in names), encoding='ascii')
        signify(companion, '-Se', '-s', secret, '-m', manifest, '-x', 'SHA256.sig')
    signify(companion, '-Cq', '-p', anchor, '-x', 'SHA256.sig', *names)
    for path in [anchor, public, *(output / n for n in packages),
                 *(companion / n for n in [*names, 'SHA256.sig'])]:
        print(digest(path.read_bytes()), path.relative_to(output))


if __name__ == '__main__':
    if (len(sys.argv) != 3 or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode
            or os.getuid() == 0 or os.getuid() != os.geteuid() or os.getuid() != HOME.stat().st_uid
            or (platform.system(), platform.release(), platform.machine()) != ('OpenBSD', '8.0', 'amd64')):
        sys.exit(77)
    os.umask(0o077)
    assemble(*sys.argv[1:])
