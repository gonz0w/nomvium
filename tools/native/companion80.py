# SPDX-License-Identifier: BSD-3-Clause
"""Sign a disposable native build. Never accept release signing material."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import tempfile

# Clean, independently authenticated source exports in the private build VM.
HOME = Path('/build/builder')
BW = HOME / 'bw'
PACK = HOME / 'nv/packaging/openbsd'
STOCK = {
    'tools/stock_site.py': 'a2ed465b62c883a4138bcf09a68798b7d61e45e095e70ec3ed04a77653f6267d',
    'tools/package_closure.py': 'dc873d9cf74eb9483029fd3f471001ab92c770565725f6bda5165cd624b8070a',
    'installer/stock/install.site': '9a9aacc2d18b3332f8a52a5d94023ca4c0657cf166348a329da25bb62927096f',
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked(path, pin):
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing regular build artifact')
    data = path.read_bytes()
    if not data or digest(data) != pin:
        raise ValueError('build artifact mismatch')
    return data


def signify(folder, *args):
    subprocess.run(['/usr/bin/signify', *args], cwd=folder, check=True, timeout=180,
                   stdin=subprocess.DEVNULL, env={'LC_ALL': 'C'})


@contextmanager
def lab_key(folder, name):
    # A fresh pair per purpose, outside both output trees. Never reuse a
    # partial output or retain the private file for a later invocation.
    with tempfile.TemporaryDirectory(dir='/tmp') as scratch:
        secret = Path(scratch) / (name + '.sec')
        public = folder / (name + '.pub')
        signify(folder, '-G', '-n', '-p', public, '-s', secret)
        yield secret, public


def build(supervisor_pin, backend_pin, product_pin, setup_pin):
    for name, pin in STOCK.items():
        checked(BW / name, pin)
    supervisor = checked(BW / 'bin/stock-supervisor', supervisor_pin)
    adapter = runpy.run_path(str(PACK / 'bootweave.py'))
    root, nsd = adapter['ROOT'], adapter['NSD']
    unsigned = {
        nsd: checked(PACK / 'nsd/.source-package' / nsd, backend_pin),
        root: checked(PACK / '.source-package' / root, product_pin),
    }
    checked(PACK / '.source-package/root/usr/local/libexec/nomvium-setup', setup_pin)
    if (BW / 'tools/__init__.py').exists() or (BW / 'tools/__pycache__').exists():
        raise ValueError('expected clean stock builder sources')
    sys.path.insert(0, str(BW))
    from tools.stock_site import site_set
    output = HOME / 'lab-artifacts'
    output.mkdir(mode=0o700)
    companion = output / 'bootweave'
    companion.mkdir()
    with tempfile.TemporaryDirectory(dir=HOME) as scratch, lab_key(output, 'nomvium-native-pkg') as (secret, public):
        for name, data in unsigned.items():
            archive = Path(scratch) / name
            archive.write_bytes(data)
            signify(output, '-zS', '-s', secret, '-m', archive, '-x', name)
    packages = {name: (output / name).read_bytes() for name in unsigned}
    pins = {name: digest(data) for name, data in packages.items()}
    key = public.read_bytes()
    site, report = adapter['assemble'](site_set, packages, pins, dict.fromkeys(packages, 'consumer'),
                                       setup_digest=setup_pin, consumer_key=(public.name, key, digest(key)))
    if report['packing_list_closure']['dependency_order'] != [nsd, root]:
        raise ValueError('unexpected package order')
    (companion / 'stock-supervisor').write_bytes(supervisor)
    (companion / 'site80.tgz').write_bytes(site)
    names = ['stock-supervisor', 'site80.tgz']
    with lab_key(output, 'nomvium-lab-companion') as (secret, anchor):
        manifest = secret.parent / 'SHA256'
        with manifest.open('xb') as stream:
            subprocess.run(['/bin/sha256', *names], stdout=stream, cwd=companion, check=True, timeout=60)
        signify(companion, '-Se', '-s', secret, '-m', manifest, '-x', 'SHA256.sig')
    signify(companion, '-Cq', '-p', anchor, '-x', 'SHA256.sig', *names)
    artifacts = (public, anchor, output / nsd, output / root, *(companion / n for n in [*names, 'SHA256.sig']))
    receipt = ''.join('SHA256 (' + str(path.relative_to(output)) + ') = ' +
                      digest(path.read_bytes()) + '\n' for path in artifacts).encode('ascii')
    (output / 'SHA256').write_bytes(receipt)
    for path in artifacts:
        print(digest(path.read_bytes()), path.relative_to(output))
    print(digest(receipt), 'SHA256')
    for role in ('nomvium-setup', 'nomvium-publication-enroll', 'nomvium-resolver-owner'):
        print(digest((PACK / '.source-package/root/usr/local/libexec' / role).read_bytes()), role)
    print('LAB_COMPANION_VERIFIED')


if __name__ == '__main__':
    if (len(sys.argv) != 5 or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode
            or os.getuid() == 0 or os.getuid() != os.geteuid() or os.getuid() != HOME.stat().st_uid
            or (platform.system(), platform.release(), platform.machine()) != ('OpenBSD', '8.0', 'amd64')):
        sys.exit(77)
    os.umask(0o077)
    build(*sys.argv[1:])
