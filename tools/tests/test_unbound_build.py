# SPDX-License-Identifier: BSD-3-Clause
"""Build identity, cleanup and source authentication cannot replace behavior."""
import copy
import json
import unittest
import test_unbound_source as source_fixtures

REPORT = source_fixtures.module('build_report', 'unbound-build-report.py')
CACHE = source_fixtures.CACHE

class BuildTests(unittest.TestCase):
    def raw(self):
        raw = source_fixtures.SourceTests().text()
        raw.update({k: [] for k in REPORT.BLOCKS})
        lab = '/var/dns-lab-source.abcdefgh'
        p = {'builder-sha256': 'f'*64, 'path': '/bin:/usr/bin:/sbin:/usr/sbin', 'locale': 'C',
             'makeobjdir': lab+'/objects', 'bsdsrcdir': lab+'/patched', 'bsdobjdir': lab+'/objects',
             'tmpdir': lab+'/tmp', 'make-overrides': 'absent'}
        for t in REPORT.TOOLS: p['tool:'+t] = 'd'*64
        for b in REPORT.BINARIES:
            for cut in ('before', 'after'): p[f'stock-{cut}:{b}'] = 'c'*64
        raw['build-profile.tsv'] = [k+'\t'+v for k, v in p.items()]
        opts = '--enable-allsymbols --with-ssl=/usr --with-libevent=/usr --with-libexpat=/usr --without-pythonmodule --with-chroot-dir=/var/unbound --with-pidfile="" --with-rootkey-file=/var/unbound/db/root.key --with-conf-file=/var/unbound/etc/unbound.conf --with-username=_unbound --disable-shared --disable-explicit-port-randomisation --without-pthreads'
        raw['build-flags.log'] = ['cc', '-O2 -pipe ', '', '', opts, lab+'/patched/usr.sbin/unbound', lab+'/objects']
        raw['build-driver.log'] = [f'BUILDPROCESS\t{100+i}\tABSENT' for i in range(8)]
        for k in ('build.log', 'config.h', 'config.log', 'config.status', 'Makefile', 'libtool'): raw[k] = ['retained generated fixture']
        raw['build.log'] = ['cd '+lab+'/objects && PATH="/bin:/usr/bin:/sbin:/usr/sbin" CC="cc" CFLAGS="-O2 -pipe  " LDFLAGS="" sh '+lab+'/patched/usr.sbin/unbound/configure '+opts, 'retained compiler diagnostics']
        raw['compiler.log'] = ['OpenBSD clang version 19.1.7']
        raw['linker.log'] = ['LLD 19.1.7']
        names = ['/usr/include/event.h', '/usr/include/openssl/ssl.h', '/usr/share/mk/sys.mk', '/usr/share/mk/bsd.own.mk', '/usr/share/mk/bsd.obj.mk', '/usr/lib/clang/19/include/stddef.h']
        names += ['/usr/lib/'+b for b in ('libevent.a', 'libc.a', 'libssl.a', 'libcrypto.a', 'libexpat.a', 'crt0.o', 'crtbegin.o', 'crtend.o')]
        raw['build-inputs.json'] = [json.dumps([{'path': n, 'kind': 'file', 'value': 'e'*64} for n in names])]
        raw['build-artifacts.tsv'] = [b+'\t5000\t'+'a'*64 for b in REPORT.ARTIFACTS]
        for arm in ('stock', 'rebuilt'):
            raw[arm+'-version.log'] = ['Version 1.26.1', 'Linked libs: libevent 1.4.15-stable (it uses kqueue), LibreSSL 4.3.0', 'Linked modules: dns64 respip validator iterator']
            raw[arm+'-ldd.log'] = list(REPORT.LIBRARIES)
            raw['build-libraries.tsv'] += [arm+'\t'+l+'\t'+'d'*64 for l in REPORT.LIBRARIES]
        raw['patched-after.log'] = raw['patched.log'].copy()
        return raw

    def render(self, raw):
        text = '\n'.join(sum((['BEGIN\t'+k]+raw[k]+['END\t'+k] for k in REPORT.SOURCE.BLOCKS+REPORT.BLOCKS), []))+'\n'
        return text+'BUILDPATHS\tABSENT\n'+'\n'.join('RESULT\t'+c+'\tPASS' for c in ('unbound-source-authenticated', 'unbound-source-reconstructed', 'unbound-private-build', 'unbound-source-cleanup', 'unbound-build-cleanup'))

    def analyze(self, raw):
        return REPORT.analyze(self.render(raw), pins=CACHE.PINS, pins_sha256='a'*64,
            extractor_sha256='b'*64, builder_sha256='f'*64, stock_binaries={b:'c'*64 for b in REPORT.BINARIES})

    def test_compile_identity_does_not_qualify_serving(self):
        result = self.analyze(self.raw())
        self.assertTrue(result['compilation_passed'])
        self.assertIn('rebuilt serving', result['scope'])

    def test_source_authentication_and_immutable_tree_required(self):
        for key in ('authenticate.log', 'patched-after.log', 'guard.log'):
            raw = self.raw(); raw[key] = ['changed']
            with self.subTest(key=key), self.assertRaises(ValueError): self.analyze(raw)

    def test_missing_artifact_and_process_cleanup_rejected(self):
        for key in ('build-artifacts.tsv', 'build-driver.log', 'build-libraries.tsv', 'config.log'):
            raw = self.raw(); raw[key] = raw[key][:-1]
            with self.subTest(key=key), self.assertRaises(ValueError): self.analyze(raw)
        text = self.render(self.raw()).replace('RESULT\tunbound-build-cleanup\tPASS', '')
        with self.assertRaises(ValueError):
            REPORT.analyze(text, pins=CACHE.PINS, pins_sha256='a'*64, extractor_sha256='b'*64,
                builder_sha256='f'*64, stock_binaries={b:'c'*64 for b in REPORT.BINARIES})

    def test_library_feature_and_stock_differences_rejected(self):
        for key, change in [('build-libraries.tsv', lambda r: r.replace('rebuilt\t/usr/lib/libevent.so.4.1\t'+'d'*64, 'rebuilt\t/usr/lib/libevent.so.4.1\t'+'e'*64)),
                            ('rebuilt-version.log', lambda r: r.replace('validator', 'subnet')),
                            ('build-profile.tsv', lambda r: r.replace('stock-after:unbound\t'+'c'*64, 'stock-after:unbound\t'+'e'*64))]:
            raw = self.raw(); raw[key] = [change(r) for r in raw[key]]
            with self.subTest(key=key), self.assertRaises(ValueError): self.analyze(raw)

    def test_object_location_options_and_environment_drift_rejected(self):
        for i in range(7):
            raw = self.raw(); raw['build-flags.log'][i] = 'changed'
            with self.subTest(i=i), self.assertRaises(ValueError): self.analyze(raw)
        raw = self.raw(); raw['build-profile.tsv'].append('LD_PRELOAD\tunexpected')
        with self.assertRaises(ValueError): self.analyze(raw)

    def test_inventory_duplicates_missing_inputs_and_bounds_rejected(self):
        raw = self.raw(); inventory = json.loads(raw['build-inputs.json'][0])
        for changed in (inventory[1:], inventory+[inventory[0]], [dict(inventory[0], path='/usr/include/../escape')]+inventory[1:], [dict(inventory[0], value='wrong')]+inventory[1:]):
            candidate = copy.deepcopy(raw); candidate['build-inputs.json'] = [json.dumps(changed)]
            with self.subTest(changed=changed[0]), self.assertRaises(ValueError): self.analyze(candidate)
        raw = self.raw(); raw['build-artifacts.tsv'][0] = 'unbound\t67108865\t'+'a'*64
        with self.assertRaises(ValueError): self.analyze(raw)

    def test_actual_configure_command_required_even_if_receipt_flags_match(self):
        for old, new in (('CFLAGS="-O2 -pipe  "', 'CFLAGS="-O0 -pipe  "'), ('LDFLAGS=""', 'LDFLAGS="-static"'), ('--without-pthreads', '--with-pthreads')):
            raw = self.raw(); raw['build.log'][0] = raw['build.log'][0].replace(old, new)
            with self.subTest(new=new), self.assertRaises(ValueError): self.analyze(raw)

    def test_optional_flag_placeholders_and_extra_modules_rejected(self):
        raw = self.raw(); raw['build-flags.log'][1] = '-O2 -pipe ${DEBUG}'
        with self.assertRaises(ValueError): self.analyze(raw)
        raw = self.raw(); raw['rebuilt-version.log'][-1] += ' python'
        with self.assertRaises(ValueError): self.analyze(raw)

if __name__ == '__main__':
    unittest.main()
