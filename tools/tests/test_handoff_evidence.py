# SPDX-License-Identifier: BSD-3-Clause
from pathlib import Path
import runpy
import unittest

LAB = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'native/handoff_evidence.py'))


class HandoffEvidence(unittest.TestCase):
    def test_completion_requires_supervisor_after_setup(self):
        lines = [*LAB['PHASES'], b'NV_SUPERVISOR_STATUS:0', LAB['HALT']]
        LAB['installation'](b'\r\n'.join(lines))
        for i in range(len(lines)):
            for replacement in ([], [lines[i], lines[i]], [b'NV_SUPERVISOR_STATUS:78']):
                with self.assertRaises(ValueError):
                    LAB['installation'](b'\n'.join(lines[:i] + replacement + lines[i + 1:]))
        with self.assertRaises(ValueError):
            LAB['installation'](b'\n'.join(lines[:-2] + lines[-2:][::-1]))

    def test_guard_and_clean_are_independent(self):
        ledger = b'SHA256 (/root/nomvium-filter-lab/var/db/nomvium-filter/filter.state) = '
        a, b = b'a' * 64, b'b' * 64
        rows = [ledger + a]
        for port, name, status, ip in [(15455, 'ads', 'NOERROR', 10), (15353, 'ads', 'REFUSED', 0),
                                       (15353, 'ads', 'NXDOMAIN', 0), (15353, 'except', 'NOERROR', 11),
                                       (15353, 'private', 'NOERROR', 12)]:
            if status == 'NXDOMAIN':
                rows.extend([b'NV_HANDOFF_CLEAN', ledger + b])
            rows.extend([f'NV_QUERY {port} {name}'.encode(), f';; status: {status},'.encode()])
            if ip:
                rows.append(f'{name}.lab.example. 60 IN A 192.0.2.{ip}'.encode())
            rows.append(b'NV_END')
        data = b'\n'.join(rows + [b'NV_HANDOFF_STOPPED'])
        self.assertEqual(LAB['serving'](data), [a, b])
        self.assertEqual(LAB['serving'](data.replace(a, b), b), [b, b])
        for old, new in [(b'REFUSED', b'NOERROR'), (b'NXDOMAIN', b'REFUSED'),
                         (b'192.0.2.12', b'192.0.2.11'), (b'NV_END', b''), (a, b)]:
            with self.assertRaises(ValueError):
                LAB['serving'](data.replace(old, new))
        with self.assertRaises(ValueError):
            LAB['serving'](data, b)

        kernel, manifest, relink = b'c' * 64, b'd' * 64, b'e' * 64
        auto = b'NV_KERNEL ' + kernel + b'\nSHA256 (/root/handoff.sha256) = ' + manifest + b'\n'
        block = b'NV_QUERY 15353 ads\n;; status: NXDOMAIN,\nNV_END'
        auto += data.replace(block, b'NV_MULTIUSER\n' + block).replace(
            b'NV_HANDOFF_STOPPED', b'NV_RELINK ' + relink + b'\n' + block + b'\nNV_HANDOFF_STOPPED')
        pins = (kernel, manifest, a)
        self.assertEqual(LAB['serving'](auto, boot=pins), ([a, b], relink))
        self.assertEqual(LAB['serving'](auto.replace(a, b), b, boot=(kernel, manifest, b)), ([b, b], relink))
        for old, new in [(kernel, relink), (manifest, kernel), (relink, kernel), (b'NV_MULTIUSER', b''),
                         (a, manifest), (block, b''), (b'NV_HANDOFF_STOPPED', b'')]:
            with self.assertRaises(ValueError):
                LAB['serving'](auto.replace(old, new), boot=pins)
        with self.assertRaises(ValueError):
            LAB['serving'](auto.rsplit(block, 1)[0] + b'NV_HANDOFF_STOPPED', boot=pins)

    def test_persistent_requires_reap_guard_recovery_and_two_windows(self):
        kernel, manifest, relink, first, clean = [bytes([v]) * 64 for v in b'abcde']
        ledger = b'SHA256 (/root/nomvium-filter-lab/var/db/nomvium-filter/filter.state) = '
        rows = [b'NV_KERNEL ' + kernel, b'SHA256 (/root/handoff.sha256) = ' + manifest,
                ledger + first, b'NV_QUERY 15455 ads', b';; status: NOERROR,',
                b'ads.lab.example. 60 IN A 192.0.2.10', b'NV_END']
        for number in [b'1', b'2']:
            rows.extend([b'NV_QUERY 15353 ads', b';; status: REFUSED,', b'NV_END', b'NV_HANDOFF_CLEAN',
                         ledger + clean, b'NV_READY ' + number + b' 10' + number, b'NV_REAPED ' + number + b' 0'])
        rows.extend([b'NV_HANDOFF_STOPPED', b'NV_MULTIUSER'])
        for index, times in [(1, range(0, 121, 10)), (2, range(125, 186, 10))]:
            for second in times:
                if second == 10:
                    rows.append(b'NV_ORIGINAL_KERNEL')
                if second == 120:
                    rows.append(b'NV_RELINK ' + relink)
                if second == 125:
                    rows.append(b'NV_INTERRUPT 1700000120')
                rows.append(f'NV_SAMPLE {index} {1700000000+second} NXDOMAIN 192.0.2.11 192.0.2.12'.encode())
        rows.extend([ledger + clean, b'NV_OBSERVER_DONE'])
        data = b'\n'.join(rows)
        pins = kernel, manifest, first
        check = LAB['persistent']
        self.assertEqual(check(data, None, boot=pins)[3], 5)
        self.assertEqual(check(data.replace(first, clean), clean, boot=(kernel, manifest, clean))[3], 5)
        for i in range(len(rows)):
            with self.assertRaises(ValueError, msg=str(i)):
                check(b'\n'.join(rows[:i] + rows[i+1:]), None, boot=pins)
        for old, new in [(relink, kernel), (b'102', b'101'), (b'REFUSED', b'NOERROR'),
                         (b'192.0.2.12', b'192.0.2.10'), (b'REAPED 1 0', b'REAPED 1 1'),
                         (b'1700000125', b'1700000190'), (b'1700000185', b'1700000184')]:
            with self.assertRaises(ValueError):
                check(data.replace(old, new), None, boot=pins)

        # Shift the entire second window. The spans and sample gaps still
        # pass, so only the independent stop-to-first-answer bound applies.
        def delayed(delta):
            changed = data
            for second in range(185, 124, -10):
                changed = changed.replace(str(1700000000 + second).encode(),
                                          str(1700000000 + second + delta).encode())
            return changed

        self.assertEqual(check(delayed(55), None, boot=pins)[3], 60)
        with self.assertRaises(ValueError):
            check(delayed(56), None, boot=pins)
        with self.assertRaises(ValueError):
            check(data.replace(b'1700000050', b'1700000056'), None, boot=pins)
        self.assertEqual(check(data.replace(b'1700000050', b'1700000055'), None, boot=pins)[3], 5)
        with self.assertRaises(ValueError):
            check(data.replace(ledger + clean, ledger + manifest, 1), None, boot=pins)
        with self.assertRaises(ValueError):
            check(data, clean, boot=pins)

        proof = [b'NV_SIGKILL 101 103', b'NV_OUTAGE REFUSED_PORT', b'NV_REAPED 1 137', *rows[3:7]]
        abrupt = data.replace(b'NV_REAPED 1 0', b'\n'.join(proof)).replace(b'NV_INTERRUPT', b'NV_CRASH_REQUEST')
        self.assertEqual(check(abrupt, None, boot=pins, crash=True)[3], 5)
        self.assertEqual(check(abrupt.replace(b'REFUSED_PORT', b'TIMEOUT').replace(first, clean),
                               clean, boot=(kernel, manifest, clean), crash=True)[3], 5)
        with self.assertRaises(ValueError):
            check(abrupt, None, boot=pins)
        with self.assertRaises(ValueError):
            check(data, None, boot=pins, crash=True)
        for old, new in [(b'101 103', b'104 103'), (b'101 103', b'101 102'),
                         (b'101 103', b'101 101'), (b'101 103', b'101 1'),
                         (b'READY 2 102', b'READY 2 1'), (b'REFUSED_PORT', b'NOERROR'),
                         (b'REAPED 1 137', b'REAPED 1 0'), (b'NV_CRASH_REQUEST', b'NV_INTERRUPT')]:
            with self.assertRaises(ValueError):
                check(abrupt.replace(old, new), None, boot=pins, crash=True)
        for index in range(len(proof)):
            with self.assertRaises(ValueError):
                check(abrupt.replace(b'\n'.join(proof), b'\n'.join(proof[:index]+proof[index+1:])),
                      None, boot=pins, crash=True)

        # Preserve every digest and DNS result but move a measurement
        # across its checkpoint. Even repeated Clean values must be local.
        for frame, crash in [(data, False), (abrupt, True)]:
            for marker in (b'SHA256 (/root/handoff.sha256)', ledger):
                lines = frame.splitlines()
                for i, line in enumerate(lines):
                    if line.startswith(marker):
                        misplaced = lines.copy()
                        misplaced[i:i+2] = [lines[i+1], line]
                        with self.subTest(crash=crash, position=i), self.assertRaises(ValueError):
                            check(b'\n'.join(misplaced), None, boot=pins, crash=crash)
            with self.assertRaises(ValueError):
                check(frame + b'\n' + ledger + b'invalid', None, boot=pins, crash=crash)

        replay = LAB['persistent_sequence']
        for frame, crash in [(data, False), (abrupt, True)]:
            second = frame.replace(first, clean).replace(kernel, relink).replace(
                b'NV_RELINK ' + relink, b'NV_RELINK ' + b'f' * 64)
            third = second.replace(b'NV_KERNEL ' + relink, b'NV_KERNEL ' + b'f' * 64).replace(
                b'NV_RELINK ' + b'f' * 64, b'NV_RELINK ' + b'0' * 64)
            results = replay([frame, second, third], boot=pins, crash=crash)
            self.assertEqual([result[3] for result in results], [5, 5, 5])
            for bad in ([frame, second], [frame, second, third, third], [frame, third, second],
                        [frame, second, second], [frame, second, third.replace(clean, first)],
                        [frame, second.replace(manifest, first), third]):
                with self.assertRaises(ValueError):
                    replay(bad, boot=pins, crash=crash)

        # A second independent launcher must retire a different child.
        second_loss = [b'NV_SIGKILL 102 104', b'NV_OUTAGE TIMEOUT', b'NV_REAPED 2 137',
                       *rows[3:7], *rows[7:12], b'NV_READY 3 105', b'NV_REAPED 3 0']
        repeated = abrupt.replace(b'NV_REAPED 2 0', b'\n'.join(second_loss))
        final = [f'NV_SAMPLE 3 {1700000192+i} NXDOMAIN 192.0.2.11 192.0.2.12'.encode()
                 for i in range(0, 61, 10)]
        end = ledger + clean + b'\nNV_OBSERVER_DONE'
        repeated = repeated.replace(end, b'\n'.join([b'NV_CRASH_REQUEST 1700000185', *final, end]))
        self.assertEqual(check(repeated, None, boot=pins, repeat=True)[3], [5, 7])
        with self.assertRaises(ValueError):
            check(abrupt, None, boot=pins, repeat=True)
        with self.assertRaises(ValueError):
            check(repeated, None, boot=pins, crash=True)
        for old, new in [(b'102 104', b'102 103'), (b'102 104', b'101 104'),
                         (b'3 105', b'3 104'), (b'2 137', b'2 0'), (b'3 0', b'3 137'),
                         (b'REQUEST 1700000185', b'REQUEST 1700000184'),
                         (b'1700000252', b'1700000251'), (b'1700000185 NX', b'1700000184 NX')]:
            with self.assertRaises(ValueError, msg=str(old)):
                check(repeated.replace(old, new), None, boot=pins, repeat=True)
        for i in range(len(second_loss)):
            with self.assertRaises(ValueError):
                check(repeated.replace(b'\n'.join(second_loss), b'\n'.join(second_loss[:i]+second_loss[i+1:])),
                      None, boot=pins, repeat=True)
        for delay in (60, 61):
            shifted = [f'NV_SAMPLE 3 {1700000185+delay+i} NXDOMAIN 192.0.2.11 192.0.2.12'.encode()
                       for i in range(0, 61, 10)]
            case = repeated.replace(b'\n'.join(final), b'\n'.join(shifted))
            if delay == 60:
                self.assertEqual(check(case, None, boot=pins, repeat=True)[3], [5, 60])
            else:
                with self.assertRaises(ValueError):
                    check(case, None, boot=pins, repeat=True)

        # Four independent losses, with a distinct wait and guard each time.
        service = rows[:7]
        for i in range(1, 6):
            service.extend([*rows[7:12], f'NV_READY {i} {100+i}'.encode()])
            if i < 5:
                service.extend([f'NV_SIGKILL {100+i} {200+i}'.encode(), b'NV_OUTAGE REFUSED_PORT',
                                f'NV_REAPED {i} 137'.encode(), f'NV_BACKOFF {i} {2**(i-1)}'.encode(),
                                *rows[3:7]])
        service.extend([b'NV_REAPED 5 0', b'NV_HANDOFF_STOPPED', b'NV_MULTIUSER'])
        now = 1700000000
        for i in range(1, 6):
            if i > 1:
                service.append(f'NV_CRASH_REQUEST {now}'.encode())
                now += 2**(i-2) + 3
            for j in range(13 if i == 1 else 7):
                if j:
                    now += 10
                if i == 1 and j == 1:
                    service.append(b'NV_ORIGINAL_KERNEL')
                if i == 1 and j == 12:
                    service.append(b'NV_RELINK ' + relink)
                service.append(f'NV_SAMPLE {i} {now} NXDOMAIN 192.0.2.11 192.0.2.12'.encode())
        sustained = b'\n'.join([*service, end])
        self.assertEqual(check(sustained, None, boot=pins, sustained=True)[3], [4, 5, 7, 11])
        with self.assertRaises(ValueError):
            check(sustained, None, boot=pins, repeat=True)
        with self.assertRaises(ValueError):
            check(repeated, None, boot=pins, sustained=True)
        for old, new in [(b'104 204', b'104 202'), (b'NV_READY 5 105', b'NV_READY 5 204'),
                         (b'NV_BACKOFF 4 8', b'NV_BACKOFF 4 4'), (b'SAMPLE 5', b'SAMPLE 4'),
                         (b'REAPED 4 137', b'REAPED 4 0'), (b'REAPED 5 0', b'REAPED 5 137')]:
            with self.assertRaises(ValueError, msg=str(old)):
                check(sustained.replace(old, new), None, boot=pins, sustained=True)

        standby = [b'NV_QUERY 15354 ads', b';; status: REFUSED,', b'NV_END',
                   b'NV_STANDBY_CLEAN', ledger + clean,
                   b'NV_QUERY 15354 ads', b';; status: NXDOMAIN,', b'NV_END']
        for name, addr in [(b'except', b'11'), (b'private', b'12')]:
            standby.extend([b'NV_QUERY 15354 ' + name, b';; status: NOERROR,',
                            name + b'.lab.example. 60 IN A 192.0.2.' + addr, b'NV_END'])
        standby.append(b'NV_FRONT 301 302')
        covered, routes = [], b''
        for line in service:
            if line.startswith(b'NV_READY 1 '):
                covered.extend(standby)
            covered.append(line)
            if line.startswith(b'NV_SAMPLE '):
                routes += b'PPP'
            if line.startswith(b'NV_CRASH_REQUEST '):
                epoch = int(line.split()[1])
                number = sum(x.startswith(b'NV_CRASH_REQUEST ') for x in covered)
                for sec in range(1, 2**(number-1) + 3):
                    kind = 'COVER' if sec == 1 else 'BRIDGE'
                    covered.append(f'NV_{kind} {number} {epoch+sec} NXDOMAIN 192.0.2.11 192.0.2.12'.encode())
                    routes += b'SSS'
        frame = b'\n'.join([*covered, end]).replace(
            b'NV_HANDOFF_STOPPED', b'NV_ROUTES ' + routes + b'\nNV_STANDBY_STOPPED\nNV_HANDOFF_STOPPED')
        result = check(frame, None, boot=pins, failover=True)
        self.assertEqual([len(group) for group in result[4]], [3, 4, 6, 10])
        self.assertEqual(result[3], [4, 5, 7, 11])
        for old, new in [(routes, routes[:-1]), (routes, routes + b'S'), (b'NV_COVER 2', b'NV_BRIDGE 2'),
                         (b'NV_COVER 3', b'NV_COVER 1'), (b'NV_STANDBY_CLEAN', b'NV_HANDOFF_CLEAN'),
                         (b'301 302', b'301 201'), (b'301 302', b'301 301'), (b'NV_ROUTES P', b'NV_ROUTES S'),
                         (b'NV_STANDBY_STOPPED', b''), (b'SSS', b'PSS'), (b'NV_QUERY 15354', b'NV_QUERY 15353'),
                         (b'NV_BRIDGE 1 1700000122', b'NV_BRIDGE 1 1700000124')]:
            with self.assertRaises(ValueError, msg=str(old)):
                check(frame.replace(old, new, 1), None, boot=pins, failover=True)
        with self.assertRaises(ValueError):
            check(sustained, None, boot=pins, failover=True)

        pair = rows[:7]

        def admit(number):
            port = b'15353' if number % 2 else b'15354'
            pair.extend(line.replace(b'15354', port).replace(b'STANDBY_CLEAN', b'HANDOFF_CLEAN')
                        for line in standby[:-1])
            pair.append(b'NV_ADMIT %d %s %d' % (number, port, 100 + number))

        admit(1)
        admit(2)
        pair.append(b'NV_FRONT 301')
        for i in range(1, 5):
            pair.extend([b'NV_READY %d %d' % (i, 100 + i), b'NV_SIGKILL %d %d' % (100 + i, 200 + i),
                         b'NV_OUTAGE REFUSED_PORT', b'NV_LOST 15353' if i % 2 else b'NV_LOST 15354',
                         b'NV_REAPED %d 137' % i, b'NV_BACKOFF %d %d' % (i, 2**(i-1)), *rows[3:7]])
            admit(i + 2)
        witness = covered[covered.index(b'NV_MULTIUSER'):]
        routes = b''
        for line in witness:
            if line.startswith((b'NV_SAMPLE ', b'NV_BRIDGE ', b'NV_COVER ')):
                primary = int(line.split()[1]) % 2 == 1
                routes += b'PPP' if primary == line.startswith(b'NV_SAMPLE ') else b'SSS'
        pair.extend([b'NV_READY 5 105', b'NV_REAPED 5 0', b'NV_ROUTES ' + routes,
                     b'NV_STANDBY_STOPPED', b'NV_HANDOFF_STOPPED', *witness, end])
        data = b'\n'.join(pair)
        result = check(data, None, boot=pins, bidirectional=True)
        self.assertEqual([g[0][2] for g in result[4]], ['SSS', 'PPP', 'SSS', 'PPP'])
        for old, new in [(b'NV_LOST 15354', b'NV_LOST 15353'), (b'NV_ADMIT 4 15354', b'NV_ADMIT 4 15353'),
                         (b'NV_READY 2 102', b'NV_READY 2 101'), (b'NV_SIGKILL 104', b'NV_SIGKILL 103'),
                         (b'15354 106', b'15354 201'), (b'NV_COVER 2', b'NV_BRIDGE 2'),
                         (b'SSSSSS', b'SSSPSS'), (routes, routes.replace(b'S', b'P')),
                         (b'NV_QUERY 15354 private', b'NV_QUERY 15353 private')]:
            with self.assertRaises(ValueError, msg=str(old)):
                check(data.replace(old, new, 1), None, boot=pins, bidirectional=True)
        with self.assertRaises(ValueError):
            check(frame, None, boot=pins, bidirectional=True)

        # A cross-host guest uses one backend and rejoins only after direct policy checks.
        direct = [line.replace(b'15354', b'15353').replace(b'STANDBY_CLEAN', b'HANDOFF_CLEAN')
                  for line in standby[:-1]]
        guest = b'\n'.join([*rows[:7], *direct, b'NV_LINK 301', b'NV_READY 1 101',
                            b'NV_SIGKILL 101 201', b'NV_OUTAGE REFUSED_PORT', b'NV_REAPED 1 137',
                            *rows[3:7], *direct, b'NV_READY 2 102', b'NV_REAPED 2 0',
                            b'NV_LINK_STOPPED', b'NV_HANDOFF_STOPPED', b'NV_MULTIUSER',
                            b'NV_ORIGINAL_KERNEL', b'NV_RELINK ' + relink, b'NV_CRASH_REQUEST', end])
        replay = LAB['crosshost_boot']
        self.assertEqual(replay(guest, None, boot=pins), (clean, relink))
        self.assertEqual(replay(guest.replace(first, clean), clean, boot=(kernel, manifest, clean)), (clean, relink))
        for old, new in [(b'NV_LINK 301', b'NV_LINK 101'), (b'NV_READY 2 102', b'NV_READY 2 201'),
                         (b'NV_SIGKILL 101', b'NV_SIGKILL 102'), (b'NV_LINK_STOPPED', b''),
                         (b'NV_OUTAGE REFUSED_PORT', b''), (b'NV_CRASH_REQUEST', b''),
                         (relink, kernel), (b'REFUSED,', b'NOERROR,')]:
            with self.assertRaises(ValueError):
                replay(guest.replace(old, new, 1), None, boot=pins)
