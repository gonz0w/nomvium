# SPDX-License-Identifier: BSD-3-Clause
"""Run the service loop with shell fixtures and no native commands."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class PersistentSupervision(unittest.TestCase):
    def run_loop(self, fault=''):
        driver = Path(__file__).resolve().parents[2] / 'cmd/nomvium-setup/handoff-boot.sh'
        script = driver.read_text()
        loop = script[script.index('crashes=0'):script.index('if [ "$#" -eq 1 ]; then')]
        # Substitute the protected parent and two command names which are
        # not portable shell function names. No executable search path.
        loop = loop.replace('/root/service', './service').replace('unbound-', 'stub_')
        fixtures = r"""
set -eu
crosshost=0
auth=1
state=ledger
NV_SERVICE_RUN=./service.test
NV_RECOVER=1
start_guarded() { resolver=2; echo "start $launch" >&3; }
kill() { :; }
touch() { : > "$1"; }
wait() {
    if [ "$generation" = 7 ]; then touch "$NV_SERVICE_RUN/stop"; return 0; fi
    if [ "$fault" = unknown ]; then return 127; fi
    return 137
}
sleep() {
    echo "delay $1" >&3
    if [ "$fault" = stop ]; then touch "$NV_SERVICE_RUN/stop"; fi
}
sha256() {
    if [ "$1" = -c ]; then
        [ "$fault" != drift ]
    elif [ "$fault" = ledger ] && [ -f "$NV_SERVICE_RUN/recovery.log" ]; then
        echo changed
    else
        echo clean
    fi
}
stub_control() { [ "$fault" = responding ]; }
stub_checkconf() { [ "$fault" != config ]; }
query() { echo "authority $generation" >&3; [ "$fault" != authority ]; }
retire() { echo retired >&3; }
exec 3>&1 >/dev/null
"""
        with tempfile.TemporaryDirectory() as root:
            run = Path(root) / 'service.test'
            run.mkdir()
            result = subprocess.run(['/bin/sh', '-c', fixtures + loop, 'test', 'persistent'],
                                    cwd=root, env={'PATH': '/nonexistent', 'fault': fault},
                                    capture_output=True, text=True, timeout=5)
            self.assertLessEqual({f.name for f in run.iterdir()}, {'ready.1', 'recovery.log', 'stop'})
            return result

    def test_backoff_caps_without_exhausting_replacements(self):
        result = self.run_loop()
        self.assertEqual(result.returncode, 0, result.stderr)
        events = ['start 1']
        for i, delay in enumerate([1, 2, 4, 8, 8, 8], 1):
            events.extend([f'delay {delay}', f'authority {i}', f'start {i+1}'])
        self.assertEqual(result.stdout.splitlines(), [*events, 'retired'])

    def test_uncertain_or_changed_inputs_prevent_replacement(self):
        for fault in ('unknown', 'stop', 'drift', 'ledger', 'responding', 'config', 'authority'):
            with self.subTest(fault=fault):
                result = self.run_loop(fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('start 1', result.stdout)
                self.assertNotIn('start 2', result.stdout)

    def test_failure_wakes_both_crash_launchers_and_reaps_authority(self):
        driver = Path(__file__).resolve().parents[2] / 'cmd/nomvium-setup/handoff-boot.sh'
        script = driver.read_text()
        cleanup = script[script.index('auth=\n'):script.index('trap retire EXIT')]
        stubs = """
set -eu
crosshost=0
kill() { echo "signal $2"; }
wait() { echo "wait $1"; [ "$1" = 33 ]; }
stub_control() { exit 77; }
"""
        result = subprocess.run(['/bin/sh', '-c', stubs + cleanup.replace('unbound-', 'stub_') +
                                 'standby=11; standby_launcher=yes; resolver=22; auth=33; retire'],
                                env={'PATH': ''}, capture_output=True, text=True, timeout=3)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.splitlines(), ['signal 11', 'wait 11', 'signal 22',
                                                      'wait 22', 'signal 33', 'wait 33'])
