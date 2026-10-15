# SPDX-License-Identifier: BSD-3-Clause
"""Fixed fresh official construction + read-only installed-input diagnostics.

No supplied target, command, PID, input authority or replayed native permission.
"""
import importlib.util
from pathlib import Path
import sys

SPEC = importlib.util.spec_from_file_location('installed_input_chain', Path(__file__).with_name('bootstrap-image-boot-lab.py'))
CHAIN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHAIN)

if __name__ == '__main__':
    sys.exit(CHAIN.run(construction_audit=True))
