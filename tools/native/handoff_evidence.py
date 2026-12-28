# SPDX-License-Identifier: BSD-3-Clause
"""Read-only checks on the continuous lab profile. No boot or grant authority."""
import re

PHASES = (
    b'NV_STOCK_TARGET_HELD', b'NV_STOCK_PUBLIC_MATCHED', b'NV_STOCK_SITE_READ',
    b'NV_STOCK_SITE_MATCHED', b'NV_STOCK_SITE_OBSERVED', b'NV_MANAGEMENT_INPUTS_VERIFIED',
    b'NV_MANAGEMENT_ACCOUNT_READY', b'NV_MANAGEMENT_INPUTS_PLACED',
    b'NV_MANAGEMENT_CHILD_PREPARED', b'NV_MANAGEMENT_GENERATION_ONE',
    b'NV_HANDOFF_INPUTS', b'NV_FILTER_PREPARED', b'NV_HANDOFF_READY', b'NV_HANDOFF_ACK',
)
HALT = b'The operating system has halted.'


def installation(console):
    lines = console.replace(b'\r', b'').splitlines()
    phases = tuple(line for line in lines if line.startswith(
        (b'NV_STOCK_', b'NV_MANAGEMENT_', b'NV_HANDOFF_', b'NV_FILTER_')))
    if phases != PHASES or any(marker in console for marker in (
            b'commissioning incomplete', b'panic:', b'giving up', b'No space left',
            b'file system full', b'transfer error', b'write failed')):
        raise ValueError('incomplete lab installation')
    statuses = [line for line in lines if line.startswith(b'NV_SUPERVISOR_STATUS:')]
    if statuses != [b'NV_SUPERVISOR_STATUS:0'] or lines.count(HALT) != 1:
        raise ValueError('missing supervisor exit or halt')
    if not (lines.index(PHASES[-1]) < lines.index(statuses[0]) < lines.index(HALT)):
        raise ValueError('uncertain completion order')


def serving(output, prior=None, *, boot=None):
    output = output.replace(b'\r', b'')
    lines = output.splitlines()
    wanted = [(b'15455', b'ads', b'NOERROR', b'192.0.2.10'),
              (b'15353', b'ads', b'REFUSED', None),
              (b'15353', b'ads', b'NXDOMAIN', None),
              (b'15353', b'except', b'NOERROR', b'192.0.2.11'),
              (b'15353', b'private', b'NOERROR', b'192.0.2.12')]
    expected = [b'NV_QUERY ' + port + b' ' + name for port, name, _, _ in wanted]
    expected.insert(2, b'NV_HANDOFF_CLEAN')
    if boot is not None:
        kernel, manifest, initial = boot
        if not all(re.fullmatch(rb'[a-f0-9]{64}', pin) for pin in boot):
            raise ValueError('missing automatic pins')
        if re.findall(rb'^SHA256 \(/root/handoff[.]sha256\) = (.*)$', output, re.M) != [manifest]:
            raise ValueError('unexpected startup manifest')
        relink, = re.findall(rb'^NV_RELINK ([a-f0-9]{64})$', output, re.M)
        if relink == kernel:
            raise ValueError('unchanged kernel')
        expected.insert(0, b'NV_KERNEL ' + kernel)
        expected.insert(4, b'NV_MULTIUSER')
        expected.extend([b'NV_RELINK ' + relink, b'NV_QUERY 15353 ads'])
        wanted.append(wanted[2])
    expected.append(b'NV_HANDOFF_STOPPED')
    if [line for line in lines if line.startswith(b'NV_') and line != b'NV_END'] != expected:
        raise ValueError('unexpected boot sequence')
    rows = re.findall(rb'^NV_QUERY [^\n]+\n(.*?)^NV_END$', output, re.M | re.S)
    if len(rows) != len(wanted) or lines.count(b'NV_END') != len(wanted):
        raise ValueError('incomplete queries')
    for row, (_, name, status, ip) in zip(rows, wanted, strict=True):
        answers = [line.split() for line in row.splitlines() if line and not line.startswith(b';')]
        if re.findall(rb'status: (\w+),', row) != [status] or len(answers) != int(ip is not None):
            raise ValueError('unexpected DNS result')
        if ip and not (len(answers[0]) == 5 and answers[0][0] == name + b'.lab.example.'
                       and answers[0][1].isdigit() and answers[0][2:] == [b'IN', b'A', ip]):
            raise ValueError('unexpected address')
    states = re.findall(rb'^SHA256 \(/root/nomvium-filter-lab/var/db/nomvium-filter/filter.state\) = ([a-f0-9]{64})$', output, re.M)
    if len(states) != 2 or (prior is None and states[0] == states[1]) or (
            prior is not None and states != [prior, prior]):
        raise ValueError('unexpected ledger transition')
    if boot is not None:
        if states[0] != initial or (prior is not None and initial != prior):
            raise ValueError('wrong boot ledger')
        return states, relink
    return states
