# SPDX-License-Identifier: BSD-3-Clause
"""Host framing for one offline stock installer observation, never enrollment."""
import hashlib
import os
import re
import struct


def digest(data):
    return hashlib.sha256(data).digest()


def required(raw):
    if not isinstance(raw, bytes) or len(raw) != 32 or not any(raw):
        raise ValueError('missing measurement')
    return raw


def sectors(anchor, kernel, fixture):
    """Public hashes occupy unused boot system space. Only cd2 carries fixture bytes."""
    catalog, zone = (fixture[name].encode('ascii') for name in ('filter.catalog', 'filter-a.rpz'))
    if not catalog or not zone or len(catalog) + len(zone) > 2048 - 36:
        raise ValueError('oversized or empty fixture')
    boot = required(kernel) + digest(catalog) + digest(zone)
    private = digest(required(anchor)) + struct.pack('>HH', len(catalog), len(zone)) + catalog + zone
    return boot.ljust(2048, b'\0'), private.ljust(2048, b'\0')


def nonce(raw):
    if not re.fullmatch(rb'[0-9a-f]{64}', raw):
        raise ValueError('invalid challenge')
    return required(bytes.fromhex(raw.decode('ascii')))


def stock_frame(anchor, kernel, setup, hook, endpoint, challenge):
    tag, sep, root = endpoint.partition(b' ')
    if not sep or root != b'0 2':
        raise ValueError('unexpected stock root')
    header = digest(required(anchor)) + required(kernel) + required(setup) + required(hook)
    return header + struct.pack('>QQ', 0, 2) + nonce(tag) + nonce(challenge)


def observe(tty, issuer, read, work, pins):
    """Caller owns verified disks and original private console through teardown."""
    with (work / 'proof-attempt').open('xb') as marker:
        marker.write(digest(b''.join(required(p) for p in pins)))
        marker.flush()
        os.fsync(marker.fileno())
    endpoint = tty.expect(b'\r\n', seconds=5)
    prefix = tty.expect(b'BW_LAUNCH_CHALLENGE ', seconds=110)
    if b'BW_LAUNCH_ENDPOINT' in prefix:
        raise ValueError('duplicate endpoint')
    frame = stock_frame(*pins, endpoint, tty.expect(b'\r\n', seconds=5))
    issuer.stdin.write(frame)
    issuer.stdin.flush()
    reply = read(issuer, 96)
    tty.send(reply.hex().encode('ascii') + b'\n')
    tty.expect(b'NV_PIN_READY\r\n', seconds=30)
    tty.send(reply[64:].hex().encode('ascii') + b'\n')
    tty.expect(b'NV_CHALLENGE ', seconds=20)
    signature, _ = issuer.communicate(nonce(tty.expect(b'\r\n', seconds=5)), timeout=10)
    if issuer.returncode or len(signature) != 64:
        raise ValueError('controller refused')
    tty.send(signature.hex().encode('ascii') + b'\n')
    return digest(frame).hex()


def management_sector(anchor):
    """Private second sector for the offline enrollment lab. Never print it."""
    instance = digest(required(anchor))
    # No operator credential is provisioned. Discard the random preimage.
    verifier = digest(b'nomvium-admin-secret-v1\n' + os.urandom(32)).hex().encode()
    inputs = (
        b'nomvium-admin-verifier-v1\nprincipal=admin\nverifier=' + verifier + b'\npolicy=lab-owner\n',
        b'nomvium-owner-policy-v1\nprincipal=admin\nreference=lab-owner\nincarnation=lab-' +
        instance.hex()[:24].encode() + b'\nzone=lan\tprivate.lab.example.\tforward\n',
        b'{"records":[],"version":1,"zones":[{"id":"lan","kind":"forward","name":"private.lab.example."}]}',
    )
    wire = instance + struct.pack('>HHH', *(len(v) for v in inputs)) + b''.join(inputs)
    if len(wire) > 2048:
        raise ValueError('management fixture does not fit')
    return wire.ljust(2048, b'\0')
