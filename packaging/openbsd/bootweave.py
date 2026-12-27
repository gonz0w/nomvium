# SPDX-License-Identifier: BSD-3-Clause
"""Build-host adapter for Bootweave's pinned stock_site.site_set contract."""
import hashlib
import re

ROOT = 'nomvium-0.0.0.tgz'
SETUP = '/usr/local/libexec/nomvium-setup'


def assemble(site_set, packages, pins, authority, *, setup_digest, consumer_key):
    """Pass only authenticated public artifacts and independently supplied pins.

    The generic builder verifies full dependency closure and the measured
    owning member. No site configuration or verifier belongs in this call.
    """
    if (not isinstance(setup_digest, str) or not re.fullmatch('[0-9a-f]{64}', setup_digest)
            or not isinstance(consumer_key, tuple) or len(consumer_key) != 3):
        raise ValueError('setup measurement and independent package key required')
    name, key, digest = consumer_key
    if (not isinstance(name, str) or not isinstance(key, bytes) or not key
            or len(key) > 1024 or hashlib.sha256(key).hexdigest() != digest):
        raise ValueError('consumer public key pin mismatch')
    packages, pins, authority = dict(packages), dict(pins), dict(authority)
    if (authority.get(ROOT) != 'consumer' or ROOT not in packages
            or set(packages) != set(pins) or set(packages) != set(authority)
            or any(not isinstance(data, bytes) or not data
                   or hashlib.sha256(data).hexdigest() != pins[member]
                   for member, data in packages.items())):
        raise ValueError('unbound package inventory')
    setup = dict(package=ROOT, path=SETUP, sha256=setup_digest, arguments=[])
    return site_set(packages, pins, authority, architecture='amd64', root_package=ROOT,
                    setup=setup, consumer_key=consumer_key)
