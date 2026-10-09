# SPDX-License-Identifier: BSD-3-Clause
"""Bounded OpenBSD loopback UDP PCAP reader, only for the resolver lab port."""
import base64
import struct


def packets(data):
    if not 24 <= len(data) <= 8*1024*1024 or data[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'):
        raise ValueError('invalid client capture size/magic')
    endian = '<' if data[0] == 0xd4 else '>'
    major, minor, zone, accuracy, snap, link = struct.unpack(endian+'HHiIII', data[4:24])
    if (major, minor, zone, accuracy, snap) != (2, 4, 0, 0, 4096) or link not in (0, 12, 108):
        raise ValueError('unsupported client capture profile')
    result = [];offset = 24
    while offset < len(data):
        if len(result) >= 15000 or offset+16 > len(data):raise ValueError('client capture limit/truncation')
        sec, usec, size, original = struct.unpack(endian+'4I', data[offset:offset+16]);offset += 16
        if usec >= 1_000_000 or size != original or not 44 <= size <= 4096 or offset+size > len(data):
            raise ValueError('truncated or invalid client packet')
        frame = data[offset:offset+size];offset += size
        family = struct.unpack(('>' if link in (12, 108) else endian)+'I', frame[:4])[0]
        ip = frame[4:]
        if family == 2:
            ihl = (ip[0] & 15)*4
            if (ip[0] >> 4 != 4 or not 20 <= ihl <= 60 or len(ip) < ihl+8
                    or struct.unpack('!H', ip[2:4])[0] != len(ip) or ip[9] != 17
                    or struct.unpack('!H', ip[6:8])[0] & 0x3fff
                    or ip[12:20] != b'\x7f\x00\x00\x01'*2):
                raise ValueError('unexpected client IPv4 packet')
            transport = ip[ihl:];stream = 'udp4'
        elif family == 24:  # OpenBSD AF_INET6, not a portable family-number guess.
            if (len(ip) < 48 or ip[0] >> 4 != 6 or ip[6] != 17
                    or struct.unpack('!H', ip[4:6])[0]+40 != len(ip)
                    or ip[8:40] != (b'\x00'*15+b'\x01')*2):
                raise ValueError('unexpected client IPv6 packet')
            transport = ip[40:];stream = 'udp6'
        else:raise ValueError('unexpected client address family')
        source, target, length, _ = struct.unpack('!4H', transport[:8])
        wire = transport[8:]
        if length != len(transport) or not 12 <= len(wire) <= 4096 or not source or not target or (source == 15353) == (target == 15353):
            raise ValueError('unexpected client UDP packet')
        ident, flags = struct.unpack('!2H', wire[:4])
        if bool(flags & 0x8000) != (source == 15353):raise ValueError('wrong client DNS direction')
        result.append({'time_us': sec*1_000_000+usec, 'stream': stream, 'source': source, 'target': target,
                       'id': ident, 'response': bool(flags & 0x8000), 'wire': base64.b64encode(wire).decode()})
    if not result or len(result) >= 15000:raise ValueError('empty/capped client capture')
    return result
