// SPDX-License-Identifier: BSD-3-Clause
import { readFileSync, readSync, writeSync } from 'node:fs';
import { createHash } from 'node:crypto';

const bytes = readFileSync(process.argv[2]);
if (createHash('sha256').update(bytes).digest('hex') !== process.argv[3])
    throw Error('guest identity');
const module = new WebAssembly.Module(bytes);
if (WebAssembly.Module.imports(module).length) throw Error('imports denied');
const {memory, input, output, parse} = new WebAssembly.Instance(module, {}).exports;
if (memory.buffer.byteLength !== 1048576) throw Error('unexpected memory');

function read(buf) {
    for (let off = 0; off < buf.length;) {
        const n = readSync(0, buf, off, buf.length-off);
        if (!n) process.exit(off ? 1 : 0);
        off += n;
    }
}
function write(buf) {
    for (let off = 0; off < buf.length;) off += writeSync(1, buf, off);
}

const header = Buffer.alloc(5);
for (;;) {
    read(header);
    const size = header.readUInt32LE();
    if (size > 65536 || header[4] > 1) throw Error('bad request');
    if (!size) {
        const stats = process.resourceUsage();
        const result = Buffer.alloc(16);
        result.writeDoubleLE(stats.userCPUTime + stats.systemCPUTime);
        result.writeDoubleLE(stats.maxRSS * 1024, 8);
        write(result);
        continue;
    }
    read(Buffer.from(memory.buffer, input(), size));
    const length = parse(size, header[4]);
    if (length < -1 || length > 131072) throw Error('bad response');
    header.writeInt32LE(length);
    write(header.subarray(0, 4));
    if (length > 0) write(Buffer.from(memory.buffer, output(), length));
}
