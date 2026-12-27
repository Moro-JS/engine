// An HTTP/2 client that writes frames by hand and reads them one by one.
//
// For what a real client never does: opening its windows and not reading,
// resetting a stream between two frames, sending bytes a compliant encoder
// would not. Header blocks are literals without indexing; the server's
// blocks are decoded with the table they were written for (hpackReader), one
// for each connection.

import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { waitFor } from './helpers.mjs';
import { fixturePem } from './tls-helpers.mjs';

export const FT = { DATA: 0, HEADERS: 1, PRIORITY: 2, RST_STREAM: 3, SETTINGS: 4, PING: 6, GOAWAY: 7, WINDOW_UPDATE: 8 };
export const END_STREAM = 0x1;
export const END_HEADERS = 0x4;
export const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
const STATIC_NAMES = {
  8: ':status', 18: 'accept-ranges', 20: 'access-control-allow-origin', 21: 'age', 22: 'allow', 24: 'cache-control',
  25: 'content-disposition', 26: 'content-encoding', 27: 'content-language', 28: 'content-length', 29: 'content-location',
  30: 'content-range', 31: 'content-type', 33: 'date', 34: 'etag', 36: 'expires', 44: 'last-modified', 45: 'link',
  46: 'location', 53: 'retry-after', 54: 'server', 55: 'set-cookie', 56: 'strict-transport-security', 59: 'vary',
  61: 'www-authenticate',
};
const STATIC_STATUS = { 0x88: '200', 0x89: '204', 0x8a: '206', 0x8b: '304', 0x8c: '400', 0x8d: '404', 0x8e: '500' };

export const u32 = (v) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(v >>> 0);
  return b;
};
export function h2frame(type, flags, stream, payload = Buffer.alloc(0)) {
  const head = Buffer.alloc(9);
  head.writeUIntBE(payload.length, 0, 3);
  head[3] = type;
  head[4] = flags;
  head.writeUInt32BE(stream >>> 0, 5);
  return Buffer.concat([head, payload]);
}
export function hpackInt(prefixBits, value) {
  const mask = (1 << prefixBits) - 1;
  if (value < mask) return [value];
  const out = [mask];
  value -= mask;
  while (value >= 128) {
    out.push((value & 0x7f) | 0x80);
    value >>>= 7;
  }
  out.push(value);
  return out;
}
export function hpackBlock(fields) {
  const parts = [];
  for (const [name, value] of fields) {
    const n = Buffer.from(name, 'latin1');
    const v = Buffer.from(value, 'latin1');
    parts.push(Buffer.from([0, ...hpackInt(7, n.length)]), n, Buffer.from(hpackInt(7, v.length)), v);
  }
  return Buffer.concat(parts);
}
export const requestFields = (method, path, extra = [], authority = 'h2.test') => [
  [':method', method],
  [':scheme', 'http'],
  [':path', path],
  ...(authority === null ? [] : [[':authority', authority]]),
  ...extra,
];
// A whole request without a body: HEADERS with END_STREAM.
export const h2get = (stream, path, extra = [], method = 'GET') =>
  h2frame(FT.HEADERS, END_HEADERS | END_STREAM, stream, hpackBlock(requestFields(method, path, extra)));
export function h2settings(pairs = []) {
  const b = Buffer.alloc(pairs.length * 6);
  pairs.forEach(([id, value], i) => {
    b.writeUInt16BE(id, i * 6);
    b.writeUInt32BE(value >>> 0, i * 6 + 2);
  });
  return h2frame(FT.SETTINGS, 0, 0, b);
}
// The server's header blocks (RFC 7541): the statuses of the static table, its
// names, and the dynamic table with what the server puts in it. Strict: an
// index that names nothing is an error. (Huffman coding is not read: the
// server does not write it.)
export function hpackReader(limit = 4096) {
  let max = Math.min(limit, 4096);
  const r = {
    table: [],  // newest first
    size: 0,
    decode(block) {
      const fields = [];
      let pos = 0;
      const int = (prefixBits) => {
        const mask = (1 << prefixBits) - 1;
        let value = block[pos++] & mask;
        if (value < mask) return value;
        let shift = 0;
        for (;;) {
          const b = block[pos++];
          value += (b & 0x7f) << shift;
          if (!(b & 0x80)) return value;
          shift += 7;
        }
      };
      const str = () => {
        assert.ok(!(block[pos] & 0x80), 'not Huffman-coded');
        const len = int(7);
        const out = block.subarray(pos, pos + len).toString('latin1');
        pos += len;
        return out;
      };
      const evict = (room) => {
        while (r.table.length && r.size > max - room) {
          const [n, v] = r.table.pop();
          r.size -= n.length + v.length + 32;
        }
      };
      while (pos < block.length) {
        const first = block[pos];
        if (first & 0x80) {
          const index = int(7);
          const field = index < 62 ? [':status', STATIC_STATUS[0x80 | index]] : r.table[index - 62];
          assert.ok(field?.[1] !== undefined, `index ${index} names a field (${r.table.length} in the table)`);
          fields.push(field);
        } else if ((first & 0xe0) === 0x20) {
          assert.equal(fields.length, 0, 'a table size update begins a block');
          max = int(5);
          assert.ok(max <= limit, 'a table no larger than the client allows');
          evict(0);
        } else {
          const added = (first & 0xc0) === 0x40;
          const index = int(added ? 6 : 4);
          const name = index === 0 ? str() : index < 62 ? STATIC_NAMES[index] ?? `#${index}` : r.table[index - 62][0];
          const field = [name, str()];
          fields.push(field);
          if (added) {
            const size = field[0].length + field[1].length + 32;
            evict(size);
            if (size <= max) {
              r.table.unshift(field);
              r.size += size;
            }
          }
        }
      }
      return fields;
    },
  };
  return r;
}

export async function rawH2(port, { settings = [], read = true, keepBody = false, secure = false, connectionWindow = 0 } = {}) {
  const socket = secure
    ? tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca: fixturePem('ca.pem'), ALPNProtocols: ['h2'] })
    : net.connect(port, '127.0.0.1');
  const c = { socket, streams: new Map(), frames: [], closed: false, goaway: -1, received: 0, dataFrames: 0 };
  c.hpack = hpackReader(settings.find(([id]) => id === 1)?.[1]);
  const stream = (id) => {
    let st = c.streams.get(id);
    if (!st) c.streams.set(id, (st = { status: undefined, fields: [], bytes: 0, body: [], ended: false, rst: -1, headerFrames: 0 }));
    return st;
  };
  const onFrame = (f, payload) => {
    if (f.type === FT.DATA) {
      const st = stream(f.stream);
      c.dataFrames++;
      st.bytes += f.length;
      if (keepBody && payload) st.body.push(payload);
      if (f.flags & END_STREAM) st.ended = true;
      return;
    }
    c.frames.push({ type: f.type, flags: f.flags, stream: f.stream, payload });
    if (f.type === FT.HEADERS) {
      const st = stream(f.stream);
      st.headerFrames++;
      const fields = c.hpack.decode(payload);
      st.headBytes = payload.length;
      if (fields[0]?.[1] !== '100') {
        st.fields = fields;
        st.status = Number(fields[0]?.[1]);
      }
      if (f.flags & END_STREAM) st.ended = true;
    } else if (f.type === FT.RST_STREAM) {
      stream(f.stream).rst = payload.readUInt32BE(0);
    } else if (f.type === FT.GOAWAY) {
      c.goaway = payload.readUInt32BE(4);
    }
  };
  const head = Buffer.alloc(9);
  let have = 0;
  let need = -1;
  let cur = null;
  let parts = [];
  socket.on('data', (chunk) => {
    c.received += chunk.length;
    let pos = 0;
    while (pos < chunk.length) {
      if (need < 0) {
        const n = Math.min(9 - have, chunk.length - pos);
        chunk.copy(head, have, pos, pos + n);
        have += n;
        pos += n;
        if (have < 9) break;
        have = 0;
        cur = { length: head.readUIntBE(0, 3), type: head[3], flags: head[4], stream: head.readUInt32BE(5) & 0x7fffffff };
        need = cur.length;
        parts = [];
        if (need === 0) {
          need = -1;
          onFrame(cur, Buffer.alloc(0));
        }
        continue;
      }
      const n = Math.min(need, chunk.length - pos);
      if (cur.type !== FT.DATA || keepBody) parts.push(chunk.subarray(pos, pos + n));
      pos += n;
      need -= n;
      if (need === 0) {
        need = -1;
        onFrame(cur, Buffer.concat(parts));
      }
    }
  });
  socket.on('error', () => {});
  socket.on('close', () => (c.closed = true));
  if (!read) socket.pause();
  await new Promise((resolve, reject) => {
    socket.once(secure ? 'secureConnect' : 'connect', resolve);
    socket.once('error', reject);
  });
  c.send = (...buffers) => new Promise((resolve) => socket.write(Buffer.concat(buffers), () => resolve()));
  c.resume = () => socket.resume();
  c.stream = stream;
  c.bodyOf = (id) => Buffer.concat(stream(id).body).toString('latin1');
  c.field = (id, name) => stream(id).fields.find(([n]) => n === name)?.[1];
  // The response on `id` is over: END_STREAM, or a reset.
  c.done = (id, timeout = 5000) => waitFor(() => stream(id).ended || stream(id).rst >= 0, { timeout, message: `stream ${id} did not end` });
  c.destroy = () => socket.destroy();
  await c.send(
    H2_PREFACE,
    h2settings(settings),
    connectionWindow ? h2frame(FT.WINDOW_UPDATE, 0, 0, u32(connectionWindow - 65535)) : Buffer.alloc(0)
  );
  return c;
}
