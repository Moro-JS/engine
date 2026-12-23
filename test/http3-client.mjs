// HTTP/3 (RFC 9114) and QPACK (RFC 9204) for the tests, on quic-client.mjs.
//
// Written from the RFCs and not from src/http3.h: request() is a client that
// behaves, and everything it is made of can be used by itself to be one that
// does not.

import { readFileSync } from 'node:fs';
import { QuicClient, Reader, varint } from './quic-client.mjs';

export const H3 = {
  NO_ERROR: 0x100,
  GENERAL_PROTOCOL_ERROR: 0x101,
  INTERNAL_ERROR: 0x102,
  STREAM_CREATION_ERROR: 0x103,
  CLOSED_CRITICAL_STREAM: 0x104,
  FRAME_UNEXPECTED: 0x105,
  FRAME_ERROR: 0x106,
  EXCESSIVE_LOAD: 0x107,
  ID_ERROR: 0x108,
  SETTINGS_ERROR: 0x109,
  MISSING_SETTINGS: 0x10a,
  REQUEST_REJECTED: 0x10b,
  REQUEST_CANCELLED: 0x10c,
  REQUEST_INCOMPLETE: 0x10d,
  MESSAGE_ERROR: 0x10e,
  QPACK_DECOMPRESSION_FAILED: 0x200,
  QPACK_ENCODER_STREAM_ERROR: 0x201,
  QPACK_DECODER_STREAM_ERROR: 0x202,
};

export const h3frame = (type, payload = Buffer.alloc(0)) => {
  const p = Buffer.from(payload);
  return Buffer.concat([varint(type), varint(p.length), p]);
};
export const settingsFrame = settings =>
  h3frame(0x4, Buffer.concat(settings.map(([id, v]) => Buffer.concat([varint(id), varint(v)]))));

// The tables are data the RFCs give; they are read out of the sources that
// already hold them.
const source = name => readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8');
export const STATIC = [
  ...source('qpack_tables.h').split('kStaticTable[kStaticCount] = {')[1].split('};')[0].matchAll(/\{"((?:[^"\\]|\\.)*)", "((?:[^"\\]|\\.)*)"\}/g),
].map(m => [m[1], m[2]]);
const HUFFMAN = [...source('hpack_tables.h').split('kHuffman')[1].matchAll(/\{0x([0-9a-f]+), (\d+)\}/g)].map(m => [parseInt(m[1], 16), Number(m[2])]);
const decodeTree = (() => {
  const root = [];
  HUFFMAN.forEach(([code, bits], symbol) => {
    let at = root;
    for (let i = bits - 1; i > 0; i--) at = at[(code >>> i) & 1] ??= [];
    at[code & 1] = symbol;
  });
  return root;
})();
export function huffmanDecode(buf) {
  const out = [];
  let at = decodeTree;
  let ones = 0;
  for (const byte of buf) {
    for (let i = 7; i >= 0; i--) {
      const bit = (byte >> i) & 1;
      ones = bit ? ones + 1 : 8;
      at = at[bit];
      if (typeof at === 'number') {
        if (at === 256) throw new Error('EOS in a Huffman string');
        out.push(at);
        at = decodeTree;
        ones = 0;
      }
    }
  }
  if (at !== decodeTree && ones > 7) throw new Error('bad Huffman padding');
  return Buffer.from(out);
}
export function huffmanEncode(text) {
  let acc = 0n;
  let have = 0;
  const out = [];
  for (const byte of Buffer.from(text, 'latin1')) {
    const [code, bits] = HUFFMAN[byte];
    acc = (acc << BigInt(bits)) | BigInt(code);
    have += bits;
    while (have >= 8) {
      have -= 8;
      out.push(Number((acc >> BigInt(have)) & 0xffn));
    }
    acc &= (1n << BigInt(have)) - 1n;
  }
  if (have > 0) out.push(Number(((acc << BigInt(8 - have)) | ((1n << BigInt(8 - have)) - 1n)) & 0xffn));
  return Buffer.from(out);
}

export function prefixInt(value, bits, high = 0) {
  const mask = 2 ** bits - 1;
  if (value < mask) return Buffer.from([high | value]);
  const out = [high | mask];
  let v = BigInt(value) - BigInt(mask);
  while (v >= 128n) {
    out.push(Number(v & 127n) | 128);
    v >>= 7n;
  }
  out.push(Number(v));
  return Buffer.from(out);
}
function readInt(r, first, bits) {
  const mask = 2 ** bits - 1;
  let v = first & mask;
  if (v < mask) return v;
  for (let shift = 0; ; shift += 7) {
    const b = r.u8();
    v += (b & 127) * 2 ** shift;
    if ((b & 128) === 0) return v;
  }
}

const literal = (text, bits, high, huffman) => {
  const plain = Buffer.from(text, 'latin1');
  const data = huffman ? huffmanEncode(text) : plain;
  return Buffer.concat([prefixInt(data.length, bits, high | (huffman ? 1 << bits : 0)), data]);
};

/** A field section of static references and literals. `huffman` codes the literals. */
export function encodeSection(fields, { huffman = false } = {}) {
  const out = [Buffer.from([0, 0])];
  for (const [name, value] of fields) {
    const exact = STATIC.findIndex(([n, v]) => n === name && v === String(value));
    const named = STATIC.findIndex(([n]) => n === name);
    if (exact !== -1) out.push(prefixInt(exact, 6, 0xc0));
    else if (named !== -1) out.push(prefixInt(named, 4, 0x50), literal(String(value), 7, 0, huffman));
    else out.push(literal(name, 3, 0x20, huffman), literal(String(value), 7, 0, huffman));
  }
  return Buffer.concat(out);
}

/** The fields of a section that uses no dynamic table (the engine's never does). */
export function decodeSection(buf) {
  const r = new Reader(buf);
  if (r.u8() !== 0 || r.u8() !== 0) throw new Error('a section that uses the dynamic table');
  const text = (first, bits) => {
    const n = readInt(r, first, bits);
    const raw = r.bytes(n);
    return (first & (1 << bits) ? huffmanDecode(raw) : raw).toString('latin1');
  };
  const fields = [];
  while (r.left > 0) {
    const b = r.u8();
    if (b & 0x80) {
      if (!(b & 0x40)) throw new Error('dynamic reference');
      fields.push([...STATIC[readInt(r, b, 6)]]);
    } else if (b & 0x40) {
      if (!(b & 0x10)) throw new Error('dynamic name reference');
      const name = STATIC[readInt(r, b, 4)][0];
      fields.push([name, text(r.u8(), 7), (b & 0x20) !== 0]);
    } else if (b & 0x20) {
      const name = text(b, 3);
      fields.push([name, text(r.u8(), 7), (b & 0x10) !== 0]);
    } else {
      throw new Error('post-base reference');
    }
  }
  return fields;
}

/** Everything on a response stream: heads (interim ones first), body, trailers. */
export function parseResponse(data) {
  const r = new Reader(data);
  const heads = [];
  const body = [];
  let trailers = null;
  const frames = [];
  while (r.left > 0) {
    const type = r.varint();
    const payload = r.bytes(r.varint());
    frames.push([type, payload.length]);
    if (type === 0x1) {
      const fields = decodeSection(payload);
      if (body.length > 0) trailers = fields;
      else heads.push(fields);
    } else if (type === 0x0) {
      body.push(payload);
    }
  }
  const final = heads[heads.length - 1] ?? [];
  const headers = {};
  for (const [name, value] of final) {
    if (name in headers) headers[name] = [headers[name], value].flat();
    else headers[name] = value;
  }
  return {
    status: Number(headers[':status']),
    headers,
    fields: final,
    interim: heads.slice(0, -1).map(h => Number(h.find(([n]) => n === ':status')[1])),
    body: Buffer.concat(body),
    trailers,
    frames,
  };
}

export class H3Client extends QuicClient {
  static async connect(options) {
    const c = new H3Client(options);
    await c.start();
    await c.ready;
    if (options.control !== false) c.openControl(options.settings);
    return c;
  }

  /** Our control stream with its SETTINGS. */
  openControl(settings = [[0x1, 0], [0x6, 65536]]) {
    this.control = this.openUni();
    this.control.write(Buffer.concat([varint(0x0), settingsFrame(settings)]));
    return this.control;
  }
  openEncoder() {
    this.encoder = this.openUni();
    this.encoder.write(varint(0x2));
    return this.encoder;
  }
  openDecoder() {
    this.decoder = this.openUni();
    this.decoder.write(varint(0x3));
    return this.decoder;
  }

  fieldsFor({ method = 'GET', path = '/', headers = {}, authority = 'localhost', scheme = 'https' } = {}) {
    const list = Array.isArray(headers) ? headers : Object.entries(headers).flatMap(([n, v]) => (Array.isArray(v) ? v.map(x => [n, x]) : [[n, v]]));
    return [[':method', method], [':scheme', scheme], [':authority', authority], [':path', path], ...list];
  }

  /** Sends a request; resolves to parseResponse() of what came, with `reset` and `closed` when it did not end well. */
  async request(options = {}) {
    const st = this.begin(options);
    return this.response(st);
  }
  begin(options = {}) {
    const st = this.openBidi();
    const parts = [h3frame(0x1, encodeSection(options.fields ?? this.fieldsFor(options), options))];
    if (options.body !== undefined && options.body !== null) {
      const body = Buffer.from(options.body);
      const piece = options.piece ?? 16384;
      for (let at = 0; at < body.length; at += piece) parts.push(h3frame(0x0, body.subarray(at, at + piece)));
    }
    if (options.trailers) parts.push(h3frame(0x1, encodeSection(options.trailers)));
    st.write(Buffer.concat(parts), options.end ?? true);
    return st;
  }
  async response(st) {
    const how = await st.done;
    let parsed = {};
    try {
      parsed = parseResponse(how.data);
    } catch (error) {
      if (how.reset === null && !how.closed) throw error;
      parsed = { partial: how.data };
    }
    const res = { ...parsed, reset: how.reset, closed: how.closed ?? null, stream: st };
    if (!('body' in res)) {
      Object.defineProperty(res, 'body', {
        get() {
          const why = JSON.stringify({ reset: res.reset, closed: res.closed }, (k, v) => (typeof v === 'bigint' ? String(v) : v));
          throw new Error(`the response did not end: ${why}, after ${res.partial.length} bytes`);
        },
      });
    }
    return res;
  }

  /** The server's control stream so far: [[type, payload], ...]. */
  serverControl() {
    for (const st of this.peerStreams) {
      const r = new Reader(st.data);
      if (r.left === 0 || r.varint() !== 0x0) continue;
      const frames = [];
      while (r.left > 0) {
        const at = r.at;
        try {
          const type = r.varint();
          frames.push([type, Buffer.from(r.bytes(r.varint()))]);
        } catch {
          r.at = at;
          break;
        }
      }
      return frames;
    }
    return null;
  }
  serverSettings() {
    const s = this.serverControl()?.find(([type]) => type === 0x4);
    if (!s) return null;
    const r = new Reader(s[1]);
    const out = new Map();
    while (r.left > 0) out.set(r.varint(), r.varint());
    return out;
  }
  /** What the server's QPACK decoder has sent. */
  serverDecoder() {
    for (const st of this.peerStreams) {
      if (st.data[0] === 0x3) return st.data.subarray(1);
    }
    return null;
  }
}
