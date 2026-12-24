// Response bodies compressed by the engine (src/compress.h): compress(),
// respondCompressed() and respondPreparedCompressed().
//
//   - what is sent decodes, with node's zlib and Brotli, to the body it was
//     made from: every kind of body and string, every short length, lengths
//     around the size of a piece, thousands of generated bodies
//   - it is never longer than the body with what has to be around it
//   - it does not depend on the bodies compressed before it
//   - the response has the headers it was given and the length of what is
//     sent, over HTTP/1.1 (keep-alive, pipelined, HEAD) and HTTP/2
//   - false, with nothing sent, where the body would not become smaller, for
//     an encoding there is none of, and for a request that is gone
//   - it works on several threads at once, and after trimMemory()
//
// Run with: node --test

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http2 from 'node:http2';
import net from 'node:net';
import zlib from 'node:zlib';
import { Worker, isMainThread, parentPort } from 'node:worker_threads';
import { loadEngine } from './helpers.mjs';

const engine = await loadEngine();
const capable = engine?.probe?.().capabilities?.compression === true;
const skip = engine
  ? capable
    ? false
    : 'this engine binary has no compressor - suite skipped'
  : '@morojs/engine native binding not usable yet - suite skipped';

const T = { timeout: 60000 };
const GZIP = 1;
const BR = 2;
const DECODE = { [GZIP]: zlib.gunzipSync, [BR]: zlib.brotliDecompressSync };
const PIECE = 65535;

// Numbers that are the same in every run, so that a failure can be repeated.
function random(seed) {
  let s = seed >>> 0 || 1;
  const next = () => {
    s ^= s << 13;
    s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    return s;
  };
  return { below: (n) => next() % n, pick: (list) => list[next() % list.length] };
}

const WORDS = ['active', 'name', 'price', 'électronique', 'Größe', '価格', 'emoji 🎉', 'true', 'null', '\n    ', '"},{"', '","', '<td>', '&amp;'];

function records(r, n) {
  return Array.from({ length: n }, (_, id) => ({
    id,
    name: `${r.pick(['Alpha', 'Beta', 'Gamma', 'Delta'])} ${r.pick(['Widget', 'Gadget'])} ${r.below(1000)}`,
    price: r.below(100000) / 100,
    active: r.below(2) === 1,
    tags: [r.pick(['fast', 'new', 'eco']), r.pick(['sale', 'top'])],
    rating: { score: r.below(50), count: r.below(1000) },
  }));
}

function someBody(r) {
  const size = r.below(r.pick([50, 2000, 20000, 90000]));
  switch (r.below(6)) {
    case 0:
      return JSON.stringify(records(r, 1 + r.below(120)), null, r.pick([0, 0, 2]));
    case 1:
      return Buffer.from(Array.from({ length: Math.min(size, 20000) }, () => r.below(256)));
    case 2: {
      const few = 1 + r.below(8);
      return Buffer.from(Array.from({ length: Math.min(size, 20000) }, () => 97 + r.below(few)));
    }
    case 3:
      return r.pick(['x', 'ab', 'abc ', '\u00e9', '\u4e2d']).repeat(size);
    default: {
      let s = '';
      while (s.length < size) s += r.below(4) === 0 ? String(r.below(1e9)) : r.pick(WORDS);
      return s;
    }
  }
}

const bytesOf = (body) =>
  typeof body === 'string'
    ? Buffer.from(body)
    : body instanceof ArrayBuffer
      ? Buffer.from(body)
      : Buffer.from(body.buffer, body.byteOffset, body.byteLength);

function check(body, encoding) {
  const packed = engine.compress(body, encoding);
  assert.ok(packed instanceof ArrayBuffer);
  const wanted = bytesOf(body);
  const back = DECODE[encoding](Buffer.from(packed));
  assert.ok(back.equals(wanted), `a body of ${wanted.length} bytes came back different (encoding ${encoding})`);
  const pieces = Math.floor(wanted.length / PIECE) + 1;
  const around = encoding === GZIP ? 18 + 5 * pieces : 2 + 4 * pieces;
  assert.ok(packed.byteLength <= wanted.length + around, `${wanted.length} bytes became ${packed.byteLength} (encoding ${encoding})`);
  return packed;
}

function serveWith(onRequest, options) {
  const sid = engine.serve({ onRequest, onAborted() {} }, options);
  const port = engine.listen(sid, '127.0.0.1', 0);
  return { sid, port, close: () => engine.close(sid) };
}

// The responses to `bytes`, until there are `count` of them. `bodyless` for
// answers to HEAD.
function exchange(port, bytes, count, bodyless = false) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1', () => sock.write(bytes, 'latin1'));
    let buf = Buffer.alloc(0);
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      const all = [];
      let at = 0;
      for (;;) {
        const end = buf.indexOf('\r\n\r\n', at);
        if (end === -1) break;
        const [line, ...lines] = buf.toString('latin1', at, end).split('\r\n');
        const headers = Object.fromEntries(lines.map((l) => [l.slice(0, l.indexOf(':')).toLowerCase(), l.slice(l.indexOf(':') + 1).trim()]));
        const length = bodyless ? 0 : Number(headers['content-length'] ?? 0);
        if (buf.length < end + 4 + length) break;
        all.push({ status: Number(line.split(' ')[1]), headers, body: buf.subarray(end + 4, end + 4 + length) });
        at = end + 4 + length;
      }
      if (all.length < count) return;
      sock.destroy();
      resolve(all);
    });
    sock.on('error', reject);
    sock.setTimeout(10000, () => reject(new Error(`timeout after ${buf.length} bytes`)));
  });
}
const get = (path, method = 'GET') => `${method} ${path} HTTP/1.1\r\nHost: x\r\n\r\n`;

if (!isMainThread) {
  // One of several threads: compresses its own bodies and says what is wrong.
  const r = random(7000 + Number(process.env.COMPRESS_TEST_THREAD ?? 0));
  try {
    for (let i = 0; i < 400; i++) check(someBody(r), r.pick([GZIP, BR]));
    parentPort.postMessage('ok');
  } catch (err) {
    parentPort.postMessage(String(err));
  }
} else {
  describe('compress(): what it makes', { skip }, () => {
    const r = random(1);
    const text = JSON.stringify(records(r, 1500));

    it('decodes to the body, for every kind of body', T, () => {
      const bytes = Buffer.from(text.slice(0, 5000));
      const kinds = {
        ascii: text.slice(0, 5000),
        'latin-1': 'Größe: 12 café '.repeat(300),
        'two-byte': '価格とサイズ, "price": 12, '.repeat(200),
        emoji: 'done 🎉 and a pair 👩‍👩‍👧 '.repeat(200),
        'half of a pair': `broken \ud83c and \udf89 `.repeat(100),
        'a string of two': text.slice(0, 3000) + 'é'.repeat(100) + text.slice(0, 3000),
        Buffer: bytes,
        Uint8Array: new Uint8Array(bytes),
        'a view into a buffer': new Uint8Array(bytes.buffer, bytes.byteOffset + 7, 3001),
        DataView: new DataView(bytes.buffer, bytes.byteOffset + 3, 2000),
        ArrayBuffer: new Uint8Array(bytes).buffer,
        Uint16Array: new Uint16Array(new Uint8Array(bytes).buffer, 2, 700),
      };
      for (const [name, body] of Object.entries(kinds))
        for (const encoding of [GZIP, BR]) {
          const packed = check(body, encoding);
          assert.ok(packed.byteLength < bytesOf(body).length, `${name} did not become smaller`);
        }
    });

    it('decodes at every length up to 600, and around the size of a piece', T, () => {
      const noise = Buffer.from(Array.from({ length: 140000 }, () => r.below(256)));
      const plain = Buffer.from(text);
      for (const encoding of [GZIP, BR]) {
        for (let n = 0; n <= 600; n++) {
          check(plain.subarray(0, n), encoding);
          check(noise.subarray(0, n), encoding);
          check('a'.repeat(n), encoding);
        }
        for (const n of [PIECE, 2 * PIECE])
          for (let d = -6; d <= 6; d++) {
            check(plain.subarray(0, n + d), encoding);
            check(noise.subarray(0, n + d), encoding);
            check(' '.repeat(n + d), encoding);
          }
        check('0123456789'.repeat(100000), encoding);
      }
    });

    it('decodes for three thousand generated bodies', T, () => {
      const many = random(20261224);
      for (let i = 0; i < 1500; i++) {
        const body = someBody(many);
        check(body, GZIP);
        check(body, BR);
      }
    });

    it('decodes where the rarest bytes, with the longest codewords, are side by side', T, () => {
      const some = random(9);
      for (let round = 0; round < 5; round++) {
        // Half of it spread over 128 values, so that there is little to
        // repeat; of the rest each value is half as frequent as the last.
        const bytes = Array.from({ length: 32000 }, () => 128 + some.below(128));
        for (let many = 16384, value = 1; many >= 1; many /= 2, value++) for (let i = 0; i < many; i++) bytes.push(value);
        for (let i = bytes.length; i > 1; i--) {
          const j = some.below(i);
          [bytes[i - 1], bytes[j]] = [bytes[j], bytes[i - 1]];
        }
        bytes.splice(bytes.length / 2, 0, ...Buffer.from('stuvwxyz'));
        for (const encoding of [GZIP, BR]) check(Buffer.from(bytes), encoding);
      }
    });

    it('decodes whichever decoder reads it, in one go or byte by byte', T, async () => {
      const body = Buffer.from(text.slice(0, 20000));
      for (const [encoding, make] of [
        [GZIP, zlib.createGunzip],
        [BR, zlib.createBrotliDecompress],
      ]) {
        const packed = Buffer.from(engine.compress(body, encoding));
        const stream = make();
        const parts = [];
        stream.on('data', (d) => parts.push(d));
        const ended = new Promise((resolve, reject) => stream.on('end', resolve).on('error', reject));
        for (const byte of packed) stream.write(Buffer.from([byte]));
        stream.end();
        await ended;
        assert.ok(Buffer.concat(parts).equals(body));
      }
    });

    it('is as small as the fast settings of zlib and Brotli', T, () => {
      const bodies = Array.from({ length: 40 }, () => JSON.stringify(records(r, 25 + r.below(40))));
      const sum = (f) => bodies.reduce((n, b) => n + f(Buffer.from(b)), 0);
      const quality = { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 3 } };
      const gzip = sum((b) => engine.compress(b, GZIP).byteLength);
      const gzip3 = sum((b) => zlib.gzipSync(b, { level: 3 }).length);
      const br = sum((b) => engine.compress(b, BR).byteLength);
      const br3 = sum((b) => zlib.brotliCompressSync(b, quality).length);
      assert.ok(gzip <= gzip3, `gzip: ${gzip}, zlib's level 3 ${gzip3}`);
      assert.ok(br <= br3 * 1.01, `br: ${br}, Brotli's quality 3 ${br3}`);
      assert.ok(br < gzip);
    });

    it('does not depend on what was compressed before', T, () => {
      const body = JSON.stringify(records(random(5), 40));
      const others = random(6);
      for (const encoding of [GZIP, BR]) {
        const first = Buffer.from(engine.compress(body, encoding));
        for (let i = 0; i < 30; i++) {
          engine.compress(someBody(others), others.pick([GZIP, BR]));
          assert.ok(Buffer.from(engine.compress(body, encoding)).equals(first));
        }
      }
    });

    it('has the length and the checksum of the body in gzip', () => {
      const body = Buffer.from(text.slice(0, 3000));
      const packed = Buffer.from(engine.compress(body, GZIP));
      assert.equal(packed.readUInt32LE(packed.length - 4), 3000);
      // zlib.crc32() is there from Node 22.2 on; what gzip writes, everywhere.
      const theirs = zlib.gzipSync(body);
      assert.equal(packed.readUInt32LE(packed.length - 8), theirs.readUInt32LE(theirs.length - 8));
    });

    it('is undefined for what is no body and for encodings there are none of', () => {
      for (const body of [undefined, null, 12, {}, true]) assert.equal(engine.compress(body, GZIP), undefined);
      for (const encoding of [0, 3, -1, undefined, null, 'gzip', {}, NaN]) assert.equal(engine.compress('body', encoding), undefined);
      assert.equal(engine.compress(), undefined);
      assert.equal(zlib.gunzipSync(Buffer.from(engine.compress('', GZIP))).length, 0);
      assert.equal(zlib.brotliDecompressSync(Buffer.from(engine.compress('', BR))).length, 0);
    });

    it('works again after trimMemory()', () => {
      check(text, BR);
      engine.trimMemory();
      check(text, BR);
      check('', GZIP);
    });

    it('works on several threads at once', T, async () => {
      const said = await Promise.all(
        Array.from(
          { length: 4 },
          (_, i) =>
            new Promise((resolve, reject) => {
              const worker = new Worker(new URL(import.meta.url), { env: { ...process.env, COMPRESS_TEST_THREAD: String(i) } });
              worker.on('message', resolve).on('error', reject);
            })
        )
      );
      assert.deepEqual(said, ['ok', 'ok', 'ok', 'ok']);
    });
  });

  describe('responses with a compressed body', { skip }, () => {
    const body = JSON.stringify({ items: records(random(3), 50) });
    const small = '{"ok":true}';
    // What each path answers with. `sent` is what the calls returned.
    function server(options, sent = {}) {
      const templates = {};
      const s = serveWith((reqId, _method, path) => {
        const headers = (encoding) => ['content-type', 'application/json', 'content-encoding', encoding, 'vary', 'Accept-Encoding'];
        switch (path) {
          case '/prepared-gzip':
            sent[path] = engine.respondPreparedCompressed(reqId, templates.gzip, body, GZIP);
            break;
          case '/prepared-br':
            sent[path] = engine.respondPreparedCompressed(reqId, templates.br, body, BR);
            break;
          case '/buffer-br':
            sent[path] = engine.respondPreparedCompressed(reqId, templates.br, Buffer.from(body), BR);
            break;
          case '/gzip':
            sent[path] = engine.respondCompressed(reqId, 201, [...headers('gzip'), 'x-mine', 'a'], body, GZIP);
            break;
          case '/length':
            sent[path] = engine.respondCompressed(reqId, 200, [...headers('br'), 'Content-Length', String(body.length)], body, BR);
            break;
          case '/bare':
            sent[path] = engine.respondCompressed(reqId, 200, null, body, BR);
            break;
          case '/small':
            sent[path] = engine.respondPreparedCompressed(reqId, templates.br, small, BR) || engine.respondCompressed(reqId, 200, headers('gzip'), small, GZIP);
            engine.respond(reqId, 200, ['content-type', 'application/json'], small);
            break;
          case '/nothing':
            sent[path] =
              engine.respondPreparedCompressed(reqId, templates.br, '', BR) ||
              engine.respondPreparedCompressed(reqId, templates.br, undefined, BR) ||
              engine.respondPreparedCompressed(reqId, templates.br, body, 0) ||
              engine.respondPreparedCompressed(reqId, templates.br, body) ||
              engine.respondCompressed(reqId, 200, null, null, GZIP) ||
              engine.respondCompressed(reqId, 200, null, body, 9);
            engine.respond(reqId, 204, null, null);
            break;
          case '/no-template':
            sent[path] = engine.respondPreparedCompressed(reqId, 4711, body, BR);
            break;
          default:
            engine.respond(reqId, 404, null, 'no such path');
        }
      }, options);
      templates.gzip = engine.prepareResponse(s.sid, 200, ['content-type', 'application/json', 'content-encoding', 'gzip', 'vary', 'Accept-Encoding']);
      templates.br = engine.prepareResponse(s.sid, 200, ['content-type', 'application/json', 'content-encoding', 'br', 'vary', 'Accept-Encoding']);
      return s;
    }

    it('carries the headers it was given and the length of what is sent', T, async () => {
      const sent = {};
      const s = server({}, sent);
      try {
        const paths = ['/prepared-gzip', '/prepared-br', '/buffer-br', '/gzip', '/length', '/bare'];
        // Pipelined on one connection: every response has to end where it says.
        const all = await exchange(s.port, paths.map((p) => get(p)).join(''), paths.length);
        const statuses = [200, 200, 200, 201, 200, 200];
        const encodings = ['gzip', 'br', 'br', 'gzip', 'br', undefined];
        all.forEach((res, i) => {
          assert.equal(sent[paths[i]], true, paths[i]);
          assert.equal(res.status, statuses[i], paths[i]);
          assert.equal(res.headers['content-encoding'], encodings[i], paths[i]);
          assert.equal(Number(res.headers['content-length']), res.body.length, paths[i]);
          assert.ok(res.body.length < body.length / 3, paths[i]);
          const decoded = (encodings[i] === 'gzip' ? zlib.gunzipSync : zlib.brotliDecompressSync)(res.body);
          assert.equal(decoded.toString(), body, paths[i]);
          if (paths[i] !== '/bare') assert.equal(res.headers.vary, 'Accept-Encoding');
        });
        assert.equal(all[3].headers['x-mine'], 'a');
      } finally {
        s.close();
      }
    });

    it('returns false and sends nothing where there is nothing to gain', T, async () => {
      const sent = {};
      const s = server({}, sent);
      try {
        const [one, two, three] = await exchange(s.port, get('/small') + get('/nothing') + get('/prepared-br'), 3);
        assert.equal(sent['/small'], false);
        assert.equal(one.headers['content-encoding'], undefined);
        assert.equal(one.body.toString(), small);
        assert.equal(sent['/nothing'], false);
        assert.equal(two.status, 204);
        assert.equal(zlib.brotliDecompressSync(three.body).toString(), body);
      } finally {
        s.close();
      }
    });

    it('answers 500 for a template there is none of, as respondPrepared() does', T, async () => {
      const s = server({});
      try {
        const [bad, good] = await exchange(s.port, get('/no-template') + get('/prepared-br'), 2);
        assert.equal(bad.status, 500);
        assert.equal(bad.body.length, 0);
        assert.equal(good.status, 200);
      } finally {
        s.close();
      }
    });

    it('says how long the body would be to HEAD', T, async () => {
      const s = server({});
      try {
        const [full] = await exchange(s.port, get('/prepared-br'), 1);
        const [head] = await exchange(s.port, get('/prepared-br', 'HEAD'), 1, true);
        assert.equal(head.status, 200);
        assert.equal(head.headers['content-encoding'], 'br');
        assert.equal(head.headers['content-length'], full.headers['content-length']);
      } finally {
        s.close();
      }
    });

    it('goes over HTTP/2 like any other body', T, async () => {
      const s = server({ http2: true });
      const session = http2.connect(`http://127.0.0.1:${s.port}`);
      try {
        const answers = await Promise.all(
          ['/prepared-gzip', '/prepared-br', '/gzip', '/length'].map(
            (path) =>
              new Promise((resolve, reject) => {
                const stream = session.request({ ':path': path });
                const parts = [];
                let headers;
                stream.on('response', (h) => (headers = h));
                stream.on('data', (d) => parts.push(d));
                stream.on('end', () => resolve([headers, Buffer.concat(parts)]));
                stream.on('error', reject);
              })
          )
        );
        for (const [headers, packed] of answers) {
          assert.equal(Number(headers['content-length']), packed.length);
          const decode = headers['content-encoding'] === 'gzip' ? zlib.gunzipSync : zlib.brotliDecompressSync;
          assert.equal(decode(packed).toString(), body);
        }
      } finally {
        session.destroy();
        s.close();
      }
    });

    it('is false for a request that is gone', T, async () => {
      let late;
      const done = new Promise((resolve) => {
        const s = serveWith((reqId) => {
          engine.respond(reqId, 200, null, 'first');
          late = [engine.respondCompressed(reqId, 200, null, body, BR), engine.respondPreparedCompressed(reqId, 1, body, GZIP), engine.respondCompressed(4000000000, 200, null, body, BR)];
          setImmediate(() => resolve(s));
        }, {});
        exchange(s.port, get('/'), 1).then(([res]) => assert.equal(res.body.toString(), 'first'), assert.fail);
      });
      const s = await done;
      assert.deepEqual(late, [false, false, false]);
      s.close();
    });
  });
}
