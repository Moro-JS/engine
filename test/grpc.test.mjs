// gRPC, end to end (docs/API.md, "gRPC"): which requests are calls, how their
// messages reach the application - whole, or as they come, no faster than it
// takes them - and what the client gets back, trailers and all. The clients
// are node:http2, frames written by hand where a real client would not send
// them, and the suite's own HTTP/3 client. (That other implementations of gRPC
// understand the result is tested where there are services: in MoroJS, against
// grpc-js.)

import { describe, it, before, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import http2 from 'node:http2';
import net from 'node:net';
import { once } from 'node:events';
import { loadEngine, rawRequest, waitFor, delay } from './helpers.mjs';
import { sslFileOptions, fixturePem } from './tls-helpers.mjs';
import { FT, END_STREAM, END_HEADERS, u32, h2frame, hpackBlock, requestFields, rawH2 } from './h2-client.mjs';
import { H3Client, encodeSection, h3frame } from './http3-client.mjs';

const T = { timeout: Number(process.env.MORO_TEST_LIMIT_MS ?? 30000) };
const CALL = 8;
const TYPE = ['content-type', 'application/grpc'];

/** A message and its prefix. */
const framed = (body, compressed = 0) => {
  const b = Buffer.from(body);
  const head = Buffer.alloc(5);
  head[0] = compressed;
  head.writeUInt32BE(b.length, 1);
  return Buffer.concat([head, b]);
};
/** The messages of a run of them, as text. */
const split = (bytes) => {
  const out = [];
  for (let at = 0; at < bytes.length; ) {
    const n = bytes.readUInt32BE(at + 1);
    assert.ok(at + 5 + n <= bytes.length, 'a whole message');
    out.push(bytes.subarray(at + 5, at + 5 + n).toString('latin1'));
    at += 5 + n;
  }
  return out;
};

describe('gRPC', () => {
  let engine;
  const open = [];
  before(async () => {
    engine = await loadEngine();
  });
  afterEach(() => {
    for (const close of open.splice(0)) close();
  });

  // A server of calls. `onCall(call)` is given what came with it; HTTP requests
  // are answered with their method index.
  function serve(onCall, { streaming = [], batch = false, ...options } = {}) {
    const calls = new Map();
    const log = { aborted: [], requests: [], readable: 0, writable: 0 };
    let inbox;
    let chunk;
    const renew = () => {
      inbox = engine.getGrpcInbox(id);
      chunk = Buffer.from(inbox.chunk);
      log.chunks = (log.chunks ?? 0) + 1;
    };
    const taken = (at, retry) => {
      if (at === -3) {
        renew();
        at = retry();
      }
      if (at === -2) return null;
      const [size, head, flags, timeout, encoding, accepts, tooLong] = inbox.info;
      const bytes = at === -1 ? Buffer.from(engine.grpcTake(id) ?? new ArrayBuffer(0)) : chunk.subarray(at, at + size + head);
      return {
        where: at === -1 ? 'its own buffer' : 'the chunk',
        bytes: bytes.subarray(0, size),
        head: Object.fromEntries(
          bytes.subarray(size, size + head).toString('latin1').split('\n').slice(0, -1).map((line) => {
            const colon = line.indexOf(':', 1);
            return [line.slice(0, colon), line.slice(colon + 1)];
          })
        ),
        ended: (flags & 1) !== 0,
        timeout: flags & 4 ? 'invalid' : flags & 2 ? timeout : null,
        truncated: (flags & 8) !== 0,
        encoding,
        accepts,
        tooLong,
      };
    };
    const one = (reqId, methodIdx, path) => {
      log.requests.push([methodIdx, path]);
      if (methodIdx !== CALL) {
        engine.respond(reqId, 200, ['content-type', 'text/plain'], String(methodIdx));
        return;
      }
      const call = {
        reqId,
        path,
        server: { headId, okId },
        read: () => taken(engine.grpcRead(reqId), () => engine.grpcRead(reqId)),
        writable: () => new Promise((resolve) => (call.onWritable = resolve)),
        reply: (body, compressed) => engine.grpcRespond(reqId, headId, body, okId, compressed),
        fail: (code, message) => engine.endWithTrailers(reqId, [...TYPE, 'grpc-status', String(code), 'grpc-message', message]),
      };
      calls.set(reqId, call);
      onCall(call, taken(engine.grpcOpen(reqId), () => engine.grpcOpen(reqId)));
    };
    let buffers;
    const id = engine.serve(
      {
        onRequest: one,
        ...(batch
          ? {
              onRequestBatch(count) {
                const { descriptors: d, control, paths } = buffers;
                for (let i = 0; ; ) {
                  one(d[3 * i], d[3 * i + 1], paths[d[3 * i + 2]]);
                  const next = control[0];
                  if (next === i) return i + 1;
                  if (next >= count) return count;
                  i = next;
                }
              },
            }
          : {}),
        onReadable: (reqId) => {
          log.readable++;
          calls.get(reqId)?.onReadable?.();
        },
        onWritable: (reqId) => {
          log.writable++;
          calls.get(reqId)?.onWritable?.();
        },
        onAborted: (reqId) => {
          log.aborted.push(calls.get(reqId)?.path);
          calls.get(reqId)?.onAborted?.();
        },
      },
      { http2: true, grpc: true, ...options }
    );
    if (batch) buffers = engine.getBatchBuffers(id);
    renew();
    const headId = engine.prepareResponse(id, 200, TYPE);
    const okId = engine.prepareResponse(id, 200, ['grpc-status', '0']);
    for (const path of streaming) engine.setGrpcStreaming(id, path);
    const port = engine.listen(id, '127.0.0.1', 0);
    let closed = false;
    const close = () => {
      if (!closed) engine.close(id);
      closed = true;
    };
    open.push(close);
    return { id, port, log, headId, okId, close, connect: (options) => connect(port, options) };
  }

  function connect(port, { secure = false, ...options } = {}) {
    const session = secure
      ? http2.connect(`https://localhost:${port}`, { ca: fixturePem('ca.pem'), ...options })
      : http2.connect(`http://127.0.0.1:${port}`, options);
    session.on('error', () => {});
    open.push(() => session.destroy());
    return session;
  }

  // A call from node:http2: { head, messages, status, message, trailers, onlyHead }
  function call(session, path, body, headers = {}) {
    const stream = session.request({ ':method': 'POST', ':path': path, 'content-type': 'application/grpc', te: 'trailers', ...headers });
    const result = new Promise((resolve, reject) => {
      const parts = [];
      let head;
      let trailers = {};
      stream.on('response', (h, flags) => {
        head = h;
        head.last = (flags & END_STREAM) !== 0;
      });
      stream.on('trailers', (t) => (trailers = t));
      stream.on('data', (d) => parts.push(d));
      stream.on('error', reject);
      stream.on('close', () => reject(new Error('closed without an answer')));
      stream.on('end', () => {
        if (!head) return; // (given up before there was an answer: 'error' or 'close')
        const said = head.last ? head : trailers;
        resolve({ head, trailers, bytes: Buffer.concat(parts), status: said['grpc-status'], message: said['grpc-message'], onlyHead: head.last });
      });
    });
    result.catch(() => {});
    if (body !== undefined) stream.end(body);
    return { stream, result };
  }

  it('is advertised', T, () => {
    const { capabilities } = engine.probe();
    assert.equal(capabilities.grpc, true);
    assert.equal(capabilities.trailers, true);
  });

  for (const secure of [false, true]) {
    it(`a call with one message, over ${secure ? 'TLS' : 'cleartext'}: head, message, trailers`, T, async () => {
      let seen;
      const server = serve(
        (c, got) => {
          seen = { path: c.path, ...got, bytes: got.bytes.toString('latin1') };
          c.reply(`hello ${split(got.bytes)[0]}`);
        },
        secure ? { ssl: sslFileOptions() } : {}
      );
      const session = server.connect({ secure });
      const { result } = call(session, '/pkg.Service/Method', framed('world'), {
        'x-one': 'a value: with colons',
        'grpc-accept-encoding': 'identity, gzip,deflate',
      });
      const got = await result;
      assert.equal(got.head[':status'], 200);
      assert.equal(got.head['content-type'], 'application/grpc');
      assert.deepEqual(Object.keys(got.head).sort(), [':status', 'content-type', 'last'], 'its head has what it was given, and no length or date');
      assert.deepEqual(split(got.bytes), ['hello world']);
      assert.equal(got.status, '0');
      assert.equal(got.onlyHead, false);

      assert.equal(seen.path, '/pkg.Service/Method');
      assert.equal(seen.bytes, framed('world').toString('latin1'));
      assert.equal(seen.ended, true);
      assert.equal(seen.timeout, null);
      assert.equal(seen.encoding, 0);
      assert.equal(seen.accepts, 3);
      assert.equal(seen.head['x-one'], 'a value: with colons');
      assert.equal(seen.head['content-type'], 'application/grpc');
      assert.equal(seen.head[':peer'], `127.0.0.1:${session.socket.localPort}`);
    });
  }

  it('is a POST with the content type of gRPC, on HTTP/2, where the server takes calls', T, async () => {
    const server = serve((c) => c.reply(''));
    const session = server.connect();
    const answer = async (headers) => {
      const { result } = call(session, '/x', framed('m'), headers);
      const { status, bytes } = await result;
      return status === '0' ? 'call' : bytes.toString();
    };
    for (const type of ['application/grpc', 'application/grpc+proto', 'application/grpc+json', 'Application/gRPC', 'application/grpc;x=1']) {
      assert.equal(await answer({ 'content-type': type }), 'call', type);
    }
    for (const type of ['application/grpc-web', 'application/grpc-web+proto', 'application/grpcx', 'application/gr', 'application/json', '']) {
      assert.equal(await answer({ 'content-type': type }), '1', type || 'none');
    }
    assert.equal(await answer({ ':method': 'PUT' }), '2');
    const h1 = await rawRequest(server.port, 'POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n', { expectClose: true });
    assert.match(h1, /\r\n\r\n1$/, 'over HTTP/1.1 it is a POST');

    const plain = serve(() => assert.fail('no calls here'), { grpc: false });
    const { result } = call(plain.connect(), '/x', framed('m'));
    assert.equal((await result).bytes.toString(), '1', 'and so it is on a server that was not asked to take calls');
  });

  it('tells the timeout of a call, whatever its unit', T, async () => {
    const seen = [];
    const server = serve((c, got) => {
      seen.push(got.timeout);
      c.reply('');
    });
    const session = server.connect();
    const values = {
      '1H': 3600000, '2M': 120000, '3S': 3000, '4m': 4, '5000u': 5, '1u': 1, '1n': 1, '1000001n': 2, '0S': 0, '99999999H': 4294967295,
      '': 'invalid', S: 'invalid', 5: 'invalid', '123456789m': 'invalid', '5 S': 'invalid', '-5S': 'invalid', '5x': 'invalid', '5SS': 'invalid',
    };
    for (const [value, want] of Object.entries(values)) {
      await call(session, '/t', framed(''), { 'grpc-timeout': value }).result;
      assert.equal(seen.pop(), want, `grpc-timeout: "${value}"`);
    }
  });

  it('tells the compression of its messages', T, async () => {
    const seen = [];
    const server = serve((c, got) => {
      seen.push([got.encoding, got.accepts, got.bytes[0]]);
      c.reply('packed', true);
    });
    const session = server.connect();
    for (const [encoding, accept, want] of [
      ['identity', '', [0, 0, 1]],
      ['gzip', 'gzip', [1, 1, 1]],
      ['deflate', 'br, deflate', [2, 2, 1]],
      ['snappy', 'snappy', [3, 0, 1]],
    ]) {
      const { bytes } = await call(session, '/c', framed('x', 1), { 'grpc-encoding': encoding, 'grpc-accept-encoding': accept }).result;
      assert.deepEqual(seen.pop(), want, encoding);
      assert.equal(bytes[0], 1, 'an answer that is compressed says so');
    }
  });

  it('a message of any length, in any number of pieces', T, async () => {
    const where = new Set();
    const server = serve((c, got) => {
      where.add(got.where);
      assert.equal(got.ended, true);
      c.reply(got.bytes.subarray(5));
    });
    const session = server.connect();
    for (const size of [0, 1, 3000, 5000, 16379, 16380, 70000, 4 * 1024 * 1024]) {
      const body = Buffer.alloc(size, size);
      const { bytes, status } = await call(session, '/m', framed(body)).result;
      assert.equal(status, '0');
      assert.ok(bytes.equals(framed(body)), `${size} bytes`);
    }
    assert.deepEqual([...where].sort(), ['its own buffer', 'the chunk']);
    // Byte by byte: the prefix itself is in pieces
    const { stream, result } = call(session, '/m');
    for (const byte of framed('in pieces')) {
      stream.write(Buffer.from([byte]));
      await delay(1);
    }
    stream.end();
    assert.deepEqual(split((await result).bytes), ['in pieces']);
  });

  it('a message stays what it was while others come', T, async () => {
    const kept = [];
    const server = serve((c, got) => {
      kept.push([split(got.bytes)[0], got.bytes.subarray(5)]);
      c.reply('');
    });
    const session = server.connect();
    const calls = [];
    for (let i = 0; i < 1000; i++) calls.push(call(session, '/k', framed(`message ${i} ${'x'.repeat(i % 700)}`)).result);
    await Promise.all(calls);
    assert.ok(server.log.chunks > 10, `${server.log.chunks} chunks`);
    for (const [text, view] of kept) assert.equal(view.toString('latin1'), text);
    assert.equal(new Set(kept.map(([text]) => text)).size, 1000);
  });

  it('batches hold calls and requests alike', T, async () => {
    const server = serve((c, got) => c.reply(split(got.bytes)[0]), { batch: true });
    const session = server.connect();
    const all = [];
    for (let i = 0; i < 400; i++) all.push(i % 3 === 0 ? call(session, '/http', 'x', { 'content-type': 'text/plain' }).result : call(session, '/b', framed(`n${i}`)).result);
    (await Promise.all(all)).forEach((got, i) => {
      if (i % 3 === 0) assert.equal(got.bytes.toString(), '1');
      else assert.deepEqual([split(got.bytes)[0], got.status], [`n${i}`, '0']);
    });
  });

  describe('a message that is too long', () => {
    const over = (length) => ({ status: '8', message: `Received message larger than max (${length} vs 1000)` });

    it('is refused by its prefix, before it has come, and the connection goes on', T, async () => {
      const server = serve((c, got) => c.reply(got.bytes.subarray(5)), { grpc: { maxMessageSize: 1000 } });
      const session = server.connect();
      const { stream, result } = call(session, '/l');
      stream.write(framed(Buffer.alloc(100000)).subarray(0, 20)); // and no more
      const { status, message, onlyHead } = await result;
      assert.deepEqual({ status, message }, over(100000));
      assert.equal(onlyHead, true);
      assert.equal((await call(session, '/l', framed(Buffer.alloc(1000))).result).bytes.length, 1005, 'the longest there may be');
      assert.equal((await call(session, '/l', framed(Buffer.alloc(1001))).result).status, '8', 'and one byte more');
      assert.deepEqual(server.log.requests.length, 1, 'only the one was handed over');
    });

    it('is refused by the length the request declares', T, async () => {
      const server = serve(() => assert.fail('not handed over'), { grpc: { maxMessageSize: 1000 } });
      const { status, message } = await call(server.connect(), '/l', undefined, { 'content-length': '5005' }).result;
      assert.deepEqual({ status, message }, over(5000));
    });

    it('by a limit of its own: maxBodySize is for requests', T, async () => {
      const server = serve((c, got) => c.reply(String(got.bytes.length)), { maxBodySize: 100, grpc: { maxMessageSize: 100000 } });
      const session = server.connect();
      assert.deepEqual(split((await call(session, '/l', framed(Buffer.alloc(50000))).result).bytes), ['50005']);
      assert.deepEqual(split((await call(session, '/l', framed(Buffer.alloc(50000)), { 'content-length': '50005' }).result).bytes), ['50005']);
      const request = (headers) => call(session, '/r', Buffer.alloc(101), { 'content-type': 'text/plain', ...headers }).result;
      assert.equal((await request()).head[':status'], 413);
      assert.equal((await request({ 'content-length': '101' })).head[':status'], 413);
      assert.equal((await call(session, '/r', Buffer.alloc(100), { 'content-type': 'text/plain' }).result).head[':status'], 200);
    });
  });

  describe('a method whose messages are taken as they come', () => {
    const streaming = ['/s/Up', '/s/Both'];

    it('is handed over with its head, and told of the rest', T, async () => {
      const got = [];
      const server = serve(
        (c, first) => {
          got.push(['head', split(first.bytes), first.ended]);
          c.onReadable = () => {
            const more = c.read();
            got.push([split(more.bytes), more.ended]);
            assert.deepEqual(more.head, {});
            if (more.ended) c.reply('all');
          };
        },
        { streaming }
      );
      const { stream, result } = call(server.connect(), '/s/Up');
      await waitFor(() => got.length === 1);
      stream.write(framed('a'));
      await waitFor(() => got.length === 2);
      stream.write(Buffer.concat([framed('b'), framed('c'), framed('d').subarray(0, 3)]));
      await waitFor(() => got.length === 3);
      stream.write(framed('d').subarray(3)); // the rest of one that had begun
      await waitFor(() => got.length === 4);
      stream.end();
      assert.deepEqual(split((await result).bytes), ['all']);
      assert.deepEqual(got, [['head', [], false], [['a'], false], [['b', 'c'], false], [['d'], false], [[], true]]);
    });

    it('is told once of what it has not taken', T, async () => {
      let c1;
      const server = serve((c) => (c1 = c), { streaming });
      const { stream, result } = call(server.connect(), '/s/Up');
      stream.write(framed('1'));
      await waitFor(() => server.log.readable === 1 || c1?.read()?.bytes.length);
      const told = server.log.readable;
      if (told) c1.read();
      for (const n of ['2', '3', '4']) {
        stream.write(framed(n));
        await delay(20);
      }
      assert.equal(server.log.readable, told + 1, 'of the second, and not of the two behind it');
      assert.deepEqual(split(c1.read().bytes), ['2', '3', '4']);
      assert.equal(c1.read().bytes.length, 0);
      stream.write(framed('5'));
      await waitFor(() => server.log.readable === told + 2);
      stream.end();
      await waitFor(() => server.log.readable === told + 3); // the end is news, taken or not
      const last = c1.read();
      assert.deepEqual([split(last.bytes), last.ended], [['5'], true]);
      c1.reply('');
      await result;
    });

    it('holds a client that sends faster than the application reads, and only that call', T, async () => {
      let slow;
      const server = serve(
        (c, got) => {
          if (c.path === '/s/Up') slow = c;
          else c.reply(got.bytes.subarray(5));
        },
        { streaming, http2: { initialWindowSize: 100000 } }
      );
      const session = server.connect();
      const { stream, result } = call(session, '/s/Up');
      let sent = 0;
      for (let i = 0; i < 100; i++) stream.write(framed(Buffer.alloc(9995, i)), () => (sent += 10000));
      await delay(200);
      assert.ok(sent <= 120000, `${sent} bytes went out into a window of 100,000`);
      // Others are not held up by it
      assert.equal((await call(session, '/u', framed('quick')).result).status, '0');
      let read = 0;
      let turn = 0;
      slow.onReadable = () => {
        for (;;) {
          const more = slow.read();
          for (let at = 0; at < more.bytes.length; at += 10000) {
            assert.equal(more.bytes.readUInt32BE(at + 1), 9995);
            assert.equal(more.bytes[at + 5], turn);
            assert.equal(more.bytes[at + 9999], turn++);
          }
          read += more.bytes.length;
          if (more.ended) return slow.reply('done');
          if (more.bytes.length === 0) return undefined;
        }
      };
      stream.end();
      slow.onReadable();
      assert.deepEqual(split((await result).bytes), ['done']);
      assert.equal(read, 1000000);
    });

    it('takes a message that is longer than its window', T, async () => {
      const got = [];
      const server = serve(
        (c, first) => {
          const take = (more) => {
            if (more.bytes.length) got.push(more.bytes.length);
            if (more.ended) c.reply('');
          };
          c.onReadable = () => take(c.read());
          take(first);
        },
        { streaming, http2: { initialWindowSize: 65536 } }
      );
      const { stream, result } = call(server.connect(), '/s/Up');
      stream.write(framed(Buffer.alloc(3000000)));
      stream.write(framed('next'));
      stream.end();
      assert.equal((await result).status, '0');
      assert.equal(got.reduce((a, b) => a + b, 0), 3000005 + 9);
    });

    it('says where one ended: between messages, or in the middle of one, or too long', T, async () => {
      const ends = [];
      const server = serve(
        (c, first) => {
          const texts = [];
          const take = (more) => {
            texts.push(...split(more.bytes));
            if (more.ended || more.tooLong) {
              ends.push([texts, more.ended, more.truncated, more.tooLong]);
              c.onReadable = null;
              c.fail(3, 'seen');
            }
          };
          c.onReadable = () => take(c.read());
          take(first);
        },
        { streaming, grpc: { maxMessageSize: 100 } }
      );
      const session = server.connect();
      const send = async (body) => {
        const { status, message } = await call(session, '/s/Up', body).result;
        assert.deepEqual([status, message], ['3', 'seen']);
        return ends.pop();
      };
      assert.deepEqual(await send(''), [[], true, false, 0]);
      assert.deepEqual(await send(framed('a')), [['a'], true, false, 0]);
      assert.deepEqual(await send(Buffer.concat([framed('a'), framed('bcd').subarray(0, 6)])), [['a'], true, true, 0]);
      assert.deepEqual(await send(Buffer.concat([framed('a'), framed(Buffer.alloc(101)), framed('b')])), [['a'], true, false, 101], 'the one behind it is not looked at');
      assert.deepEqual(await send(framed('b')), [['b'], true, false, 0], 'the connection is in step');
    });

    it('can be answered before it has ended, and the client is told to stop', T, async () => {
      const server = serve((c) => c.fail(7, 'no'), { streaming });
      const client = await rawH2(server.port);
      open.push(client.destroy);
      await client.send(h2frame(FT.HEADERS, END_HEADERS, 1, hpackBlock(requestFields('POST', '/s/Up', [TYPE, ['te', 'trailers']]))));
      await client.done(1);
      const st = client.stream(1);
      assert.deepEqual([client.field(1, 'grpc-status'), st.headerFrames, st.ended, st.rst], ['7', 1, true, 0]);
      // What was on its way is read past, and the next call is served
      await client.send(h2frame(FT.DATA, END_STREAM, 1, framed('late')), h2frame(FT.HEADERS, END_HEADERS, 3, hpackBlock(requestFields('POST', '/s/Up', [TYPE]))));
      await client.done(3);
      assert.equal(client.field(3, 'grpc-status'), '7');
      assert.equal(client.goaway, -1);
    });

    it('is told when the client gives it up', T, async () => {
      const server = serve((c) => (c.onAborted = () => assert.equal(c.read(), null)), { streaming });
      const session = server.connect();
      const { stream, result } = call(session, '/s/Both');
      stream.write(framed('x'));
      await waitFor(() => server.log.requests.length === 1);
      stream.close(http2.constants.NGHTTP2_CANCEL);
      await result.catch(() => {});
      await waitFor(() => server.log.aborted.length === 1);
      const other = call(session, '/s/Both');
      await waitFor(() => server.log.requests.length === 2);
      session.destroy();
      await other.result.catch(() => {});
      await waitFor(() => server.log.aborted.length === 2);
      assert.deepEqual(server.log.aborted, ['/s/Both', '/s/Both']);
    });

    it('answers while it is still asked', T, async () => {
      const server = serve(
        (c, first) => {
          engine.writeHeadPrepared(c.reqId, server.headId);
          const take = (more) => {
            for (const text of split(more.bytes)) engine.grpcWrite(c.reqId, text.toUpperCase());
            if (more.ended) engine.endWithTrailers(c.reqId, server.okId);
          };
          c.onReadable = () => take(c.read());
          take(first);
        },
        { streaming }
      );
      const { stream, result } = call(server.connect(), '/s/Both');
      const seen = [];
      stream.on('data', (d) => {
        seen.push(...split(d));
        if (seen.length === 5) stream.end();
        else stream.write(framed(`m${seen.length}`));
      });
      stream.write(framed('m0'));
      const { status } = await result;
      assert.deepEqual([seen, status], [['M0', 'M1', 'M2', 'M3', 'M4'], '0']);
    });

    it('leaves nothing behind when a client declares a length it does not keep to', T, async () => {
      const server = serve((c) => (c.onReadable = () => c.read()), { streaming });
      const client = await rawH2(server.port);
      open.push(client.destroy);
      await client.send(
        h2frame(FT.HEADERS, END_HEADERS, 1, hpackBlock(requestFields('POST', '/s/Up', [TYPE, ['content-length', '50']]))),
        h2frame(FT.DATA, END_STREAM, 1, framed('short'))
      );
      await client.done(1);
      assert.equal(client.stream(1).rst, 1, 'PROTOCOL_ERROR (RFC 9113 8.1.1)');
      await waitFor(() => server.log.aborted.length === 1);
    });
  });

  describe('answers', () => {
    it('several messages, as fast as the client takes them, and the trailers behind them', T, async () => {
      const server = serve(async (c) => {
        engine.writeHeadPrepared(c.reqId, server.headId);
        for (let i = 0; i < 60; i++) {
          if (!engine.grpcWrite(c.reqId, Buffer.alloc(100000, i))) await c.writable();
        }
        engine.endWithTrailers(c.reqId, ['grpc-status', '0', 'x-count', '60', 'k-bin', 'AAE=']);
      });
      const { stream, result } = call(server.connect(), '/d', framed(''));
      stream.pause();
      await delay(100);
      stream.resume();
      const { bytes, trailers } = await result;
      assert.equal(bytes.length, 60 * 100005);
      for (let i = 0; i < 60; i++) assert.equal(bytes[i * 100005 + 5], i);
      assert.deepEqual([trailers['grpc-status'], trailers['x-count'], trailers['k-bin']], ['0', '60', 'AAE=']);
      assert.ok(server.log.writable > 0, 'it was made to wait');
    });

    it('trailers wait behind a body the client is not taking, whatever goes out in between', T, async () => {
      const server = serve((c, got) => {
        if (c.path === '/big') {
          engine.writeHeadPrepared(c.reqId, server.headId);
          engine.grpcWrite(c.reqId, Buffer.alloc(200000, 7));
          engine.endWithTrailers(c.reqId, ['grpc-status', '0', 'x-same', 'kept in the table']);
        } else {
          engine.writeHead(c.reqId, 200, [...TYPE, 'x-same', 'kept in the table']);
          engine.grpcWrite(c.reqId, got.bytes.subarray(5));
          engine.endWithTrailers(c.reqId, ['grpc-status', '0', 'x-same', 'kept in the table']);
        }
      });
      const client = await rawH2(server.port, { keepBody: true });
      open.push(client.destroy);
      const send = (stream, path, body) =>
        client.send(h2frame(FT.HEADERS, END_HEADERS, stream, hpackBlock(requestFields('POST', path, [TYPE]))), h2frame(FT.DATA, END_STREAM, stream, framed(body)));
      await send(1, '/big', '');
      await waitFor(() => client.stream(1).bytes === 65535, { message: 'the window is full' });
      await delay(30);
      assert.equal(client.stream(1).headerFrames, 1, 'no trailers yet');
      // (The connection's window is spent: open that, not the stream's.)
      await client.send(h2frame(FT.WINDOW_UPDATE, 0, 0, u32(1000000)));
      for (let id = 3; id < 13; id += 2) {
        await send(id, '/small', `n${id}`);
        await client.done(id);
        assert.deepEqual([client.field(id, 'grpc-status'), client.field(id, 'x-same')], ['0', 'kept in the table']);
      }
      await client.send(h2frame(FT.WINDOW_UPDATE, 0, 1, u32(1000000)));
      await client.done(1);
      const st = client.stream(1);
      assert.deepEqual([st.bytes, st.headerFrames, st.rst, client.field(1, 'grpc-status'), client.field(1, 'x-same')], [200005, 2, -1, '0', 'kept in the table']);
      await send(15, '/small', 'after');
      await client.done(15);
      assert.equal(client.field(15, 'grpc-status'), '0');
      assert.equal(client.goaway, -1);
    });

    it('a call that failed is one header block, and the small ones are small', T, async () => {
      const server = serve((c) => (c.path === '/fail' ? c.fail(5, 'not here') : c.reply('ok')));
      const client = await rawH2(server.port);
      open.push(client.destroy);
      let id = 1;
      const send = async (path) => {
        const at = client.received;
        await client.send(h2frame(FT.HEADERS, END_HEADERS, id, hpackBlock(requestFields('POST', path, [TYPE]))), h2frame(FT.DATA, END_STREAM, id, framed('x')));
        await client.done(id);
        const st = client.stream(id);
        id += 2;
        return { ...st, received: client.received - at };
      };
      const failed = await send('/fail');
      assert.deepEqual([failed.headerFrames, failed.bytes, failed.status], [1, 0, 200]);
      assert.deepEqual(failed.fields.map(([n]) => n), [':status', 'content-type', 'grpc-status', 'grpc-message'], 'what it was given, and nothing else');
      await send('/ok');
      const { received, headerFrames } = await send('/ok');
      // Three frames, a byte for each field the client knows (status and content
      // type; the status of the call), the prefix and two bytes.
      assert.equal(headerFrames, 2);
      assert.equal(received, 3 * 9 + 2 + 1 + 5 + 2);
    });

    it('once, whatever a handler goes on to do', T, async () => {
      const server = serve((c) => {
        c.reply('first');
        c.reply('second');
        c.fail(2, 'third');
        assert.equal(engine.grpcWrite(c.reqId, 'fourth'), false);
        engine.resetRequest(c.reqId, 8);
        assert.equal(engine.grpcOpen(c.reqId), -2);
        assert.equal(engine.grpcRead(c.reqId), -2);
      });
      const session = server.connect();
      for (let i = 0; i < 3; i++) assert.deepEqual(split((await call(session, '/o', framed('')).result).bytes), ['first']);
    });

    it('a template that does not exist is a 500, and not a call left open', T, async () => {
      const server = serve((c) => (c.path === '/head' ? engine.grpcRespond(c.reqId, 999, 'x', server.okId) : engine.endWithTrailers(c.reqId, 999)));
      const session = server.connect();
      assert.equal((await call(session, '/head', framed('')).result).head[':status'], 500);
      assert.equal((await call(session, '/trailers', framed('')).result).head[':status'], 500);
    });

    it('resetRequest() gives a call up with the code it is given', T, async () => {
      const server = serve((c) => {
        if (c.path === '/begun') {
          engine.writeHeadPrepared(c.reqId, server.headId);
          engine.grpcWrite(c.reqId, Buffer.alloc(100000));
        }
        engine.resetRequest(c.reqId, ...(c.path === '/default' ? [] : [8]));
        assert.equal(engine.isAborted(c.reqId), true);
      });
      const client = await rawH2(server.port);
      open.push(client.destroy);
      let id = 1;
      for (const [path, code] of [['/at once', 8], ['/begun', 8], ['/default', 2]]) {
        await client.send(h2frame(FT.HEADERS, END_HEADERS, id, hpackBlock(requestFields('POST', path.replace(' ', '-'), [TYPE]))), h2frame(FT.DATA, END_STREAM, id, framed('')));
        await client.done(id);
        assert.equal(client.stream(id).rst, code, path);
        id += 2;
      }
      await delay(30);
      assert.deepEqual(server.log.aborted, [], 'the handler knows');
    });
  });

  describe('what a call may count on', () => {
    const MiB = 1024 * 1024;
    const head = (id, path, end = false) => h2frame(FT.HEADERS, END_HEADERS | (end ? END_STREAM : 0), id, hpackBlock(requestFields('POST', path, [TYPE])));
    const data = (id, bytes, end = false) => h2frame(FT.DATA, end ? END_STREAM : 0, id, bytes);
    const wide = { settings: [[4, 0x7fffffff]], connectionWindow: 0x7fffffff };

    it('long messages side by side all arrive, taken as they come or whole, and so does a small one beside them', T, async () => {
      // (Each stream has its window, and together they are more than a
      // connection may have waiting. Sent a part of each, none could be
      // completed, and nothing else on the connection either.)
      for (const path of ['/s/Up', '/one']) {
        const server = serve(
          (c, first) => {
            let size = 0;
            const take = (got) => {
              size += got.bytes.length;
              if (got.ended) c.reply(String(size));
            };
            c.onReadable = () => take(c.read());
            take(first);
          },
          { streaming: ['/s/Up'] }
        );
        const session = server.connect({ maxSessionMemory: 1000 });
        const long = Array.from({ length: 16 }, () => call(session, path, framed(Buffer.alloc(4 * MiB))));
        const small = call(session, '/one', framed('hi'));
        assert.deepEqual(split((await small.result).bytes), ['7']);
        for (const { result } of long) assert.deepEqual(split((await result).bytes), [String(4 * MiB + 5)]);
        assert.deepEqual(server.log.aborted, []);
        session.destroy();
        // A client that gives its streams turns, a frame each, as those of the
        // gRPC project do. (Node's sends one stream as far as it goes.)
        const c = await rawH2(server.port);
        const message = framed(Buffer.alloc(4 * MiB));
        const streams = Array.from({ length: 12 }, (_, i) => ({ id: 2 * i + 1, at: 0, window: MiB }));
        await c.send(...streams.map((st) => head(st.id, path)));
        let connection = 65535;
        let seen = 0;
        await waitFor(
          async () => {
            for (; seen < c.frames.length; seen++) {
              const f = c.frames[seen];
              if (f.type !== FT.WINDOW_UPDATE) continue;
              if (f.stream === 0) connection += f.payload.readUInt32BE(0);
              else streams[(f.stream - 1) / 2].window += f.payload.readUInt32BE(0);
            }
            const out = [];
            for (const st of streams) {
              const n = Math.min(16384, message.length - st.at, st.window, connection);
              if (n <= 0) continue;
              st.at += n;
              st.window -= n;
              connection -= n;
              out.push(data(st.id, message.subarray(st.at - n, st.at), st.at === message.length));
            }
            await c.send(...out);
            return streams.every((st) => c.stream(st.id).ended);
          },
          { timeout: T.timeout / 2, interval: 0, message: 'the connection has stopped' }
        );
        c.destroy();
        server.close();
      }
    });

    it('memory that clients take up with half a message and silence is not kept from others', T, async () => {
      const server = serve(() => {}, {
        streaming: ['/s/Up'],
        memoryBudget: 64 * MiB,
        idleTimeoutMs: 1000,
      });
      const silent = [];
      for (let i = 0; i < 8; i++) {
        const c = await rawH2(server.port);
        silent.push(c);
        const part = framed(Buffer.alloc(4 * MiB)).subarray(0, 1000000);
        for (let id = 1; id < 14; id += 2) {
          await c.send(head(id, '/s/Up'), ...Array.from({ length: Math.ceil(part.length / 16384) }, (_, k) => data(id, part.subarray(k * 16384, (k + 1) * 16384))));
        }
      }
      const upload = () =>
        fetch(`http://127.0.0.1:${server.port}/up`, { method: 'POST', body: Buffer.alloc(9 * MiB) }).then(
          (res) => res.status,
          () => 0
        );
      await waitFor(async () => (await upload()) === 200, { timeout: 15000, message: 'the memory stays taken' });
      for (const c of silent) c.destroy();
    });

    it('a message that has begun is not awaited for ever, while its call may be open for as long as it likes', T, async () => {
      const server = serve((c) => engine.writeHeadPrepared(c.reqId, c.server.headId), { streaming: ['/s/Up'], requestTimeoutMs: 600 });
      const c = await rawH2(server.port);
      await c.send(head(1, '/s/Up'), head(3, '/s/Up'), data(3, framed('all of it')), data(1, framed('half of it').subarray(0, 8)));
      const slowly = setInterval(() => c.send(data(1, Buffer.from('.'))), 200);
      await waitFor(() => c.stream(1).rst === 8, { timeout: 5000, message: 'half a message is kept for good' });
      clearInterval(slowly);
      await waitFor(() => server.log.aborted.length === 1);
      await delay(1000);
      assert.deepEqual([c.stream(3).rst, c.closed, server.log.aborted.length], [-1, false, 1]);
      c.destroy();
    });

    it('a method that does not exist can say so before its client has ended', T, async () => {
      const seen = [];
      const server = serve((c, got) => {
        seen.push([c.path, got.ended]);
        c.fail(12, c.path);
      });
      engine.setGrpcStreaming(server.id, '*');
      engine.setGrpcStreaming(server.id, '/one', false);
      const c = await rawH2(server.port);
      await c.send(head(1, '/nowhere'), head(3, '/one'), head(5, '/nowhere'));
      await c.done(1);
      await c.done(5);
      assert.equal(c.stream(3).ended, false);
      await c.send(data(3, framed('x'), true));
      await c.done(3);
      assert.deepEqual(seen, [['/nowhere', false], ['/nowhere', false], ['/one', true]]);
      c.destroy();
    });

    it('its deadline is counted from its head', T, async () => {
      const seen = [];
      const server = serve((c, got) => {
        seen.push([c.path, got.timeout]);
        c.reply('');
      });
      const c = await rawH2(server.port);
      const timed = (id, path) => h2frame(FT.HEADERS, END_HEADERS, id, hpackBlock(requestFields('POST', path, [TYPE, ['grpc-timeout', '500m']])));
      await c.send(timed(1, '/at-once'), data(1, framed('x'), true));
      await c.send(timed(3, '/late'), timed(5, '/too-late'));
      await delay(200);
      await c.send(data(3, framed('x'), true));
      await delay(400);
      await c.send(data(5, framed('x'), true));
      await c.done(5);
      const left = Object.fromEntries(seen);
      assert.ok(left['/at-once'] > 480, `${left['/at-once']}`);
      assert.ok(left['/late'] > 100 && left['/late'] <= 310, `${left['/late']}`);
      assert.equal(left['/too-late'], 0);
      c.destroy();
    });

    it('a call has nothing of the request before it', T, async () => {
      const seen = [];
      const server = serve(
        (c) => {
          c.reply('ok');
        },
        { streaming: ['/s/Up'] }
      );
      server.close();
      // (A server of its own: this one looks before it opens the call.)
      const id = engine.serve(
        {
          onRequest(r, m, path) {
            if (path === '/s/Up') seen.push(engine.getBodyText(r), engine.getBody(r));
            engine.respond(r, 200, null, 'ok');
          },
          onReadable() {},
          onAborted() {},
          onWritable() {},
        },
        { http2: true, grpc: true }
      );
      open.push(() => engine.close(id));
      engine.setGrpcStreaming(id, '/s/Up');
      const c = await rawH2(engine.listen(id, '127.0.0.1', 0));
      const plain = (n) => h2frame(FT.HEADERS, END_HEADERS, n, hpackBlock(requestFields('POST', '/login', [['content-type', 'text/plain']])));
      await c.send(plain(1), data(1, Buffer.from('password=hunter2'), true));
      await c.done(1);
      await c.send(head(3, '/s/Up'));
      await c.done(3);
      assert.deepEqual(
        seen.map((body) => (body ? Buffer.from(body).toString() : '')),
        ['', '']
      );
      c.destroy();
    });

    it('a message is whole or it is not there', T, async () => {
      const seen = [];
      const server = serve((c, got) => {
        const again = c.read();
        seen.push([c.path, split(got.bytes).map((m) => m.length), got.ended, got.truncated, got.tooLong, again.bytes.length, again.ended]);
        c.reply('');
      });
      const c = await rawH2(server.port);
      let id = -1;
      const send = async (path, bytes) => {
        await c.send(head((id += 2), path), data(id, bytes, true));
        await c.done(id);
      };
      await send('/none', Buffer.alloc(0));
      await send('/prefix', framed('abc').subarray(0, 3));
      await send('/half', framed('abcdef').subarray(0, 8));
      await send('/one', framed('abc'));
      await send('/two', Buffer.concat([framed('abc'), framed('d')]));
      await send('/two-cut', Buffer.concat([framed('abc'), framed('de').subarray(0, 6)]));
      await send('/large', framed(Buffer.alloc(9000)));
      assert.deepEqual(seen, [
        ['/none', [], true, false, 0, 0, true],
        ['/prefix', [], true, true, 0, 0, true],
        ['/half', [], true, true, 0, 0, true],
        ['/one', [3], true, false, 0, 0, true],
        ['/two', [3, 1], true, false, 0, 0, true],
        ['/two-cut', [3], true, true, 0, 0, true],
        ['/large', [9000], true, false, 0, 0, true],
      ]);
      c.destroy();
    });

    it('a handler that writes before it returns is told when to stop, and when to go on', T, async () => {
      for (const where of ['in the read', 'after it']) {
        let told = 0;
        let done;
        const over = new Promise((resolve) => (done = resolve));
        const piece = Buffer.alloc(65536, 'p');
        const server = serve((c) => {
          engine.writeHeadPrepared(c.reqId, c.server.headId);
          let left = 200;
          const fill = () => {
            while (left > 0) {
              left--;
              if (!engine.grpcWrite(c.reqId, piece)) {
                told++;
                c.onWritable = fill;
                return;
              }
            }
            engine.endWithTrailers(c.reqId, c.server.okId);
            done();
          };
          if (where === 'in the read') fill();
          else setImmediate(fill);
        });
        const c = await rawH2(server.port, { ...wide, read: false });
        await c.send(head(1, '/fill', true));
        await waitFor(() => told > 0, { message: 'never told to wait' });
        // (A socket takes a little more now and then, its buffers grow.)
        let before = -1;
        await waitFor(async () => {
          before = told;
          await delay(100);
          return told === before;
        });
        assert.ok(told < 100, 'and it waits');
        c.resume();
        await over;
        await c.done(1);
        assert.equal(c.stream(1).bytes, 200 * (5 + piece.length), where);
        c.destroy();
        server.close();
      }
    });

    it('its inbox is there again when it was given away', T, async () => {
      const id = engine.serve({ onRequest() {}, onReadable() {}, onAborted() {}, onWritable() {} }, { http2: true, grpc: true });
      open.push(() => engine.close(id));
      const { info, chunk } = engine.getGrpcInbox(id);
      structuredClone([info, chunk], { transfer: [info.buffer, chunk] });
      assert.equal(info.length, 0);
      const again = engine.getGrpcInbox(id);
      assert.deepEqual([again.info.length, again.chunk.byteLength], [7, 32768]);
    });
  });

  describe('over HTTP/3', () => {
    const POST = (path, headers = {}) => ({ method: 'POST', path, headers: { 'content-type': 'application/grpc', te: 'trailers', ...headers } });
    const available = () => engine.probe().capabilities.http3 === true;
    afterEach(() => H3Client.destroyAll());

    async function withCalls(onCall, run, options = {}) {
      const server = serve(onCall, { ssl: sslFileOptions(), http3: true, ...options });
      const client = await H3Client.connect({ port: server.port });
      await run(client, server);
      assert.equal(await Promise.race([client.closed, delay(5).then(() => 'open')]), 'open');
    }
    // [grpc-status, grpc-message], from the trailers or, where there are none, the head
    const status = (res) => ['grpc-status', 'grpc-message'].map((name) => (res.trailers ? res.trailers.find(([n]) => n === name)?.[1] : res.headers[name]));

    it('a call is what it is over HTTP/2', T, async (t) => {
      if (!available()) return t.skip('this binary has no HTTP/3');
      let seen;
      await withCalls(
        (c, got) => {
          seen = got;
          if (c.path === '/fail') return c.fail(5, 'not%20here');
          return c.reply(got.bytes.subarray(5));
        },
        async (client) => {
          for (const size of [0, 5, 5000, 100000]) {
            const body = framed(Buffer.alloc(size, 1));
            const res = await client.request({ ...POST('/x', { 'grpc-timeout': '5S', 'grpc-accept-encoding': 'gzip' }), body, piece: 1111 });
            assert.ok(res.body.equals(body), `${size} bytes`);
            assert.deepEqual([res.status, ...status(res)], [200, '0', undefined]);
            assert.deepEqual(Object.keys(res.headers).filter((n) => n[0] !== ':'), ['content-type'], 'and nothing of its own');
          }
          assert.ok(seen.timeout <= 5000 && seen.timeout > 4500, `${seen.timeout}`); // (counted from its head)
          assert.deepEqual([seen.accepts, seen.ended], [1, true]);
          assert.match(seen.head[':peer'], /^127\.0\.0\.1:\d+$/);
          const failed = await client.request({ ...POST('/fail'), body: framed('') });
          assert.deepEqual([failed.body.length, ...status(failed), failed.trailers ?? null], [0, '5', 'not%20here', null]);
        }
      );
    });

    it('messages are taken as they come, and too long a one is not', T, async (t) => {
      if (!available()) return t.skip('this binary has no HTTP/3');
      const got = [];
      await withCalls(
        (c, first) => {
          const take = (more) => {
            got.push(...split(more.bytes));
            if (more.tooLong || more.ended) {
              c.onReadable = null;
              engine.writeHeadPrepared(c.reqId, c.server.headId);
              engine.grpcWrite(c.reqId, `${got.length}`);
              engine.endWithTrailers(c.reqId, ['grpc-status', more.tooLong ? '8' : more.truncated ? '13' : '0']);
            }
          };
          c.onReadable = () => take(c.read());
          take(first);
        },
        async (client) => {
          const begin = () => client.begin({ ...POST('/s/Up'), end: false });
          const st = begin();
          for (let i = 0; i < 20; i++) {
            const m = h3frame(0x0, framed(`m${i}`));
            st.write(m.subarray(0, 4));
            await delay(1);
            st.write(m.subarray(4), i === 19);
          }
          const res = await client.response(st);
          assert.deepEqual([split(res.body), ...status(res)], [['20'], '0', undefined]);
          assert.deepEqual(got.splice(0), Array.from({ length: 20 }, (_, i) => `m${i}`));

          const cut = begin();
          cut.write(h3frame(0x0, framed('half').subarray(0, 7)), true);
          assert.equal(status(await client.response(cut))[0], '13');
          const long = begin();
          long.write(h3frame(0x0, Buffer.concat([framed('ok'), framed(Buffer.alloc(101))])));
          assert.equal(status(await client.response(long))[0], '8');
          assert.deepEqual(got.splice(0), ['ok']);
          const unary = await client.request({ ...POST('/one'), body: framed(Buffer.alloc(101)) });
          assert.deepEqual(status(unary), ['8', 'Received message larger than max (101 vs 100)']);
        },
        { streaming: ['/s/Up'], grpc: { maxMessageSize: 100 } }
      );
    });

    it('a client that stops, or whose trailers are too large, leaves no call open', T, async (t) => {
      if (!available()) return t.skip('this binary has no HTTP/3');
      await withCalls(
        (c) => (c.onAborted = () => assert.equal(engine.isAborted(c.reqId), true)),
        async (client, server) => {
          const st = client.begin({ ...POST('/s/Up'), end: false });
          await waitFor(() => server.log.requests.length === 1);
          st.reset(0x10c);
          await waitFor(() => server.log.aborted.length === 1);
          // (Answered by the engine while a handler held it, once: the handler
          // was not told, and the call it held was no longer there.)
          const big = client.begin({ ...POST('/s/Up'), end: false });
          await waitFor(() => server.log.requests.length === 2);
          big.write(h3frame(0x1, encodeSection([['x-big', 'b'.repeat(3000)]])), true);
          await waitFor(() => server.log.aborted.length === 2);
          assert.notEqual((await client.response(big)).reset, null);
          // All of it at once: the engine has answered before there is anybody
          // to hand the call to, and nobody is. (One who was held a stream that
          // went on to be another request's.) Its packets can be read in two
          // goes as well: then it was handed over, and it is as above.
          let handed = 2;
          for (let i = 0; i < 20; i++) {
            const res = await client.request({ ...POST('/s/Up'), body: framed('x'), trailers: [['x-big', 'b'.repeat(3000)]] });
            if (res.reset === null) assert.equal(res.status, 431);
            else handed++;
          }
          await waitFor(() => server.log.aborted.length === handed);
          assert.equal(server.log.requests.length, handed);
        },
        { streaming: ['/s/Up'], maxHeadSize: 2000 }
      );
    });

    it('a client is told to stop when its call is over before it has ended', T, async (t) => {
      if (!available()) return t.skip('this binary has no HTTP/3');
      for (const how of ['answered', 'given up']) {
        await withCalls(
          (c) => (how === 'answered' ? c.fail(16, 'who are you') : engine.resetRequest(c.reqId, 8)),
          async (client, server) => {
            const calls = Array.from({ length: 20 }, () => {
              const st = client.begin({ ...POST('/s/Up'), end: false });
              for (let i = 0; i < 15; i++) st.write(h3frame(0x0, framed(Buffer.alloc(65000))));
              return st;
            });
            await waitFor(() => calls.every((st) => st.stopCode === 0x100), { timeout: T.timeout / 2, message: 'not told to stop' });
            for (const st of calls) assert.equal(how === 'answered', (await client.response(st)).reset === null);
            await delay(100);
            assert.equal(engine.probe().bufferBudget.held, 0, 'and nothing is kept of what it goes on to send');
            const after = await client.request({ ...POST('/one'), body: framed('x') });
            assert.equal(how === 'answered' ? status(after)[0] : after.reset !== null, how === 'answered' ? '16' : true);
            assert.deepEqual(server.log.aborted, []);
          },
          { streaming: ['/s/Up'] }
        );
      }
    });

    it('a call that is open and says nothing is not an idle connection', T, async (t) => {
      if (!available()) return t.skip('this binary has no HTTP/3');
      const server = serve((c) => engine.writeHeadPrepared(c.reqId, c.server.headId), { ssl: sslFileOptions(), http3: true, streaming: ['/s/Watch'], idleTimeoutMs: 600 });
      const watching = await H3Client.connect({ port: server.port, idleMs: 60000 });
      watching.begin({ ...POST('/s/Watch'), end: false });
      const idle = await H3Client.connect({ port: server.port, idleMs: 60000 });
      await waitFor(() => server.log.requests.length === 1);
      await delay(2500);
      assert.deepEqual(server.log.aborted, []);
      // The client that answers is there; one that is gone is not kept.
      watching.o.noAcks = true;
      watching.mute = true;
      idle.destroy();
      watching.destroy();
      await waitFor(() => server.log.aborted.length === 1, { timeout: 8000, message: 'a client that is gone keeps its call' });
    });
  });
});

describe('trailers', () => {
  let engine;
  before(async () => {
    engine = await loadEngine();
  });

  async function withServer(onRequest, run, options = {}) {
    const id = engine.serve({ onRequest, onAborted() {}, onWritable() {} }, { http2: true, ...options });
    const port = engine.listen(id, '127.0.0.1', 0);
    try {
      await run(port, id);
    } finally {
      engine.close(id);
    }
  }
  const get = (port, path, method = 'GET') => rawRequest(port, `${method} ${path} HTTP/1.1\r\nHost: a\r\nTE: trailers\r\nConnection: close\r\n\r\n`, { expectClose: true });

  it('end a chunked body on HTTP/1.1', T, async () => {
    await withServer(
      (r, m, path) => {
        if (path === '/length') engine.writeHead(r, 200, ['content-length', '4']);
        else engine.writeHead(r, 200, ['trailer', 'x-sum']);
        engine.write(r, 'ab');
        engine.endWithTrailers(r, ['x-sum', '2', 'x-more', 'yes'], 'cd');
      },
      async (port) => {
        const chunked = await get(port, '/chunked');
        assert.match(chunked, /\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\nx-sum: 2\r\nx-more: yes\r\n\r\n$/);
        const known = await get(port, '/length');
        assert.match(known, /\r\n\r\nabcd$/, 'a body of a declared length has no place for them');
        assert.doesNotMatch(await get(port, '/chunked', 'HEAD'), /x-sum: 2/);
        // Two on one connection: the first ends where it should
        const two = await rawRequest(port, 'GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n', { expectClose: true });
        assert.equal(two.match(/x-more: yes\r\n\r\n/g).length, 2);
      }
    );
  });

  it('messages on HTTP/1.1 are whole when the socket is full', T, async () => {
    // (No call over HTTP/1.1 is one, but the functions are for any response.)
    let told;
    await withServer(
      (r) => {
        setImmediate(() => {
          engine.writeHead(r, 200, null);
          while (engine.grpcWrite(r, Buffer.alloc(65536, 'a')));
          told = ['one', '', 'three'].map((text) => engine.grpcWrite(r, text));
          engine.endWithTrailers(r, ['grpc-status', '0']);
        });
      },
      async (port) => {
        const socket = net.connect(port, '127.0.0.1');
        const parts = [];
        socket.on('data', (d) => parts.push(d));
        socket.pause();
        socket.write('GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n');
        await waitFor(() => told !== undefined);
        socket.resume();
        await once(socket, 'close');
        const raw = Buffer.concat(parts);
        const body = [];
        for (let at = raw.indexOf('\r\n\r\n') + 4; ; ) {
          const line = raw.indexOf('\r\n', at);
          const size = parseInt(raw.toString('latin1', at, line), 16);
          if (size === 0) break;
          body.push(raw.subarray(line + 2, line + 2 + size));
          at = line + 2 + size + 2;
        }
        const messages = split(Buffer.concat(body));
        assert.deepEqual(messages.slice(-3), ['one', '', 'three']);
        assert.ok(messages.slice(0, -3).every((m) => m.length === 65536));
        assert.deepEqual(told, [false, false, false]);
      }
    );
  });

  it('resetRequest() on HTTP/1.1 ends the connection where the response is, behind the ones before it', T, async () => {
    const aborted = [];
    const big = Buffer.alloc(3 * 1024 * 1024, 'b');
    const id = engine.serve(
      {
        onRequest(r, m, path) {
          if (path === '/reset') return engine.resetRequest(r);
          if (path === '/begun') {
            engine.writeHead(r, 200, null);
            engine.write(r, 'a part');
            return engine.resetRequest(r);
          }
          if (path === '/big') {
            return void setImmediate(() => {
              engine.respond(r, 200, null, big);
              engine.resetRequest(r); // (too late: the answer is given)
            });
          }
          engine.respond(r, 200, null, `answer to ${path}`);
        },
        onAborted: (r) => aborted.push(r),
        onWritable() {},
      },
      {}
    );
    const port = engine.listen(id, '127.0.0.1', 0);
    const ask = (...paths) => rawRequest(port, paths.map((path) => `GET ${path} HTTP/1.1\r\nHost: a\r\n\r\n`).join(''), { expectClose: true });
    try {
      assert.equal(await ask('/reset'), '');
      assert.match(await ask('/begun'), /\r\n\r\n6\r\na part\r\n$/, 'and no last chunk');
      assert.match(await ask('/1', '/2', '/reset', '/3'), /answer to \/1HTTP[^]*answer to \/2$/);
      const whole = await rawRequest(port, 'GET /big HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n', { expectClose: true });
      assert.equal(whole.length - whole.indexOf('\r\n\r\n') - 4, big.length);
      await delay(50);
      assert.deepEqual(aborted, [], 'the application gave them up, and is not told');
    } finally {
      engine.close(id);
    }
  });

  it('end a response on HTTP/2, one that was cut short excepted', T, async () => {
    await withServer(
      (r, m, path) => {
        engine.writeHead(r, 200, path === '/short' ? ['content-length', '100'] : null);
        engine.endWithTrailers(r, ['x-sum', '2'], 'abcd');
      },
      async (port) => {
        const session = http2.connect(`http://127.0.0.1:${port}`);
        session.on('error', () => {});
        const get = (path) =>
          new Promise((resolve) => {
            const stream = session.request({ ':path': path });
            let body = '';
            let trailers = null;
            stream.on('data', (d) => (body += d));
            stream.on('trailers', (t) => (trailers = t['x-sum']));
            stream.on('error', () => {});
            stream.on('close', () => resolve([body, trailers, stream.rstCode]));
          });
        assert.deepEqual(await get('/'), ['abcd', '2', 0]);
        assert.deepEqual(await get('/short'), ['abcd', null, 2]);
        session.destroy();
      }
    );
  });
});

describe('an HTTP/2 connection', () => {
  let engine;
  before(async () => {
    engine = await loadEngine();
  });

  async function withServer(http2Options, run, onRequest, options = {}) {
    const aborted = [];
    const id = engine.serve(
      {
        onRequest: onRequest ?? ((r) => engine.respond(r, 200, null, 'ok')),
        onAborted: (r) => aborted.push(r),
        onWritable: (r) => options.onWritable?.(r),
        onReadable() {},
      },
      { http2: http2Options, idleTimeoutMs: 0, ...options }
    );
    const port = engine.listen(id, '127.0.0.1', 0);
    try {
      await run(port, aborted, id);
    } finally {
      engine.close(id);
    }
  }

  it('is asked for a sign of life, and closed when none comes', T, async () => {
    await withServer(
      { pingIntervalMs: 300, pingTimeoutMs: 300 },
      async (port, aborted) => {
        // One that answers (node:http2 does by itself) and one that does not
        const alive = http2.connect(`http://127.0.0.1:${port}`);
        alive.on('error', () => {});
        let pings = 0;
        alive.on('ping', () => pings++);
        const silent = await rawH2(port);
        await silent.send(h2frame(FT.HEADERS, END_HEADERS | END_STREAM, 1, hpackBlock(requestFields('GET', '/wait'))));
        await waitFor(() => silent.frames.some((f) => f.type === FT.PING), { timeout: 5000, message: 'no PING' });
        await waitFor(() => silent.closed, { timeout: 5000, message: 'a client that says nothing stays' });
        await waitFor(() => aborted.length === 1);
        await waitFor(() => pings >= 3, { timeout: 5000 });
        assert.equal(alive.closed, false);
        alive.destroy();
      },
      () => {}
    );
  });

  it('is not asked anything unless it is set', T, async () => {
    await withServer(true, async (port) => {
      const client = await rawH2(port);
      await delay(700);
      assert.equal(client.frames.filter((f) => f.type === FT.PING).length, 0);
      client.destroy();
    });
  });

  it('of a certain age is told to go, and may finish what it has', T, async () => {
    let finish;
    await withServer(
      { maxConnectionAgeMs: 400 },
      async (port) => {
        const idle = await rawH2(port);
        const busy = await rawH2(port);
        await busy.send(h2frame(FT.HEADERS, END_HEADERS | END_STREAM, 1, hpackBlock(requestFields('GET', '/long'))));
        await waitFor(() => idle.goaway === 0 && busy.goaway === 0, { timeout: 5000, message: 'no GOAWAY' });
        await waitFor(() => idle.closed, { timeout: 5000 });
        await delay(600);
        assert.equal(busy.closed, false, 'a request is under way');
        finish();
        await busy.done(1);
        assert.equal(busy.stream(1).status, 200);
        await waitFor(() => busy.closed, { timeout: 5000 });
      },
      (r) => (finish = () => engine.respond(r, 200, null, 'at last'))
    );
  });

  it('is closed over what it has when the grace is over', T, async () => {
    await withServer(
      { maxConnectionAgeMs: 300, maxConnectionAgeGraceMs: 300 },
      async (port, aborted) => {
        const busy = await rawH2(port);
        await busy.send(h2frame(FT.HEADERS, END_HEADERS | END_STREAM, 1, hpackBlock(requestFields('GET', '/long'))));
        await waitFor(() => busy.closed, { timeout: 5000 });
        assert.equal(busy.goaway, 0);
        await waitFor(() => aborted.length === 1);
      },
      () => {}
    );
  });

  it('of a certain age ends behind its last response, however slowly that is read', T, async () => {
    const size = 600000;
    await withServer(
      { maxConnectionAgeMs: 400 },
      async (port) => {
        const c = await rawH2(port, { settings: [[4, 16 << 20]], connectionWindow: 16 << 20 });
        await c.send(h2frame(FT.HEADERS, END_HEADERS | END_STREAM, 1, hpackBlock(requestFields('GET', '/file'))));
        // A few kilobytes at a time, and a WINDOW_UPDATE now and then, as any
        // client sends: into a closed socket they would cost it the rest.
        c.socket.pause();
        let read = 0;
        let given = 0;
        while (!c.closed && !c.stream(1).ended) {
          read += (c.socket.read(8192) ?? c.socket.read())?.length ?? 0;
          if (read - given >= 32768 && !c.socket.destroyed) {
            c.socket.write(h2frame(FT.WINDOW_UPDATE, 0, 0, u32(read - given)));
            given = read;
          }
          await delay(10);
        }
        assert.deepEqual([c.stream(1).bytes, c.stream(1).ended, c.goaway], [size, true, 0]);
        c.resume();
        await waitFor(() => c.closed, { timeout: 5000 });
      },
      (r) => engine.respond(r, 200, null, Buffer.alloc(size)),
      { idleTimeoutMs: 60000 }
    );
  });

  it('without a request on it is idle, whatever it is asked', T, async () => {
    await withServer(
      { pingIntervalMs: 200, pingTimeoutMs: 5000 },
      async (port) => {
        const idle = http2.connect(`http://127.0.0.1:${port}`);
        idle.on('error', () => {});
        await waitFor(() => idle.destroyed, { timeout: 5000, message: 'its answers to PINGs keep it' });
      },
      undefined,
      { idleTimeoutMs: 700 }
    );
  });

  it('can be over its limit by what the sweep sends it', T, async () => {
    // Calls whose messages are not finished in time are given up by the sweep,
    // with a frame for each. Here those alone are more than may wait for a
    // client that does not read, so its connection is closed. (That was once
    // done in the middle of the sweep's pass over the connections, which went on
    // from one that was gone.)
    const limit = 9000;
    const calls = 700; // 13 bytes each
    const piece = Buffer.alloc(4096 - 9);
    const filling = new Set();
    let begun = 0;
    const fill = (r) => {
      while (filling.has(r) && engine.write(r, piece));
    };
    // (A socket that was full has room again before it says so - on Linux when
    // a third of it is free - and would take the frames. This finds that out.)
    const more = setInterval(() => {
      for (const r of filling) if (engine.write(r, 'x')) fill(r);
    }, 100);
    await withServer(
      { maxConcurrentStreams: 1000 },
      async (port, aborted, id) => {
        engine.setGrpcStreaming(id, '/s/Up');
        const clients = await Promise.all(
          Array.from({ length: 6 }, () => rawH2(port, { settings: [[4, 0x7fffffff]], connectionWindow: 0x7fffffff, read: false }))
        );
        const head = hpackBlock(requestFields('POST', '/s/Up', [TYPE]));
        const part = Buffer.from([0, 0, 0, 0, 16, 1]); // one byte of sixteen
        for (const c of clients) {
          const stream = (n) => [h2frame(FT.HEADERS, END_HEADERS, n, head), h2frame(FT.DATA, 0, n, part)];
          await c.send(...Array.from({ length: calls }, (_, i) => stream(1 + 2 * i)).flat());
        }
        await waitFor(() => begun === calls * clients.length, { timeout: 20000, message: 'the calls are there' });
        for (const c of clients) await c.send(h2frame(FT.HEADERS, END_HEADERS | END_STREAM, 1 + 2 * calls, hpackBlock(requestFields('GET', '/'))));
        await waitFor(() => filling.size === clients.length, { timeout: 20000, message: 'the responses have begun' });
        const responses = [...filling];
        await waitFor(() => aborted.length >= calls * clients.length, { timeout: 20000, message: 'the calls are given up' });
        await waitFor(() => responses.every((r) => aborted.includes(r)), { timeout: 5000, message: 'and their connections closed' });
        assert.ok(!responses.includes(aborted[0]), 'for that, and not before');
        assert.equal((await rawRequest(port, 'GET /ok HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n', { expectClose: true })).slice(-2), 'ok');
        for (const c of clients) c.destroy();
      },
      (r, m, path) => {
        if (path === '/ok') return engine.respond(r, 200, null, 'ok');
        if (path === '/s/Up') return void begun++;
        setImmediate(() => {
          filling.add(r);
          engine.writeHead(r, 200, null);
          fill(r);
        });
      },
      { grpc: true, requestTimeoutMs: 3000, responseBackpressureLimit: limit, writeHighWaterMark: 4096, onWritable: fill }
    ).finally(() => clearInterval(more));
  });
});
