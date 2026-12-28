// HTTP/3, end to end: the engine behind a client written for these tests from
// the RFCs (http3-client.mjs, quic-client.mjs). test/http3-unit.cpp covers the
// protocol machine alone, test/run-h3spec.sh the conformance suite and
// test/quic.test.mjs the transport underneath. What is pinned here is that a
// request arriving over QUIC is a request like any other to everything above
// the engine, and what becomes of one when the client, the handler or the
// server lets go first.

import { afterEach, describe, it } from 'node:test';
import { once } from 'node:events';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import http2 from 'node:http2';
import net from 'node:net';
import tls from 'node:tls';
import { loadEngine, startFixtureServer, waitFor, delay, parseResponse as parseH1 } from './helpers.mjs';
import { fixturePem, rawTlsRequest, sslFileOptions } from './tls-helpers.mjs';
import { H3, H3Client, encodeSection, h3frame, prefixInt, settingsFrame } from './http3-client.mjs';
import { frame, varint } from './quic-client.mjs';

const T = { timeout: Number(process.env.MORO_TEST_LIMIT_MS ?? 30000) };
const sha = b => crypto.createHash('sha256').update(b).digest('hex');

function pattern(n, seed = 1) {
  const out = Buffer.allocUnsafe(n);
  let x = seed >>> 0;
  for (let i = 0; i < n; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = x >>> 24;
  }
  return out;
}

const engine = await loadEngine();
const available = engine?.probe().capabilities.http3 === true;

describe('HTTP/3', { skip: available ? false : 'this binary has no HTTP/3' }, () => {
  afterEach(() => H3Client.destroyAll());

  // A server and a connected client; both are closed afterwards.
  async function withH3(handler, fn, { options = {}, client = {} } = {}) {
    const server = await startFixtureServer(engine, handler, { ssl: sslFileOptions(), http3: true, ...options });
    const c = client === null ? null : await H3Client.connect({ port: server.port, ...client });
    try {
      await fn({ server, client: c });
    } finally {
      c?.destroy();
      server.close();
    }
  }
  const ok = ctx => ctx.respond(200, null, 'ok');

  it('is advertised: the capability, the library, Alt-Svc on HTTP/1.1 and HTTP/2, the settings', T, async () => {
    const info = engine.probe();
    assert.equal(info.quic.library, 'ngtcp2');
    assert.match(info.quic.version, /^v\d+\.\d+\.\d+$/);
    await withH3(
      ok,
      async ({ server, client }) => {
        const h1 = parseH1(await rawTlsRequest(server.port, 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n'));
        assert.equal(h1.headers['alt-svc'], `h3=":${server.port}"; ma=86400`);
        const session = http2.connect(`https://localhost:${server.port}`, { ca: fixturePem('ca.pem') });
        const ask = () =>
          new Promise((resolve, reject) => {
            const s = session.request({ ':path': '/' });
            s.on('response', resolve);
            s.on('error', reject);
            s.resume();
          });
        // A client remembers it: the first responses of a connection say it,
        // the thousands that may follow do not.
        const told = [];
        for (let i = 0; i < 20; i++) {
          const headers = await ask();
          assert.match(headers.date, /GMT$/);
          told.push(headers['alt-svc']);
        }
        session.destroy();
        assert.deepEqual(told, [...Array(16).fill(`h3=":${server.port}"; ma=86400`), ...Array(4).fill(undefined)]);
        // Not on HTTP/3 itself, where it would say what the client knows.
        const h3 = await client.request();
        assert.equal(h3.headers['alt-svc'], undefined);
        await waitFor(() => client.serverSettings());
        const settings = client.serverSettings();
        assert.equal(settings.get(0x1), 4096, 'QPACK table');
        assert.equal(settings.get(0x6), 65536, 'field section size: maxHeadSize');
        assert.equal(settings.get(0x7), undefined, 'no blocked streams');
        assert.ok([...settings.keys()].some(id => (id - 0x21) % 0x1f === 0), 'a reserved setting, to be ignored');
      },
      { options: { http2: true } }
    );
    await withH3(
      ok,
      async ({ server }) => {
        const h1 = parseH1(await rawTlsRequest(server.port, 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n'));
        assert.equal(h1.headers['alt-svc'], 'h3=":443"; ma=60');
      },
      { options: { http3: { altSvc: 'h3=":443"; ma=60' } }, client: null }
    );
    await withH3(
      ok,
      async ({ server }) => {
        const h1 = parseH1(await rawTlsRequest(server.port, 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n'));
        assert.equal(h1.headers['alt-svc'], undefined);
      },
      { options: { http3: { altSvc: false } }, client: null }
    );
  });

  it('what cannot be served is refused by serve(), not left out', T, () => {
    const code = (options, expected) =>
      assert.throws(() => engine.serve({ onRequest() {} }, options), error => (assert.equal(error.code, expected), true));
    code({ http3: true }, 'MORO_ENGINE_HTTP3_NEEDS_TLS');
    code({ http3: true, ssl: { ...sslFileOptions(), maxVersion: 'TLSv1.2' } }, 'MORO_ENGINE_HTTP3_NEEDS_TLS13');
    assert.throws(() => engine.serve({ onRequest() {} }, { ssl: sslFileOptions(), http3: { congestionControl: 'vegas' } }), /congestionControl/);
    assert.throws(() => engine.serve({ onRequest() {} }, { ssl: sslFileOptions(), http3: { altSvc: 'a\r\nb: c' } }), /altSvc/);
    // A getter that throws is the caller's own error, whichever option it is.
    const boom = new Error('boom');
    assert.throws(
      () =>
        engine.serve(
          { onRequest() {} },
          {
            ssl: sslFileOptions(),
            http3: {
              get maxConcurrentStreams() {
                throw boom;
              },
            },
          }
        ),
      error => error === boom
    );
  });

  it('a UDP port that is taken makes listen() fail, and the error says which of the two it was', T, async () => {
    const taken = dgram.createSocket('udp4');
    await new Promise(resolve => taken.bind(0, '127.0.0.1', resolve));
    const { port } = taken.address();
    const id = engine.serve({ onRequest() {} }, { ssl: sslFileOptions(), http3: true });
    try {
      assert.throws(
        () => engine.listen(id, '127.0.0.1', port),
        error => error.code === 'EADDRINUSE' && error.message.includes(`127.0.0.1:${port}`) && /on UDP: http3/.test(error.message)
      );
      // Up on both or on neither: nothing answers on TCP either.
      const s = net.connect(port, '127.0.0.1');
      assert.equal(await Promise.race([once(s, 'connect').then(() => 'connected', e => e.code)]), 'ECONNREFUSED');
      // And it can still have another port; what is refused after that has
      // nothing to do with UDP.
      const other = engine.listen(id, '127.0.0.1', 0);
      const c = await H3Client.connect({ port: other });
      c.close();
      assert.throws(
        () => engine.listen(id, '127.0.0.1', 0),
        error => error.code === 'EINVAL' && !/on UDP/.test(error.message)
      );
    } finally {
      taken.close();
      engine.close(id);
    }
  });

  // The system gives out numbers for TCP and for UDP each by itself. Where none was
  // found that is free on both (Windows keeps a hundred in a row for itself, and
  // gives them out in order), HTTP/3 was on another port than listen() said, and
  // no client was ever answered there.
  const noFaults = engine?.probe().testFaults ? false : 'needs the fault points of the sanitizer build (node tools/build.mjs --sanitize)';
  it('any port is one port, on TCP and on UDP, also when none is found that is free on both', { ...T, skip: noFaults }, async () => {
    process.env.MORO_ENGINE_TEST_NO_COMMON_PORT = '1';
    try {
      for (let up = 0; up < 5; ) {
        const id = engine.serve({ onRequest: reqId => engine.respond(reqId, 200, null, 'ok') }, { ssl: sslFileOptions(), http3: true });
        try {
          let port;
          try {
            port = engine.listen(id, '127.0.0.1', 0);
          } catch (error) {
            assert.equal(error.code, 'EADDRINUSE'); // (the one of UDP is taken on TCP: then there is no server)
            continue;
          }
          const c = await H3Client.connect({ port });
          assert.equal((await c.request({ path: '/' })).status, 200);
          c.destroy();
          assert.equal(parseH1(await rawTlsRequest(port, 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')).status, 200);
          up++;
        } finally {
          engine.close(id);
        }
      }
    } finally {
      delete process.env.MORO_ENGINE_TEST_NO_COMMON_PORT;
    }
  });

  it('a request is what an HTTP/1 request is to the handler', T, async () => {
    let seen;
    await withH3(
      ctx => {
        seen = {
          method: ctx.method,
          path: ctx.path,
          query: ctx.query(),
          headers: ctx.headers(),
          host: ctx.header('host'),
          remote: ctx.remoteAddress(),
        };
        ctx.respond(200, ['Content-Type', 'text/plain', 'X-Mixed-Case', 'kept'], 'hello');
      },
      async ({ client }) => {
        const res = await client.request({
          path: '/a/b?x=1&y=two',
          authority: 'h3.test:8443',
          headers: [
            ['accept', 'text/plain'],
            ['cookie', 'a=1'],
            ['x-custom', 'v'],
            ['cookie', 'b=2'],
          ],
          huffman: true,
        });
        assert.equal(res.status, 200);
        assert.equal(res.body.toString(), 'hello');
        assert.equal(res.headers['content-type'], 'text/plain');
        assert.equal(res.headers['x-mixed-case'], 'kept');
        assert.equal(res.headers['content-length'], '5');
        assert.match(res.headers.date, /GMT$/);
      }
    );
    assert.equal(seen.method, 'GET');
    assert.equal(seen.path, '/a/b');
    assert.equal(seen.query, 'x=1&y=two');
    assert.equal(seen.host, 'h3.test:8443');
    assert.equal(seen.remote, '127.0.0.1');
    assert.deepEqual(seen.headers, ['accept', 'text/plain', 'cookie', 'a=1; b=2', 'x-custom', 'v', 'host', 'h3.test:8443']);
  });

  it('hundreds of concurrent requests each get their own answer, on one connection and on several', T, async () => {
    await withH3(
      async ctx => {
        const n = Number(ctx.path.slice(2));
        if (n % 3 === 0) await delay(n % 7); // some answer later, out of order
        ctx.respond(200, ['content-type', 'text/plain'], `answer ${n} ${'x'.repeat(n)}`);
      },
      async ({ server, client }) => {
        const more = await Promise.all([1, 2, 3].map(() => H3Client.connect({ port: server.port })));
        const all = [client, ...more];
        const results = await Promise.all(Array.from({ length: 800 }, (_, i) => all[i % 4].request({ path: `/r${i}` })));
        results.forEach((res, i) => {
          assert.equal(res.status, 200);
          assert.equal(res.body.toString(), `answer ${i} ${'x'.repeat(i)}`);
        });
        for (const c of more) c.close();
      },
      { options: { http3: { maxConcurrentStreams: 300 } } }
    );
  });

  it('more requests than may be open at once: the client is given room as they finish', T, async () => {
    await withH3(
      ok,
      async ({ client }) => {
        assert.equal(client.maxStreams[0], 5);
        for (let i = 0; i < 60; i++) {
          if (!client.canOpen()) await waitFor(() => client.canOpen());
          const res = await client.request({ path: `/${i}` });
          assert.equal(res.status, 200);
        }
        // Not more than was said: a stream past the limit ends the connection.
        // (Well past it: room for the last request may be on its way.)
        client.send(frame.stream(4 * (client.maxStreams[0] + 10), 0, Buffer.from('x')));
        const how = await client.closed;
        assert.equal(how.app, false);
        assert.equal(how.code, 0x4, 'STREAM_LIMIT_ERROR');
      },
      { options: { http3: { maxConcurrentStreams: 5 } } }
    );
  });

  it('bodies both ways through flow control, byte for byte', T, async () => {
    const down = pattern(5 << 20, 12);
    let received;
    await withH3(
      ctx => {
        if (ctx.method === 'POST') {
          const body = Buffer.from(ctx.body() ?? []);
          received = sha(body);
          ctx.respond(200, ['content-type', 'application/octet-stream'], body);
        } else {
          ctx.respond(200, ['content-type', 'application/octet-stream'], down);
        }
      },
      async ({ client }) => {
        for (const [size, piece] of [[0, 1], [1, 1], [1000, 7], [16384, 16384], [70001, 1300], [3 << 20, 1 << 20]]) {
          const up = pattern(size, size + 11);
          const echo = await client.request({ method: 'POST', path: '/up', body: up, piece });
          assert.equal(echo.status, 200, `${size}`);
          assert.equal(received, sha(up), `${size} up`);
          assert.equal(sha(echo.body), sha(up), `${size} down`);
        }
        const big = await client.request({ path: '/down' });
        assert.equal(big.headers['content-length'], String(down.length));
        assert.equal(sha(big.body), sha(down));
        // ...and several at once share the connection's window.
        const many = await Promise.all([1, 2, 3, 4].map(() => client.request({ path: '/down' })));
        for (const res of many) assert.equal(sha(res.body), sha(down));
      },
      // The client's windows are small: the reply waits for them many times.
      { options: { maxBodySize: 8 << 20 }, client: { window: 200000, streamWindow: 70000 } }
    );
  });

  it('a request may arrive in any pieces', T, async () => {
    const seen = [];
    await withH3(
      ctx => {
        seen.push([ctx.path, ctx.headers().length, Buffer.from(ctx.body() ?? []).toString()]);
        ok(ctx);
      },
      async ({ client }) => {
        const head = h3frame(0x1, encodeSection(client.fieldsFor({ method: 'POST', path: '/pieces', headers: { 'x-a': 'b'.repeat(300) } })));
        const whole = Buffer.concat([
          h3frame(0x21, Buffer.from('ignored')), // a reserved type, in front
          head,
          h3frame(0x0, Buffer.from('one ')),
          h3frame(0x40, Buffer.alloc(200)), // unknown, in the middle
          h3frame(0x0),
          h3frame(0x0, Buffer.from('two')),
          h3frame(0x1, encodeSection([['x-trailer', 'dropped']])),
          h3frame(0x21), // and behind the trailers
        ]);
        for (const step of [1, 2, 3, 7, 50, whole.length]) {
          const st = client.openBidi();
          for (let at = 0; at < whole.length; at += step) {
            st.write(whole.subarray(at, at + step), false);
          }
          st.end();
          const res = await client.response(st);
          assert.equal(res.status, 200, `in steps of ${step}`);
        }
      }
    );
    assert.equal(seen.length, 6);
    for (const s of seen) assert.deepEqual(s, ['/pieces', 4, 'one two']);
  });

  it('status codes, HEAD, bodyless statuses and the headers HTTP/3 forbids', T, async () => {
    await withH3(
      ctx => {
        switch (ctx.path) {
          case '/teapot':
            return ctx.respond(418, ['content-type', 'text/plain'], 'short and stout');
          case '/none':
            return ctx.respond(204, ['content-length', '7'], 'ignored');
          case '/reset':
            return ctx.respond(205, null, 'ignored');
          case '/notmodified':
            return ctx.respond(304, ['etag', '"v1"', 'content-length', '1234'], null);
          case '/h1headers':
            return ctx.respond(
              200,
              ['Connection', 'close', 'Keep-Alive', 'timeout=5', 'Transfer-Encoding', 'chunked', 'x-kept', 'yes'],
              'body'
            );
          case '/cookies':
            return ctx.respond(200, ['set-cookie', 'a=1; Path=/', 'set-cookie', 'b=2; HttpOnly'], '');
          default:
            return ctx.respond(200, ['content-type', 'text/plain'], 'head or get');
        }
      },
      async ({ client }) => {
        const get = (path, method = 'GET') => client.request({ path, method });
        const teapot = await get('/teapot');
        assert.equal(teapot.status, 418);
        assert.equal(teapot.body.toString(), 'short and stout');
        const none = await get('/none');
        assert.deepEqual([none.status, none.body.length, none.headers['content-length']], [204, 0, undefined]);
        const reset = await get('/reset');
        assert.deepEqual([reset.status, reset.body.length, reset.headers['content-length']], [205, 0, '0']);
        const nm = await get('/notmodified');
        assert.deepEqual([nm.status, nm.body.length, nm.headers.etag, nm.headers['content-length']], [304, 0, '"v1"', '1234']);
        const head = await get('/x', 'HEAD');
        assert.deepEqual([head.status, head.body.length, head.headers['content-length']], [200, 0, '11']);
        assert.ok(head.frames.every(([type]) => type === 0x1), 'no DATA frame on HEAD');
        const h1 = await get('/h1headers');
        assert.equal(h1.body.toString(), 'body');
        assert.equal(h1.headers['x-kept'], 'yes');
        for (const name of ['connection', 'keep-alive', 'transfer-encoding']) {
          assert.equal(h1.headers[name], undefined, `${name} must not reach an HTTP/3 client`);
        }
        const cookies = await get('/cookies');
        assert.deepEqual(cookies.headers['set-cookie'], ['a=1; Path=/', 'b=2; HttpOnly']);
        assert.ok(
          cookies.fields.filter(([n]) => n === 'set-cookie').every(([, , never]) => never),
          'a cookie is marked as one never to be put in a table'
        );
      }
    );
  });

  it('streamed responses: writeHead, write, end - with and without a declared length', T, async () => {
    await withH3(
      async ctx => {
        switch (ctx.path) {
          case '/chunks':
            ctx.writeHead(200, ['content-type', 'text/plain']);
            for (let i = 0; i < 5; i++) {
              ctx.write(`part${i};`);
              await delay(2);
            }
            return ctx.end('done');
          case '/declared':
            ctx.writeHead(200, ['content-type', 'text/plain', 'content-length', '6']);
            ctx.write('abc');
            return ctx.end('def and more than was declared');
          case '/implicit':
            ctx.write('no head, ');
            return ctx.end('still a 200');
          case '/endonly':
            return ctx.end('just end');
          case '/after':
            ctx.writeHead(201, ['x-first', 'yes']);
            return ctx.respond(500, ['x-second', 'yes'], 'the body');
          default:
            ctx.writeHead(200, ['content-length', '100']);
            ctx.write('too short');
            return ctx.end();
        }
      },
      async ({ client }) => {
        const chunks = await client.request({ path: '/chunks' });
        assert.equal(chunks.body.toString(), 'part0;part1;part2;part3;part4;done');
        assert.equal(chunks.headers['content-length'], undefined);
        const declared = await client.request({ path: '/declared' });
        assert.equal(declared.body.toString(), 'abcdef');
        const implicit = await client.request({ path: '/implicit' });
        assert.deepEqual([implicit.status, implicit.body.toString()], [200, 'no head, still a 200']);
        const endOnly = await client.request({ path: '/endonly' });
        assert.deepEqual([endOnly.body.toString(), endOnly.headers['content-length']], ['just end', '8']);
        const after = await client.request({ path: '/after' });
        assert.deepEqual([after.status, after.headers['x-first'], after.headers['x-second'], after.body.toString()], [201, 'yes', undefined, 'the body']);
        // Ending short of the declared length is an error the client sees,
        // never a response that looks complete.
        const short = await client.request({ path: '/short' });
        assert.equal(short.reset, H3.INTERNAL_ERROR);
        // ...and the connection is fine afterwards.
        assert.equal((await client.request({ path: '/endonly' })).status, 200);
      }
    );
  });

  it('a streamed response waits for a reader that stops reading, and resumes', T, async () => {
    const piece = Buffer.alloc(64 * 1024, 0x71);
    const total = 60;
    let waited = 0;
    let written = 0;
    await withH3(
      async ctx => {
        if (ctx.path !== '/slow') return ok(ctx);
        ctx.writeHead(200, ['content-type', 'application/octet-stream']);
        for (let i = 0; i < total; i++) {
          if (ctx.isAborted()) return;
          written++;
          if (!ctx.write(piece)) {
            waited++;
            await ctx.waitWritable();
          }
        }
        ctx.end();
      },
      async ({ client }) => {
        const slow = client.begin({ path: '/slow' });
        const done = client.response(slow);
        await waitFor(() => waited > 0, { message: 'write() must report backpressure while nothing is read' });
        await delay(100);
        assert.ok(written < 15, `the handler went on writing: ${written} pieces`);
        // The other streams of the connection are not held up by it.
        assert.equal((await client.request({ path: '/other' })).body.toString(), 'ok');
        // The client opens its windows.
        client.send([frame.maxData(1 << 26), frame.maxStreamData(slow.id, 1 << 26)]);
        const res = await done;
        assert.equal(res.body.length, total * piece.length);
        assert.ok(res.body.every(b => b === 0x71));
      },
      { client: { autoWindow: false, window: 400000, streamWindow: 300000 } }
    );
  });

  it('a request the client gives up is an abort for its handler, and only for it: STOP_SENDING, and RESET_STREAM', T, async () => {
    const gates = new Map();
    await withH3(
      async ctx => {
        if (ctx.path === '/ok') return ok(ctx);
        await new Promise(resolve => gates.set(ctx.path, { resolve, ctx }));
        ctx.respond(200, null, 'too late'); // a no-op for the ones given up
      },
      async ({ server, client }) => {
        const a = client.begin({ path: '/a' });
        const b = client.begin({ path: '/b' });
        await waitFor(() => gates.size === 2);
        a.stop(H3.REQUEST_CANCELLED);
        await waitFor(() => server.aborted.length === 1);
        const idOf = path => gates.get(path).ctx.reqId;
        assert.equal(server.aborted[0], idOf('/a'));
        assert.equal(engine.isAborted(idOf('/a')), true);
        assert.equal(engine.isAborted(idOf('/b')), false);
        gates.get('/a').resolve();
        gates.get('/b').resolve();
        assert.equal((await client.response(b)).body.toString(), 'too late');
        assert.equal((await client.response(a)).reset, H3.REQUEST_CANCELLED, 'STOP_SENDING is answered with RESET_STREAM and its code');
        // A request that is reset before it is complete never reaches a handler.
        const c = client.begin({ path: '/c', method: 'POST', body: 'some', end: false });
        await delay(20);
        c.reset(H3.REQUEST_CANCELLED);
        assert.equal((await client.response(c)).reset, H3.REQUEST_CANCELLED);
        assert.equal((await client.request({ path: '/ok' })).body.toString(), 'ok');
        await delay(50);
        assert.equal(server.aborted.length, 1, 'one abort, once');
        assert.deepEqual(server.requests.map(r => r.path), ['/a', '/b', '/ok']);
      }
    );
  });

  // Requests in every state a response can be in, and then `end`.
  async function inEveryState(end, check) {
    const held = new Map();
    const server = await startFixtureServer(
      engine,
      ctx => {
        if (ctx.path === '/ok') return ok(ctx);
        held.set(ctx.path, ctx);
        if (ctx.path === '/head') ctx.writeHead(200, ['x-a', 'b']);
        if (ctx.path === '/some') {
          ctx.writeHead(200, null);
          ctx.write('some');
        }
        if (ctx.path === '/declared') {
          ctx.writeHead(200, ['content-length', '100']);
          ctx.write('ten bytes.');
        }
        if (ctx.path === '/full') {
          ctx.writeHead(200, null);
          while (ctx.write(Buffer.alloc(100000)));
        }
      },
      { ssl: sslFileOptions(), http3: true }
    );
    const client = await H3Client.connect({ port: server.port, autoWindow: false, streamWindow: 200000 });
    try {
      const streams = ['/none', '/head', '/some', '/declared', '/full'].map(path => client.begin({ path }));
      const partial = client.begin({ path: '/partial', method: 'POST', body: 'abc', end: false });
      await waitFor(() => held.size === 5);
      await delay(30);
      await end({ server, client, streams, partial });
      await waitFor(() => server.aborted.length === 5, { message: 'not every held request was aborted' });
      // Whatever a handler still does with them is nothing.
      for (const ctx of held.values()) {
        assert.equal(ctx.isAborted(), true);
        ctx.writeHead(200, null);
        assert.ok(!ctx.write('late'));
        ctx.end('late');
        ctx.respond(200, null, 'late');
      }
      await delay(50);
      assert.equal(new Set(server.aborted).size, 5);
      assert.equal(server.aborted.length, 5, 'each once');
      assert.ok(!server.requests.some(r => r.path === '/partial'));
      await check({ server, client, streams });
    } finally {
      client.destroy();
      server.close();
    }
  }

  it('responding to requests the client gave up does nothing, whatever the response had got to', T, async () => {
    await inEveryState(
      ({ streams, partial }) => {
        for (const st of streams) st.stop(H3.REQUEST_CANCELLED);
        partial.reset(H3.REQUEST_CANCELLED);
      },
      async ({ client }) => {
        assert.equal(client.closedWith, null);
        assert.equal((await client.request({ path: '/ok' })).body.toString(), 'ok');
      }
    );
  });

  it('a client that goes away with requests in every state aborts the ones handlers hold, once each; the server goes on', T, async () => {
    await inEveryState(
      ({ client }) => client.close(H3.NO_ERROR),
      async ({ server }) => {
        const again = await H3Client.connect({ port: server.port });
        assert.equal((await again.request({ path: '/ok' })).body.toString(), 'ok');
        again.close();
      }
    );
  });

  it('closing the server with streams in every state aborts the ones handlers hold, once each, and tells the client', T, async () => {
    await inEveryState(
      ({ server }) => server.close(),
      async ({ client }) => {
        const how = await client.closed;
        assert.deepEqual([how.app, how.code], [true, H3.NO_ERROR]);
      }
    );
  });

  it('a handler that closes the server from inside a request leaves nothing behind', T, async () => {
    const calls = [];
    let server;
    let wrote;
    server = await startFixtureServer(
      engine,
      ctx => {
        calls.push(ctx.path);
        if (ctx.path === '/close') {
          ctx.writeHead(200, null);
          ctx.write('going');
          server.close();
          wrote = ctx.write('gone');
          ctx.end('gone');
          ctx.respond(200, null, 'gone');
        }
      },
      { ssl: sslFileOptions(), http3: true }
    );
    const other = await H3Client.connect({ port: server.port });
    other.begin({ path: '/other-1' });
    other.begin({ path: '/other-2' });
    await waitFor(() => calls.length === 2);
    const client = await H3Client.connect({ port: server.port });
    // All of them in one datagram.
    const frames = ['/before', '/close', '/after-1', '/after-2'].map(path => {
      const st = client.openBidi();
      return [st.id, h3frame(0x1, encodeSection(client.fieldsFor({ path })))];
    });
    client.send([Buffer.concat(frames.map(([id, data]) => frame.stream(id, 0, data, true)))]);
    await Promise.all([client.closed, other.closed]);
    await delay(50);
    assert.ok(!wrote, 'write() after close() reports the request gone');
    assert.deepEqual(calls.filter(path => path.startsWith('/after')), [], 'no request reaches a handler after close()');
    assert.equal(server.aborted.length, 4); // /other-1, /other-2, /before, /close
    assert.equal(new Set(server.aborted).size, 4);
  });

  // The server uses its request objects again, for whoever comes next. One
  // that is let go of twice would be two clients' at once.
  for (const how of ['the handler closes the server', 'its answer is one too many for a client that takes none']) {
    it(`a connection that ends in the middle of a read, while its client gives up another request (${how}): each request is over once`, T, async () => {
      const waiting = [];
      const limit = how.startsWith('its');
      let server;
      server = await startFixtureServer(
        engine,
        ctx => {
          if (ctx.path === '/end') return limit ? ctx.respond(200, null, Buffer.alloc(50000)) : server.close();
          if (ctx.path.startsWith('/for-')) {
            waiting.push(ctx);
            // (Answered together, the last one first.)
            if (waiting.length === 6) for (const w of waiting.splice(0).reverse()) w.respond(200, null, `private: ${w.path}`);
          }
        },
        { ssl: sslFileOptions(), http3: true, ...(limit ? { responseBackpressureLimit: 20000 } : {}) }
      );
      try {
        for (let round = 0; round < 5; round++) {
          const client = await H3Client.connect({ port: server.port, autoWindow: false, streamWindow: 1000 });
          const seen = server.requests.length;
          const held = Array.from({ length: 3 }, (_, i) => client.begin({ path: `/held-${i}` }));
          if (limit) client.begin({ path: '/end' }); // what it does not take
          await waitFor(() => server.requests.length === seen + held.length + (limit ? 1 : 0));
          const last = client.openBidi();
          client.send([
            Buffer.concat([
              frame.stream(last.id, 0, h3frame(0x1, encodeSection(client.fieldsFor({ path: '/end' }))), true),
              ...held.map(st => frame.stopSending(st.id, H3.REQUEST_CANCELLED)),
            ]),
          ]);
          const { code } = await client.closed;
          assert.equal(code, limit ? H3.EXCESSIVE_LOAD : H3.NO_ERROR);
          client.destroy();
          if (!limit) break;
          const users = await Promise.all(['alice', 'bob'].map(() => H3Client.connect({ port: server.port })));
          const got = await Promise.all(users.flatMap((c, u) => [0, 1, 2].map(i => c.request({ path: `/for-${['alice', 'bob'][u]}-${i}` }))));
          assert.deepEqual(got.map(r => r.body.toString()), ['alice', 'bob'].flatMap(u => [0, 1, 2].map(i => `private: /for-${u}-${i}`)));
          for (const c of users) c.close();
        }
        await delay(20);
        assert.equal(new Set(server.aborted).size, server.aborted.length, 'once each');
        assert.equal(server.aborted.length, limit ? 15 : 4);
      } finally {
        server.close();
      }
    });
  }

  it('stopListening: GOAWAY, what is in flight completes, what comes after is refused so it can be sent elsewhere', T, async () => {
    let release;
    await withH3(
      async ctx => {
        if (ctx.path === '/first') return ok(ctx);
        await new Promise(resolve => (release = resolve));
        ctx.respond(200, null, 'finished');
      },
      async ({ server, client }) => {
        assert.equal((await client.request({ path: '/first' })).status, 200);
        const pending = client.request({ path: '/inflight' });
        await waitFor(() => release);
        engine.stopListening(server.serverId);
        await waitFor(() => client.serverControl()?.some(([type]) => type === 0x7));
        const goaway = client.serverControl().find(([type]) => type === 0x7);
        assert.equal(goaway[1][0], 8, 'the first request it does not take: stream 8');
        const late = await client.request({ path: '/late' });
        assert.equal(late.reset, H3.REQUEST_REJECTED);
        // One that is still being sent is told to stop, too.
        const sending = client.begin({ path: '/late', method: 'POST', body: 'some', end: false });
        await waitFor(() => sending.stopCode !== null);
        assert.equal(sending.stopCode, H3.REQUEST_REJECTED);
        assert.equal((await client.response(sending)).reset, H3.REQUEST_REJECTED);
        // No new connection either: refused at once, not left to time out.
        const other = new H3Client({ port: server.port });
        await other.start();
        const how = await other.closed;
        assert.deepEqual([how.app, how.code], [false, 0x2], 'CONNECTION_REFUSED');
        release();
        assert.equal((await pending).body.toString(), 'finished');
        assert.deepEqual(server.requests.map(r => r.path), ['/first', '/inflight']);
      }
    );
  });

  it('stopListening: a connection with nothing left to answer is closed by the server, not waited for', T, async () => {
    let release;
    await withH3(
      ctx => void (release = () => ctx.respond(200, null, 'finished')),
      async ({ server, client }) => {
        const pending = client.request({ path: '/inflight' });
        await waitFor(() => release);
        engine.stopListening(server.serverId);
        const start = Date.now();
        // Not while a handler holds a request, however long that takes.
        assert.equal(await Promise.race([client.closed, delay(1500).then(() => 'open')]), 'open');
        release();
        assert.equal((await pending).body.toString(), 'finished');
        const how = await client.closed;
        assert.deepEqual([how.app, how.code], [true, H3.NO_ERROR]);
        assert.ok(Date.now() - start < 6000);
      },
      { options: { requestTimeoutMs: 1000 } }
    );
  });

  // A client can keep its connection alive for as long as it likes, so what
  // ends a request that never arrives is a budget of its own.
  it('a request that is not whole after requestTimeoutMs is answered 408, whatever else the client sends', T, async () => {
    const held = [];
    await withH3(
      ctx => (ctx.path === '/slow-handler' ? void held.push(ctx) : ok(ctx)),
      async ({ server, client }) => {
        const handled = client.request({ path: '/slow-handler' });
        const start = Date.now();
        const noBody = client.begin({ path: '/upload', method: 'POST', body: 'x', end: false });
        const noHead = client.openBidi();
        noHead.write(Buffer.from([0x01, 0x40])); // HEADERS, and half of its length
        const drip = setInterval(() => {
          noBody.write(h3frame(0x0, 'y'));
          client.send(frame.ping());
        }, 50);
        try {
          for (const st of [noBody, noHead]) {
            const res = await client.response(st);
            assert.equal(res.status, 408);
            assert.equal(st.stopCode, H3.NO_ERROR);
          }
          const took = Date.now() - start;
          assert.ok(took >= 1000 && took < 5000, `after ${took} ms`);
        } finally {
          clearInterval(drip);
        }
        // The connection goes on, and so does the request a handler has.
        assert.equal((await client.request({ path: '/next' })).status, 200);
        held[0].respond(200, null, 'late');
        assert.equal((await handled).body.toString(), 'late');
        assert.deepEqual(server.requests.map(r => r.path), ['/slow-handler', '/next']);
      },
      { options: { requestTimeoutMs: 1000 } }
    );
  });

  it('receive windows as small as they come: slower, and never stuck', T, async () => {
    for (const [initialWindowSize, connectionWindowSize] of [[1, 1], [1000, 1], [3000, 20000]]) {
      await withH3(
        ctx => ctx.respond(200, null, Buffer.from(ctx.body())),
        async ({ client }) => {
          const n = initialWindowSize === 1 ? 300 : 40000;
          const bodies = Array.from({ length: 3 }, (_, i) => Buffer.alloc(n, 65 + i));
          const got = await Promise.all(bodies.map(body => client.request({ method: 'POST', body })));
          got.forEach((res, i) => assert.ok(res.body.equals(bodies[i])));
        },
        { options: { http3: { initialWindowSize, connectionWindowSize } } }
      );
    }
  });

  it('limits: a body, a head and a target over what the server allows, declared or not', T, async () => {
    await withH3(
      ok,
      async ({ server, client }) => {
        const status = async options => {
          const res = await client.request(options);
          assert.equal(res.closed, null);
          return res;
        };
        const tooBig = await status({ method: 'POST', body: Buffer.alloc(5000) });
        assert.equal(tooBig.status, 413);
        assert.equal(tooBig.headers['content-length'], '0');
        assert.equal((await status({ method: 'POST', headers: { 'content-length': '5000' }, body: Buffer.alloc(5000) })).status, 413);
        // Told to stop, when it is still sending.
        const st = client.begin({ method: 'POST', headers: { 'content-length': '5000' }, body: Buffer.alloc(100), end: false });
        assert.equal((await client.response(st)).status, 413);
        assert.equal(st.stopCode, H3.NO_ERROR);
        const many = Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`x-h${i}`, 'v']));
        assert.equal((await status({ headers: many })).status, 431, 'more fields than maxHeaders');
        assert.equal((await status({ headers: { 'x-big': 'v'.repeat(3000) } })).status, 431, 'more bytes than maxHeadSize');
        assert.equal((await status({ headers: { 'x-huge': 'v'.repeat(20000) } })).status, 431, 'a section too long to be read');
        assert.equal((await status({ path: `/${'p'.repeat(300)}` })).status, 414);
        assert.equal((await status({})).status, 200);
        assert.equal(server.requests.length, 1);
      },
      { options: { maxBodySize: 1000, maxHeadSize: 2048, maxHeaders: 10, maxUriSize: 256 } }
    );
  });

  it('maxConnections counts TCP and QUIC connections together', T, async () => {
    await withH3(
      ok,
      async ({ server, client }) => {
        const connectTcp = async () => {
          const s = tls.connect({ port: server.port, host: '127.0.0.1', rejectUnauthorized: false });
          s.on('error', () => {});
          const open = await Promise.race([once(s, 'secureConnect').then(() => true, () => false), once(s, 'close').then(() => false)]);
          return open ? s : null;
        };
        const refused = async () => {
          const c = new H3Client({ port: server.port });
          await c.start();
          const how = await Promise.race([c.closed, c.ready.then(() => 'served')]);
          c.destroy();
          return how.app === false && how.code === 0x2;
        };
        const until = async (fn, what) => {
          for (let i = 0; i < 100; i++, await delay(20)) if (await fn()) return;
          assert.fail(what);
        };
        const first = await connectTcp();
        assert.ok(first, 'one of each');
        assert.equal(await refused(), true);
        assert.equal(await connectTcp(), null);
        // Room made by one of either kind is room for the other.
        client.close();
        let second = null;
        await until(async () => (second = await connectTcp()) !== null, 'no room for a TCP connection');
        assert.equal(await refused(), true);
        first.destroy();
        await until(async () => !(await refused()), 'no room for a QUIC connection');
        second.destroy();
      },
      { options: { maxConnections: 2 } }
    );
  });

  it('static routes and prepared responses answer HTTP/3 requests', T, async () => {
    const GET = 0;
    let tpl;
    await withH3(
      ctx => {
        if (ctx.path === '/tpl') return engine.respondPrepared(ctx.reqId, tpl, '{"from":"template"}');
        if (ctx.path === '/tpl-empty') return engine.respondPreparedEmpty(ctx.reqId, tpl);
        if (ctx.path === '/tpl-stream') {
          engine.writeHeadPrepared(ctx.reqId, tpl);
          return ctx.end('[]');
        }
        ctx.respond(404, null, 'no');
      },
      async ({ server, client }) => {
        engine.setStaticRoute(server.serverId, GET, '/static', 200, ['content-type', 'text/html'], '<p>static</p>');
        engine.setParamRoute(server.serverId, GET, '/user/', '', 200, ['content-type', 'text/plain']);
        tpl = engine.prepareResponse(server.serverId, 201, ['content-type', 'application/json', 'x-long-name-for-huffman', 'a value of some length']);
        const fixed = await client.request({ path: '/static' });
        assert.deepEqual([fixed.status, fixed.headers['content-type'], fixed.body.toString()], [200, 'text/html', '<p>static</p>']);
        const user = await client.request({ path: '/user/4711' });
        assert.deepEqual([user.status, user.body.toString()], [200, '4711']);
        assert.equal(server.requests.length, 0, 'answered without a handler');
        for (let i = 0; i < 2; i++) {
          const res = await client.request({ path: '/tpl' });
          assert.deepEqual([res.status, res.headers['content-type'], res.headers['x-long-name-for-huffman']], [201, 'application/json', 'a value of some length']);
          assert.equal(res.body.toString(), '{"from":"template"}');
        }
        assert.equal((await client.request({ path: '/tpl-empty' })).headers['content-length'], '0');
        assert.equal((await client.request({ path: '/tpl-stream' })).body.toString(), '[]');
      }
    );
  });

  it('the typed body reads work on an HTTP/3 request', T, async () => {
    const seen = [];
    await withH3(
      ctx => {
        const type = engine.getBodyType(ctx.reqId);
        if (ctx.path === '/text') {
          seen.push([type, engine.getBodyText(ctx.reqId)]);
          ok(ctx);
        } else {
          const lent = engine.getBodyLent(ctx.reqId);
          seen.push([type, lent.byteLength]);
          ctx.respond(200, ['content-type', 'application/octet-stream'], Buffer.from(lent));
          seen.push(['after', lent.byteLength]);
        }
      },
      async ({ client }) => {
        await client.request({ method: 'POST', path: '/text', headers: { 'content-type': 'application/json' }, body: '{"a":1}' });
        const bytes = pattern(70000, 5);
        const echo = await client.request({ method: 'POST', path: '/lent', headers: { 'content-type': 'application/octet-stream' }, body: bytes });
        assert.equal(sha(echo.body), sha(bytes));
        await client.request({ path: '/text' });
      }
    );
    assert.deepEqual(seen, [['application/json', '{"a":1}'], ['application/octet-stream', 70000], ['after', 0], [null, '']]);
  });

  it('Expect: 100-continue is answered before the body is sent', T, async () => {
    await withH3(
      ctx => ctx.respond(200, null, Buffer.from(ctx.body())),
      async ({ client }) => {
        const st = client.begin({ method: 'POST', headers: { expect: '100-continue', 'content-length': '4' }, end: false });
        await waitFor(() => st.data.length > 0);
        st.end(h3frame(0x0, Buffer.from('body')));
        const res = await client.response(st);
        assert.deepEqual(res.interim, [100]);
        assert.deepEqual([res.status, res.body.toString()], [200, 'body']);
        // Not when the body came along with the head.
        const at = await client.request({ method: 'POST', headers: { expect: '100-continue' }, body: 'body' });
        assert.deepEqual(at.interim, []);
      }
    );
  });

  describe('malformed requests', () => {
    const base = [[':method', 'GET'], [':scheme', 'https'], [':authority', 'localhost'], [':path', '/']];
    const without = name => base.filter(([n]) => n !== name);
    const cases = {
      'no :method': without(':method'),
      'no :scheme': without(':scheme'),
      'no :path': without(':path'),
      'no authority': without(':authority'),
      'an empty :authority': [...without(':authority'), [':authority', '']],
      'an empty :path': [...without(':path'), [':path', '']],
      'a relative :path': [...without(':path'), [':path', 'a/b']],
      '* with GET': [...without(':path'), [':path', '*']],
      'two :path': [...base, [':path', '/2']],
      'an unknown pseudo-header': [...base, [':proto', 'x']],
      'a response pseudo-header': [...base, [':status', '200']],
      'a pseudo-header behind a field': [base[0], base[1], ['a', 'b'], base[2], base[3]],
      'an uppercase name': [...base, ['X-A', 'b']],
      'a name that is not a token': [...base, ['x a', 'b']],
      'an empty name': [...base, ['', 'b']],
      'CR and LF in a value': [...base, ['x-a', 'b\r\nx-c: d']],
      'NUL in a value': [...base, ['x-a', 'b\0c']],
      'space around a value': [...base, ['x-a', ' b']],
      'connection': [...base, ['connection', 'close']],
      'transfer-encoding': [...base, ['transfer-encoding', 'chunked']],
      'te: gzip': [...base, ['te', 'gzip']],
      'two hosts': [...without(':authority'), ['host', 'a'], ['host', 'a']],
      'a host with userinfo': [...without(':authority'), [':authority', 'u@localhost']],
      'a content-length that is not a number': [...base, ['content-length', '1x']],
      'two content-lengths': [...base, ['content-length', '0'], ['content-length', '1']],
      'a control byte in the path': [...without(':path'), [':path', '/a\x01']],
      'CONNECT': [[':method', 'CONNECT'], [':authority', 'localhost:443']],
    };
    it('each is a stream error of its own; the connection and its other requests go on', T, async () => {
      await withH3(
        ok,
        async ({ server, client }) => {
          for (const [what, fields] of Object.entries(cases)) {
            const res = await client.request({ fields });
            assert.equal(res.reset, H3.MESSAGE_ERROR, what);
            assert.equal(res.closed, null, what);
          }
          // The same as a stream that is not whole.
          const short = await client.request({ method: 'POST', headers: { 'content-length': '5' }, body: 'four' });
          assert.equal(short.reset, H3.MESSAGE_ERROR, 'less body than content-length says');
          const long = await client.request({ method: 'POST', headers: { 'content-length': '3' }, body: 'four' });
          assert.equal(long.reset, H3.MESSAGE_ERROR, 'more');
          const trailers = await client.request({ method: 'POST', body: 'a', trailers: [['connection', 'close']] });
          assert.equal(trailers.reset, H3.MESSAGE_ERROR, 'connection in the trailers');
          const pseudo = await client.request({ method: 'POST', body: 'a', trailers: [[':path', '/']] });
          assert.equal(pseudo.reset, H3.MESSAGE_ERROR, 'a pseudo-header in the trailers');
          const nothing = client.openBidi();
          nothing.end();
          assert.equal((await client.response(nothing)).reset, H3.REQUEST_INCOMPLETE);
          assert.deepEqual(server.requests, []);
          // What is allowed.
          assert.equal((await client.request({ fields: [...base, ['te', 'trailers']] })).status, 200);
          assert.equal((await client.request({ fields: [[':method', 'OPTIONS'], [':scheme', 'https'], [':authority', 'localhost'], [':path', '*']] })).status, 200);
          assert.equal((await client.request({ fields: [...without(':authority'), ['host', 'localhost']] })).status, 200);
          assert.equal((await client.request({ method: 'POST', body: 'a', trailers: [['x-checksum', '1']] })).status, 200);
        }
      );
    });
  });

  describe('errors that end the connection', () => {
    const get = () => encodeSection([[':method', 'GET'], [':scheme', 'https'], [':authority', 'localhost'], [':path', '/']]);
    const onRequestStream = data => client => client.openBidi().write(data, true);
    const onControl = data => client => client.control.write(data);
    const uni = data => client => client.openUni().write(data);
    const cases = [
      ['DATA before HEADERS', H3.FRAME_UNEXPECTED, onRequestStream(h3frame(0x0, Buffer.from('x')))],
      ['HEADERS after the trailers', H3.FRAME_UNEXPECTED, onRequestStream(Buffer.concat([h3frame(1, get()), h3frame(1, encodeSection([['a', 'b']])), h3frame(1, encodeSection([['a', 'b']]))]))],
      ['DATA after the trailers', H3.FRAME_UNEXPECTED, onRequestStream(Buffer.concat([h3frame(1, get()), h3frame(1, encodeSection([['a', 'b']])), h3frame(0, Buffer.from('x'))]))],
      ['SETTINGS on a request stream', H3.FRAME_UNEXPECTED, onRequestStream(settingsFrame([]))],
      ['GOAWAY on a request stream', H3.FRAME_UNEXPECTED, onRequestStream(h3frame(0x7, varint(0)))],
      ['PRIORITY_UPDATE on a request stream', H3.FRAME_UNEXPECTED, onRequestStream(h3frame(0xf0700, varint(0)))],
      ['an HTTP/2 frame type', H3.FRAME_UNEXPECTED, onRequestStream(h3frame(0x8, Buffer.alloc(4)))],
      ['a stream that ends inside a frame', H3.FRAME_ERROR, onRequestStream(h3frame(1, get()).subarray(0, 8))],
      ['a stream that ends inside a frame header', H3.FRAME_ERROR, onRequestStream(Buffer.concat([h3frame(1, get()), Buffer.from([0x0])]))],
      ['a stream that ends inside its body', H3.FRAME_ERROR, onRequestStream(Buffer.concat([h3frame(1, get()), varint(0), varint(10), Buffer.from('short')]))],
      ['an empty HEADERS', H3.QPACK_DECOMPRESSION_FAILED, onRequestStream(h3frame(1))],
      ['a static index past the table', H3.QPACK_DECOMPRESSION_FAILED, onRequestStream(h3frame(1, Buffer.concat([get(), Buffer.from([0xff, 0x24])])))],
      ['a section that would have to wait for the table', H3.QPACK_DECOMPRESSION_FAILED, onRequestStream(h3frame(1, Buffer.from([0x02, 0x00, 0x80])))],
      ['a second SETTINGS', H3.FRAME_UNEXPECTED, onControl(settingsFrame([]))],
      ['DATA on the control stream', H3.FRAME_UNEXPECTED, onControl(h3frame(0x0))],
      ['an HTTP/2 frame type on the control stream', H3.FRAME_UNEXPECTED, onControl(h3frame(0x2, Buffer.alloc(5)))],
      ['CANCEL_PUSH of a push there never was', H3.ID_ERROR, onControl(h3frame(0x3, varint(0)))],
      ['MAX_PUSH_ID that goes down', H3.ID_ERROR, onControl(Buffer.concat([h3frame(0xd, varint(5)), h3frame(0xd, varint(4))]))],
      ['GOAWAY that goes up', H3.ID_ERROR, onControl(Buffer.concat([h3frame(0x7, varint(0)), h3frame(0x7, varint(1))]))],
      ['MAX_PUSH_ID with more behind it', H3.FRAME_ERROR, onControl(h3frame(0xd, Buffer.concat([varint(5), varint(5)])))],
      ['GOAWAY without an id', H3.FRAME_ERROR, onControl(h3frame(0x7))],
      ['PRIORITY_UPDATE for a stream that is no request', H3.ID_ERROR, onControl(h3frame(0xf0700, varint(2)))],
      ['PRIORITY_UPDATE for a push', H3.ID_ERROR, onControl(h3frame(0xf0701, varint(0)))],
      ['a GOAWAY with more in it than an id', H3.FRAME_ERROR, onControl(Buffer.concat([varint(0x7), varint(9), Buffer.alloc(9)]))],
      ['a control frame of 2^30 bytes', H3.EXCESSIVE_LOAD, onControl(Buffer.concat([varint(0x7), varint(2 ** 30)]))],
      ['a second control stream', H3.STREAM_CREATION_ERROR, uni(Buffer.concat([varint(0), settingsFrame([])]))],
      ['a push stream', H3.STREAM_CREATION_ERROR, uni(varint(1))],
      ['the control stream ending', H3.CLOSED_CRITICAL_STREAM, client => client.control.end()],
      ['the control stream reset', H3.CLOSED_CRITICAL_STREAM, client => client.control.reset(0x100)],
      ['an encoder stream ending', H3.CLOSED_CRITICAL_STREAM, client => client.openEncoder().end()],
      ['a table larger than was offered', H3.QPACK_ENCODER_STREAM_ERROR, client => client.openEncoder().write(prefixInt(4097, 5, 0x20))],
      ['an entry larger than the table', H3.QPACK_ENCODER_STREAM_ERROR, client => client.openEncoder().write(Buffer.concat([prefixInt(64, 5, 0x20), prefixInt(4, 6, 0xc0), prefixInt(64, 7)]))],
      ['an acknowledgment of a section that used no table', H3.QPACK_DECODER_STREAM_ERROR, client => client.openDecoder().write(Buffer.from([0x80]))],
      ['the server told to stop its control stream', H3.CLOSED_CRITICAL_STREAM, async client => {
        await waitFor(() => client.serverControl());
        client.peerStreams.find(st => st.data[0] === 0).stop(0x100);
      }],
    ];
    for (const [what, code, act] of cases) {
      it(what, T, async () => {
        await withH3(
          ok,
          async ({ server, client }) => {
            await act(client);
            const how = await client.closed;
            assert.deepEqual([how.app, how.code], [true, code]);
            // Nobody else is affected.
            const again = await H3Client.connect({ port: server.port });
            assert.equal((await again.request()).status, 200);
            again.close();
          }
        );
      });
    }
    it('settings: none first, HTTP/2 ones, one twice, one cut short', T, async () => {
      const broken = [
        [Buffer.concat([varint(0), h3frame(0xd, varint(1))]), H3.MISSING_SETTINGS],
        [Buffer.concat([varint(0), settingsFrame([[0x2, 0]])]), H3.SETTINGS_ERROR],
        [Buffer.concat([varint(0), settingsFrame([[0x40, 0], [0x33, 1], [0x40, 1]])]), H3.SETTINGS_ERROR],
        [Buffer.concat([varint(0), h3frame(0x4, varint(0x6))]), H3.FRAME_ERROR],
      ];
      for (const [bytes, code] of broken) {
        await withH3(
          ok,
          async ({ client }) => {
            client.openUni().write(bytes);
            const how = await client.closed;
            assert.deepEqual([how.app, how.code], [true, code]);
          },
          { client: { control: false } }
        );
      }
    });
  });

  it('streams of unknown types are ignored, and told so', T, async () => {
    await withH3(
      ok,
      async ({ client }) => {
        const odd = client.openUni();
        odd.write(Buffer.concat([varint(0x21), Buffer.from('whatever')]));
        await waitFor(() => odd.stopCode !== null);
        assert.equal(odd.stopCode, H3.STREAM_CREATION_ERROR);
        odd.reset(0x100);
        assert.equal((await client.request()).status, 200);
        // A type may take more than one packet to arrive.
        const slow = client.openUni();
        slow.write(varint(0x4000 + 0x21).subarray(0, 1));
        await delay(20);
        slow.write(varint(0x4000 + 0x21).subarray(1));
        assert.equal((await client.request()).status, 200);
      }
    );
  });

  it('the QPACK table: entries are acknowledged, used, evicted, and never waited for', T, async () => {
    const seen = [];
    await withH3(
      ctx => {
        const h = ctx.headers();
        seen.push(h.filter((_, i) => i % 2 === 1 && h[i - 1].startsWith('x-')));
        ok(ctx);
      },
      async ({ client }) => {
        const enc = client.openEncoder();
        const str = (text, bits = 7, high = 0) => Buffer.concat([prefixInt(text.length, bits, high), Buffer.from(text)]);
        const insert = (name, value) => Buffer.concat([str(name, 5, 0x40), str(value)]);
        const pseudo = Buffer.from([0xd1, 0xd7, 0x50, 0x09, ...Buffer.from('localhost'), 0xc1]);
        const section = (required, base, refs) => {
          const most = 128; // 4096 / 32
          const enc = required === 0 ? 0 : (required % (2 * most)) + 1;
          const delta = base - required;
          return Buffer.concat([prefixInt(enc, 8), delta >= 0 ? prefixInt(delta, 7) : prefixInt(-delta - 1, 7, 0x80), pseudo, ...refs]);
        };
        const get = async data => {
          const st = client.openBidi();
          st.end(h3frame(1, data));
          return client.response(st);
        };
        const told = async bytes => waitFor(() => client.serverDecoder()?.includes(Buffer.from(bytes)), { message: `the decoder never said ${bytes}` });

        // In pieces, so that instructions arrive cut.
        const setup = Buffer.concat([prefixInt(200, 5, 0x20), insert('x-one', '1'), insert('x-two', '2')]);
        for (const byte of setup) enc.write(Buffer.from([byte]));
        await waitFor(() => (client.serverDecoder() ?? []).reduce((n, b) => n + (b < 0x40 ? b : 0), 0) === 2);
        // Relative to the base, and past it.
        let res = await get(section(2, 2, [Buffer.from([0x80]), Buffer.from([0x81])]));
        assert.equal(res.status, 200);
        res = await get(section(2, 0, [Buffer.from([0x10]), Buffer.from([0x11])]));
        assert.equal(res.status, 200);
        assert.deepEqual(seen, [['2', '1'], ['1', '2']]);
        await told([0x80 | 0, 0x80 | 4]); // Section Acknowledgment for streams 0 and 4
        // By name only, duplicated, and with a value of its own.
        enc.write(Buffer.concat([Buffer.from([0x01]) /* duplicate x-one */, Buffer.concat([Buffer.from([0x81]), str('3')]) /* x-two: 3 */]));
        await told([0x02]);
        res = await get(section(4, 4, [Buffer.from([0x80]), Buffer.from([0x81]), Buffer.concat([Buffer.from([0x40]), str('4')])]));
        assert.equal(res.status, 200);
        assert.deepEqual(seen[2], ['3', '1', '4']);
        // 200 bytes hold five of these; the first is evicted by the sixth.
        for (let i = 0; i < 4; i++) enc.write(insert('x-n', String(i)));
        await delay(50);
        res = await get(section(8, 8, [Buffer.from([0x80])]));
        assert.deepEqual(seen[3], ['3']);
        // An evicted entry is an error; so is one past the count the section declares.
        const st = client.openBidi();
        st.end(h3frame(1, section(8, 8, [prefixInt(7, 6, 0x80)])));
        const how = await client.closed;
        assert.deepEqual([how.app, how.code], [true, H3.QPACK_DECOMPRESSION_FAILED]);
      }
    );
    // Without a table there is nothing to acknowledge and no stream for it.
    await withH3(
      ok,
      async ({ client }) => {
        assert.equal((await client.request()).status, 200);
        await delay(30);
        assert.equal(client.serverDecoder(), null);
        assert.equal(client.serverSettings().get(0x1), undefined);
        client.openEncoder().write(prefixInt(1, 5, 0x20));
        assert.equal((await client.closed).code, H3.QPACK_ENCODER_STREAM_ERROR);
      },
      { options: { http3: { qpackMaxTableCapacity: 0 } } }
    );
  });

  it('priorities: urgent responses go first, incremental ones share', T, async () => {
    const big = Buffer.alloc(300000, 'b');
    const order = [];
    await withH3(
      ctx => ctx.respond(200, null, big),
      async ({ client }) => {
        const start = (path, priority) => {
          const st = client.openBidi();
          st.once('data', () => {});
          let marks = 0;
          st.on('data', () => {
            const at = Math.floor(st.recvOffset / 100000);
            while (marks < at) {
              marks++;
              order.push(path);
            }
          });
          return [st, h3frame(1, encodeSection(client.fieldsFor({ path: `/${path}`, headers: priority ? { priority } : {} })))];
        };
        // All in one packet, the least urgent first; nothing can be sent but
        // the first window until all of them are waiting.
        const set = [start('low', 'u=7'), start('normal'), start('inc-1', 'u=2, i'), start('inc-2', 'u=2,i=?1'), start('urgent', 'u=0'), start('changed', 'u=6')];
        client.send([
          Buffer.concat(set.map(([st, data]) => frame.stream(st.id, 0, data, true))),
          frame.stream(client.control.id, client.control.sendOffset, h3frame(0xf0700, Buffer.concat([varint(set[5][0].id), Buffer.from('u=1')])), false),
        ]);
        await delay(100);
        // (Opened a little at a time: a burst that overruns the client's
        // socket is sent again in parts, and the order is then not the one
        // the server chose.)
        Object.assign(client.o, { autoWindow: true, window: 120000 });
        client.windowEdge = 120000;
        client.send(frame.maxData(120000));
        const all = await Promise.all(set.map(([st]) => client.response(st)));
        for (const res of all) assert.equal(res.body.length, big.length);
      },
      { client: { window: 1000, streamWindow: 1 << 24, autoWindow: false } }
    );
    const first = path => order.indexOf(path);
    const last = path => order.lastIndexOf(path);
    assert.ok(last('urgent') < first('changed'), `urgent before u=1: ${order}`);
    assert.ok(last('changed') < Math.min(first('inc-1'), first('inc-2')), `PRIORITY_UPDATE moved it up: ${order}`);
    assert.ok(first('inc-2') < last('inc-1') && first('inc-1') < last('inc-2'), `the incremental two share: ${order}`);
    assert.ok(Math.max(last('inc-1'), last('inc-2')) < first('normal'), `u=2 before the default u=3: ${order}`);
    assert.ok(last('normal') < first('low'), `u=7 last: ${order}`);
  });

  it('a client is not answered further ahead than it takes what it asked for', T, async () => {
    const image = Buffer.alloc(600000, 'i');
    await withH3(
      ctx => ctx.respond(200, null, ctx.path === '/small' ? 'small' : image),
      async ({ server, client }) => {
        const images = Array.from({ length: 20 }, (_, i) => client.begin({ path: `/image-${i}` }));
        await delay(150);
        assert.equal(server.requests.length, 1, 'one is more than it takes for now');
        // What is more urgent than what waits is not held up by it.
        const urgent = client.begin({ path: '/small', headers: { priority: 'u=0' } });
        await waitFor(() => server.requests.length === 2);
        assert.equal(server.requests[1].path, '/small');
        const open = setInterval(() => client.send(frame.maxData((edge += 2000000))), 5);
        let edge = 1000000;
        try {
          for (const st of images) assert.equal((await client.response(st)).body.length, image.length);
          assert.equal((await client.response(urgent)).body.toString(), 'small');
        } finally {
          clearInterval(open);
        }
        assert.equal(server.requests.length, 21);
      },
      { client: { autoWindow: false, window: 100000, streamWindow: 1 << 20 } }
    );
  });

  it('what clients make the server hold is within memoryBudget: unfinished uploads and answers nobody takes', T, async () => {
    const big = Buffer.alloc(600000, 'b');
    await withH3(
      ctx => ctx.respond(200, null, ctx.path === '/big' ? big : 'ok'),
      async ({ server }) => {
        const budget = () => engine.probe().bufferBudget;
        const before = budget();
        assert.equal(before.limit, 2 << 20);
        const clients = [];
        const connect = async options => clients[clients.push(await H3Client.connect({ port: server.port, ...options })) - 1];
        try {
          // Eight uploads of a megabyte, all but the end of each: the budget
          // is two. The connections that take it past that are closed.
          const uploads = await Promise.all(Array.from({ length: 8 }, () => connect()));
          for (const c of uploads) c.begin({ method: 'POST', headers: { 'content-length': '1000000' }, body: Buffer.alloc(900000), end: false });
          const timeout = 0.4 * T.timeout;
          await waitFor(() => budget().shed + budget().evicted > before.shed + before.evicted, { timeout });
          await waitFor(() => uploads.filter(c => c.closedWith).length >= 5, { timeout });
          for (const c of uploads) if (c.closedWith) assert.deepEqual([c.closedWith.app, c.closedWith.code], [true, H3.EXCESSIVE_LOAD]);
          await waitFor(() => budget().held <= budget().limit * 1.5, { timeout: 5000 });
          // Everybody else is served.
          assert.equal((await (await connect()).request()).status, 200);
          for (const c of uploads) c.destroy();
          // Large answers asked for by clients that let nothing of them
          // through: each gets one or two made, not twenty.
          const requests = server.requests.length;
          const takers = await Promise.all(Array.from({ length: 6 }, () => connect({ autoWindow: false, window: 2000, streamWindow: 1000 })));
          for (const c of takers) for (let i = 0; i < 20; i++) c.begin({ path: '/big' });
          await delay(500);
          assert.ok(server.requests.length - requests <= 6 * 6, `${server.requests.length - requests} answers made`);
          assert.equal((await (await connect()).request()).status, 200);
        } finally {
          for (const c of clients) c.destroy();
        }
      },
      { options: { memoryBudget: 2 << 20, maxBodySize: 1 << 20, wsMaxMessageSize: 65536, idleTimeoutMs: 3000 }, client: null }
    );
    // Nothing of it is left counted once the connections are gone.
    await waitFor(() => engine.probe().bufferBudget.held === 0, { timeout: 5000 });
  });

  describe('memory that clients make the server hold, and what becomes of them', () => {
    const budget = () => engine.probe().bufferBudget;
    const options = { memoryBudget: 2 << 20, maxBodySize: 1 << 20, wsMaxMessageSize: 65536, idleTimeoutMs: 1000 };
    const sized = ctx => ctx.respond(200, null, Buffer.alloc(Number(ctx.path.slice(1)) || 2));
    // A server and as many clients as are asked for; all gone afterwards, and
    // nothing of theirs counted any more.
    async function withClients(fn, { handler = sized, ...more } = {}) {
      await withH3(
        handler,
        async ({ server }) => {
          const clients = [];
          const connect = async o => clients[clients.push(await H3Client.connect({ port: server.port, ...o })) - 1];
          try {
            await fn({ server, connect });
          } finally {
            for (const c of clients) c.destroy();
          }
        },
        { options: { ...options, ...more }, client: null }
      );
      await waitFor(() => budget().held === 0, { timeout: 6000 });
    }
    // Takes nothing it asks for, but for the first bytes.
    const deaf = { autoWindow: false, window: 2000, streamWindow: 1000 };

    it('the heads of requests that wait for their bodies count, by what they decode to', T, async () => {
      await withClients(
        async ({ connect }) => {
          const c = await connect();
          // An entry of 3,900 bytes in the table, and fifteen bytes in each
          // request that name it.
          c.openEncoder().write(Buffer.concat([prefixInt(4096, 5, 0x20), prefixInt(6, 5, 0x40), Buffer.from('x-long'), prefixInt(3900, 7), Buffer.alloc(3900, 'v')]));
          await waitFor(() => c.serverDecoder()?.length > 0);
          const head = Buffer.concat([Buffer.from([2, 0]), encodeSection(c.fieldsFor({ method: 'POST' })).subarray(2), Buffer.alloc(15, 0x80)]);
          const began = budget().held;
          const all = Array.from({ length: 20 }, () => c.openBidi().write(h3frame(0x1, head)));
          await waitFor(() => budget().held - began > 20 * 15 * 3900);
          for (const st of all) st.reset(H3.REQUEST_CANCELLED);
          await waitFor(() => budget().held - began < 100000);
          assert.equal(c.closedWith, null);
        },
        { memoryBudget: 64 << 20 }
      );
    });

    it('requests that are whole and wait for their turn count, and are no way around the budget', T, async () => {
      await withClients(
        async ({ server, connect }) => {
          const c = await connect({ autoWindow: false, window: 1000 });
          c.begin({ path: '/1000000' }); // what is behind this waits
          await waitFor(() => server.requests.length === 1);
          const body = Buffer.alloc(1000000);
          let most = 0;
          const watch = setInterval(() => (most = Math.max(most, budget().held)), 1);
          try {
            for (let i = 0; i < 40 && !c.closedWith; i++) {
              c.begin({ method: 'POST', body });
              await delay(5);
            }
            assert.equal((await c.closed).code, H3.EXCESSIVE_LOAD);
          } finally {
            clearInterval(watch);
          }
          assert.ok(most > 6 << 20 && most < 12 << 20, `${most} bytes held of a budget of ${budget().limit}`);
          assert.equal(server.requests.length, 1);
        },
        { memoryBudget: 8 << 20 }
      );
    });

    it('an upload that goes on slowly is not one that stands still, however short of memory the thread is', T, async () => {
      await withClients(async ({ server, connect }) => {
        // Two that take the budget between them, and go on just enough to
        // stay.
        const hogs = await Promise.all([0, 1].map(async () => {
          const s = tls.connect({ port: server.port, host: '127.0.0.1', rejectUnauthorized: false });
          s.on('error', () => {});
          await once(s, 'secureConnect');
          s.write(`POST /hog HTTP/1.1\r\nHost: localhost\r\nContent-Length: 950000\r\n\r\n`);
          s.write(Buffer.alloc(900000));
          return s;
        }));
        await waitFor(() => budget().held > (7 / 8) * budget().limit);
        const c = await connect();
        const st = c.begin({ method: 'POST', headers: { 'content-length': '12000' }, body: null, end: false });
        st.write(Buffer.concat([varint(0), varint(12000)]));
        for (let i = 0; i < 30; i++) {
          st.write(Buffer.alloc(100));
          for (const s of hogs) s.write('x');
          await delay(100);
          assert.equal(c.closedWith, null, `closed after ${i * 100} ms`);
        }
        st.end(Buffer.alloc(9000));
        assert.equal((await c.response(st)).status, 200);
        for (const s of hogs) s.destroy();
      });
    });

    it('a request kept back because the thread was short of memory goes on when it no longer is, whoever made room', T, async () => {
      await withClients(async ({ server, connect }) => {
        const c = await connect({ streamWindow: 1000, autoWindow: false });
        c.begin({ path: '/40000' }); // more than is free, and it does not take it
        await waitFor(() => server.requests.length === 1);
        await delay(1200); // until nothing is due on the connection any more
        const kept = c.begin({ path: '/3', end: false });
        const hogs = await Promise.all(Array.from({ length: 4 }, () => connect(deaf)));
        for (const h of hogs) h.begin({ path: '/600000' });
        await waitFor(() => server.requests.length === 5 && budget().held > budget().limit);
        kept.end();
        await delay(100);
        assert.equal(server.requests.length, 5, 'it waits');
        for (const h of hogs) h.close();
        assert.equal(await Promise.race([c.response(kept).then(r => r.body.length), delay(1200).then(() => 'forgotten')]), 3);
      }, { idleTimeoutMs: 8000, requestTimeoutMs: 1000 });
    });

    it('answers that nobody takes are given up within a second once they are twice the budget', T, async () => {
      await withClients(async ({ connect }) => {
        const clients = await Promise.all(Array.from({ length: 10 }, () => connect(deaf)));
        const reader = await connect();
        const [evicted, began] = [budget().evicted, Date.now()];
        for (const c of clients) c.begin({ path: '/900000' });
        // (With one of the others this fits in the budget, so that one of them
        // may stay even while this is still on its way.)
        const fine = reader.request({ path: '/1000000' });
        await waitFor(() => budget().held > 2 * budget().limit, { timeout: 500 });
        await waitFor(() => budget().held <= budget().limit, { timeout: 1500 });
        assert.ok(budget().evicted > evicted, `${Date.now() - began} ms`);
        assert.equal((await fine).body.length, 1000000, 'one that reads is not among them');
        await delay(50);
        const gone = clients.filter(c => c.closedWith);
        assert.ok(gone.length >= 6 && gone.length < 10, `${gone.length} of 10`);
        for (const c of gone) assert.equal(c.closedWith.code, H3.EXCESSIVE_LOAD);
      });
    });

    it('responseBackpressureLimit closes a connection whose client takes nothing and asks for more, and no other', T, async () => {
      await withClients(
        async ({ server, connect }) => {
          // Twenty times the limit in one answer, to a client that reads it.
          const c = await connect();
          assert.equal((await c.request({ path: '/2000000' })).body.length, 2000000);
          const all = await Promise.all(Array.from({ length: 30 }, () => c.request({ path: '/60000' })));
          for (const res of all) assert.equal(res.body.length, 60000);
          // One that takes none is given the second, and not the fourth.
          const before = server.requests.length;
          const d = await connect(deaf);
          for (let i = 0; i < 10 && !d.closedWith; i++) {
            d.begin({ path: '/60000' });
            await delay(15);
          }
          assert.equal((await d.closed).code, H3.EXCESSIVE_LOAD);
          assert.ok([3, 4].includes(server.requests.length - before), `${server.requests.length - before} answers`);
          assert.equal((await c.request()).status, 200);
        },
        { responseBackpressureLimit: 100000, memoryBudget: Infinity }
      );
    });
  });

  it('requests opened only to be given up run out of patience', T, async () => {
    await withH3(
      ctx => {
        void ctx; // never answered
      },
      async ({ client }) => {
        for (let i = 0; i < 3000 && !client.closedWith; i++) {
          if (!client.canOpen()) await Promise.race([waitFor(() => client.canOpen(), { timeout: 5000 }), client.closed]);
          if (client.closedWith) break;
          const st = client.begin({ path: '/x' });
          client.send([frame.stopSending(st.id, H3.REQUEST_CANCELLED), frame.resetStream(st.id, H3.REQUEST_CANCELLED, st.sendOffset)]);
        }
        const how = await client.closed;
        assert.deepEqual([how.app, how.code], [true, H3.EXCESSIVE_LOAD]);
        assert.ok(client.opened[0] > 300 && client.opened[0] < 1500, `after ${client.opened[0]} requests`);
      }
    );
  });

  it('a client that takes no response it asked for is let go after responseTimeoutMs', T, async () => {
    await withH3(
      ctx => ctx.respond(200, null, Buffer.alloc(1 << 20)),
      async ({ server, client }) => {
        client.begin({ path: '/never-read' });
        const start = Date.now();
        const how = await client.closed;
        assert.deepEqual([how.app, how.code], [true, H3.EXCESSIVE_LOAD]);
        assert.ok(Date.now() - start >= 900, `after ${Date.now() - start} ms`);
        // One that reads slowly is not.
        const slow = await H3Client.connect({ port: server.port, window: 100000, streamWindow: 100000 });
        slow.o.autoWindow = false;
        const st = slow.begin({ path: '/slowly' });
        for (let edge = 200000; !st.ended && !slow.closedWith; edge += 150000) {
          await delay(200);
          slow.send([frame.maxData(edge), frame.maxStreamData(st.id, edge)]);
        }
        assert.equal(slow.closedWith, null);
        assert.equal((await slow.response(st)).body.length, 1 << 20);
        slow.close();
      },
      { options: { responseTimeoutMs: 1000 }, client: { autoWindow: false, window: 100000, streamWindow: 100000 } }
    );
  });

  describe('batched dispatch', { skip: engine?.probe().capabilities.batchDispatch ? false : 'batch dispatch is off' }, () => {
    // The adapter's loop (http2.test.mjs has the same one): answer slot after
    // slot, read the control cell between them, stop at a slot whose handler
    // did not finish.
    async function withBatch(handle, fn) {
      const log = { batches: [], order: [] };
      let buffers;
      const id = engine.serve(
        {
          onRequest: () => assert.fail('onRequest with onRequestBatch installed'),
          onRequestBatch(count) {
            const { descriptors: d, control: ctl, paths } = buffers;
            log.batches.push(count);
            for (let i = 0; ; ) {
              const reqId = d[3 * i];
              const at = d[3 * i + 2];
              const path = at === 0xffffffff ? engine.getPath(reqId) : paths[at];
              log.order.push(path);
              handle(reqId, path);
              const next = ctl[0];
              if (next === i || next >= count) return;
              i = next;
            }
          },
          onAborted() {},
        },
        { ssl: sslFileOptions(), http3: true }
      );
      buffers = engine.getBatchBuffers(id);
      const port = engine.listen(id, '127.0.0.1', 0);
      const client = await H3Client.connect({ port });
      try {
        await fn({ client, log });
      } finally {
        client.destroy();
        engine.close(id);
      }
    }
    const together = async (client, paths) => {
      const set = paths.map(path => [client.openBidi(), h3frame(1, encodeSection(client.fieldsFor({ path })))]);
      const frames = set.map(([st, data]) => frame.stream(st.id, 0, data, true));
      for (let i = 0; i < frames.length; i += 16) client.send([Buffer.concat(frames.slice(i, i + 16))]);
      return Promise.all(set.map(([st]) => client.response(st)));
    };

    it('requests of one datagram reach JS in one call, in order', T, async () => {
      await withBatch(
        (reqId, path) => engine.respond(reqId, 200, null, `for ${path}`),
        async ({ client, log }) => {
          const paths = Array.from({ length: 16 }, (_, i) => `/p${i}`);
          const all = await together(client, paths);
          all.forEach((res, i) => assert.equal(res.body.toString(), `for /p${i}`));
          assert.deepEqual(log.order, paths);
          assert.deepEqual(log.batches, [16]);
        }
      );
    });

    it('a handler that answers later does not hold back the ones behind it', T, async () => {
      const later = [];
      await withBatch(
        (reqId, path) => {
          if (path.startsWith('/later')) later.push(reqId);
          else engine.respond(reqId, 200, null, path);
        },
        async ({ client, log }) => {
          const done = together(client, ['/a', '/later-1', '/b', '/later-2', '/c']);
          await waitFor(() => log.order.length === 5);
          assert.deepEqual(log.order, ['/a', '/later-1', '/b', '/later-2', '/c']);
          for (const id of later) engine.respond(id, 200, null, 'finally');
          assert.deepEqual((await done).map(r => r.body.toString()), ['/a', 'finally', '/b', 'finally', '/c']);
        }
      );
    });
  });

  it('thousands of requests on one connection leave nothing behind', { timeout: 60000 }, async () => {
    await withH3(
      ctx => ctx.respond(200, null, ctx.path),
      async ({ client }) => {
        for (let round = 0; round < 40; round++) {
          const all = await Promise.all(Array.from({ length: 100 }, (_, i) => client.request({ path: `/${round}-${i}` })));
          all.forEach((res, i) => assert.equal(res.body.toString(), `/${round}-${i}`));
        }
        const { connections } = engine.probe();
        assert.ok(connections.open >= 1, JSON.stringify(connections));
      }
    );
  });
});
