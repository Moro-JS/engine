// The transport under HTTP/3 (src/quic.h), end to end against a QUIC client
// written for the tests (quic-client.mjs). The protocol itself is ngtcp2's and
// is tested there; what is pinned here is the server around it: which
// connection a datagram belongs to, on whichever thread it arrives; which
// connections come to be and which are turned away, and how; that lost,
// repeated and reordered datagrams cost time and nothing else; and how
// connections end - by either side, by a timeout, or with the process that
// had them.

import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { createRequire } from 'node:module';
import os from 'node:os';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { loadEngine, startFixtureServer, waitFor, delay } from './helpers.mjs';
import { clientCertOptions, fixturePath, fixturePem, sslFileOptions } from './tls-helpers.mjs';
import { H3, H3Client } from './http3-client.mjs';
import { CIPHERS, TP, V2, frame, varint } from './quic-client.mjs';

const T = { timeout: Number(process.env.MORO_TEST_LIMIT_MS ?? 30000) };
const engine = await loadEngine();
const available = engine?.probe().capabilities.http3 === true;
const linux = process.platform === 'linux';
const ENGINE_PATH = fileURLToPath(new URL('../packages/engine/index.js', import.meta.url));

// A generator with a seed: what is lost is the same in every run.
function seeded(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 2 ** 32;
  };
}

describe('QUIC', { skip: available ? false : 'this binary has no HTTP/3' }, () => {
  afterEach(() => H3Client.destroyAll());

  const echo = ctx => ctx.respond(200, null, ctx.method === 'POST' ? Buffer.from(ctx.body() ?? []) : `${ctx.path} for ${ctx.remoteAddress()}`);
  const serve = (options = {}, handler = echo) => startFixtureServer(engine, handler, { ssl: sslFileOptions(), http3: true, ...options });
  async function withServer(options, fn, handler) {
    const server = await serve(options, handler);
    const clients = [];
    const connect = async (o = {}) => {
      const c = await H3Client.connect({ port: server.port, ...o });
      clients.push(c);
      return c;
    };
    // One whose handshake is not waited for.
    const start = async (o = {}) => {
      const c = new H3Client({ port: server.port, ...o });
      clients.push(c);
      await c.start();
      return c;
    };
    try {
      await fn({ server, connect, start });
    } finally {
      for (const c of clients) c.destroy();
      server.close();
    }
  }
  // What comes back for a datagram from a socket of its own. It is sent again
  // for as long as nothing does: one can get lost, on one machine too.
  function answerTo(socket, packet, port) {
    return new Promise((resolve, reject) => {
      const began = Date.now();
      const ask = () => {
        if (Date.now() - began < 10000) return socket.send(packet, port, '127.0.0.1');
        clearInterval(timer);
        reject(new Error(`nothing came back in ten seconds: ${JSON.stringify(engine.probe().quic)}`));
      };
      const timer = setInterval(ask, 100);
      socket.once('message', m => {
        clearInterval(timer);
        resolve(m);
      });
      ask();
    });
  }
  const open = () => engine.probe().connections.open;
  const held = () => engine.probe().bufferBudget.held;
  // A server in a process of its own, for what ends one: `handler` is the
  // source of a function (reqId, path, engine, serverId).
  async function inProcess(handler, options = {}) {
    const child = spawn(process.execPath, ['-e', `
      const engine = require(process.argv[1]);
      const handler = ${handler};
      const id = engine.serve({ onRequest: (r, m, path) => handler(r, path, engine, id), onAborted() {} }, { http3: true, ...JSON.parse(process.argv[2]) });
      console.log(engine.listen(id, '127.0.0.1', 0));
    `, ENGINE_PATH, JSON.stringify({ ssl: sslFileOptions(), ...options })], { stdio: ['ignore', 'pipe', 'inherit'] });
    const exited = new Promise(resolve => child.once('exit', (code, signal) => resolve(signal ?? code)));
    const said = await Promise.race([new Promise(resolve => child.stdout.once('data', d => resolve(String(d)))), exited.then(how => `exited: ${how}`)]);
    assert.ok(Number(said) > 0, said);
    return { port: Number(said), exited, kill: () => child.kill() };
  }

  for (const [name, cipher] of Object.entries(CIPHERS)) {
    it(`serves ${name}`, T, () =>
      withServer({}, async ({ connect }) => {
        const c = await connect({ cipher });
        const body = crypto.randomBytes(50000);
        const res = await c.request({ method: 'POST', body });
        assert.ok(res.body.equals(body));
      })
    );
  }

  it('versions: 1 and 2 are spoken, another is answered with the list', T, () =>
    withServer({}, async ({ server, connect, start }) => {
      const two = await connect({ version: V2 });
      assert.equal((await two.request({ path: '/two' })).status, 200);
      const odd = await start({ version: 0x1a2a3a4a });
      const { versionNegotiation } = await odd.closed;
      assert.ok(versionNegotiation.includes(1) && versionNegotiation.includes(V2), versionNegotiation.join());
      assert.ok(versionNegotiation.some(v => (v & 0x0f0f0f0f) === 0x0a0a0a0a), 'and one that nobody speaks');
      // Not to a datagram that is smaller than a client's first has to be:
      // the answer would be sent to whoever's address is on it.
      const s = dgram.createSocket('udp4');
      let answers = 0;
      s.on('message', () => answers++);
      const small = Buffer.alloc(100, 0x11);
      small[0] = 0xc0;
      small.writeUInt32BE(0x1a2a3a4a, 1);
      small[5] = 8;
      small[14] = 8;
      s.send(small, server.port, '127.0.0.1');
      await delay(100);
      assert.equal(answers, 0);
      s.close();
    })
  );

  describe('a network that loses, repeats and reorders', () => {
    const body = crypto.randomBytes(400000);
    const through = (what, options) =>
      it(what, T, () =>
        withServer({}, async ({ connect }) => {
          const c = await connect({ resendMs: 60, ...options() });
          const all = await Promise.all(Array.from({ length: 8 }, (_, i) => (i % 2 ? c.request({ path: `/${i}` }) : c.request({ method: 'POST', body }))));
          all.forEach((res, i) => {
            assert.equal(res.status, 200, `${i}`);
            if (i % 2 === 0) assert.ok(res.body.equals(body), `${i}`);
          });
        })
      );
    through('one datagram in ten lost, each way', () => {
      const a = seeded(1);
      const b = seeded(2);
      return { lose: { in: () => a() < 0.1, out: () => b() < 0.1 } };
    });
    through('one in four lost on the way to the client', () => {
      const a = seeded(3);
      return { lose: { in: () => a() < 0.25 } };
    });
    through('every datagram twice', () => ({ wire: (d, send) => (send(d), send(Buffer.from(d))) }));
    through('a third of them late', () => {
      const a = seeded(4);
      return { wire: (d, send) => (a() < 0.33 ? setTimeout(() => send(d), 5 + a() * 20) : send(d)) };
    });
    through('the first two datagrams lost, each way', () => ({ lose: { in: n => n < 2, out: n => n < 2 } }));
  });

  // The library is told the time with every call, and takes a clock that goes
  // back for a broken program: it ends the process. A client that says it
  // acknowledges at once, at a steady distance, has the timer that repeats what
  // was lost due again as soon as it has been dealt with.
  it('a loss timer that is late again the moment it has been handled', T, async () => {
    const server = await inProcess(`(r, path, e) => e.respond(r, 200, null, path === '/big' ? Buffer.alloc(11200) : 'ok')`);
    const rtt = 200;
    const c = await H3Client.connect({
      port: server.port,
      resendMs: 1e6,
      autoWindow: false,
      transportParams: { 0x0b: 0 }, // max_ack_delay
      wire: (d, send) => setTimeout(() => send(d), rtt),
    });
    try {
      const all = [];
      for (let i = 0; i < 30; i++) {
        all.push(c.request());
        await delay(12);
      }
      await Promise.all(all);
      await delay(2 * rtt);
      c.o.noAcks = true;
      const app = c.spaces[2];
      const last = app.largest;
      const read = c._datagram.bind(c);
      let done = false;
      c._datagram = m => {
        read(m);
        if (done || !app.seen.has(last + 2)) return;
        done = true;
        app.queue.push(Buffer.concat([2, last + 2, 0, 0, 0].map(varint))); // an acknowledgment of that one, and not of the one before
        c.flush();
      };
      c.begin();
      await delay(8);
      c.begin({ path: '/big' });
      assert.equal(await Promise.race([server.exited, delay(1300).then(() => 'alive')]), 'alive');
    } finally {
      c.destroy();
      server.kill();
    }
  });

  it('a client that changes its address goes on, before and after it is asked to prove it', T, () =>
    withServer({}, async ({ connect }) => {
      const c = await connect();
      const from = async () => (await c.request({ path: '/where' })).body.toString();
      assert.equal(await from(), '/where for 127.0.0.1');
      // The same connection id from another port: what a NAT does.
      await c.rebind();
      assert.equal(await from(), '/where for 127.0.0.1');
      await waitFor(() => c.pathChallenges.length > 0, { message: 'the new path was never validated' });
      // With an id the network has not seen: what a client does that moves.
      await waitFor(() => c.dcids.length > 0);
      await c.rebind({ newId: true });
      const body = crypto.randomBytes(200000);
      assert.ok((await c.request({ method: 'POST', body })).body.equals(body));
      // In the middle of a response.
      const slow = c.begin({ method: 'POST', body: crypto.randomBytes(1 << 20) });
      await delay(3);
      await c.rebind();
      assert.equal((await c.response(slow)).body.length, 1 << 20);
      assert.equal(c.closedWith, null);
    })
  );

  it('keys are updated when the client updates its own, as often as it likes to', T, () =>
    withServer({}, async ({ connect }) => {
      const c = await connect();
      await waitFor(() => c.confirmed);
      for (let i = 0; i < 4; i++) {
        c.updateKeys();
        assert.equal((await c.request({ path: `/${i}` })).status, 200, `after ${i + 1}`);
        await delay(60); // (not twice within three round trips: RFC 9001 6.5)
      }
    })
  );

  it('sessions are resumed', T, () =>
    withServer({}, async ({ connect }) => {
      const c = await connect();
      await c.request();
      await waitFor(() => c.session);
      assert.equal(c.resumed, false);
      const again = await connect({ session: c.session });
      assert.equal(again.resumed, true);
      assert.equal((await again.request()).status, 200);
    })
  );

  describe('proof of address', () => {
    it('Retry: every client has to come back with the token it is given, once', T, () =>
      withServer({ http3: { retryThreshold: 0 } }, async ({ server, connect, start }) => {
        const c = await connect();
        assert.equal(c.retried, true);
        assert.ok(c.peerParams.has(0x10), 'retry_source_connection_id');
        assert.equal((await c.request()).status, 200);
        // It is given another for the next time, which is good without a Retry...
        await waitFor(() => c.tokens.length > 0);
        const next = await connect({ token: c.tokens[0] });
        assert.equal(next.retried, false);
        assert.equal((await next.request()).status, 200);
        // ...and one that was tampered with is as good as none.
        const bad = Buffer.from(c.tokens[0]);
        bad[bad.length - 1] ^= 1;
        assert.equal((await connect({ token: bad })).retried, true);
        // A Retry token that is not good is an error, said at once.
        const forged = Buffer.from(c.token);
        forged[forged.length - 1] ^= 1;
        const refused = await start({ token: forged });
        const how = await refused.closed;
        assert.deepEqual([how.app, how.code], [false, 0xb], 'INVALID_TOKEN');
        // Nothing was kept for any of the clients that had yet to come back.
        const s = dgram.createSocket('udp4');
        const before = open();
        const probe = new H3Client({ port: server.port, wire: d => s.send(d, server.port, '127.0.0.1') });
        await probe.start();
        await delay(100);
        assert.equal(open(), before);
        probe.destroy();
        s.close();
      })
    );

    it('asked for once enough handshakes are under way, and not before', T, () =>
      withServer({ http3: { retryThreshold: 5 } }, async ({ connect, start }) => {
        assert.equal((await connect()).retried, false);
        // Clients that say hello and nothing after it.
        for (let i = 0; i < 5; i++) await start({ lose: { out: n => n > 0, in: () => true } });
        await delay(50);
        const c = await connect();
        assert.equal(c.retried, true);
        assert.equal((await c.request()).status, 200);
      })
    );

    it('a client that spoils its own handshake counts like one that never finishes it', T, () =>
      withServer({ http3: { retryThreshold: 4 }, requestTimeoutMs: 1000 }, async ({ server, connect }) => {
        for (let i = 0; i < 4; i++) {
          const c = new H3Client({ port: server.port });
          const hello = c._clientHello.bind(c);
          c._clientHello = () => {
            hello();
            c.spaces[0].queue.push(frame.maxData(1)); // which an Initial packet cannot carry (12.4)
          };
          await c.start();
          await delay(20);
          c.destroy();
        }
        await waitFor(() => open() === 0); // none of them is there any more
        const c = await connect();
        assert.equal(c.retried, true);
        await delay(1100);
        assert.equal((await connect()).retried, false, 'and for no longer than it could have taken');
      })
    );

    it('a first packet that was damaged does not stand in the way of the same client\'s next one', T, () =>
      withServer({}, async ({ server }) => {
        const c = new H3Client({ port: server.port });
        const hello = c._clientHello.bind(c);
        c._clientHello = () => {
          c.raw(c._packet(0, Buffer.concat([frame.maxData(1), frame.padding(1200)]), []));
          hello();
        };
        try {
          await c.start();
          assert.equal(await Promise.race([c.ready.then(() => 'served'), delay(1500).then(() => 'left waiting')]), 'served');
        } finally {
          c.destroy();
        }
      })
    );

    it('no more than three times what a client has sent goes to an address it has not proved', T, () =>
      withServer({}, async ({ start }) => {
        const c = await start({ lose: { out: n => n > 0, in: () => true } });
        await delay(1500); // the server repeats its flight for a while
        assert.ok(c.bytesIn > 0 && c.bytesIn <= 3 * 1200, `${c.bytesIn} bytes for 1200`);
      })
    );
  });

  describe('connections that cannot be', () => {
    it('no common protocol, no protocol named, no transport parameters', T, () =>
      withServer({}, async ({ start }) => {
        for (const [options, code] of [
          [{ alpn: ['h2', 'http/1.1'] }, 0x178],
          [{ alpn: null }, 0x178],
          [{ noTransportParams: true }, 0x16d],
          [{ transportParams: { [TP.initialScid]: null } }, 0x8],
          [{ transportParams: { [TP.maxUdpPayloadSize]: 1199 } }, 0x8],
          // Three unidirectional streams are what HTTP/3 cannot do without.
          // (Said while the handshake is still going on, where an error of the
          // application goes by one name, APPLICATION_ERROR: 10.2.3.)
          [{ transportParams: { [TP.maxStreamsUni]: 1 } }, 0xc],
        ]) {
          const c = await start(options);
          const how = await c.closed;
          assert.deepEqual([how.app, how.code], [false, code], JSON.stringify(options));
        }
      })
    );

    it('one more than maxConnections, TCP and QUIC counted together', T, () =>
      withServer({ maxConnections: 2 }, async ({ connect, start }) => {
        const a = await connect();
        const b = await connect();
        const how = await (await start()).closed;
        assert.deepEqual([how.app, how.code], [false, 0x2], 'CONNECTION_REFUSED');
        b.close();
        await waitFor(() => open() === 1);
        const c = await connect();
        assert.equal((await c.request()).status, 200);
        assert.equal((await a.request()).status, 200);
      })
    );

    it('clients that are not there take no room from those that are', T, () =>
      withServer({ maxConnections: 8 }, async ({ server, start }) => {
        // First packets with nobody behind them, as anybody can send them in
        // anybody's name.
        for (let i = 0; i < 40; i++) await start({ lose: { out: n => n > 0, in: () => true } });
        await delay(50);
        const there = open();
        assert.ok(there <= 2, `${there} of 40 kept: a quarter of maxConnections`);
        const tcp = await Promise.all(
          Array.from({ length: 9 }, async () => {
            const s = tls.connect({ port: server.port, host: '127.0.0.1', rejectUnauthorized: false });
            s.on('error', () => {});
            return new Promise(resolve => {
              s.once('secureConnect', () => resolve(s));
              s.once('close', () => resolve(null));
            });
          })
        );
        assert.equal(tcp.filter(Boolean).length, 8, 'all of maxConnections over TCP');
        for (const s of tcp) s?.destroy();
        await waitFor(() => open() === there);
        // Over QUIC, whoever shows that they are there.
        const quic = [];
        for (let i = 0; i < 8 - there; i++) {
          const c = await start();
          await c.ready;
          assert.equal(c.retried, true);
          quic.push(c);
        }
        for (const c of quic) assert.equal((await c.request()).status, 200);
      })
    );

    it('client certificates: asked for, verified, required', T, () =>
      withServer({ ssl: { ...sslFileOptions(), ca: fixturePem('client-ca.pem'), requestCert: true } }, async ({ connect, start }) => {
        const { cert, key } = clientCertOptions();
        const c = await connect({ cert, key });
        assert.equal(c.certificateRequested, true);
        assert.equal((await c.request()).status, 200);
        const how = await (await start()).closed;
        assert.deepEqual([how.app, how.code], [false, 0x100 + 116], 'certificate_required');
      })
    );
  });

  // A connection has no descriptor, so what bounds the TCP side of a server
  // that sets no maxConnections - the files a process may have open - would
  // not bound this one.
  it('no more connections than the process may have files open', { ...T, skip: process.platform === 'win32' ? 'no such limit on Windows' : false }, async () => {
    const child = spawn('sh', ['-c', `ulimit -n 64 && exec "$0" "$@"`, process.execPath, '-e', `
      const engine = require(process.argv[1]);
      const id = engine.serve({ onRequest: r => engine.respond(r, 200, null, 'ok') }, { ssl: JSON.parse(process.argv[2]), http3: true });
      console.log(engine.listen(id, '127.0.0.1', 0));
    `, ENGINE_PATH, JSON.stringify(sslFileOptions())], { stdio: ['ignore', 'pipe', 'inherit'] });
    const clients = [];
    try {
      const port = Number(await new Promise(resolve => child.stdout.once('data', d => resolve(d.toString()))));
      const ends = await Promise.all(Array.from({ length: 80 }, async () => {
        const c = new H3Client({ port });
        clients.push(c);
        await c.start();
        return Promise.race([c.ready.then(() => 'served'), c.closed.then(how => (how.app ? 'app' : how.code))]);
      }));
      assert.equal(ends.filter(e => e === 'served').length, 64);
      assert.equal(ends.filter(e => e === 2).length, 16, 'the rest: CONNECTION_REFUSED');
    } finally {
      for (const c of clients) c.destroy();
      child.kill();
    }
  });

  it('updateSsl: connections from then on get the new certificate, the ones there are go on', T, () =>
    withServer({}, async ({ server, connect }) => {
      const before = await connect();
      engine.updateSsl(server.serverId, { key_file_name: fixturePath('client.key'), cert_file_name: fixturePath('client.pem') });
      const after = await connect();
      assert.ok(!after.serverCertificate.equals(before.serverCertificate));
      assert.equal((await before.request()).status, 200);
      assert.equal((await after.request()).status, 200);
      // A bad update changes nothing, on either side.
      assert.throws(() => engine.updateSsl(server.serverId, { key: 'no', cert: 'no' }));
      assert.ok((await connect()).serverCertificate.equals(after.serverCertificate));
    })
  );

  describe('the end of a connection', () => {
    it('one that says nothing is dropped after idleTimeoutMs, without a word', T, () =>
      withServer({ idleTimeoutMs: 600 }, async ({ connect }) => {
        const c = await connect();
        assert.equal(c.peerParam(TP.maxIdleTimeout), 600);
        await c.request();
        const there = open();
        await waitFor(() => open() === there - 1, { timeout: 4000 });
        assert.equal(c.closedWith, null);
        // What it sends now is for a connection there is no more.
        await delay(700);
        c.send(frame.ping());
        assert.equal((await c.closed).statelessReset, true);
      })
    );

    it('a handshake that is not finished is dropped after requestTimeoutMs', T, () =>
      withServer({ requestTimeoutMs: 700 }, async ({ start }) => {
        const before = open();
        await start({ lose: { out: n => n > 0, in: () => true } });
        await waitFor(() => open() === before + 1);
        await waitFor(() => open() === before, { timeout: 4000 });
      })
    );

    it('a client that did not hear that it was closed is told again', T, () =>
      withServer({}, async ({ connect }) => {
        let deaf = false;
        const c = await connect({ lose: { in: () => deaf } });
        await c.request();
        deaf = true;
        c.openUni().write(varint(1)); // a push stream: H3_STREAM_CREATION_ERROR
        await delay(60);
        assert.equal(c.closedWith, null);
        deaf = false;
        c.send(frame.ping());
        const how = await c.closed;
        assert.deepEqual([how.app, how.code], [true, H3.STREAM_CREATION_ERROR]);
      })
    );

    // Over TCP an answer is with the kernel once it is given, and the kernel
    // goes on sending it when the server is closed.
    describe('what was answered before close() is delivered', () => {
      const big = crypto.randomBytes(3000000);
      // (Three times what a client lets the server send unasked: it has to open
      // its window twice more, with the server closed. All of it has to be there
      // in the three seconds the endpoint gives it, on the slowest machine too.)
      const window = 256 * 1024;
      const long = big.subarray(0, 3 * window);
      const ways = {
        'in the handler': (server, ctx, body) => {
          ctx.respond(200, null, body);
          server.close();
        },
        'in a microtask': async (server, ctx, body) => {
          await null;
          ctx.respond(200, null, body);
          server.close();
        },
        'in a timer': (server, ctx, body) =>
          setTimeout(() => {
            ctx.respond(200, null, body);
            server.close();
          }, 5),
      };
      for (const [what, act] of Object.entries(ways)) {
        it(what, T, async () => {
          for (const body of [Buffer.from('the last word'), long]) {
            let server;
            const seen = [];
            const handler = ctx => {
              seen.push(ctx.path);
              if (ctx.path === '/last') return act(server, ctx, body);
            };
            server = await serve({}, handler);
            // One client asks first thing - the answer is then the first there
            // is on its connection - and has other requests on the way.
            const c = await H3Client.connect({ port: server.port, window, streamWindow: window });
            const other = await H3Client.connect({ port: server.port });
            const idle = await H3Client.connect({ port: server.port });
            try {
              const never = [c.request({ path: '/never' }), other.request({ path: '/never' })];
              const sending = c.begin({ path: '/half', method: 'POST', body: 'half', end: false });
              await waitFor(() => seen.length === 2);
              const began = Date.now();
              const last = await c.request({ path: '/last' });
              const took = Date.now() - began;
              assert.equal(last.status, 200);
              assert.ok(last.body.equals(body));
              for (const client of [c, other, idle]) {
                const how = await client.closed;
                assert.deepEqual([how.app, how.code], [true, H3.NO_ERROR]);
              }
              // (Not when the three seconds are over. How long the answer took is
              // the machine's business.)
              assert.ok(Date.now() - began - took < 1000, 'as soon as it is there');
              // The others were given up, and are told apart: what a handler
              // had seen, and what nobody has looked at.
              assert.equal((await never[0]).reset, H3.REQUEST_CANCELLED);
              assert.equal((await never[1]).reset, H3.REQUEST_CANCELLED);
              assert.equal((await c.response(sending)).reset, H3.REQUEST_REJECTED);
              assert.equal(server.aborted.length, 2);
              assert.ok(c.serverControl().some(([type]) => type === 0x7), 'GOAWAY');
            } finally {
              for (const client of [c, other, idle]) client.destroy();
              server.close();
            }
          }
        });
      }

      it('to a client that goes away, for three seconds; the port is free at once for the next server of the thread', T, async () => {
        const hears = async () => {
          const server = await serve({}, ctx => ctx.respond(200, null, big));
          const c = await H3Client.connect({ port: server.port });
          c.o.noAcks = true;
          c.begin();
          await waitFor(() => c.bytesIn > 5000);
          return { server, c, port: server.port };
        };
        const one = await hears();
        const two = await hears();
        const began = Date.now();
        one.server.close();
        two.server.close();
        // The one whose port is wanted ends now, the other in its own time.
        // (The TCP port is free with it, or on Linux a turn of the loop later.)
        const id = engine.serve({ onRequest: r => engine.respond(r, 200, null, 'next') }, { ssl: sslFileOptions(), http3: true });
        for (let port = 0; port === 0; ) {
          try {
            port = engine.listen(id, '127.0.0.1', two.port);
          } catch (error) {
            assert.ok(error.code === 'EADDRINUSE' && !/on UDP/.test(error.message), error.message);
            assert.ok(Date.now() - began < 1000);
            await new Promise(setImmediate);
          }
        }
        try {
          assert.deepEqual([(await two.c.closed).code, Date.now() - began < 1000], [H3.NO_ERROR, true]);
          const next = await H3Client.connect({ port: two.port });
          assert.equal((await next.request()).body.toString(), 'next');
          next.close();
          assert.equal(one.c.closedWith, null);
          // (close() says when it is over, whoever asks and when.)
          let over = false;
          const told = new Promise(resolve => engine.close(one.server.serverId, () => resolve((over = true))));
          await delay(50);
          assert.equal(over, false);
          assert.equal((await one.c.closed).code, H3.NO_ERROR);
          await told;
          const took = Date.now() - began;
          assert.ok(took > 2800 && took < 5000, `${took} ms`);
        } finally {
          engine.close(id);
        }
      });

      for (const [what, handler] of [
        ['process.exit() in the handler', `(r, path, e) => { e.respond(r, 200, null, Buffer.alloc(8000, 'x')); process.exit(0); }`],
        ['process.exit() in a timer', `(r, path, e) => setTimeout(() => { e.respond(r, 200, null, Buffer.alloc(8000, 'x')); process.exit(0); }, 5)`],
        ['close() and process.exit()', `(r, path, e, id) => { e.respond(r, 200, null, Buffer.alloc(8000, 'x')); e.close(id); process.exit(0); }`],
        ['close(), and the process ends by itself', `(r, path, e, id) => { e.respond(r, 200, null, Buffer.alloc(200000, 'x')); e.close(id); }`],
      ]) {
        it(`${what}: the answer arrives, and every client hears of the end`, T, async () => {
          const server = await inProcess(handler);
          const c = await H3Client.connect({ port: server.port });
          const idle = await H3Client.connect({ port: server.port });
          try {
            const res = await c.request();
            assert.equal(res.status, 200);
            assert.ok(res.body.length >= 8000 && res.body.every(b => b === 0x78));
            for (const client of [c, idle]) {
              const how = await client.closed;
              assert.deepEqual([how.app, how.code], [true, H3.NO_ERROR]);
            }
            assert.equal(await server.exited, 0);
          } finally {
            c.destroy();
            idle.destroy();
            server.kill();
          }
        });
      }

      it('a worker that is terminated does not wait for anybody', T, async () => {
        const w = new Worker(`
          const { parentPort, workerData } = require('node:worker_threads');
          const engine = require(workerData.engine);
          const id = engine.serve({ onRequest: r => { engine.respond(r, 200, null, Buffer.alloc(3000000)); setTimeout(() => { engine.close(id); parentPort.postMessage('closed'); }, 50); }, onAborted() {} }, { ssl: workerData.ssl, http3: true });
          parentPort.postMessage(engine.listen(id, '127.0.0.1', 0));
          setInterval(() => {}, 1000);
        `, { eval: true, workerData: { engine: ENGINE_PATH, ssl: sslFileOptions() } });
        const next = () => new Promise((resolve, reject) => (w.once('message', resolve), w.once('error', reject)));
        const c = await H3Client.connect({ port: await next() });
        c.o.noAcks = true;
        c.begin();
        await next();
        await delay(100);
        const began = Date.now();
        await w.terminate();
        assert.ok(Date.now() - began < 1500, `${Date.now() - began} ms`);
        assert.equal((await c.closed).code, H3.NO_ERROR);
      });
    });

    it('a client that is still saying hello when the server stops listening is told to go, too', T, () =>
      withServer({ requestTimeoutMs: 1000 }, async ({ server, start }) => {
        // (A hello of two datagrams: browsers send keys that large.)
        let sent = 0;
        let rest = null;
        const c = await start({
          transportParams: { 0x7f01: Buffer.alloc(1500) },
          wire: (d, send) => (++sent === 2 ? (rest = () => send(d)) : send(d)),
        });
        await waitFor(() => rest && open() > 0);
        await delay(50);
        engine.stopListening(server.serverId);
        rest();
        await c.ready;
        await waitFor(() => c.serverControl()?.some(([type]) => type === 0x7));
        const how = await c.closed;
        assert.deepEqual([how.app, how.code], [true, H3.NO_ERROR]);
      })
    );

    // Whoever has the token of a connection's stateless reset can end that
    // connection. It must not be had from a server that does not have the
    // connection - one on another port with the same certificate, or the same
    // one started again - by sending it a packet with the connection's id
    // (RFC 9000 21.11).
    it('the token that resets a connection is not given out by another server with the same certificate', T, () =>
      withServer({}, async ({ connect }) => {
        const c = await connect();
        await c.request();
        const tokens = c.resetTokens.map(t => t.toString('hex'));
        assert.ok(tokens.length > 1);
        const other = await serve();
        const s = dgram.createSocket('udp4');
        try {
          for (const id of [c.dcid, ...c.dcids.map(d => d.id)]) {
            const p = Buffer.concat([Buffer.from([0x41]), id, crypto.randomBytes(60)]);
            const token = (await answerTo(s, p, other.port)).subarray(-16).toString('hex');
            assert.ok(!tokens.includes(token), 'another secret, another token');
          }
        } finally {
          s.close();
          other.close();
        }
      })
    );

    it('a client of a server that crashed is not reset by the next one: it gives up, and connects again', T, async () => {
      const first = await serve();
      let deaf = false;
      const c = await H3Client.connect({ port: first.port, lose: { in: () => deaf } });
      try {
        await c.request();
        deaf = true; // it never hears of the end
        first.close();
        await delay(100);
        const id = engine.serve({ onRequest: r => engine.respond(r, 200, null, 'again') }, { ssl: sslFileOptions(), http3: true });
        engine.listen(id, '127.0.0.1', first.port);
        deaf = false;
        const heard = c.datagramsIn;
        c.send(frame.ping());
        await waitFor(() => c.datagramsIn > heard);
        assert.equal(c.closedWith, null, 'what it got was no token of its own');
        const next = await H3Client.connect({ port: first.port });
        assert.equal((await next.request()).body.toString(), 'again');
        next.destroy();
        engine.close(id);
      } finally {
        c.destroy();
      }
    });

    it('a stateless reset is smaller than what it answers, and small packets get none', T, () =>
      withServer({}, async ({ server }) => {
        const s = dgram.createSocket('udp4');
        try {
          const packet = n => {
            const p = crypto.randomBytes(n);
            p[0] = 0x40 | (p[0] & 0x3f);
            return p;
          };
          let answers = 0;
          s.on('message', () => answers++);
          for (let i = 0; i < 5; i++) s.send(packet(22), server.port, '127.0.0.1');
          await delay(100);
          assert.equal(answers, 0);
          for (const n of [30, 40, 100, 1200]) {
            const { length } = await answerTo(s, packet(n), server.port);
            assert.ok(length < n && length >= 21, `${length} for ${n}`);
          }
        } finally {
          s.close();
        }
      })
    );
  });

  // The transport keeps what arrives ahead of what is missing, in blocks: a
  // byte in each of them holds eight kilobytes. (That it is counted at all
  // depends on their size: Endpoint's ReorderMeter.)
  it('what is held for bytes that never come counts, and a client that does not let go of it is let go', T, () =>
    withServer({ requestTimeoutMs: 800 }, async ({ connect }) => {
      const before = held();
      const c = await connect();
      const began = Date.now();
      for (let n = 0; n < 4; n++) {
        const st = c.openBidi();
        c.send(Array.from({ length: 127 }, (_, k) => frame.stream(st.id, k * 8192 + 1, Buffer.from([0]))));
      }
      await waitFor(() => held() - before > 0.98 * 4 * 127 * 8192);
      const how = await c.closed;
      const took = Date.now() - began;
      assert.deepEqual([how.app, how.code], [true, H3.EXCESSIVE_LOAD]);
      assert.ok(took > 1600 && took < 5000, `${took} ms: once for the request, and once for the end of it`);
      await waitFor(() => held() <= before);
    })
  );

  // (Its bytes were taken out of the count twice, and a thread whose count is
  // below zero is over its budget for as long as it lives.)
  it('a client that is let go while it is still owed a download is counted out once', T, () =>
    withServer({ requestTimeoutMs: 400 }, async ({ connect }) => {
      const before = held();
      const c = await connect({ autoWindow: false, streamWindow: 3000 });
      const paused = c.begin({ path: '/big' });
      await waitFor(() => paused.recvOffset >= 3000 && held() - before > 100000);
      const never = c.openBidi();
      c.send(frame.stream(never.id, 1, Buffer.from([0]))); // (the byte before it never comes, nor the end)
      const how = await c.closed;
      assert.deepEqual([how.app, how.code], [true, H3.EXCESSIVE_LOAD]);
      await delay(50);
      assert.equal(held(), before);
    }, ctx => ctx.respond(200, null, Buffer.alloc(500000)))
  );

  it('small answers beside a download that the client has paused are no larger than they are', T, () =>
    withServer({}, async ({ connect }) => {
      const c = await connect({ autoWindow: false, streamWindow: 3000 });
      const paused = c.begin({ path: '/big' });
      await waitFor(() => paused.recvOffset >= 3000);
      const before = c.bytesIn;
      for (let i = 0; i < 40; i++) assert.equal((await c.request({ path: '/small' })).body.toString(), 'small');
      assert.ok(c.bytesIn - before < 40 * 300, `${c.bytesIn - before} bytes`);
    }, ctx => ctx.respond(200, null, ctx.path === '/big' ? Buffer.alloc(500000) : 'small'))
  );

  it('one request after another takes a packet and its acknowledgment, and room for more streams comes in time', T, () =>
    withServer({ http3: { maxConcurrentStreams: 20 } }, async ({ connect }) => {
      const c = await connect();
      await c.request();
      await delay(50);
      const [ins, outs] = [c.datagramsIn, c.datagramsOut];
      for (let i = 0; i < 100; i++) assert.equal((await c.request()).status, 200);
      // (Room for ten more is one packet, too, and is acknowledged.)
      assert.ok(c.datagramsIn - ins <= 125, `${c.datagramsIn - ins} datagrams for 100 answers`);
      assert.ok(c.datagramsOut - outs <= 230, `${c.datagramsOut - outs} datagrams for 100 requests`);
    })
  );

  it('streams that never end leave the client the room that is its own', T, () =>
    withServer({ http3: { maxConcurrentStreams: 8 } }, async ({ connect }) => {
      const c = await connect();
      for (let i = 0; i < 7; i++) c.begin({ path: '/never' });
      for (let i = 0; i < 40; i++) {
        await waitFor(() => c.canOpen());
        assert.equal((await c.request()).status, 200);
      }
    }, ctx => ctx.path === '/never' || ctx.respond(200, null, 'ok'))
  );

  // The first answer of a connection has the server's own first packets in
  // front of it, and a probe for a larger MTU. At a rate worked out from a
  // round trip of 400 ms, a pause behind each of them would be seen.
  it('the first answer of a connection leaves when it is given', T, async () => {
    const best = [];
    for (let attempt = 0; attempt < 4; attempt++) {
      let given = 0;
      await withServer({}, async ({ connect }) => {
        const c = await connect({ wire: (d, send) => setTimeout(() => send(d), 400), resendMs: 1e6 });
        const st = c.begin();
        await new Promise(resolve => st.once('data', resolve));
        best.push(performance.now() - given);
      }, ctx => {
        given = performance.now();
        ctx.respond(200, null, 'ok');
      });
      if (best.at(-1) < 5) return;
    }
    assert.fail(`${best.map(ms => ms.toFixed(1)).join(', ')} ms late`);
  });

  it('datagrams that mean nothing do nothing', T, () =>
    withServer({}, async ({ server, connect }) => {
      const c = await connect();
      const random = seeded(9);
      const s = dgram.createSocket('udp4');
      const before = open();
      for (let i = 0; i < 2000; i++) {
        const n = 1 + Math.floor(random() * 1400);
        const p = Buffer.alloc(n);
        for (let j = 0; j < Math.min(n, 60); j++) p[j] = Math.floor(random() * 256);
        if (i % 3 === 0) p[0] |= 0xc0;
        if (i % 3 === 0 && n > 5) p.writeUInt32BE(1, 1);
        s.send(p, server.port, '127.0.0.1');
        // On the connection's own path too, with its id in front or not.
        if (i % 5 === 0) {
          if (n > 17 && i % 2) c.dcid.copy(p, 1);
          c.raw(p);
        }
      }
      // A real first packet cut anywhere, and with one bit wrong.
      let first;
      const probe = new H3Client({ port: server.port, wire: d => (first ??= d) });
      await probe.start();
      probe.destroy();
      for (let n = 1; n < first.length; n += 37) s.send(first.subarray(0, n), server.port, '127.0.0.1');
      for (let n = 0; n < 60; n++) {
        const wrong = Buffer.from(first);
        wrong[n * 7] ^= 1 << n % 8;
        s.send(wrong, server.port, '127.0.0.1');
      }
      await delay(150);
      assert.equal((await c.request()).status, 200);
      assert.equal(c.closedWith, null);
      assert.ok(open() - before < 80, 'a changed first packet may still begin a handshake, nothing else does');
      s.close();
    })
  );

  it('hundreds of clients come, ask and go; nothing of them is left', { timeout: 60000 }, () =>
    withServer({}, async ({ server }) => {
      const before = open();
      for (let round = 0; round < 6; round++) {
        await Promise.all(
          Array.from({ length: 50 }, async (_, i) => {
            const c = await H3Client.connect({ port: server.port });
            assert.equal((await c.request({ path: `/${i}` })).status, 200);
            if (i % 3 === 0) c.destroy();
            else c.close();
          })
        );
      }
      // (Seventeen of each fifty just left; the others said so.)
      await waitFor(() => open() - before <= 6 * 17, { timeout: 5000 });
      assert.equal(server.requests.length, 300);
    })
  );

  it('addresses: a server on every interface answers from the one it was asked on', { ...T, skip: os.networkInterfaces().lo0 || os.networkInterfaces().lo ? false : 'no loopback' }, async () => {
    const id = engine.serve(
      { onRequest: reqId => engine.respond(reqId, 200, null, engine.getRemoteAddress(reqId)) },
      { ssl: sslFileOptions(), http3: true }
    );
    const port = engine.listen(id, '::', 0);
    try {
      // (The client's socket is connected: an answer from any other address
      // would never reach it.)
      for (const [host, expected] of [
        ['::1', '::1'],
        ['127.0.0.1', '::ffff:127.0.0.1'],
        ...(linux ? [['127.0.0.7', '::ffff:127.0.0.1']] : []),
      ]) {
        const c = await H3Client.connect({ port, host });
        assert.equal((await c.request()).body.toString(), expected, host);
        c.close();
      }
    } finally {
      engine.close(id);
    }
  });

  describe('one port, several threads', { skip: process.platform === 'win32' ? 'no reusePort on Windows' : false }, () => {
    const source = `
      const { parentPort, workerData } = require('node:worker_threads');
      const engine = require(workerData.engine);
      const id = engine.serve(
        { onRequest(reqId, m, path) {
            const body = engine.getBody(reqId);
            engine.respond(reqId, 200, ['x-worker', String(workerData.n)], body && body.byteLength ? Buffer.from(body) : path);
          }, onAborted() {} },
        { ssl: workerData.ssl, http3: true, reusePort: true }
      );
      const port = engine.listen(id, '127.0.0.1', workerData.port);
      parentPort.on('message', (what) => {
        if (what === 'close') { engine.close(id); parentPort.close(); }
        if (what === 'stop') { engine.stopListening(id); parentPort.postMessage('stopped'); }
        if (what === 'open') parentPort.postMessage(engine.probe().connections.open);
      });
      parentPort.postMessage(port);
    `;
    const once = w => new Promise((resolve, reject) => (w.once('message', resolve), w.once('error', reject)));
    async function withWorkers(count, fn) {
      const workers = [];
      let port = 0;
      try {
        for (let n = 0; n < count; n++) {
          const w = new Worker(source, {
            eval: true,
            workerData: { engine: ENGINE_PATH, ssl: sslFileOptions(), n, port },
          });
          workers.push(w);
          port = await once(w);
        }
        await fn({ port, workers });
      } finally {
        await Promise.all(workers.map(w => (w.postMessage('close'), new Promise(resolve => w.once('exit', resolve)))));
      }
    }
    const worker = async (c, options) => (await c.request(options)).headers['x-worker'];

    it('new connections are shared out evenly, and each stays where it was put', T, () =>
      withWorkers(4, async ({ port }) => {
        const clients = [];
        for (let i = 0; i < 16; i++) clients.push(await H3Client.connect({ port }));
        const at = [];
        for (const c of clients) at.push(await worker(c));
        const per = [0, 1, 2, 3].map(n => at.filter(x => x === String(n)).length);
        assert.deepEqual(per, [4, 4, 4, 4], at.join(''));
        // All of them at once, with bodies, several times over.
        const body = crypto.randomBytes(100000);
        for (let round = 0; round < 3; round++) {
          const all = await Promise.all(clients.map(c => c.request({ method: 'POST', body })));
          all.forEach((res, i) => {
            assert.equal(res.headers['x-worker'], at[i]);
            assert.ok(res.body.equals(body));
          });
        }
        clients.forEach(c => c.close());
      })
    );

    it('a client whose address changes is still served by its own thread', T, () =>
      withWorkers(4, async ({ port }) => {
        const clients = await Promise.all(Array.from({ length: 6 }, () => H3Client.connect({ port })));
        const at = await Promise.all(clients.map(c => worker(c)));
        for (let round = 0; round < 4; round++) {
          for (const c of clients) await c.rebind({ newId: round % 2 === 1 });
          const now = await Promise.all(clients.map(c => worker(c)));
          assert.deepEqual(now, at, `after change ${round + 1}`);
        }
        const body = crypto.randomBytes(300000);
        const all = await Promise.all(clients.map(c => c.request({ method: 'POST', body })));
        for (const res of all) assert.ok(res.body.equals(body));
        clients.forEach(c => c.close());
      })
    );

    it('a thread that stops listening gets no new ones and keeps its own until they are done', T, () =>
      withWorkers(3, async ({ port, workers }) => {
        const clients = [];
        for (let i = 0; i < 6; i++) clients.push(await H3Client.connect({ port }));
        const at = [];
        for (const c of clients) at.push(await worker(c));
        const stopped = once(workers[0]);
        workers[0].postMessage('stop');
        await stopped;
        const later = [];
        for (let i = 0; i < 6; i++) {
          const c = await H3Client.connect({ port });
          later.push(c);
          assert.notEqual(await worker(c), '0');
        }
        // Its clients were told, and it is still there for the packets that
        // are theirs.
        for (const [i, c] of clients.entries()) {
          if (at[i] !== '0') continue;
          await waitFor(() => c.serverControl().some(([type]) => type === 0x7));
          assert.equal(c.closedWith, null);
        }
        [...clients, ...later].forEach(c => c.close());
      })
    );
  });

  // Which endpoint of a port a datagram arrives at is the kernel's to say. The
  // test build lets a test say it: two servers on one port in one thread are
  // two endpoints, like those of two threads.
  const noFaultPoints = !engine?.probe?.().testFaults
    ? 'needs the fault points of the sanitizer build (node tools/build.mjs --sanitize)'
    : process.platform === 'win32' ? 'no reusePort on Windows' : false;
  describe('endpoints of one port, datagram by datagram', { skip: noFaultPoints }, () => {
    const binding = noFaultPoints ? null : createRequire(import.meta.url)(engine.probe().binary.path);
    async function endpoints(count, options, fn) {
      const ids = [];
      const clients = [];
      let port = 0;
      const feed = (at, datagram, from) => binding._testQuicDatagram(ids[at], datagram, from);
      const state = at => binding._testQuicState(ids[at]);
      // A client whose datagrams all arrive at one endpoint.
      const client = async (at, o = {}, wait = true) => {
        const c = new H3Client({ port, ...o, wire: d => ((c.first ??= d), feed(at, d, c.socket.address().port)) });
        clients.push(c);
        await c.start();
        if (wait) {
          await c.ready;
          c.openControl();
        }
        return c;
      };
      try {
        for (let n = 0; n < count; n++) {
          const id = engine.serve(
            { onRequest: r => engine.respond(r, 200, ['x-endpoint', String(n)], 'ok'), onAborted() {} },
            { ssl: sslFileOptions(), http3: true, reusePort: true, ...options }
          );
          ids.push(id);
          port = engine.listen(id, '127.0.0.1', port);
        }
        await fn({ ids, feed, state, client });
      } finally {
        for (const c of clients) c.destroy();
        for (const id of ids) engine.close(id);
      }
    }
    // The first datagram of a client that is never heard of again.
    async function first() {
      let d;
      const c = new H3Client({ port: 9, wire: m => (d ??= m) });
      await c.start();
      c.destroy();
      return d;
    }

    it('one that was handed over stays where it was handed, whatever was decided about its client before', T, () =>
      endpoints(2, { http3: { retryThreshold: 0 } }, async ({ feed, state, client }) => {
        const stranger = await first();
        const a = await client(0);
        // The first has a client and the second none: it is given this one,
        // asks it to prove its address, and keeps nothing.
        feed(0, stranger, 40001);
        await waitFor(() => state(1).retried === 1);
        assert.deepEqual([state(0).placed, state(1).open, state(1).counted], [1, 0, 0]);
        // Now it is the other way round.
        await client(1);
        await client(1);
        a.close();
        await waitFor(() => state(0).counted === 0);
        const retried = state(0).retried;
        feed(1, stranger, 40002);
        await waitFor(() => state(0).retried === retried + 1);
        await delay(100);
        const handed = state(0).forwarded + state(1).forwarded;
        assert.equal(handed, 2, 'each of the two times once');
      })
    );

    it('one that belongs to a connection which is over does not count for one', T, () =>
      endpoints(3, {}, async ({ feed, state, client }) => {
        await client(0);
        await client(2);
        const c = await client(0, { lose: { in: () => true } }, false);
        await waitFor(() => state(1).open === 1);
        c.close(); // in the middle of its handshake
        await waitFor(() => state(1).open === 0);
        assert.equal(state(1).counted, 0);
        // Its first datagram again, by another way.
        feed(2, c.first, 40003);
        await waitFor(() => state(2).placed === 1);
        await delay(50);
        assert.deepEqual([state(1).open, state(1).counted], [0, 0]);
        // It is still the one with the fewest, and gets the next client.
        const next = await client(2);
        assert.equal((await next.request()).headers['x-endpoint'], '1');
      })
    );

    it('a client whose endpoint has closed begins again with another', T, () =>
      endpoints(2, {}, async ({ ids, state, client }) => {
        await client(0);
        let deaf = true;
        const c = await client(0, { lose: { in: () => deaf } }, false);
        await waitFor(() => state(1).open === 1);
        engine.close(ids[1]);
        await delay(30); // (what it says when it goes is not heard)
        deaf = false;
        // (It says hello again every 200 ms.)
        assert.equal(await Promise.race([c.ready.then(() => 'served'), delay(2000).then(() => 'left waiting')]), 'served');
        assert.equal((await c.request()).headers['x-endpoint'], '0');
      })
    );

    it('an address that cannot be sent to does not turn segmentation off', { ...T, skip: linux ? false : 'Linux has it' }, () =>
      endpoints(1, {}, async ({ feed, state, client }) => {
        const c = await client(0);
        assert.equal((await c.request()).status, 200);
        assert.equal(state(0).segments, 1);
        const sent = state(0).sent;
        feed(0, await first(), 0);
        assert.ok(state(0).sent > sent, 'the server has answered it');
        assert.equal(state(0).segments, 1);
      })
    );

    it('a socket without room: answers wait for it, and strangers are not answered', { ...T, skip: linux ? false : 'the Linux socket\'s' }, () =>
      endpoints(1, {}, async ({ feed, state, client }) => {
        const [c, d] = [await client(0), await client(0)];
        process.env.MORO_ENGINE_TEST_UDP_FULL = '1';
        try {
          const all = [c, d].map(x => x.request());
          for (let i = 0; i < 200; i++) {
            feed(0, Buffer.concat([Buffer.from([0x41]), crypto.randomBytes(200)]), 40000 + i); // a packet of no connection
          }
          await delay(50);
          assert.ok(state(0).kept > 0 && state(0).kept <= 4, `${state(0).kept} kept`);
          assert.equal(await Promise.race([Promise.any(all), delay(50).then(() => 'nothing')]), 'nothing');
          delete process.env.MORO_ENGINE_TEST_UDP_FULL;
          for (const res of await Promise.all(all)) assert.equal(res.status, 200);
          assert.equal(state(0).kept, 0);
        } finally {
          delete process.env.MORO_ENGINE_TEST_UDP_FULL;
        }
      })
    );
  });
});
