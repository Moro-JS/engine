// The sockets of a busy loop turn are served in batches on the epoll
// transport (1.4.0): what is written while a batch is served is held and
// sent when the batch is done. Nothing a client can see may differ for it
// but the time: these tests are about the bytes and their order on every
// connection, about who is made to wait and for how long, and about what
// becomes of a held write when its connection, its server or its process
// ends first. (When to batch, and the account that is kept of it, is
// src/turn_batch.h, tested with a clock of its own in turn-batch-unit.cpp.)
//
// Everything but the counters holds on every transport, and is tested on
// every one.
import { after, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import http2 from 'node:http2';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import engine from '../packages/engine/index.mjs';
import { fixturePem, openTakenOverTls, sslFileOptions } from './tls-helpers.mjs';

const ENGINE = JSON.stringify(new URL('../packages/engine/index.mjs', import.meta.url).href);
const T = { timeout: 60000 };
const CRLF = '\r\n';
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
const probe = engine.probe();
const onEpoll = probe.transport === 'epoll';
const turns = () => engine.probe().turns;
const skipFaults = !onEpoll ? 'the epoll transport\'s' : probe.testFaults ? false : 'needs the fault points of the sanitizer build (node tools/build.mjs --sanitize)';

async function waitFor(predicate, message, timeout = 20000) {
  const end = Date.now() + timeout;
  while (!predicate()) {
    if (Date.now() > end) assert.fail(typeof message === 'function' ? message() : message);
    await delay(3);
  }
}

const get = (path, extra = '') => `GET ${path} HTTP/1.1${CRLF}Host: t${CRLF}${extra}${CRLF}`;
const spin = (ms) => {
  const until = performance.now() + ms;
  while (performance.now() < until);
};

// The responses of one connection, parsed as they arrive.
function parser(c) {
  c.raw = Buffer.alloc(0);
  c.responses = [];
  return (d) => {
    c.raw = c.raw.length ? Buffer.concat([c.raw, d]) : d;
    for (;;) {
      const head = c.raw.indexOf('\r\n\r\n');
      if (head < 0) return;
      const text = c.raw.toString('latin1', 0, head);
      const m = /content-length: (\d+)/i.exec(text);
      const end = head + 4 + (m ? Number(m[1]) : 0);
      if (c.raw.length < end) return;
      c.responses.push({ status: Number(text.slice(9, 12)), body: c.raw.toString('latin1', head + 4, end) });
      c.raw = c.raw.subarray(end);
    }
  };
}

function connect(port, { secure = false } = {}) {
  return new Promise((resolve, reject) => {
    const s = secure
      ? tls.connect({ port, host: '127.0.0.1', servername: 'localhost', ca: fixturePem('ca.pem') })
      : net.connect(port, '127.0.0.1');
    s.setNoDelay(true);
    const c = { socket: s, closed: false, ended: false };
    s.on('data', parser(c));
    s.on('end', () => (c.ended = true));
    s.on('close', () => (c.closed = true));
    s.on('error', reject);
    s.once(secure ? 'secureConnect' : 'connect', () => {
      s.off('error', reject);
      s.on('error', () => {});
      resolve(c);
    });
  });
}
const connectAll = (n, port, options) => Promise.all(Array.from({ length: n }, () => connect(port, options)));

// Every socket's bytes are in the kernel before the loop polls again (this
// is the server's thread): all of them are ready in one turn.
function together(clients, bytes) {
  clients.forEach((c, i) => c.socket.write(typeof bytes === 'function' ? bytes(i) : bytes));
}

function serve(onRequest, options, more = {}) {
  const sid = engine.serve({ onRequest, onAborted() {}, ...more }, options);
  const port = engine.listen(sid, '127.0.0.1', 0);
  return { sid, port, close: () => engine.close(sid) };
}

// Fast requests on 48 connections until a turn is served in batches; false
// when none is within `ms`. A test before this one may have had slow
// handlers, and the thread's account be overdrawn for them: a test that ran
// with it so would be a test of turns served one socket at a time.
async function inCredit(ms = 20000) {
  const srv = serve((reqId) => engine.respond(reqId, 200, null, 'x'));
  const clients = await connectAll(48, srv.port);
  const end = Date.now() + ms;
  try {
    const was = turns().batches;
    for (let round = 1; turns().batches === was; round++) {
      if (Date.now() > end) return false;
      together(clients, get('/'));
      await waitFor(() => clients.every((c) => c.responses.length === round), 'a round is answered');
    }
    return true;
  } finally {
    for (const c of clients) c.socket.destroy();
    srv.close();
  }
}

// The host may be one whose clock is too slow to read once a socket.
const batches = onEpoll && turns().batches !== undefined && (await inCredit(1000));
const skipCounts = batches ? false : onEpoll ? 'turns are not batched here (MORO_ENGINE_TURN_BATCH=0, or a slow clock)' : 'batches are the epoll transport\'s';

const batched = async () => {
  if (batches) assert.ok(await inCredit(), 'turns are batched again');
};

describe('a turn served in batches', () => {
  beforeEach(batched);
  const open = [];
  const track = (clients) => (open.push(...clients), clients);
  after(() => open.forEach((c) => c.socket.destroy()));

  for (const [name, options, wire] of [
    ['HTTP/1.1', undefined, {}],
    ['HTTP/1.1 over TLS', { ssl: sslFileOptions() }, { secure: true }],
  ]) {
    it(`every request is answered, on its own connection and in order (${name})`, T, async () => {
      const srv = serve((reqId, _m, path) => engine.respond(reqId, 200, null, path), options);
      try {
        const clients = track(await connectAll(60, srv.port, wire));
        const ROUNDS = 25;
        for (let r = 0; r < ROUNDS; r++) {
          together(clients, (i) => get(`/${i}/${r}`));
          await waitFor(() => clients.every((c) => c.responses.length === r + 1), `round ${r} is answered`);
        }
        clients.forEach((c, i) => {
          assert.deepEqual(c.responses.map((x) => x.body), Array.from({ length: ROUNDS }, (_, r) => `/${i}/${r}`));
          assert.equal(c.raw.length, 0, 'and nothing but the answers');
        });
      } finally {
        srv.close();
      }
    });
  }

  it('responses of every size keep their order on a pipelining connection', T, async () => {
    // Some are held, some are too large to be, some fill more than all that
    // can be held: whatever way each takes, none overtakes another.
    const sizes = [1, 300, 8000, 8192, 8193, 20000, 70, 65536, 5, 40000, 4096, 12];
    const srv = serve((reqId, _m, path) => {
      const [, who, k] = path.split('/');
      engine.respond(reqId, 200, null, `${who}.${k}:`.padEnd(sizes[k], String.fromCharCode(97 + (who % 26))).slice(0, sizes[k]));
    });
    try {
      const clients = track(await connectAll(32, srv.port));
      const ROUNDS = 6;
      for (let r = 0; r < ROUNDS; r++) {
        // One request in some rounds, all of them at once in the others.
        const step = r % 2 ? sizes.length : 1;
        for (let k = 0; k < sizes.length; k += step) {
          together(clients, (i) => Array.from({ length: step }, (_, j) => get(`/${i}/${(k + j + i) % sizes.length}`)).join(''));
          if (step === 1 && k % 3 === 2) await delay(1);
        }
        await waitFor(() => clients.every((c) => c.responses.length === (r + 1) * sizes.length), `round ${r} is answered`);
      }
      clients.forEach((c, i) => {
        c.responses.forEach((x, n) => {
          const k = ((n % sizes.length) + i) % sizes.length;
          assert.equal(x.body.length, sizes[k], `connection ${i}, response ${n}`);
          assert.ok(x.body.startsWith(`${i}.${k}:`.slice(0, sizes[k])), `connection ${i}, response ${n}: ${x.body.slice(0, 12)}`);
        });
      });
    } finally {
      srv.close();
    }
  });

  it('a streamed response, an interim one, an error and a last response, among others', T, async () => {
    const srv = serve((reqId, _m, path) => {
      if (path === '/stream') {
        engine.writeHead(reqId, 200, ['content-length', '26']);
        for (let i = 0; i < 26; i++) engine.write(reqId, String.fromCharCode(97 + i));
        engine.end(reqId);
      } else if (path === '/chunks') {
        engine.writeHead(reqId, 200, null);
        engine.write(reqId, 'small');
        engine.write(reqId, 'L'.repeat(40000));
        engine.write(reqId, 'small again');
        engine.end(reqId, 'last');
      } else {
        engine.respond(reqId, 200, null, path);
      }
    });
    try {
      const clients = track(await connectAll(48, srv.port));
      const kinds = [
        { ask: get('/plain'), want: [200, '/plain'], stays: true },
        { ask: get('/stream'), want: [200, 'abcdefghijklmnopqrstuvwxyz'], stays: true },
        { ask: `POST /c HTTP/1.1${CRLF}Host: t${CRLF}Expect: 100-continue${CRLF}Content-Length: 2${CRLF}${CRLF}`, want: [100, ''], stays: true },
        { ask: `BAD${CRLF}${CRLF}`, want: [400, ''], stays: false },
        { ask: get('/bye', `Connection: close${CRLF}`), want: [200, '/bye'], stays: false },
        { ask: get('/chunks'), chunked: true, stays: true },
      ];
      together(clients, (i) => kinds[i % kinds.length].ask);
      const unchunk = (raw) => {
        let at = raw.indexOf('\r\n\r\n') + 4;
        let out = '';
        for (;;) {
          const eol = raw.indexOf('\r\n', at);
          const n = parseInt(raw.toString('latin1', at, eol), 16);
          if (!n) return out;
          out += raw.toString('latin1', eol + 2, eol + 2 + n);
          at = eol + 2 + n + 2;
        }
      };
      const whole = (c, k) => (k.chunked ? c.chunkedAll?.endsWith('0\r\n\r\n') : c.responses.length >= 1);
      clients.forEach((c, i) => {
        if (!kinds[i % kinds.length].chunked) return;
        c.socket.removeAllListeners('data');
        c.chunkedAll = c.raw.toString('latin1');
        c.socket.on('data', (d) => (c.chunkedAll += d.toString('latin1')));
      });
      await waitFor(() => clients.every((c, i) => whole(c, kinds[i % kinds.length])), 'all are answered');
      clients.forEach((c, i) => {
        const k = kinds[i % kinds.length];
        if (k.chunked) {
          assert.equal(unchunk(Buffer.from(c.chunkedAll, 'latin1')), 'small' + 'L'.repeat(40000) + 'small again' + 'last');
        } else {
          assert.deepEqual([c.responses[0].status, c.responses[0].body], k.want);
        }
      });
      await waitFor(() => clients.every((c, i) => kinds[i % kinds.length].stays || c.ended), 'the last responses are followed by the end of the connection');
      assert.ok(clients.every((c, i) => !kinds[i % kinds.length].stays || !c.ended), 'and the others by nothing');
    } finally {
      srv.close();
    }
  });

  it('a handler\'s answer to another connection\'s request arrives, ahead of what follows it', T, async () => {
    let waiting = [];
    const srv = serve((reqId, _m, path) => {
      if (path === '/wait') return void waiting.push(reqId);
      if (path === '/wake') {
        waiting.splice(0).forEach((id, i) => {
          if (i % 2) return engine.respond(id, 200, null, 'woken');
          // In pieces: the head and the first of them can be sent as they
          // come, and the last has to queue, with a request behind it.
          engine.writeHead(id, 200, ['content-length', '5']);
          engine.write(id, 'wo');
          engine.write(id, 'k');
          engine.end(id, 'en');
        });
      }
      engine.respond(reqId, 200, null, path);
    });
    try {
      const sleepers = track(await connectAll(30, srv.port));
      const others = track(await connectAll(30, srv.port));
      for (let r = 1; r <= 5; r++) {
        together(sleepers, get('/wait') + get('/next'));
        await waitFor(() => waiting.length === sleepers.length, 'all wait');
        together(others, (i) => get(i === 13 ? '/wake' : '/on'));
        await waitFor(() => sleepers.every((c) => c.responses.length === 2 * r) && others.every((c) => c.responses.length === r), 'all are answered');
      }
      for (const c of sleepers) {
        assert.deepEqual(c.responses.map((x) => x.body), Array.from({ length: 5 }, () => ['woken', '/next']).flat());
      }
    } finally {
      waiting = [];
      srv.close();
    }
  });

  for (const [name, options, wire] of [
    ['plaintext', undefined, {}],
    ['TLS', { ssl: sslFileOptions() }, { secure: true }],
  ]) {
    it(`another connection's response in pieces, small and large, and then its end (${name})`, T, async () => {
      // What is small enough to hold is, and the next piece is not: the large
      // chunk, the last bytes with the end of the connection behind them.
      const waiting = [];
      const srv = serve((reqId, _m, path) => {
        if (path === '/wait') return void waiting.push(reqId);
        if (path === '/wake') {
          for (const id of waiting.splice(0)) {
            engine.writeHead(id, 200, null);
            engine.write(id, 'first');
            engine.write(id, 'L'.repeat(40000));
            engine.write(id, 'then');
            engine.end(id, 'last');
          }
        }
        engine.respond(reqId, 200, null, path);
      }, options);
      try {
        const sleepers = track(await connectAll(24, srv.port, wire));
        const others = track(await connectAll(24, srv.port, wire));
        for (const c of sleepers) {
          c.socket.removeAllListeners('data');
          c.text = '';
          c.socket.on('data', (d) => (c.text += d.toString('latin1')));
        }
        together(sleepers, (i) => get('/wait', i % 2 ? `Connection: close${CRLF}` : ''));
        await waitFor(() => waiting.length === sleepers.length, 'all wait');
        together(others, (i) => get(i === 10 ? '/wake' : '/on'));
        await waitFor(() => sleepers.every((c, i) => c.text.endsWith('0\r\n\r\n') && (i % 2 === 0 || c.ended)) && others.every((c) => c.responses.length === 1), () => `all arrive: ${sleepers.map((c) => [c.text.length, c.ended])}`);
        const want = `5\r\nfirst\r\n9c40\r\n${'L'.repeat(40000)}\r\n4\r\nthen\r\n4\r\nlast\r\n0\r\n\r\n`;
        sleepers.forEach((c, i) => {
          assert.match(c.text, /^HTTP\/1\.1 200 OK\r\n/, `connection ${i} begins with its head`);
          assert.ok(c.text.slice(c.text.indexOf('\r\n\r\n') + 4) === want, `connection ${i} has its body, in order`);
          assert.equal(c.ended, i % 2 === 1);
        });
      } finally {
        srv.close();
      }
    });

    it(`last responses, each with the end of its connection behind it (${name})`, T, async () => {
      const srv = serve((reqId, _m, path) => engine.respond(reqId, 200, null, path.padEnd(path.length % 2 ? 100 : 12000, '.')), options);
      try {
        for (let r = 0; r < 4; r++) {
          const clients = track(await connectAll(40, srv.port, wire));
          // Some have a response ahead of the last.
          together(clients, (i) => (i % 3 ? '' : get(`/a/${i}`)) + get(`/b/${i}`, `Connection: close${CRLF}`));
          await waitFor(() => clients.every((c) => c.ended), 'every connection ends');
          clients.forEach((c, i) => {
            const want = [...(i % 3 ? [] : [`/a/${i}`]), `/b/${i}`].map((p) => p.padEnd(p.length % 2 ? 100 : 12000, '.'));
            assert.deepEqual(c.responses.map((x) => x.body), want, `connection ${i}`);
          });
        }
      } finally {
        srv.close();
      }
    });
  }

  it('a response begun on one connection and gone on with from another\'s handler, in the same turn', T, async () => {
    // Its beginning is held when the next piece is written, whichever way
    // that goes: a small write, a large one, the last with the end of the
    // connection, one that has to queue, or nothing more at all but the end.
    const begun = [];
    const CHUNKED = null;
    const kinds = {
      small: { head: CHUNKED, more: (id) => (engine.write(id, 'more'), engine.end(id)), want: '5\r\nbegin\r\n4\r\nmore\r\n0\r\n\r\n' },
      large: { head: CHUNKED, more: (id) => (engine.write(id, 'L'.repeat(40000)), engine.end(id, 'end')), want: `5\r\nbegin\r\n9c40\r\n${'L'.repeat(40000)}\r\n3\r\nend\r\n0\r\n\r\n` },
      last: { head: CHUNKED, closes: true, more: (id) => engine.end(id, 'end'), want: '5\r\nbegin\r\n3\r\nend\r\n0\r\n\r\n' },
      queued: { head: CHUNKED, behind: true, more: (id) => engine.end(id, 'end'), want: '5\r\nbegin\r\n3\r\nend\r\n0\r\n\r\n' },
      over: { head: ['content-length', '5'], closes: true, more: (id) => engine.end(id), want: 'begin' },
      whole: { head: ['content-length', '20005'], more: (id) => engine.end(id, 'W'.repeat(20000)), want: 'begin' + 'W'.repeat(20000) },
    };
    const names = Object.keys(kinds);
    const srv = serve((reqId, _m, path) => {
      const kind = kinds[path.slice(1)];
      if (kind) {
        engine.writeHead(reqId, 200, kind.head);
        engine.write(reqId, 'begin');
        return void begun.push([kind, reqId]);
      }
      if (path === '/go-on') for (const [k, id] of begun.splice(0)) k.more(id);
      engine.respond(reqId, 200, null, path);
    });
    try {
      for (let r = 0; r < 6; r++) {
        const clients = track(await connectAll(48, srv.port));
        for (const c of clients) {
          c.socket.removeAllListeners('data');
          c.text = '';
          c.socket.on('data', (d) => (c.text += d.toString('latin1')));
        }
        const kindOf = (i) => (i % 8 === 7 ? null : names[(i + r) % names.length]);
        together(clients, (i) => {
          const k = kindOf(i);
          if (!k) return get('/go-on');
          return get(`/${k}`, kinds[k].closes ? `Connection: close${CRLF}` : '') + (kinds[k].behind ? get('/behind') : '');
        });
        // Whatever was begun after the last of them went on.
        await delay(20);
        const c = track([await connect(srv.port)])[0];
        c.socket.write(get('/go-on'));
        const bodies = (i) => {
          const at = clients[i].text.indexOf('\r\n\r\n');
          return at < 0 ? '' : clients[i].text.slice(at + 4);
        };
        const want = (i) => {
          const k = kindOf(i);
          return k ? kinds[k].want : '/go-on';
        };
        const done = (i) => (kinds[kindOf(i)]?.closes ? clients[i].ended : true) && bodies(i).length >= want(i).length + (kinds[kindOf(i)]?.behind ? 80 : 0);
        await waitFor(() => clients.every((_, i) => done(i)), () => `all is there: ${clients.map((_, i) => [kindOf(i), bodies(i).length, clients[i].ended]).filter((_, i) => !done(i)).slice(0, 5).join(' | ')}`);
        clients.forEach((cl, i) => {
          const k = kindOf(i);
          assert.match(cl.text, /^HTTP\/1\.1 200 OK\r\n/, `${k} ${i} begins with its head`);
          assert.ok(bodies(i).startsWith(want(i)), `${k} ${i}: ${JSON.stringify(bodies(i).slice(0, 60))}`);
          if (kinds[k]?.behind) assert.match(bodies(i).slice(want(i).length), /^HTTP\/1\.1 200 OK\r\n[^]*\r\n\r\n\/behind$/);
          else assert.equal(bodies(i).length, want(i).length);
        });
      }
    } finally {
      srv.close();
    }
  });

  for (const [name, size, n, each] of [
    ['hundreds of TLS records in one read, each a request with a small response', 190, 24, () => 700],
    ['hundreds of TLS records in one read, each a request with a large response', 7000, 24, () => 700],
    ['a dozen TLS records in one read, behind the large responses of others', 7000, 60, (i) => (i % 4 === 3 ? 12 : 1)],
  ]) {
    it(name, T, async () => {
      // Every record is dispatched by itself, so the service of one connection
      // ends as many times, and more is answered in it than there is room to
      // hold. (Written by hand: a TLS client puts what it is given together
      // into one record.)
      const srv = serve((reqId, _m, path) => engine.respond(reqId, 200, null, path.padEnd(size, '.')), { ssl: sslFileOptions() });
      try {
        const clients = (await Promise.all(Array.from({ length: n }, () => openTakenOverTls(srv.port)))).map(({ raw: sock, writer, reader }) => {
          const c = { sock, writer, reader };
          c.take = parser(c);
          return c;
        });
        open.push(...clients.map((c) => ({ socket: c.sock })));
        clients.forEach((c, i) => {
          c.wire = Buffer.concat(Array.from({ length: each(i) }, (_, k) => c.writer.applicationData(get(`/${i}/${k}`))));
        });
        clients.forEach((c) => c.sock.on('data', (d) => c.take(c.reader.feed(d))).resume());
        for (const c of clients) c.sock.write(c.wire);
        await waitFor(() => clients.every((c, i) => c.responses.length === each(i)), () => `all are answered: ${clients.map((c) => c.responses.length)}`);
        clients.forEach((c, i) => c.responses.forEach((x, k) => assert.ok(x.body === `/${i}/${k}`.padEnd(size, '.'), `connection ${i}, response ${k}: ${x.body.slice(0, 14)}`)));
      } finally {
        srv.close();
      }
    });
  }

  it('more than all there is room to hold', T, async () => {
    // Batches of sixteen responses of just under eight kilobytes: twice what
    // the buffer takes.
    const srv = serve((reqId, _m, path) => engine.respond(reqId, 200, null, path.padEnd(8000, String.fromCharCode(97 + (Number(path.split('/')[1]) % 26)))));
    try {
      const clients = track(await connectAll(64, srv.port));
      for (let r = 1; r <= 20; r++) {
        together(clients, (i) => get(`/${i}/${r}`));
        await waitFor(() => clients.every((c) => c.responses.length === r), `round ${r} is answered`);
      }
      clients.forEach((c, i) => c.responses.forEach((x, r) => assert.ok(x.body === `/${i}/${r + 1}`.padEnd(8000, String.fromCharCode(97 + (i % 26))), `connection ${i}, response ${r}`)));
    } finally {
      srv.close();
    }
  });

  it('a server closed by a handler: the responses given before it arrive', T, async () => {
    const answered = [];
    const srv = serve((reqId, _m, path) => {
      if (path === '/close') return void engine.close(srv.sid);
      engine.respond(reqId, 200, null, path);
      answered.push(path);
    });
    const clients = track(await connectAll(40, srv.port));
    together(clients, (i) => get(i === 27 ? '/close' : `/${i}`));
    await waitFor(() => clients.every((c) => c.closed), 'every connection is closed');
    clients.forEach((c, i) => {
      assert.deepEqual(c.responses.map((x) => x.body), answered.includes(`/${i}`) ? [`/${i}`] : [], `connection ${i}`);
    });
  });

  it('a handler that answers over TLS and then closes the server: its client has the answer, and is told it was the last', T, async () => {
    for (let r = 0; r < 3; r++) {
      await batched();
      const srv = serve((reqId, _m, path) => {
        engine.respond(reqId, 200, null, path);
        if (path === '/last') engine.close(srv.sid);
      }, { ssl: sslFileOptions() });
      const clients = track(await connectAll(40, srv.port, { secure: true }));
      const errors = [];
      clients[27].socket.on('error', (e) => errors.push(e.code ?? String(e))); // (the others may be reset: their requests were not read)
      together(clients, (i) => get(i === 27 ? '/last' : `/${i}`));
      await waitFor(() => clients.every((c) => c.closed), 'every connection is closed');
      assert.deepEqual(clients[27].responses.map((x) => x.body), ['/last']);
      assert.ok(clients[27].ended);
      assert.deepEqual(errors, []);
    }
  });

  it('clients that go away while they are being answered take nothing else down', T, async () => {
    const srv = serve((reqId, _m, path) => engine.respond(reqId, 200, null, path.padEnd(3000, '.')));
    try {
      const stay = track(await connectAll(30, srv.port));
      for (let r = 1; r <= 12; r++) {
        const go = track(await connectAll(30, srv.port));
        together(go, get('/go'));
        for (const c of go) c.socket.resetAndDestroy();
        together(stay, (i) => get(`/${i}/${r}`));
        await waitFor(() => stay.every((c) => c.responses.length === r), `round ${r} is answered`);
      }
      stay.forEach((c, i) => c.responses.forEach((x, r) => assert.ok(x.body.startsWith(`/${i}/${r + 1}.`))));
      await waitFor(() => engine.probe().connections.open === stay.length, 'the others are gone');
    } finally {
      srv.close();
    }
  });

  it('a client that does not read gets all of it, in order, once it does', T, async () => {
    // Enough for the sockets' own buffers to fill at a different point on
    // each connection, and small responses across that point.
    const srv = serve((reqId, _m, path) => {
      const [, k, size] = path.split('/');
      engine.respond(reqId, 200, null, `${k}:`.padEnd(Number(size), 'y'));
    });
    try {
      const clients = track(await connectAll(18, srv.port));
      for (const c of clients) c.socket.pause();
      let asked = 0;
      together(clients, (i) => get(`/0/${200000 + i * 350000}`));
      asked++;
      for (let r = 0; r < 60; r++) {
        together(clients, () => get(`/${asked}/7900`));
        asked++;
        await delay(1);
      }
      for (const c of clients) c.socket.resume();
      await waitFor(() => clients.every((c) => c.responses.length === asked), 'everything arrives');
      clients.forEach((c, i) => {
        assert.equal(c.responses[0].body.length, 200000 + i * 350000);
        c.responses.forEach((x, k) => assert.ok(x.body.startsWith(`${k}:`), `connection ${i}: response ${k} is ${x.body.slice(0, 5)}`));
      });
    } finally {
      srv.close();
    }
  });

  it('HTTP/2 connections among the others', T, async () => {
    const srv = serve((reqId, _m, path) => engine.respond(reqId, 200, null, path), { http2: true });
    const sessions = Array.from({ length: 24 }, () => http2.connect(`http://127.0.0.1:${srv.port}`));
    try {
      sessions.forEach((s) => s.on('error', () => {}));
      const clients = track(await connectAll(24, srv.port));
      for (let r = 1; r <= 8; r++) {
        const streams = sessions.flatMap((s, i) =>
          [0, 1, 2].map((k) => new Promise((resolve, reject) => {
            const q = s.request({ ':path': `/${i}/${r}/${k}` });
            let body = '';
            q.setEncoding('latin1').on('data', (d) => (body += d)).on('end', () => resolve(body)).on('error', reject);
            q.end();
          }))
        );
        together(clients, (i) => get(`/${i}/${r}`));
        const got = await Promise.all(streams);
        assert.deepEqual(got, sessions.flatMap((_, i) => [0, 1, 2].map((k) => `/${i}/${r}/${k}`)));
        await waitFor(() => clients.every((c) => c.responses.length === r), 'and the HTTP/1.1 ones');
      }
    } finally {
      sessions.forEach((s) => s.destroy());
      srv.close();
    }
  });
});

// ---- WebSocket: a handler that writes to every socket ----

function wsConnect(port, { secure = false } = {}) {
  return new Promise((resolve, reject) => {
    const s = secure
      ? tls.connect({ port, host: '127.0.0.1', servername: 'localhost', ca: fixturePem('ca.pem') })
      : net.connect(port, '127.0.0.1');
    s.setNoDelay(true);
    const c = { socket: s, messages: [], close: null, ended: false, raw: Buffer.alloc(0), open: false };
    s.once(secure ? 'secureConnect' : 'connect', () =>
      s.write(`GET /ws HTTP/1.1${CRLF}Host: t${CRLF}Upgrade: websocket${CRLF}Connection: Upgrade${CRLF}Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}${CRLF}Sec-WebSocket-Version: 13${CRLF}${CRLF}`)
    );
    s.on('data', (d) => {
      c.raw = Buffer.concat([c.raw, d]);
      if (!c.open) {
        const head = c.raw.indexOf('\r\n\r\n');
        if (head < 0) return;
        assert.match(c.raw.toString('latin1', 0, head), /^HTTP\/1\.1 101 /);
        c.raw = c.raw.subarray(head + 4);
        c.open = true;
        resolve(c);
      }
      for (;;) {
        if (c.raw.length < 2) return;
        let n = c.raw[1] & 127;
        let at = 2;
        if (n === 126) {
          if (c.raw.length < 4) return;
          n = c.raw.readUInt16BE(2);
          at = 4;
        } else if (n === 127) {
          if (c.raw.length < 10) return;
          n = Number(c.raw.readBigUInt64BE(2));
          at = 10;
        }
        if (c.raw.length < at + n) return;
        const op = c.raw[0] & 15;
        if (op === 8) c.close = c.raw.readUInt16BE(at);
        else c.messages.push(c.raw.toString('latin1', at, at + n));
        c.raw = c.raw.subarray(at + n);
      }
    });
    s.on('end', () => (c.ended = true));
    s.on('error', reject);
  });
}
function frame(text) {
  const payload = Buffer.from(text, 'latin1');
  const mask = crypto.randomBytes(4);
  const head = payload.length < 126 ? Buffer.from([0x81, 0x80 | payload.length]) : Buffer.from([0x81, 0xfe, payload.length >> 8, payload.length & 255]);
  return Buffer.concat([head, mask, payload.map((b, i) => b ^ mask[i % 4])]);
}

describe('WebSocket messages from the handlers of a batch', () => {
  beforeEach(batched);
  for (const [name, options, wire] of [
    ['plaintext', {}, {}],
    ['TLS', { ssl: sslFileOptions() }, { secure: true }],
  ]) {
    it(`a message to every socket, from every socket's handler: each has all of them in the same order (${name})`, T, async () => {
      const ids = [];
      const order = [];
      // Under and over what is held, and together many times what can be.
      const sizes = [12, 700, 9000, 40, 2500, 33000];
      const srv = serve(() => {}, options, {
        onWsOpen: (wsId) => void ids.push(wsId),
        onWsMessage(_wsId, message) {
          const text = `${message}:`.padEnd(sizes[order.length % sizes.length], '-');
          order.push(text);
          for (const id of ids) engine.wsSend(id, text, false);
        },
        onWsClose() {},
      });
      engine.setWsAutoUpgrade(srv.sid, true);
      const clients = await Promise.all(Array.from({ length: 40 }, () => wsConnect(srv.port, wire)));
      try {
        for (let r = 1; r <= 3; r++) {
          clients.forEach((c, i) => c.socket.write(frame(`${i}.${r}`)));
          await waitFor(() => clients.every((c) => c.messages.length === r * clients.length), () => `round ${r}: ${clients.map((c) => c.messages.length)}`);
        }
        for (const c of clients) {
          assert.equal(c.messages.length, order.length);
          c.messages.forEach((m, k) => assert.ok(m === order[k], `message ${k}: ${m.slice(0, 8)} (${m.length}), not ${order[k].slice(0, 8)} (${order[k].length})`));
        }
      } finally {
        clients.forEach((c) => c.socket.destroy());
        srv.close();
      }
    });
  }

  it('a message and then the close: both arrive, in that order', T, async () => {
    const ids = [];
    const srv = serve(() => {}, {}, {
      onWsOpen: (wsId) => void ids.push(wsId),
      onWsMessage(_wsId, message) {
        if (message !== 'end') return;
        ids.splice(0).forEach((id, i) => {
          engine.wsSend(id, `last words for ${i}`, false);
          engine.wsClose(id, 4000 + i, '');
        });
      },
      onWsClose() {},
    });
    engine.setWsAutoUpgrade(srv.sid, true);
    const clients = [];
    for (let i = 0; i < 40; i++) clients.push(await wsConnect(srv.port));
    try {
      clients.forEach((c, i) => c.socket.write(frame(i === 20 ? 'end' : 'hello')));
      await waitFor(() => clients.every((c) => c.ended), 'every socket is closed');
      clients.forEach((c, i) => assert.deepEqual([c.messages, c.close], [[`last words for ${i}`], 4000 + i], `socket ${i}`));
    } finally {
      clients.forEach((c) => c.socket.destroy());
      srv.close();
    }
  });
});

// ---- how long, and at whose expense ----

// (With every turn batched, whatever its size, there is nothing to count.)
const skipCounting = skipCounts || (probe.testFaults && process.env.MORO_ENGINE_TEST_BATCH_ALL === '1' ? 'every turn is batched here (MORO_ENGINE_TEST_BATCH_ALL)' : false);
describe('what a batch holds, and for how long', { skip: skipCounting }, () => {
  beforeEach(batched);
  async function rounds(srv, clients, n, path) {
    for (let r = 0; r < n; r++) {
      const had = clients[0].responses.length;
      together(clients, path);
      await waitFor(() => clients.every((c) => c.responses.length === had + 1), 'a round is answered');
    }
  }
  const counts = (was, now = turns()) => ({ batches: now.batches - was.batches, held: now.held - was.held, early: now.early - was.early });

  it('responses are held and sent together, and few sockets are not made to wait', T, async () => {
    const srv = serve((reqId, _m, path) => engine.respond(reqId, 200, null, path));
    try {
      const few = await connectAll(15, srv.port);
      let was = turns();
      await rounds(srv, few, 30, get('/few'));
      assert.deepEqual(counts(was), { batches: 0, held: 0, early: 0 });
      const many = await connectAll(48, srv.port);
      was = turns();
      await rounds(srv, many, 30, get('/many'));
      const c = counts(was);
      assert.ok(c.batches >= 30 && c.held >= 30 * 20, `most turns of 48 sockets are batched: ${JSON.stringify(c)}`);
      assert.ok(c.held <= 30 * 48);
      for (const x of [...few, ...many]) x.socket.destroy();
    } finally {
      srv.close();
    }
  });

  it('a response is not held for a handler like its own when that is a slow one', T, async () => {
    const srv = serve((reqId, _m, path) => {
      if (path === '/slow') spin(0.4);
      engine.respond(reqId, 200, null, 'slow');
    });
    try {
      const clients = await connectAll(40, srv.port);
      const was = turns();
      await rounds(srv, clients, 5, get('/slow'));
      const c = counts(was);
      // Each is sent when its own handler returns: as many times "early" as
      // there are responses, none with company, and nothing to be sorry for:
      // turns are batched to the end.
      assert.ok(c.held >= 100, JSON.stringify(c));
      assert.equal(c.early, c.held, JSON.stringify(c));
      for (const x of clients) x.socket.destroy();
    } finally {
      srv.close();
    }
  });

  it('over TLS, handlers that go on working once they have answered end it too', T, async () => {
    // There a response not held leaves as it is given. Held, it waits for the
    // rest of its own handler, and that is counted like any other wait.
    const srv = serve((reqId) => {
      engine.respond(reqId, 200, null, 'x');
      spin(1.5);
    }, { ssl: sslFileOptions() });
    try {
      const clients = await connectAll(32, srv.port, { secure: true });
      await rounds(srv, clients, 3, get('/'));
      const was = turns();
      await rounds(srv, clients, 5, get('/'));
      const c = counts(was);
      assert.ok(c.batches <= 1, `not batched any more: ${JSON.stringify(c)}`);
      for (const x of clients) x.socket.destroy();
    } finally {
      srv.close();
    }
  });

  it('slow handlers among fast ones end it, and fast ones bring it back', T, async () => {
    let slowEvery = 0;
    let n = 0;
    const srv = serve((reqId) => {
      if (slowEvery && ++n % slowEvery === 0) spin(8);
      engine.respond(reqId, 200, null, 'x');
    });
    try {
      const clients = await connectAll(48, srv.port);
      await rounds(srv, clients, 40, get('/'));
      slowEvery = 12;
      await rounds(srv, clients, 6, get('/'));
      // By now what was held has waited for slow handlers for longer than
      // batching had saved: turns are served one socket at a time.
      let was = turns();
      await rounds(srv, clients, 10, get('/'));
      const c = counts(was);
      assert.ok(c.batches <= 6, `turns with slow handlers in them are hardly batched any more: ${JSON.stringify(c)}`);
      slowEvery = 0;
      assert.ok(await inCredit(), 'fast ones bring it back');
      for (const x of clients) x.socket.destroy();
    } finally {
      srv.close();
    }
  });
});

// ---- the end of a process, and its switches ----

// A server in a process of its own: what it prints, line by line.
function subject(body, env = {}) {
  const child = spawn(process.execPath, ['--input-type=module', '-e', `
    import engine from ${ENGINE};
    import { writeSync } from 'node:fs';
    const spin = (ms) => { const until = performance.now() + ms; while (performance.now() < until); };
    const say = (x) => writeSync(1, JSON.stringify(x) + '\\n');
    ${body}
  `], { stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, ...env } });
  const s = { child, lines: [], code: undefined };
  let text = '';
  child.stdout.on('data', (d) => {
    text += d;
    const all = text.split('\n');
    text = all.pop();
    s.lines.push(...all.map((l) => JSON.parse(l)));
  });
  child.on('exit', (code, signal) => (s.code = signal ?? code));
  return s;
}
const SERVER = (handler) => `
  const sid = engine.serve({ onRequest(reqId, m, path) { ${handler} }, onAborted() {} });
  say({ port: engine.listen(sid, '127.0.0.1', 0) });
`;

// What a handler does to others while it is still at work. The clients are
// here and the server is in another process, so that they see what it sends
// as it is sent; the two read the same clock.
describe('a handler that goes on working', () => {
  const WORK = 300;
  // `work`: the handler of /work, which begins by sending something and then
  // computes for WORK ms. Nothing it has sent may wait for that.
  // `together`: requests are delivered through onRequestBatch.
  function working(before, begin, options = '{}', together = false) {
    return subject(`
      let waiting = 0;
      let buffers;
      ${before}
      function onRequest(reqId, m, path) {
        if (path === '/busy') spin(150);
        if (path === '/wait') return void (waiting = reqId);
        if (path === '/work') {
          ${begin}
          spin(${WORK});
          say({ ended: Date.now(), turns: engine.probe().turns });
        }
        engine.respond(reqId, 200, null, path);
      }
      const sid = engine.serve({
        onRequest,
        ${together ? `onRequestBatch(count) {
          const { descriptors: d, control: ctl } = buffers;
          for (let i = 0; ; ) {
            onRequest(d[3 * i], d[3 * i + 1], engine.getPath(d[3 * i]));
            const next = ctl[0];
            if (next === i) return i + 1;
            if (next >= count) return count;
            i = next;
          }
        },` : ''}
        onAborted() {},
        onWsOpen: (id) => void sockets.push(id),
        onWsMessage() {}, onWsClose() {},
      }, ${options});
      ${together ? 'buffers = engine.getBatchBuffers(sid);' : 'engine.setWsAutoUpgrade(sid, true);'}
      say({ port: engine.listen(sid, '127.0.0.1', 0) });
    `);
  }
  // Forty requests that are all there when the server looks up from the
  // first one, /work among them.
  async function ask(port, wire, at = 13) {
    const clients = await connectAll(40, port, wire);
    const busy = await connect(port, wire);
    busy.socket.write(get('/busy'));
    await delay(50);
    together(clients, (i) => get(i === at ? '/work' : `/${i}`));
    return [...clients, busy];
  }

  for (const [name, options, wire] of [
    ['plaintext', '{}', {}],
    ['TLS', JSON.stringify({ ssl: sslFileOptions() }), { secure: true }],
  ]) {
    it(`a message to other sockets, and another request's answer, arrive while it works (${name})`, T, async () => {
      const s = working('const sockets = [];', `
        for (const id of sockets) engine.wsSend(id, 'begun', false);
        engine.respond(waiting, 200, null, 'meanwhile');
      `, options);
      let all = [];
      const rooms = [];
      try {
        await waitFor(() => s.lines.length > 0, 'the server is up');
        const { port } = s.lines[0];
        for (let i = 0; i < 5; i++) rooms.push(await wsConnect(port, wire));
        const seen = [];
        for (const c of rooms) {
          const had = c.messages.length;
          c.socket.on('data', () => c.messages.length > had && seen.push(Date.now()));
        }
        const asker = await connect(port, wire);
        asker.socket.on('data', () => asker.responses.length === 1 && seen.push(Date.now()));
        asker.socket.write(get('/wait'));
        await delay(30);
        all = [asker, ...(await ask(port, wire))];
        await waitFor(() => s.lines.length > 1 && rooms.every((c) => c.messages.length === 1) && asker.responses.length === 1, 'it is done, and everyone has heard');
        const { ended } = s.lines[1];
        assert.ok(seen.length >= rooms.length + 1);
        assert.ok(Math.max(...seen) < ended - WORK / 2, `the last of them heard ${ended - Math.max(...seen)} ms before the handler was done`);
        await waitFor(() => all.every((c) => c.responses.length === 1), 'every request is answered');
        assert.equal(asker.responses[0].body, 'meanwhile');
      } finally {
        rooms.forEach((c) => c.socket.destroy());
        all.forEach((c) => c.socket.destroy());
        s.child.kill('SIGKILL');
      }
    });
  }

  it('what it streams on its own connection leaves as it is given, over TLS', T, async () => {
    const s = working('const sockets = [];', `
      engine.writeHead(reqId, 200, ['content-length', '10']);
      engine.write(reqId, 'first');
      setTimeout(() => engine.end(reqId, 'after'), 0);
      spin(${WORK});
      say({ ended: Date.now() });
      return;
    `, JSON.stringify({ ssl: sslFileOptions() }));
    let all = [];
    try {
      await waitFor(() => s.lines.length > 0, 'the server is up');
      const at = 9;
      const clients = await connectAll(40, s.lines[0].port, { secure: true });
      const busy = await connect(s.lines[0].port, { secure: true });
      all = [...clients, busy];
      let first = 0;
      clients[at].socket.on('data', () => (first ||= Date.now()));
      busy.socket.write(get('/busy'));
      await delay(50);
      together(clients, (i) => get(i === at ? '/work' : `/${i}`));
      await waitFor(() => all.every((c) => c.responses.length === 1), 'every request is answered');
      assert.equal(clients[at].responses[0].body, 'firstafter');
      assert.ok(first !== 0 && first < s.lines[1].ended - WORK / 2, `its first piece came ${s.lines[1].ended - first} ms before the handler was done`);
    } finally {
      all.forEach((c) => c.socket.destroy());
      s.child.kill('SIGKILL');
    }
  });

  for (const [name, together_, extra] of [
    // Without batched delivery (onRequestBatch) requests that came together
    // are handled one after another in one dispatch.
    ['delivered one by one', false, ''],
    // With it they are a batch, but nothing behind an Upgrade is: when the
    // application answers that as an ordinary request, the next one follows
    // in the same dispatch.
    ['delivered in batches, the first asking for an upgrade nobody takes', true, `Connection: Upgrade${CRLF}Upgrade: something${CRLF}`],
  ]) it(`two TLS requests of one read, ${name}: the first is answered before the second is handled`, T, async () => {
    const s = working('const sockets = [];', '', JSON.stringify({ ssl: sslFileOptions() }), together_);
    let all = [];
    try {
      await waitFor(() => s.lines.length > 0, 'the server is up');
      const at = 17;
      const clients = await connectAll(40, s.lines[0].port, { secure: true });
      const busy = await connect(s.lines[0].port, { secure: true });
      all = [...clients, busy];
      let first = 0;
      clients[at].socket.on('data', () => (first ||= Date.now()));
      busy.socket.write(get('/busy'));
      await delay(50);
      together(clients, (i) => get(`/${i}`, i === at ? extra : '') + (i === at ? get('/work') : ''));
      await waitFor(() => all.every((c, i) => c.responses.length === (i === at ? 2 : 1)), 'every request is answered');
      assert.deepEqual(clients[at].responses.map((r) => r.body), [`/${at}`, '/work']);
      assert.ok(first < s.lines[1].ended - WORK / 2, `the first response came ${s.lines[1].ended - first} ms before the second handler was done`);
    } finally {
      all.forEach((c) => c.socket.destroy());
      s.child.kill('SIGKILL');
    }
  });

  it('two requests in two TLS records of one read: the first is answered before the second is handled', T, async () => {
    const s = working('const sockets = [];', '', JSON.stringify({ ssl: sslFileOptions() }));
    let all = [];
    try {
      await waitFor(() => s.lines.length > 0, 'the server is up');
      const at = 21;
      const clients = await connectAll(40, s.lines[0].port, { secure: true });
      const busy = await connect(s.lines[0].port, { secure: true });
      all = [...clients, busy];
      let first = 0;
      clients[at].socket.on('data', () => (first ||= Date.now()));
      busy.socket.write(get('/busy'));
      await delay(50);
      together(clients, (i) => get(`/${i}`));
      clients[at].socket.write(get('/work')); // a record of its own
      await waitFor(() => all.every((c, i) => c.responses.length === (i === at ? 2 : 1)), 'every request is answered');
      assert.deepEqual(clients[at].responses.map((r) => r.body), [`/${at}`, '/work']);
      assert.ok(first < s.lines[1].ended - WORK / 2, `the first response came ${s.lines[1].ended - first} ms before the second handler was done`);
    } finally {
      all.forEach((c) => c.socket.destroy());
      s.child.kill('SIGKILL');
    }
  });
});

describe('a process that ends, and the switches', () => {
  for (const [how, code, before, end] of [
    ['process.exit()', 3, '', 'process.exit(3);'],
    ['an error nothing catches', 1, '', 'queueMicrotask(() => { throw new Error("on purpose"); }); return;'],
    ['an uncaughtException listener that exits', 4, 'process.on("uncaughtException", () => process.exit(4));', 'queueMicrotask(() => { throw new Error("on purpose"); }); return;'],
  ]) {
    it(`a handler that ends the process (${how}): the responses given before it arrive`, T, async () => {
      // The first request keeps the server busy while the others arrive, so
      // that they are ready together.
      const s = subject(`
        ${before}
        ${SERVER(`
          if (path === '/busy') spin(150);
          if (path === '/end') { ${end} }
          engine.respond(reqId, 200, null, path);
          say({ answered: path });
        `)}
      `);
      await waitFor(() => s.lines.length > 0, 'the server is up');
      const clients = await connectAll(40, s.lines[0].port);
      const busy = await connect(s.lines[0].port);
      busy.socket.write(get('/busy'));
      await delay(40);
      together(clients, (i) => get(i === 23 ? '/end' : `/${i}`));
      await waitFor(() => s.code !== undefined && clients.every((c) => c.closed), 'the process has ended');
      assert.equal(s.code, code);
      const answered = s.lines.slice(1).map((l) => l.answered);
      assert.ok(answered.length > 1, `some were answered before it: ${answered}`);
      clients.forEach((c, i) => {
        assert.deepEqual(c.responses.map((x) => x.body), answered.includes(`/${i}`) ? [`/${i}`] : [], `connection ${i}`);
      });
    });
  }

  it('a handler that answers over TLS and then ends the process: its client has the answer', T, async () => {
    const s = subject(`
      const sid = engine.serve({
        onRequest(reqId, m, path) {
          if (path === '/busy') spin(150);
          engine.respond(reqId, 200, null, path);
          say({ answered: path });
          if (path === '/end') process.exit(5);
        },
        onAborted() {},
      }, ${JSON.stringify({ ssl: sslFileOptions() })});
      say({ port: engine.listen(sid, '127.0.0.1', 0) });
    `);
    await waitFor(() => s.lines.length > 0, 'the server is up');
    const clients = await connectAll(40, s.lines[0].port, { secure: true });
    const busy = await connect(s.lines[0].port, { secure: true });
    busy.socket.write(get('/busy'));
    await delay(40);
    together(clients, (i) => get(i === 23 ? '/end' : `/${i}`));
    await waitFor(() => s.code !== undefined && clients.every((c) => c.closed), 'the process has ended');
    assert.equal(s.code, 5);
    const answered = s.lines.slice(1).map((l) => l.answered);
    assert.ok(answered.includes('/end') && answered.length > 2, `${answered}`);
    clients.forEach((c, i) => {
      const path = i === 23 ? '/end' : `/${i}`;
      assert.deepEqual(c.responses.map((x) => x.body), answered.includes(path) ? [path] : [], `connection ${i}`);
    });
  });

  for (const [name, env, some] of [
    ['MORO_ENGINE_TURN_BATCH=0 serves every turn a socket at a time', { MORO_ENGINE_TURN_BATCH: '0' }, false],
    ['with notifications delivered in place (MORO_ENGINE_NOTIFY=sync)', { MORO_ENGINE_NOTIFY: 'sync' }, batches],
    ['with requests delivered one by one (MORO_ENGINE_BATCH=0)', { MORO_ENGINE_BATCH: '0' }, batches],
  ]) {
    it(name, T, async () => {
      const s = subject(SERVER(`
        if (path === '/turns') return void engine.respond(reqId, 200, null, JSON.stringify(engine.probe().turns ?? {}));
        if (path === '/busy') spin(10);
        engine.respond(reqId, 200, null, path);
      `), env);
      try {
        await waitFor(() => s.lines.length > 0, 'the server is up');
        const clients = await connectAll(48, s.lines[0].port);
        const busy = await connect(s.lines[0].port);
        for (let r = 1; r <= 40; r++) {
          // The server is another process: left alone it may be quick enough to
          // answer each request as it comes, and never have two of them waiting.
          busy.socket.write(get('/busy'));
          await delay(2);
          together(clients, (i) => get(`/${i}/${r}`));
          await waitFor(() => clients.every((c) => c.responses.length === r), `round ${r} is answered`);
        }
        clients.forEach((c, i) => c.responses.forEach((x, r) => assert.equal(x.body, `/${i}/${r + 1}`)));
        const c = await connect(s.lines[0].port);
        c.socket.write(get('/turns'));
        await waitFor(() => c.responses.length === 1, 'the figures');
        const t = JSON.parse(c.responses[0].body);
        assert.equal((t.held ?? 0) > 0, some, JSON.stringify(t));
      } finally {
        s.child.kill('SIGKILL');
      }
    });
  }
});

describe('with the fault points of a test build', { skip: skipFaults }, () => {
  beforeEach(batched);
  it('a socket that takes part of a held write is given the rest, ahead of what follows', T, async () => {
    const s = subject(SERVER(`engine.respond(reqId, 200, null, path.padEnd(200 + (path.length * 977) % 6000, 'z'));`), { MORO_ENGINE_TEST_HELD_SEND: '37' });
    try {
      await waitFor(() => s.lines.length > 0, 'the server is up');
      const clients = await connectAll(40, s.lines[0].port);
      for (let r = 1; r <= 30; r++) {
        together(clients, (i) => get(`/${i}/${r}`));
        if (r % 5 === 0) await waitFor(() => clients.every((c) => c.responses.length === r), `round ${r} is answered`);
      }
      clients.forEach((c, i) => c.responses.forEach((x, r) => assert.ok(x.body.startsWith(`/${i}/${r + 1}z`), `connection ${i}, response ${r}: ${x.body.slice(0, 9)}`)));
    } finally {
      s.child.kill('SIGKILL');
    }
  });

  it('... and ahead of what else was held for it', T, async () => {
    // Forty sockets, and a message to each of them from every one's handler:
    // several writes are held for a socket, with others' between them, when
    // it takes only the start of the first.
    const s = subject(`
      const ids = [];
      let n = 0;
      const sid = engine.serve({
        onRequest() {}, onAborted() {},
        onWsOpen: (id) => void ids.push(id),
        onWsMessage(_id, message) {
          const text = (n++ + ':' + message).padEnd(60 + (n * 379) % 2500, '-');
          for (const id of ids) engine.wsSend(id, text, false);
        },
        onWsClose() {},
      });
      engine.setWsAutoUpgrade(sid, true);
      say({ port: engine.listen(sid, '127.0.0.1', 0) });
    `, { MORO_ENGINE_TEST_HELD_SEND: '21' });
    let clients = [];
    try {
      await waitFor(() => s.lines.length > 0, 'the server is up');
      clients = await Promise.all(Array.from({ length: 40 }, () => wsConnect(s.lines[0].port)));
      for (let r = 1; r <= 4; r++) {
        clients.forEach((c, i) => c.socket.write(frame(`${i}.${r}`)));
        await waitFor(() => clients.every((c) => c.messages.length === r * 40), () => `round ${r}: ${clients.map((c) => c.messages.length)}`);
      }
      for (const c of clients) c.messages.forEach((m, k) => assert.ok(m.startsWith(`${k}:`), `message ${k} is ${m.slice(0, 12)}`));
    } finally {
      clients.forEach((c) => c.socket.destroy());
      s.child.kill('SIGKILL');
    }
  });

  it('... and of what another handler writes behind it, and of the end of the connection', T, async () => {
    // Pairs: one request begins a response, and the next, on another
    // connection, goes on with it at once - with the first piece still held,
    // and then only partly taken.
    const s = subject(`
      const begun = [];
      ${SERVER(`
        if (path.startsWith('/open')) {
          engine.writeHead(reqId, 200, ['content-length', path.endsWith('exact') ? '60' : '180']);
          engine.write(reqId, 'a'.repeat(60));
          return void begun.push([reqId, path]);
        }
        for (const [id, p] of begun.splice(0)) {
          if (p.endsWith('exact')) engine.end(id);
          else {
            engine.write(id, 'b'.repeat(60));
            engine.end(id, 'c'.repeat(60));
          }
        }
        engine.respond(reqId, 200, null, path);
      `)}
    `, { MORO_ENGINE_TEST_HELD_SEND: '150' });
    try {
      await waitFor(() => s.lines.length > 0, 'the server is up');
      const kinds = ['/open', '/open-last', '/open-exact'];
      for (let r = 0; r < 12; r++) {
        const clients = await connectAll(48, s.lines[0].port);
        const kindOf = (i) => (i % 2 ? '/go-on' : kinds[(i / 2) % 3]);
        together(clients, (i) => get(kindOf(i), i % 2 === 0 && kindOf(i) !== '/open' ? `Connection: close${CRLF}` : ''));
        await delay(15);
        const last = await connect(s.lines[0].port);
        last.socket.write(get('/go-on')); // (whatever was begun after the last of them)
        await waitFor(() => clients.every((c, i) => c.responses.length === 1 && (i % 2 || kindOf(i) === '/open' || c.ended)), () => `round ${r}: ${clients.map((c, i) => [kindOf(i), c.responses.length, c.raw.length, c.ended]).filter((x) => x[1] !== 1).slice(0, 4).join(' | ')}`);
        clients.forEach((c, i) => {
          const want = { '/open': 180, '/open-last': 180, '/open-exact': 60 }[kindOf(i)];
          assert.equal(c.responses[0].body, want ? 'a'.repeat(60) + (want === 180 ? 'b'.repeat(60) + 'c'.repeat(60) : '') : '/go-on', `${kindOf(i)} ${i}`);
        });
        [...clients, last].forEach((c) => c.socket.destroy());
      }
    } finally {
      s.child.kill('SIGKILL');
    }
  });

  it('... and one that is closed behind it gets the rest as well', T, async () => {
    const s = subject(SERVER(`engine.respond(reqId, 200, null, path.padEnd(5000, 'z'));`), { MORO_ENGINE_TEST_HELD_SEND: '100' });
    try {
      await waitFor(() => s.lines.length > 0, 'the server is up');
      for (let r = 0; r < 5; r++) {
        const clients = await connectAll(40, s.lines[0].port);
        together(clients, (i) => (i % 2 ? get(`/a/${i}`) : '') + get(`/b/${i}`, `Connection: close${CRLF}`));
        await waitFor(() => clients.every((c) => c.ended), 'every connection ends');
        clients.forEach((c, i) => {
          assert.deepEqual(c.responses.map((x) => x.body), [...(i % 2 ? [`/a/${i}`] : []), `/b/${i}`].map((p) => p.padEnd(5000, 'z')), `connection ${i}`);
        });
      }
    } finally {
      s.child.kill('SIGKILL');
    }
  });

  it('a handler that answers over TLS and turns the event loop until its client has read it', T, async () => {
    const binding = Object.entries(createRequire(import.meta.url).cache).find(([k]) => /moro_engine_[^/]*\.node$/.test(k))[1].exports;
    let clients;
    let read = false;
    const srv = serve((reqId, _m, path) => {
      engine.respond(reqId, 200, null, path);
      if (path !== '/turn') return;
      const end = Date.now() + 5000;
      while (Date.now() < end && !(read = clients[30].responses.length === 1)) binding._testRunLoop();
    }, { ssl: sslFileOptions() });
    try {
      clients = await connectAll(40, srv.port, { secure: true });
      together(clients, (i) => get(i === 30 ? '/turn' : `/${i}`));
      await waitFor(() => clients.every((c) => c.responses.length === 1), 'all are answered');
      assert.ok(read, 'its client had the answer while the handler ran');
    } finally {
      clients?.forEach((c) => c.socket.destroy());
      srv.close();
    }
  });

  it('a request answered from inside the sending of what is held', T, async () => {
    // Notifications delivered in place, a limit on what may be queued, and a
    // handler that turns the loop: what is held is sent from under it, a
    // connection goes over the limit and is closed, the application hears of
    // the request it had waiting there, and answers the one whose handler is
    // on the stack. (In pairs, many of them: which sockets of a turn are
    // served one after another is the server's to say.)
    const s = subject(`
      import { createRequire } from 'node:module';
      const waiting = new Set();
      let turning = 0, turned = 0;
      const callbacks = {
        onRequest(reqId, m, path) {
          if (path === '/busy') spin(200);
          if (path === '/wait') return void waiting.add(reqId);
          if (path === '/turned') return void engine.respond(reqId, 200, null, String(turned));
          if (path === '/turn') {
            const outer = turning;
            turning = reqId;
            const binding = Object.entries(createRequire(${ENGINE}).cache).find(([k]) => /moro_engine_[^/]*\\.node$/.test(k))[1].exports;
            for (let i = 0; i < 3 && turning === reqId; i++) binding._testRunLoop();
            if (turning === reqId) engine.respond(reqId, 200, null, 'turned the loop');
            turning = outer;
            return;
          }
          engine.respond(reqId, 200, null, path.padEnd(3000, '.'));
        },
        onAborted(reqId) {
          if (!waiting.delete(reqId) || !turning) return;
          turned++;
          engine.respond(turning, 200, null, 'answered from onAborted');
          turning = 0;
        },
      };
      const plain = engine.serve(callbacks, { responseBackpressureLimit: 1000 });
      const secure = engine.serve(callbacks, { ssl: ${JSON.stringify(sslFileOptions())} });
      say({ plain: engine.listen(plain, '127.0.0.1', 0), secure: engine.listen(secure, '127.0.0.1', 0) });
    `, { MORO_ENGINE_NOTIFY: 'sync', MORO_ENGINE_TEST_HELD_SEND: '200' });
    const all = [];
    try {
      await waitFor(() => s.lines.length > 0, 'the server is up');
      const { plain, secure } = s.lines[0];
      const last = await connect(secure, { secure: true });
      all.push(last);
      let turned = 0;
      for (let r = 0; r < 25 && turned === 0; r++) {
        const pairs = [];
        for (let i = 0; i < 14; i++) pairs.push([await connect(plain), await connect(secure, { secure: true })]);
        const busy = await connect(plain);
        all.push(busy, ...pairs.flat());
        busy.socket.write(get('/busy'));
        await delay(60);
        for (const [one, turner] of pairs) {
          one.socket.write(get('/first') + get('/wait'));
          turner.socket.write(get('/turn'));
        }
        await waitFor(() => pairs.every(([, t]) => t.responses.length === 1), () => `round ${r}, all are answered: ${pairs.map(([, t]) => t.responses.length)}`);
        // ... and every connection is as good as before.
        for (const [, t] of pairs) t.socket.write(get('/again'));
        await waitFor(() => pairs.every(([, t]) => t.responses.length === 2), () => `round ${r}, and again: ${pairs.map(([, t]) => t.responses.length)}`);
        for (const [, t] of pairs) {
          assert.match(t.responses[0].body, /^(answered from onAborted|turned the loop)$/);
          assert.equal(t.responses[1].body, '/again'.padEnd(3000, '.'));
        }
        last.socket.write(get('/turned'));
        await waitFor(() => last.responses.length === r + 1, 'the count');
        turned = Number(last.responses[r].body);
        pairs.flat().forEach((c) => c.socket.destroy());
      }
      assert.ok(turned > 0, 'the corner this is about was reached');
    } finally {
      all.forEach((c) => c.socket.destroy());
      s.child.kill('SIGKILL');
    }
  });

  it('a handler that turns the event loop itself: what was answered before it has gone', T, async () => {
    // The loop is turned until a response given earlier in the same batch has
    // been read by its client, which is on this thread and needs the loop for
    // it: held any longer, it would never come.
    const binding = Object.entries(createRequire(import.meta.url).cache).find(([k]) => /moro_engine_[^/]*\.node$/.test(k))[1].exports;
    assert.equal(typeof binding._testRunLoop, 'function');
    const answered = [];
    let clients;
    let seen = 0;
    const srv = serve((reqId, _m, path) => {
      if (path === '/turn') {
        const before = answered.slice();
        const end = Date.now() + 5000;
        while (Date.now() < end && !before.every((i) => clients[i].responses.length === 1)) binding._testRunLoop();
        seen = before.filter((i) => clients[i].responses.length === 1).length;
        assert.equal(seen, before.length, 'every response given before this handler has arrived while it runs');
      } else {
        answered.push(Number(path.slice(1)));
      }
      engine.respond(reqId, 200, null, path);
    });
    try {
      clients = await connectAll(40, srv.port);
      together(clients, (i) => get(i === 30 ? '/turn' : `/${i}`));
      await waitFor(() => clients.every((c) => c.responses.length === 1), 'all are answered');
      clients.forEach((c, i) => assert.equal(c.responses[0].body, i === 30 ? '/turn' : `/${i}`));
      assert.ok(seen > 0, 'some were');
    } finally {
      clients?.forEach((c) => c.socket.destroy());
      srv.close();
    }
  });
});
