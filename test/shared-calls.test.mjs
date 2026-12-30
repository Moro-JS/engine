// Several sockets of a loop turn are served inside one call into JavaScript
// (1.4.5, epoll transport, Node.js 24 and later; src/server.h, "Shared calls",
// and packages/engine/index.js, "shared calls"). An application must not be
// able to tell: these tests are about what a handler finds, about what runs
// between two of them, and about the bytes every client gets, whatever else is
// ready in the same turn.
//
// Everything but the counters holds on every transport and every Node.js, and
// is tested on every one.
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import crypto from 'node:crypto';
import { AsyncLocalStorage, AsyncResource } from 'node:async_hooks';
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import engine from '../packages/engine/index.mjs';

const ENGINE = JSON.stringify(new URL('../packages/engine/index.mjs', import.meta.url).href);
const T = { timeout: 60000 };
const CRLF = '\r\n';
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
const probe = engine.probe();
const turns = () => engine.probe().turns;

async function waitFor(predicate, message, timeout = 20000) {
  const end = Date.now() + timeout;
  while (!predicate()) {
    if (Date.now() > end) assert.fail(typeof message === 'function' ? message() : message);
    await delay(3);
  }
}

const get = (path, extra = '') => `GET ${path} HTTP/1.1${CRLF}Host: t${CRLF}${extra}${CRLF}`;
const upgrade = (path = '/ws') =>
  get(path, `Upgrade: websocket${CRLF}Connection: Upgrade${CRLF}Sec-WebSocket-Version: 13${CRLF}Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}${CRLF}`);

// A masked client frame; `fin`, `op` and `rsv` as given.
function frame(payload, { op = 1, fin = true, rsv = 0 } = {}) {
  const p = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const key = crypto.randomBytes(4);
  const head = p.length < 126 ? Buffer.from([0, 0x80 | p.length]) : Buffer.from([0, 0x80 | 126, p.length >> 8, p.length & 255]);
  head[0] = (fin ? 0x80 : 0) | rsv | op;
  return Buffer.concat([head, key, p.map((b, i) => b ^ key[i & 3])]);
}

// What a client has been sent, as it arrives: responses, and behind a 101 the
// frames.
function reader(c) {
  c.raw = Buffer.alloc(0);
  c.responses = [];
  c.frames = [];
  c.open = false;
  return (d) => {
    c.raw = Buffer.concat([c.raw, d]);
    while (!c.open) {
      const head = c.raw.indexOf('\r\n\r\n');
      if (head < 0) return;
      const text = c.raw.toString('latin1', 0, head);
      const status = Number(text.slice(9, 12));
      const m = /content-length: (\d+)/i.exec(text);
      const end = head + 4 + (m && !c.head ? Number(m[1]) : 0);
      if (c.raw.length < end) return;
      c.responses.push({ status, body: c.raw.toString('latin1', head + 4, end) });
      c.raw = c.raw.subarray(end);
      if (status === 101) c.open = true;
    }
    for (;;) {
      if (c.raw.length < 2) return;
      let n = c.raw[1] & 127;
      let at = 2;
      if (n === 126) {
        if (c.raw.length < 4) return;
        n = c.raw.readUInt16BE(2);
        at = 4;
      }
      if (c.raw.length < at + n) return;
      c.frames.push({ op: c.raw[0] & 15, data: c.raw.subarray(at, at + n).toString('latin1') });
      c.raw = c.raw.subarray(at + n);
    }
  };
}

function connect(port) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1');
    socket.setNoDelay(true);
    const c = { socket, closed: false };
    socket.on('data', reader(c));
    socket.on('close', () => (c.closed = true));
    socket.once('error', reject);
    socket.once('connect', () => {
      socket.off('error', reject);
      socket.on('error', () => {});
      resolve(c);
    });
  });
}
const clients = [];
after(() => clients.forEach((c) => c.socket.destroy()));
async function connectAll(n, port) {
  const list = await Promise.all(Array.from({ length: n }, () => connect(port)));
  clients.push(...list);
  return list;
}
async function openAll(n, port, path) {
  const list = await connectAll(n, port);
  together(list, () => upgrade(path));
  await waitFor(() => list.every((c) => c.open), 'every WebSocket is open');
  return list;
}

// Every socket's bytes are in the kernel before the loop polls again (this is
// the server's thread): all of them are ready in one turn.
function together(list, bytes) {
  list.forEach((c, i) => {
    const b = bytes(i);
    if (b !== undefined) c.socket.write(b);
  });
}

function serve(callbacks, options) {
  const sid = engine.serve({ onRequest() {}, onAborted() {}, ...callbacks }, options);
  if (callbacks.onWsMessage) engine.setWsAutoUpgrade(sid, true);
  const port = engine.listen(sid, '127.0.0.1', 0);
  return { sid, port, close: () => engine.close(sid) };
}

// `handle` as onRequest alone, and as the application that takes batches has
// it (docs/API.md).
function batching(handle) {
  let buffers;
  let sid;
  const callbacks = {
    onRequest: handle,
    onRequestBatch(count) {
      const { descriptors: d, control, paths } = (buffers ??= engine.getBatchBuffers(sid));
      let i = 0;
      for (;;) {
        const pi = d[3 * i + 2];
        handle(d[3 * i], d[3 * i + 1], pi === 0xffffffff ? engine.getPath(d[3 * i]) : paths[pi]);
        const next = control[0];
        if (next === i) return i + 1;
        if (next >= count) return count;
        i = next;
      }
    },
  };
  return { callbacks, started: (srv) => (sid = srv.sid) };
}
function serveBatches(handle, more = {}, options = undefined) {
  const b = batching(handle);
  const srv = serve({ ...b.callbacks, ...more }, options);
  b.started(srv);
  return srv;
}

// Whether calls are shared here.
const shares = await (async () => {
  const srv = serve({ onRequest: (reqId) => engine.respond(reqId, 200, null, 'x') });
  const list = await connectAll(4, srv.port);
  const was = turns()?.shared ?? 0;
  for (let round = 1; round <= 3; round++) {
    together(list, () => get('/'));
    await waitFor(() => list.every((c) => c.responses.length === round), 'a round is answered');
  }
  srv.close();
  return (turns()?.shared ?? 0) > was;
})();
const skipCounts = shares ? false : `calls are not shared here (${probe.transport}, ${process.version})`;
// ... and whether they are inside a test. In the versions of Node.js 24 before
// 24.24 its test runner has an init hook (async_hooks) from the first test on,
// and with such a hook nothing is shared, whoever has it ("tools that watch").
// Then there is nothing to count; what the clients get is looked at all the
// same. (Asked the way the package does it: see initHooked() in its index.js.)
const counted = () => {
  try {
    new AsyncResource('', { triggerAsyncId: 0, requireManualDestroy: true });
    return shares;
  } catch {
    return false;
  }
};
const expected = probe.transport === 'epoll' && Number(process.versions.node.split('.')[0]) >= 24 && !process.execArgv.includes('--no-async-context-frame') && process.env.MORO_ENGINE_SHARED !== '0' && process.env.MORO_ENGINE_BATCH !== '0' && process.env.MORO_ENGINE_NOTIFY !== 'sync' && process.env.MORO_ENGINE_DISPATCH !== 'scope';

it('calls are shared where they can be', () => assert.equal(shares, expected));

const kinds = [
  ['onRequest', (handle, more, options) => serve({ onRequest: handle, ...more }, options)],
  ['onRequestBatch', serveBatches],
];

describe('one call for the requests of several connections', () => {
  for (const [name, start] of kinds) {
    it(`one call, and every client has its own answer (${name})`, { ...T, skip: skipCounts }, async () => {
      const srv = start((reqId, m, path) => engine.respond(reqId, 200, null, `${m} ${path} ${engine.getQuery(reqId)} ${engine.getHeader(reqId, 'x-n')}`));
      const list = await connectAll(12, srv.port);
      together(list, () => get('/warm'));
      await waitFor(() => list.every((c) => c.responses.length === 1), 'warm');
      const was = turns();
      together(list, (i) => get(`/p${i % 5}?q=${i}`, `X-N: ${i}${CRLF}`));
      await waitFor(() => list.every((c) => c.responses.length === 2), 'answered');
      const now = turns();
      list.forEach((c, i) => assert.deepEqual(c.responses[1], { status: 200, body: `0 /p${i % 5} q=${i} ${i}` }));
      if (counted()) {
        assert.equal(now.sharedSockets - was.sharedSockets, 12);
        assert.ok(now.shared - was.shared <= 2, `${now.shared - was.shared} calls for twelve requests of one turn`);
      }
      srv.close();
    });

    it(`what a handler has queued runs before the next one (${name})`, T, async () => {
      const log = [];
      const srv = start((reqId, _m, path) => {
        log.push(`${path} handler`);
        process.nextTick(() => {
          log.push(`${path} tick`);
          Promise.resolve().then(() => log.push(`${path} promise of the tick`));
        });
        queueMicrotask(() => {
          log.push(`${path} microtask`);
          process.nextTick(() => log.push(`${path} tick of the microtask`));
        });
        engine.respond(reqId, 200, null, path);
        log.push(`${path} answered`);
      });
      const list = await connectAll(6, srv.port);
      for (let round = 1; round <= 3; round++) {
        together(list, (i) => get(`/${i}`));
        await waitFor(() => list.every((c) => c.responses.length === round), 'answered');
      }
      await delay(5);
      assert.equal(log.length, 6 * 3 * 6);
      for (let i = 0; i < log.length; i += 6) {
        const path = log[i].split(' ')[0];
        assert.deepEqual(log.slice(i, i + 6), [`${path} handler`, `${path} answered`, `${path} tick`, `${path} microtask`, `${path} promise of the tick`, `${path} tick of the microtask`]);
      }
      srv.close();
    });

    it(`an answer out of a continuation, a timer, or never (${name})`, T, async () => {
      const held = [];
      const srv = start(async (reqId, _m, path) => {
        if (path === '/never') return void held.push(reqId);
        if (path === '/later') await delay(5);
        else if (path !== '/now') await null;
        engine.respond(reqId, 200, null, path);
      });
      const paths = ['/now', '/soon', '/later', '/never', '/soon', '/now', '/never', '/later', '/soon', '/now'];
      const list = await connectAll(paths.length, srv.port);
      for (let round = 1; round <= 3; round++) {
        together(list, (i) => (paths[i] === '/never' && round > 1 ? undefined : get(paths[i])));
        await waitFor(() => list.every((c, i) => c.responses.length === (paths[i] === '/never' ? 0 : round)), 'answered');
      }
      list.forEach((c, i) => c.responses.forEach((r) => assert.deepEqual(r, { status: 200, body: paths[i] })));
      assert.equal(held.length, 2);
      held.forEach((id) => engine.respond(id, 200, null, 'at last'));
      await waitFor(() => list.every((c, i) => paths[i] !== '/never' || c.responses[0]?.body === 'at last'), 'the ones that waited');
      srv.close();
    });

    it(`paths: known, new, too long to keep, and more of them than are kept (${name})`, T, async () => {
      const srv = start((reqId, _m, path) => engine.respond(reqId, 200, null, path));
      const list = await connectAll(8, srv.port);
      const long = '/' + 'l'.repeat(200);
      let n = 0;
      for (let round = 1; round <= 90; round++) {
        const asked = list.map((_c, i) => (i === 0 ? '/same' : i === 1 ? long + round : `/n${n++}`));
        together(list, (i) => get(asked[i]));
        await waitFor(() => list.every((c) => c.responses.length === round), 'answered');
        assert.deepEqual(list.map((c) => c.responses[round - 1].body), asked);
      }
      srv.close();
    });
  }

  it('a request that is anything but plain, in the middle of others', T, async () => {
    const seen = [];
    const srv = serveBatches((reqId, m, path) => {
      seen.push(path);
      const body = engine.getBody(reqId);
      engine.respond(reqId, 200, null, `${m} ${path} ${body ? Buffer.from(body).toString() : ''}`);
    });
    const list = await connectAll(14, srv.port);
    const post = (path, body, extra = '') => `POST ${path} HTTP/1.1${CRLF}Host: t${CRLF}Content-Length: ${body.length}${CRLF}${extra}${CRLF}${body}`;
    list[4].head = true;
    const sent = [
      get('/a'),
      post('/body', 'hello'),
      get('/1') + get('/2') + get('/3'), // pipelined
      get('/half').slice(0, 20), // ... the rest comes later
      `HEAD /head HTTP/1.1${CRLF}Host: t${CRLF}${CRLF}`,
      get('/b'),
      get('/last', `Connection: close${CRLF}`),
      `GET /old HTTP/1.0${CRLF}${CRLF}`,
      post('/expect', 'x', `Expect: 100-continue${CRLF}`),
      `BROKEN${CRLF}${CRLF}`,
      post('/chunks', '', '').replace('Content-Length: 0', 'Transfer-Encoding: chunked') + `3${CRLF}abc${CRLF}0${CRLF}${CRLF}`,
      get('/c') + 'GET /tail HT', // a request and the start of another
      get('/upgrade', `Upgrade: h2c${CRLF}Connection: Upgrade${CRLF}`),
      get('/d'),
    ];
    together(list, (i) => sent[i]);
    await waitFor(() => list.every((c, i) => i === 3 || c.responses.length > 0) && list[2].responses.length === 3 && list[8].responses.length === 2, () => `answered: ${list.map((c) => c.responses.length)}`);
    together(list, (i) => ({ 3: get('/half').slice(20), 11: `TP/1.1${CRLF}Host: t${CRLF}${CRLF}` })[i]);
    await waitFor(() => list[3].responses.length === 1 && list[11].responses.length === 2, 'the rest');
    const bodies = list.map((c) => c.responses.map((r) => `${r.status} ${r.body}`));
    assert.deepEqual(bodies, [
      ['200 0 /a '],
      ['200 1 /body hello'],
      ['200 0 /1 ', '200 0 /2 ', '200 0 /3 '],
      ['200 0 /half '],
      ['200 '],
      ['200 0 /b '],
      ['200 0 /last '],
      ['200 0 /old '],
      ['100 ', '200 1 /expect x'],
      ['400 Bad Request'],
      ['200 1 /chunks abc'],
      ['200 0 /c ', '200 0 /tail '],
      ['200 0 /upgrade '],
      ['200 0 /d '],
    ].map((want, i) => (i === 9 ? [bodies[9][0]] : want)));
    assert.match(bodies[9][0], /^400 /);
    await waitFor(() => list[6].closed && list[7].closed && list[9].closed, 'the last answers of three connections');
    assert.equal(seen.length, 16);
    srv.close();
  });

  it('onRequestBatch that is no function is as good as none', T, async () => {
    for (const value of [undefined, null, false, 0, 'no', {}]) {
      const srv = serve({ onRequest: (reqId, _m, path) => engine.respond(reqId, 200, null, path), onRequestBatch: value });
      const list = await connectAll(5, srv.port);
      for (let round = 1; round <= 2; round++) {
        together(list, (i) => get(`/${i}`));
        await waitFor(() => list.every((c) => c.responses.length === round), 'answered');
      }
      list.forEach((c, i) => assert.deepEqual(c.responses.map((r) => r.body), [`/${i}`, `/${i}`]));
      srv.close();
    }
  });

  it('what the application does to the paths of getBatchBuffers() is its own affair: onRequest has strings', T, async () => {
    const tampered = {
      emptied: (paths) => (paths.length = 0),
      frozen: (paths) => Object.freeze(paths),
      'made into something else': (paths) => paths.forEach((p, i) => (paths[i] = { route: p })),
    };
    for (const [what, tamper] of Object.entries(tampered)) {
      const got = [];
      const srv = serve({ onRequest: (reqId, _m, path) => (got.push(path), engine.respond(reqId, 200, null, 'x')) });
      const list = await connectAll(6, srv.port);
      together(list, (i) => get(`/${i % 2}`));
      await waitFor(() => list.every((c) => c.responses.length === 1), 'warm');
      tamper(engine.getBatchBuffers(srv.sid).paths);
      got.length = 0;
      for (let round = 2; round <= 3; round++) {
        together(list, (i) => get(`/${i}`));
        await waitFor(() => list.every((c) => c.responses.length === round), 'answered');
      }
      assert.deepEqual(got.sort(), [0, 1, 2, 3, 4, 5].flatMap((i) => [`/${i}`, `/${i}`]), what);
      srv.close();
    }
  });

  it('clients that go away, and requests the engine answers itself, among the others', T, async () => {
    const srv = serveBatches((reqId, _m, path) => engine.respond(reqId, 200, null, `js ${path}`));
    engine.setStaticRoute(srv.sid, 'GET', '/fixed', 200, [], 'engine');
    for (let round = 0; round < 20; round++) {
      const list = await connectAll(9, srv.port);
      together(list, () => get('/x'));
      await waitFor(() => list.every((c) => c.responses.length === 1), 'warm');
      list[2].socket.resetAndDestroy();
      list[5].socket.end();
      together(list, (i) => (i === 2 || i === 5 ? undefined : get(i % 3 === 0 ? '/fixed' : '/x')));
      await waitFor(() => list.every((c, i) => i === 2 || i === 5 || c.responses.length === 2), 'answered');
      list.forEach((c, i) => i !== 2 && i !== 5 && assert.equal(c.responses[1].body, i % 3 === 0 ? 'engine' : 'js /x'));
      list.forEach((c) => c.socket.destroy());
    }
    srv.close();
  });

  it('two servers of one thread, their connections in the same turns', T, async () => {
    const a = serveBatches((reqId, _m, path) => engine.respond(reqId, 200, null, `a ${path}`));
    const b = serve({ onRequest: (reqId, _m, path) => engine.respond(reqId, 200, null, `b ${path}`) });
    const list = [];
    for (let i = 0; i < 12; i++) list.push(...(await connectAll(1, i % 2 ? a.port : b.port)));
    for (let round = 1; round <= 5; round++) {
      together(list, (i) => get(`/${i}/${round}`));
      await waitFor(() => list.every((c) => c.responses.length === round), 'answered');
      list.forEach((c, i) => assert.equal(c.responses[round - 1].body, `${i % 2 ? 'a' : 'b'} /${i}/${round}`));
    }
    a.close();
    b.close();
  });

  it('a handler that closes the server: nothing reaches a handler after it, and what was answered before it arrives', T, async () => {
    for (let closer = 0; closer < 10; closer += 3) {
      const calls = [];
      const srv = serveBatches((reqId, _m, path) => {
        calls.push(path);
        engine.respond(reqId, 200, null, path);
        if (path === '/close') srv.close();
      });
      const list = await connectAll(10, srv.port);
      together(list, () => get('/x'));
      await waitFor(() => list.every((c) => c.responses.length === 1), 'warm');
      calls.length = 0;
      together(list, (i) => get(i === closer ? '/close' : `/${i}`));
      await waitFor(() => list.every((c) => c.closed), 'every connection has ended');
      assert.equal(calls.at(-1), '/close');
      const answered = list.filter((c, i) => i !== closer && c.responses.length === 2).map((c) => c.responses[1].body);
      assert.deepEqual(answered.sort(), calls.slice(0, -1).sort());
    }
  });
});

describe('what a handler finds is its own', () => {
  const storage = new AsyncLocalStorage();
  const other = new AsyncLocalStorage();

  for (const [name, start] of kinds) {
    it(`AsyncLocalStorage: entered, run, and kept by what each request has started (${name})`, T, async () => {
      const found = [];
      const srv = start((reqId, _m, path) => {
        found.push([path, storage.getStore(), other.getStore()]);
        const say = (where) => found.push([`${path} ${where}`, storage.getStore(), other.getStore()]);
        const go = () => {
          process.nextTick(say, 'tick');
          Promise.resolve().then(() => say('promise'));
          setImmediate(() => {
            say('immediate');
            engine.respond(reqId, 200, null, path);
          });
        };
        if (path.startsWith('/enter')) {
          storage.enterWith(path);
          other.enterWith(path);
          go();
        } else if (path.startsWith('/run')) storage.run(path, go);
        else go();
      });
      const list = await connectAll(9, srv.port);
      const paths = list.map((_c, i) => `/${['enter', 'none', 'run'][i % 3]}${i}`);
      for (let round = 1; round <= 3; round++) {
        together(list, (i) => get(paths[i]));
        await waitFor(() => list.every((c) => c.responses.length === round), 'answered');
      }
      assert.equal(found.length, 9 * 4 * 3);
      for (const [at, one, two] of found) {
        const [path, where] = at.split(' ');
        const own = path.startsWith('/enter') ? [path, path] : path.startsWith('/run') ? [path, undefined] : [undefined, undefined];
        assert.deepEqual([one, two], where === undefined ? [undefined, undefined] : own, at);
      }
      srv.close();
    });
  }

  it('a storage with a default value has it in every handler', { ...T, skip: Number(process.versions.node.split('.')[0]) < 24 }, async () => {
    const counted = new AsyncLocalStorage({ defaultValue: 'nobody' });
    const found = [];
    const srv = serveBatches((reqId) => {
      found.push(counted.getStore());
      counted.run('somebody', () => {});
      counted.enterWith('somebody else');
      engine.respond(reqId, 200, null, 'x');
    });
    const list = await connectAll(8, srv.port);
    for (let round = 1; round <= 2; round++) {
      together(list, () => get('/'));
      await waitFor(() => list.every((c) => c.responses.length === round), 'answered');
    }
    assert.deepEqual(found, Array(16).fill('nobody'));
    srv.close();
  });

  it('a WebSocket\'s messages: contexts, and what their handlers have queued', T, async () => {
    const log = [];
    const srv = serve({
      onWsOpen() {},
      onWsMessage(ws, data) {
        log.push(`${data} ${storage.getStore()}`);
        storage.enterWith(data);
        process.nextTick(() => log.push(`${data} tick ${storage.getStore()}`));
        queueMicrotask(() => log.push(`${data} microtask ${storage.getStore()}`));
        engine.wsSend(ws, data, false);
      },
      onWsClose() {},
    });
    const list = await openAll(8, srv.port);
    log.length = 0;
    together(list, (i) => (i % 4 === 3 ? Buffer.concat([frame(`${i}a`), frame(`${i}b`)]) : frame(`${i}`)));
    await waitFor(() => list.every((c, i) => c.frames.length === (i % 4 === 3 ? 2 : 1)), 'echoed');
    const want = [];
    list.forEach((_c, i) => {
      if (i % 4 !== 3) want.push(`${i} undefined`, `${i} tick ${i}`, `${i} microtask ${i}`);
      // (The messages of one read share a callback, as they always have.)
      else want.push(`${i}a undefined`, `${i}b ${i}a`, `${i}a tick ${i}a`, `${i}b tick ${i}b`, `${i}a microtask ${i}a`, `${i}b microtask ${i}b`);
    });
    const byClient = (l) => [...l].sort((a, b) => Number(/^\d+/.exec(a)[0]) - Number(/^\d+/.exec(b)[0]));
    assert.deepEqual(byClient(log), want);
    for (let i = 1; i < log.length; i++) {
      // ... and nobody's is in between.
      const [a, b] = [log[i - 1], log[i]].map((l) => /^\d+/.exec(l)[0]);
      if (a !== b) assert.ok(!log.slice(i).some((l) => /^\d+/.exec(l)[0] === a), `client ${a} is done before client ${b}`);
    }
    srv.close();
  });
});

describe('a socket closed inside its message handler', () => {
  const storage = new AsyncLocalStorage();
  for (const n of [1, 2, 7]) {
    it(`onWsClose is part of the handler's call, and finds what the handler was in (${n} ready at once)`, T, async () => {
      const found = [];
      const srv = serve({
        onWsOpen() {},
        onWsMessage(ws, data) {
          storage.enterWith(`entered by ${data}`);
          storage.run(data, () => engine.wsClose(ws, 1000, ''));
          found.push(['after', data, storage.getStore()]);
          process.nextTick(() => found.push(['tick', data, storage.getStore()]));
        },
        onWsClose: () => found.push(['close', storage.getStore()]),
      });
      const list = await openAll(n, srv.port);
      together(list, (i) => (i % 2 ? Buffer.concat([frame(`${i}`), frame('nobody hears this')]) : frame(`${i}`)));
      await waitFor(() => found.length === 3 * n, () => `closed: ${JSON.stringify(found)}`);
      await delay(5);
      const own = (i) => [['close', `${i}`], ['after', `${i}`, `entered by ${i}`], ['tick', `${i}`, `entered by ${i}`]];
      const firsts = found.filter(([what]) => what === 'close').map(([, i]) => i);
      assert.deepEqual([...firsts].sort(), list.map((_c, i) => `${i}`));
      assert.deepEqual(found, firsts.flatMap(own));
      srv.close();
    });
  }
});

describe('WebSocket messages of several connections', () => {
  const echo = (more = {}) =>
    serve({
      onWsOpen() {},
      onWsMessage(ws, data, isBinary) {
        engine.wsSend(ws, data, isBinary);
      },
      onWsClose() {},
      ...more,
    });

  it('one call, and every client has its own', { ...T, skip: skipCounts }, async () => {
    const srv = echo();
    const list = await openAll(12, srv.port);
    const was = turns();
    together(list, (i) => frame(`from ${i}`));
    await waitFor(() => list.every((c) => c.frames.length === 1), 'echoed');
    const now = turns();
    list.forEach((c, i) => assert.deepEqual(c.frames, [{ op: 1, data: `from ${i}` }]));
    if (counted()) {
      assert.equal(now.sharedSockets - was.sharedSockets, 12);
      assert.ok(now.shared - was.shared <= 2);
    }
    srv.close();
  });

  it('messages of every kind and size, and frames that are none, in the same turns', T, async () => {
    const got = [];
    const closed = [];
    const srv = echo({
      onWsMessage(ws, data, isBinary) {
        got.push([isBinary, isBinary ? data instanceof ArrayBuffer : typeof data === 'string']);
        engine.wsSend(ws, data, isBinary);
      },
      onWsClose: (_ws, code) => closed.push(code),
    });
    const list = await openAll(14, srv.port);
    const big = 'b'.repeat(4096);
    const bigger = 'B'.repeat(4097);
    const latin = Buffer.from('h\u00e9llo \u2713 \u{1f600}');
    const half = frame('in two parts');
    const sent = [
      frame('x'),
      frame(Buffer.from([0, 1, 255, 128]), { op: 2 }),
      frame(big),
      frame(bigger),
      frame(latin),
      frame(''),
      Buffer.concat([frame('frag', { fin: false }), frame('ment', { op: 0 })]),
      Buffer.concat([frame('ping me', { op: 9 }), frame('after the ping')]),
      half.subarray(0, 9),
      frame(Buffer.from([0xff, 0xfe])), // not UTF-8
      frame(Buffer.from([0x03, 0xe8]), { op: 8 }), // a close
      Buffer.concat(Array.from({ length: 70 }, (_, k) => frame(`m${k}`))), // more than are kept
      Buffer.concat([frame('good'), frame(Buffer.from([0xc3]))]), // one that is, and one that is not UTF-8
      frame('y'),
    ];
    together(list, (i) => sent[i]);
    await waitFor(() => list.every((c, i) => i === 8 || c.frames.length > 0) && list[11].frames.length === 70 && list[12].frames.length === 2 && list[7].frames.length === 2, () => `frames: ${list.map((c) => c.frames.length)}`);
    list[8].socket.write(half.subarray(9));
    await waitFor(() => list[8].frames.length === 1, 'the rest of a frame');
    const text = (s) => ({ op: 1, data: Buffer.from(s).toString('latin1') });
    const close = (code) => ({ op: 8, data: Buffer.from([code >> 8, code & 255]).toString('latin1') });
    assert.deepEqual(list.map((c) => c.frames), [
      [text('x')],
      [{ op: 2, data: Buffer.from([0, 1, 255, 128]).toString('latin1') }],
      [text(big)],
      [text(bigger)],
      [text(latin)],
      [text('')],
      [text('fragment')],
      [{ op: 10, data: 'ping me' }, text('after the ping')],
      [text('in two parts')],
      [close(1007)],
      [close(1000)],
      Array.from({ length: 70 }, (_, k) => text(`m${k}`)),
      [text('good'), close(1007)],
      [text('y')],
    ]);
    assert.deepEqual(closed.sort(), [1000, 1007, 1007]);
    assert.ok(got.every(([, right]) => right));
    srv.close();
  });

  it('a handler writes to everybody, and each has it all in the order it was written', T, async () => {
    const sockets = [];
    const srv = serve({
      onWsOpen: (ws) => sockets.push(ws),
      onWsMessage(_ws, data) {
        for (const to of sockets) engine.wsSend(to, data, false);
      },
      onWsClose() {},
    });
    const list = await openAll(7, srv.port);
    for (let round = 1; round <= 5; round++) {
      together(list, (i) => frame(`${round}:${i}`));
      await waitFor(() => list.every((c) => c.frames.length === 7 * round), 'everybody has everything');
    }
    const first = list[0].frames.map((f) => f.data);
    assert.equal(new Set(first).size, 35);
    list.forEach((c) => assert.deepEqual(c.frames.map((f) => f.data), first));
    srv.close();
  });

  it('a handler closes its own socket, or another one of the turn', T, async () => {
    const ids = new Map();
    const said = [];
    const closed = [];
    const srv = serve({
      onWsOpen() {},
      onWsMessage(ws, data) {
        const name = data.split(' ')[0];
        ids.set(name, ws);
        said.push(data);
        if (data.endsWith('bye')) {
          engine.wsSend(ws, 'last words', false);
          engine.wsClose(ws, 4001, 'done');
        }
        if (data.endsWith('kick')) for (const [who, id] of ids) if (who !== name) engine.wsClose(id, 4002, '');
      },
      onWsClose: (_ws, code) => closed.push(code),
    });
    const list = await openAll(5, srv.port);
    together(list, (i) => frame(`${i} hello`));
    await waitFor(() => said.length === 5, 'heard');
    together(list, (i) => Buffer.concat([frame(`${i} ${i === 2 ? 'bye' : 'again'}`), frame(`${i} more`)]));
    await waitFor(() => closed.length === 1 && said.length === 5 + 9, () => said.join());
    assert.deepEqual(list[2].frames.map((f) => f.op), [1, 8]);
    assert.ok(!said.includes('2 more'), 'nothing of a socket that is closed is delivered');
    said.length = 0;
    together(list, (i) => (i === 2 ? undefined : frame(`${i} kick`)));
    await waitFor(() => closed.length >= 4, () => `closed: ${closed}`);
    await delay(20);
    // (Whoever comes first closes the others, and theirs is not delivered.)
    assert.equal(said.length, 1);
    assert.deepEqual(closed, [4001, 4002, 4002, 4002]);
    srv.close();
  });
});

describe('tools that watch', () => {
  it('an init hook: every request has a resource of its own again', T, async () => {
    const script = `
      import engine from ${ENGINE};
      import net from 'node:net';
      import { createHook, executionAsyncResource } from 'node:async_hooks';
      const seen = [];
      const sid = engine.serve({ onRequest(reqId) { const r = executionAsyncResource(); seen.push(r.who); r.who = reqId; engine.respond(reqId, 200, null, 'x'); } });
      const port = engine.listen(sid, '127.0.0.1', 0);
      const list = await Promise.all(Array.from({ length: 8 }, () => new Promise((r) => { const s = net.connect(port, '127.0.0.1', () => r(s)); s.n = 0; s.on('data', () => s.n++); })));
      const round = async (n) => { list.forEach((s) => s.write('GET / HTTP/1.1\\r\\nHost: t\\r\\n\\r\\n')); while (!list.every((s) => s.n === n)) await new Promise((r) => setTimeout(r, 2)); };
      await round(1);
      const before = engine.probe().turns?.shared ?? 0;
      createHook({ init() {} }).enable();
      await round(2);
      const first = engine.probe().turns?.shared ?? 0;
      seen.length = 0;
      await round(3); await round(4);
      console.log(JSON.stringify({ before, after: (engine.probe().turns?.shared ?? 0) - first, strangers: seen.filter((s) => s !== undefined).length, seen: seen.length }));
      process.exit(0);`;
    const out = JSON.parse(await run(script));
    assert.equal(out.seen, 16);
    assert.equal(out.strangers, 0, 'what a tool keeps on the resource of a request is not there for another');
    assert.equal(out.after, 0, 'no call is shared any more');
    if (shares) assert.ok(out.before > 0);
  });
});

// A tool that keeps what belongs to a request on the resource it runs on, and
// hands it on with an init hook - which it enables the first time that it has
// something to keep. That is inside a handler, or in what one has queued.
describe('a tool that starts to watch in the middle of a turn', () => {
  const script = (where, kind, more = '') => `
    import engine from ${ENGINE};
    import net from 'node:net';
    import crypto from 'node:crypto';
    import { createHook, executionAsyncResource } from 'node:async_hooks';
    const key = Symbol('kept');
    let watching = false;
    const enter = (value) => {
      if (!watching) {
        watching = true;
        createHook({ init(_id, _type, _trigger, resource) { const own = executionAsyncResource()[key]; if (own !== undefined) resource[key] = own; }${more} }).enable();
      }
      executionAsyncResource()[key] = value;
    };
    const kept = () => executionAsyncResource()[key];
    const log = [];
    let live = false;
    const handle = (what, answer) => {
      if (!live) return answer();
      log.push(what + ' finds ' + kept());
      if (what === '1') {
        ({ handler: (f) => f(), tick: (f) => process.nextTick(f), promise: (f) => Promise.resolve().then(f), later: (f) => Promise.resolve().then(() => null).then(() => null).then(f) })[${JSON.stringify(where)}](() => {
          enter('alice');
          Promise.resolve().then(() => log.push('1 keeps ' + kept()));
        });
      }
      Promise.resolve().then(() => null).then(() => null).then(() => null).then(() => null).then(() => log.push(what + ' then finds ' + kept()));
      answer();
    };
    const kind = ${JSON.stringify(kind)};
    let buffers;
    const sid = engine.serve({
      onRequest: (reqId, _m, path) => handle(path.slice(1), () => engine.respond(reqId, 200, null, 'x')),
      ...(kind === 'onRequestBatch' && { onRequestBatch() { const { descriptors, paths } = (buffers ??= engine.getBatchBuffers(sid)); const reqId = descriptors[0]; handle(paths[descriptors[2]].slice(1), () => engine.respond(reqId, 200, null, 'x')); } }),
      onWsOpen() {}, onWsClose() {},
      onWsMessage: (ws, data) => handle(data, () => engine.wsSend(ws, 'x', false)),
    });
    engine.setWsAutoUpgrade(sid, true);
    const port = engine.listen(sid, '127.0.0.1', 0);
    const frame = (t) => Buffer.concat([Buffer.from([0x81, 0x80 | t.length, 0, 0, 0, 0]), Buffer.from(t)]);
    const get = (path, extra = '') => 'GET ' + path + ' HTTP/1.1\\r\\nHost: t\\r\\n' + extra + '\\r\\n';
    const list = await Promise.all(Array.from({ length: 6 }, () => new Promise((r) => { const s = net.connect(port, '127.0.0.1', () => r(s)); s.n = 0; s.on('data', () => s.n++); })));
    let n = 0;
    const round = async (bytes) => { list.forEach((s, i) => s.write(bytes(i))); n++; while (!list.every((s) => s.n >= n)) await new Promise((r) => setTimeout(r, 2)); };
    if (kind === 'onWsMessage') await round(() => get('/', 'Upgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Version: 13\\r\\nSec-WebSocket-Key: ' + crypto.randomBytes(16).toString('base64') + '\\r\\n'));
    const ask = (i) => (kind === 'onWsMessage' ? frame(String(i)) : get('/' + i));
    await round(ask);
    const before = engine.probe().turns?.shared ?? 0;
    live = true;
    await round(ask);
    await round(ask);
    await new Promise((r) => setTimeout(r, 5));
    console.log(JSON.stringify({ log, shared: (engine.probe().turns?.shared ?? 0) - before }));
    process.exit(0);`;
  for (const kind of ['onRequest', 'onRequestBatch', 'onWsMessage']) {
    for (const where of ['handler', 'tick', 'promise', 'later']) {
      it(`${kind}: first used in ${where === 'handler' ? 'a handler' : where === 'tick' ? 'a nextTick callback' : where === 'promise' ? 'a continuation' : 'a continuation of a continuation'}, and nobody finds what it keeps for another`, T, async () => {
        const [on, off] = (await Promise.all([run(script(where, kind)), run(script(where, kind), { env: { MORO_ENGINE_SHARED: '0' } })])).map((out) => JSON.parse(out));
        const strangers = on.log.filter((l) => / finds alice/.test(l) && !l.startsWith('1 '));
        assert.deepEqual(strangers, []);
        assert.ok(on.log.includes('1 keeps alice'), on.log.join());
        // (Which client goes first in a turn is not the same every time.)
        const byClient = (l) => [0, 1, 2, 3, 4, 5].map((i) => l.filter((line) => line.startsWith(`${i} `)));
        assert.deepEqual(byClient(on.log), byClient(off.log), 'and everything is as it is without shared calls');
        assert.equal(off.shared, 0);
      });
    }
    it(`${kind}: a hook that does not track promises, first enabled in a handler`, T, async () => {
      const { log } = JSON.parse(await run(script('handler', kind, ', trackPromises: false')));
      assert.deepEqual(log.filter((l) => / finds alice/.test(l) && !l.startsWith('1 ')), []);
    });
  }
});

// Runs a module in a process of its own; what it prints. (A failure of it is
// one of the test.)
function run(script, { env = {}, args = [], status = 0 } = {}) {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [...args, '--input-type=module', '-e', script], { env: { ...process.env, NODE_OPTIONS: '', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (err += d));
    p.on('error', reject);
    p.on('close', (code, signal) => (code === status ? resolve(status === 0 ? out : { out, err }) : reject(new Error(`exit ${code ?? signal}\n${out}\n${err}`))));
  });
}

describe('things that go wrong', () => {
  // The log of a turn, one client after another. (Which one goes first is not
  // the same every time; that nobody comes in between is.)
  const byPath = (log) => {
    const at = (line) => line.split(' ')[0];
    const runs = log.filter((line, i) => i === 0 || at(line) !== at(log[i - 1])).length;
    return [runs, [...log].sort((a, b) => (at(a) < at(b) ? -1 : at(a) > at(b) ? 1 : 0))];
  };
  // One turn with eight requests; each handler does `body`. What it printed.
  const turn = (body, more = '') => `
    import engine from ${ENGINE};
    import net from 'node:net';
    const log = []; const done = [];
    ${more}
    let live = false;
    const handle = (reqId, _m, path) => { if (!live) return engine.respond(reqId, 200, null, 'warm'); log.push(path); ${body} };
    const sid = engine.serve({ onRequest: handle, onAborted(id) { done.push('aborted'); } });
    const port = engine.listen(sid, '127.0.0.1', 0);
    const list = await Promise.all(Array.from({ length: 8 }, () => new Promise((r) => { const s = net.connect(port, '127.0.0.1', () => r(s)); s.got = ''; s.on('data', (d) => (s.got += d.toString('latin1'))); s.on('error', () => {}); })));
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    const until = async (f) => { const end = Date.now() + 10000; while (!f() && Date.now() < end) await wait(2); };
    const send = () => list.forEach((s, i) => s.write('GET /' + i + ' HTTP/1.1\\r\\nHost: t\\r\\n\\r\\n'));
    send(); await until(() => list.every((s) => s.got.includes('warm')));
    live = true; list.forEach((s) => (s.got = '')); send();
    const answers = () => list.map((s) => (/\\r\\n\\r\\n(.*)$/s.exec(s.got) ?? [])[1] ?? '-');
  `;

  it('a handler throws: said on stderr, and everybody else is served', T, async () => {
    const { out, err } = await run(turn(`if (path === '/3' || path === '/5') throw new Error('no ' + path); engine.respond(reqId, 200, null, path);`) + `await until(() => answers().filter((a) => a !== '-').length === 6); console.log(JSON.stringify([log, answers()])); process.exit(7);`, { status: 7 });
    const [log, answers] = JSON.parse(out);
    assert.deepEqual([...log].sort(), ['/0', '/1', '/2', '/3', '/4', '/5', '/6', '/7']);
    assert.deepEqual(answers, ['/0', '/1', '/2', '-', '/4', '-', '/6', '/7']);
    assert.equal((err.match(/\[morojs-engine\] handler threw: Error: no \/[35]/g) ?? []).length, 2, err);
  });

  it('a nextTick callback throws: the process is told, and everybody is served', T, async () => {
    const out = await run(turn(
      `if (path === '/3') process.nextTick(() => { throw new Error('tick'); }); process.nextTick(() => log.push(path + ' tick')); engine.respond(reqId, 200, null, path);`,
      `process.on('uncaughtException', (e) => log.push('uncaught ' + e.message));`,
    ) + `await until(() => answers().every((a) => a !== '-')); await wait(20); console.log(JSON.stringify([log, answers()])); process.exit(0);`);
    const [log, answers] = JSON.parse(out);
    assert.deepEqual(answers, ['/0', '/1', '/2', '/3', '/4', '/5', '/6', '/7']);
    assert.equal(log.filter((l) => l === 'uncaught tick').length, 1);
    assert.equal(log.filter((l) => l.endsWith(' tick') && l.startsWith('/')).length, 8);
    assert.equal(log.indexOf('uncaught tick'), log.indexOf('/3') + 1, `straight behind its handler: ${log}`);
  });

  it('a rejection nobody handles: the process is told before the next handler', T, async () => {
    const out = await run(turn(
      `if (path === '/3') Promise.reject(new Error('lost')); engine.respond(reqId, 200, null, path);`,
      `process.on('unhandledRejection', (e) => log.push('unhandled ' + e.message));`,
    ) + `await until(() => answers().every((a) => a !== '-')); await wait(20); console.log(JSON.stringify([log, answers()])); process.exit(0);`);
    const [log, answers] = JSON.parse(out);
    assert.deepEqual(answers, ['/0', '/1', '/2', '/3', '/4', '/5', '/6', '/7']);
    assert.equal(log.indexOf('unhandled lost'), log.indexOf('/3') + 1, `straight behind its handler: ${log}`);
  });

  it('a handler ends the process: what was answered before it arrives', T, async () => {
    // (The clients are in another process: this one ends.)
    const server = `
      import engine from ${ENGINE};
      let n = 0;
      const sid = engine.serve({ onRequest(reqId, _m, path) { if (path === '/warm') return engine.respond(reqId, 200, null, 'warm'); if (path === '/block') { const end = Date.now() + 150; while (Date.now() < end); return engine.respond(reqId, 200, null, 'blocked'); } engine.respond(reqId, 200, null, 'n' + ++n); if (n === 5) process.exit(0); } });
      console.log(engine.listen(sid, '127.0.0.1', 0));`;
    const p = spawn(process.execPath, ['--input-type=module', '-e', server], { env: { ...process.env, NODE_OPTIONS: '' }, stdio: ['ignore', 'pipe', 'inherit'] });
    const port = Number(await new Promise((r) => p.stdout.once('data', (d) => r(String(d)))));
    const list = await connectAll(9, port);
    together(list, () => get('/warm'));
    await waitFor(() => list.every((c) => c.responses.length === 1), 'warm');
    list[0].socket.write(get('/block'));
    await delay(40);
    together(list, (i) => (i === 0 ? undefined : get('/x')));
    await waitFor(() => list.every((c) => c.closed), 'the process has ended');
    const answered = list.slice(1).flatMap((c) => c.responses.slice(1).map((r) => r.body)).sort();
    // (The answer of the handler that ends it is still its own to send.)
    assert.deepEqual(answered.slice(0, 4), ['n1', 'n2', 'n3', 'n4']);
  });

  it('a worker thread is stopped inside a handler: the others go on', T, async () => {
    const out = await run(`
      import { Worker } from 'node:worker_threads';
      import net from 'node:net';
      const code = \`
        import { parentPort, workerData } from 'node:worker_threads';
        import(workerData).then(({ default: engine }) => {
          const sid = engine.serve({ onRequest(reqId, _m, path) { if (path === '/stop') { parentPort.postMessage('in'); for (;;); } engine.respond(reqId, 200, null, path); } });
          parentPort.postMessage(engine.listen(sid, '127.0.0.1', 0));
        });\`;
      for (let k = 0; k < 3; k++) {
        const w = new Worker(new URL('data:text/javascript,' + encodeURIComponent(code)), { workerData: ${ENGINE} });
        const port = await new Promise((r) => w.once('message', r));
        const list = await Promise.all(Array.from({ length: 6 }, () => new Promise((r) => { const s = net.connect(port, '127.0.0.1', () => r(s)); s.n = 0; s.on('data', () => s.n++); s.on('error', () => {}); s.closed_ = new Promise((q) => s.on('close', q)); })));
        list.forEach((s) => s.write('GET /a HTTP/1.1\\r\\nHost: t\\r\\n\\r\\n'));
        while (!list.every((s) => s.n === 1)) await new Promise((r) => setTimeout(r, 2));
        const inside = new Promise((r) => w.once('message', r));
        list.forEach((s, i) => s.write('GET ' + (i === 2 ? '/stop' : '/b') + ' HTTP/1.1\\r\\nHost: t\\r\\n\\r\\n'));
        await inside;
        await w.terminate();
        await Promise.all(list.map((s) => s.closed_));
      }
      console.log('ended well');
      process.exit(0);`);
    assert.match(out, /ended well/);
  });

  it('--pending-deprecation: nothing is said, and nothing is different', T, async () => {
    const body = turn(`process.nextTick(() => log.push(path + ' tick')); Promise.resolve().then(() => log.push(path + ' promise')); engine.respond(reqId, 200, null, path);`,
      `const said = []; process.on('warning', (w) => said.push(w.code ?? w.message));`,
    ) + `await until(() => answers().every((a) => a !== '-')); await wait(5); console.log(JSON.stringify([log, answers(), said, engine.probe().turns?.shared ?? 0])); process.exit(0);`;
    const plain = JSON.parse(await run(body));
    const warned = JSON.parse(await run(body, { args: ['--pending-deprecation'] }));
    assert.deepEqual([byPath(warned[0]), ...warned.slice(1, 3)], [byPath(plain[0]), ...plain.slice(1, 3)]);
    assert.deepEqual(warned[2], []);
    if (shares) assert.ok(warned[3] > 0, 'calls are shared all the same');
  });

  it('somebody has put a function of their own where Node.js has the one that runs the ticks: nothing is shared', T, async () => {
    // (Set before the engine is loaded, so in a module that is loaded first.)
    const body = turn(`process.nextTick(() => log.push(path + ' tick')); engine.respond(reqId, 200, null, path);`) +
      `await until(() => answers().every((a) => a !== '-')); await wait(5); console.log(JSON.stringify([log.length, answers(), engine.probe().turns?.shared ?? 0, globalThis.called])); process.exit(0);`;
    const own = 'data:text/javascript,' + encodeURIComponent('globalThis.called = 0; process._tickCallback = function mine() { globalThis.called++; };');
    const [ran, answers, shared, called] = JSON.parse(await run(body, { args: ['--import', own] }));
    assert.equal(ran, 16);
    assert.deepEqual(answers, ['/0', '/1', '/2', '/3', '/4', '/5', '/6', '/7']);
    assert.deepEqual([shared, called], [0, 0]);
  });

  it('switched off, everything is as it is with it', T, async () => {
    const body = turn(
      `if (path === '/2') return void setTimeout(() => engine.respond(reqId, 200, null, path), 3); process.nextTick(() => log.push(path + ' tick')); Promise.resolve().then(() => log.push(path + ' promise')); engine.respond(reqId, 200, null, path);`,
    ) + `await until(() => answers().every((a) => a !== '-')); console.log(JSON.stringify([log, answers(), engine.probe().turns?.shared ?? 0])); process.exit(0);`;
    const on = JSON.parse(await run(body));
    const off = JSON.parse(await run(body, { env: { MORO_ENGINE_SHARED: '0' } }));
    assert.deepEqual([byPath(on[0]), on[1]], [byPath(off[0]), off[1]]);
    assert.equal(off[2], 0);
  });
});

describe('with the fault points of a test build', { skip: probe.transport !== 'epoll' ? 'the epoll transport\'s' : probe.testFaults ? false : 'needs a test build (node tools/build.mjs --sanitize)' }, () => {
  it('a handler that turns the event loop itself: other requests are served inside it, and then the rest', T, async () => {
    const binding = Object.entries(createRequire(import.meta.url).cache).find(([k]) => /moro_engine_[^/]*\.node$/.test(k))[1].exports;
    const order = [];
    let turned = false;
    const srv = serveBatches((reqId, _m, path) => {
      order.push(path);
      if (path === '/turn' && !turned) {
        turned = true;
        together(second, (i) => get(`/inner${i}`));
        // (What a handler has queued waits until it has returned, however often
        // the loop goes round meanwhile.)
        process.nextTick(() => order.push('tick'));
        Promise.resolve().then(() => order.push('promise'));
        const end = Date.now() + 5000;
        while (Date.now() < end && order.filter((p) => p.startsWith('/inner')).length < 4) binding._testRunLoop();
        order.push('turned');
      }
      engine.respond(reqId, 200, null, path);
    });
    const first = await connectAll(6, srv.port);
    const second = await connectAll(4, srv.port);
    together([...first, ...second], () => get('/warm'));
    await waitFor(() => [...first, ...second].every((c) => c.responses.length === 1), 'warm');
    order.length = 0;
    together(first, (i) => get(i === 1 ? '/turn' : `/outer${i}`));
    await waitFor(() => [...first, ...second].every((c) => c.responses.length === 2), () => `answered: ${order}`);
    first.forEach((c, i) => assert.equal(c.responses[1].body, i === 1 ? '/turn' : `/outer${i}`));
    second.forEach((c, i) => assert.equal(c.responses[1].body, `/inner${i}`));
    const at = order.indexOf('/turn');
    assert.deepEqual(order.slice(at + 1, at + 5).sort(), ['/inner0', '/inner1', '/inner2', '/inner3']);
    assert.deepEqual(order.slice(at + 5, at + 8), ['turned', 'tick', 'promise']);
    srv.close();
  });

  it('a timer that turns the event loop: nothing that has been queued runs before it returns', T, async () => {
    const binding = Object.entries(createRequire(import.meta.url).cache).find(([k]) => /moro_engine_[^/]*\.node$/.test(k))[1].exports;
    const log = [];
    const srv = serveBatches((reqId, _m, path) => {
      log.push(path);
      process.nextTick(() => log.push('tick of a handler'));
      Promise.resolve().then(() => log.push('promise of a handler'));
      engine.respond(reqId, 200, null, path);
    });
    const list = await connectAll(6, srv.port);
    for (let round = 1; round <= 3; round++) {
      log.length = 0;
      await new Promise((r) => {
        setTimeout(() => {
          together(list, (i) => get(`/${i}`));
          process.nextTick(() => log.push('tick of the timer'));
          Promise.resolve().then(() => log.push('promise of the timer'));
          const end = Date.now() + 5000;
          while (Date.now() < end && log.length < 6) binding._testRunLoop();
          log.push('the timer returns');
          r();
        }, 2);
      });
      await waitFor(() => list.every((c) => c.responses.length === 2 * round - 1) && log.length === 21, () => log.join());
      assert.deepEqual(log.slice(0, 6).sort(), ['/0', '/1', '/2', '/3', '/4', '/5']);
      assert.deepEqual(log.slice(6, 8), ['the timer returns', 'tick of the timer']);
      // ... and a turn of the loop's own is what it always is.
      const was = turns().shared;
      log.length = 0;
      together(list, (i) => get(`/${i}`));
      await waitFor(() => list.every((c) => c.responses.length === 2 * round), 'answered');
      await delay(2);
      for (let i = 0; i < 18; i += 3) assert.deepEqual(log.slice(i + 1, i + 3), ['tick of a handler', 'promise of a handler']);
      if (counted()) assert.ok(turns().shared > was);
    }
    srv.close();
  });

  it('the first turn of all is one that a script makes while it is still running', T, async () => {
    // (Clients in this process: a script that is still running connects to nothing.)
    const server = `
      import engine from ${ENGINE};
      import fs from 'node:fs';
      import { createRequire } from 'node:module';
      const log = [];
      const sid = engine.serve({ onRequest(reqId, _m, path) { log.push(path); process.nextTick(() => log.push(path + ' tick')); if (path === '/block') { const end = Date.now() + 150; while (Date.now() < end); } engine.respond(reqId, 200, null, path); } });
      const port = engine.listen(sid, '127.0.0.1', 0);
      const binding = Object.entries(createRequire(${ENGINE}).cache).find(([k]) => /moro_engine_[^/]*\\.node$/.test(k))[1].exports;
      fs.writeSync(1, port + '\\n');
      const end = Date.now() + 10000;
      while (log.length < 6 && Date.now() < end) binding._testRunLoop();
      log.push('the script ends');
      setTimeout(() => { fs.writeSync(1, JSON.stringify(log)); process.exit(0); }, 20);`;
    const p = spawn(process.execPath, ['--input-type=module', '-e', server], { env: { ...process.env, NODE_OPTIONS: '' }, stdio: ['ignore', 'pipe', 'inherit'] });
    let out = '';
    const ended = new Promise((r) => p.once('close', r));
    p.stdout.on('data', (d) => (out += d));
    await waitFor(() => out.includes('\n'), 'it listens');
    const list = await connectAll(6, Number(out.split('\n')[0]));
    list[5].socket.write(get('/block'));
    await delay(40);
    together(list, (i) => (i === 5 ? undefined : get(`/${i}`)));
    await ended;
    const log = JSON.parse(out.split('\n')[1]);
    assert.equal(log[0], '/block');
    assert.deepEqual(log.slice(1, 6).sort(), ['/0', '/1', '/2', '/3', '/4']);
    assert.deepEqual(log.slice(6), ['the script ends', ...log.slice(0, 6).map((path) => `${path} tick`)]);
  });
});
