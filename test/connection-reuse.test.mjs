// The memory of a closed connection, and libuv's watcher with it, are kept for
// the next ones (1.4.5, epoll transport; src/server.h, "Closed connections").
// The next client must find nothing of the one before, whatever state that one
// left in, and nothing may stay behind when the server, the thread or the
// process goes.
//
// All of it holds on every transport, and is tested on every one.
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import http2 from 'node:http2';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { readdirSync, readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import engine from '../packages/engine/index.mjs';
import { fixturePem, sslFileOptions } from './tls-helpers.mjs';
import { H3Client } from './http3-client.mjs';

const ENGINE = JSON.stringify(new URL('../packages/engine/index.mjs', import.meta.url).href);
const T = { timeout: 90000 };
const CRLF = '\r\n';
const delay = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(predicate, message, timeout = 20000) {
  const end = Date.now() + timeout;
  while (!predicate()) {
    if (Date.now() > end) assert.fail(typeof message === 'function' ? message() : message);
    await delay(3);
  }
}

const get = (path, extra = '') => `GET ${path} HTTP/1.1${CRLF}Host: t${CRLF}${extra}${CRLF}`;

function connect(port, { secure = false } = {}) {
  return new Promise((resolve, reject) => {
    const socket = secure
      ? tls.connect({ port, host: '127.0.0.1', servername: 'localhost', ca: fixturePem('ca.pem') })
      : net.connect(port, '127.0.0.1');
    const c = { socket, got: Buffer.alloc(0), closed: false };
    socket.on('data', (d) => (c.got = Buffer.concat([c.got, d])));
    socket.on('close', () => (c.closed = true));
    socket.once('error', reject);
    socket.once(secure ? 'secureConnect' : 'connect', () => {
      socket.off('error', reject);
      socket.on('error', () => {});
      resolve(c);
    });
  });
}
const text = (c) => c.got.toString('latin1');

// One server for everything: HTTP/1 and HTTP/2 in the clear, WebSockets with
// compression, a request that is never answered.
function start(options = {}) {
  const state = { aborted: 0, held: [], ws: 0, wsClosed: 0 };
  const sid = engine.serve(
    {
      onRequest(reqId, _m, path) {
        if (path === '/hold') return void state.held.push(reqId);
        if (path === '/begin') {
          engine.writeHead(reqId, 200, ['content-type', 'text/plain']);
          engine.write(reqId, 'a part');
          return void state.held.push(reqId);
        }
        if (path === '/big') return engine.respond(reqId, 200, null, Buffer.alloc(8 << 20, 'b'));
        const body = engine.getBody(reqId);
        const headers = engine.getHeaders(reqId);
        engine.respond(reqId, 200, null, JSON.stringify({ path, query: engine.getQuery(reqId), names: headers.filter((_h, i) => i % 2 === 0), body: body ? Buffer.from(body).toString('latin1') : null }));
      },
      onAborted: () => state.aborted++,
      onWsOpen: () => state.ws++,
      onWsMessage: (ws, data, isBinary) => engine.wsSend(ws, data, isBinary),
      onWsClose: () => state.wsClosed++,
    },
    { http2: {}, wsDeflate: {}, idleTimeoutMs: 60000, ...options },
  );
  engine.setWsAutoUpgrade(sid, true);
  return { sid, state, port: engine.listen(sid, '127.0.0.1', 0), close: () => engine.close(sid) };
}

const upgrade = (extra = '') =>
  get('/ws', `Upgrade: websocket${CRLF}Connection: Upgrade${CRLF}Sec-WebSocket-Version: 13${CRLF}Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}${CRLF}${extra}`);
function frame(payload, first = 0x81) {
  const p = Buffer.from(payload);
  const key = crypto.randomBytes(4);
  return Buffer.concat([Buffer.from([first, 0x80 | p.length]), key, p.map((b, i) => b ^ key[i & 3])]);
}

// How a connection can end, each with something of its own left in it.
const endings = {
  async 'answered and closed'(srv) {
    const c = await connect(srv.port);
    c.socket.write(get('/first?secret=1', `X-Secret: yes${CRLF}Cookie: a=b${CRLF}`));
    await waitFor(() => text(c).includes('}'), 'answered');
    c.socket.destroy();
  },
  async 'half of a request'(srv) {
    const c = await connect(srv.port);
    c.socket.write(`POST /half?x HTTP/1.1${CRLF}Host: t${CRLF}X-Half: 1${CRLF}Content-Length: 100${CRLF}${CRLF}only this`);
    await delay(5);
    c.socket.resetAndDestroy();
  },
  async 'a request nobody has answered'(srv) {
    const c = await connect(srv.port);
    const was = srv.state.held.length;
    c.socket.write(get('/hold'));
    await waitFor(() => srv.state.held.length > was, 'held');
    c.socket.destroy();
  },
  async 'in the middle of a streamed response'(srv) {
    const c = await connect(srv.port);
    c.socket.write(get('/begin'));
    await waitFor(() => text(c).includes('a part'), 'begun');
    c.socket.resetAndDestroy();
  },
  async 'a response that was not read'(srv) {
    const c = await connect(srv.port);
    c.socket.pause();
    c.socket.write(get('/big'));
    await delay(10);
    c.socket.resetAndDestroy();
  },
  async 'told to close'(srv) {
    const c = await connect(srv.port);
    c.socket.write(get('/bye', `Connection: close${CRLF}`));
    await waitFor(() => c.closed, 'closed by the server');
  },
  async 'refused'(srv) {
    const c = await connect(srv.port);
    c.socket.write(`GET / HTTP/1.1${CRLF}Host: a${CRLF}Host: b${CRLF}${CRLF}`);
    await waitFor(() => c.closed, 'closed by the server');
    assert.match(text(c), /^HTTP\/1\.1 400 /);
  },
  async 'a WebSocket with compression, in the middle of a message'(srv) {
    const c = await connect(srv.port);
    c.socket.write(upgrade(`Sec-WebSocket-Extensions: permessage-deflate${CRLF}`));
    await waitFor(() => text(c).includes('101'), 'open');
    c.socket.write(frame(zlib.deflateRawSync('compressed', { finishFlush: zlib.constants.Z_SYNC_FLUSH }).subarray(0, -4), 0xc1));
    c.socket.write(frame('the first part of', 0x01));
    await delay(5);
    c.socket.resetAndDestroy();
  },
  async 'HTTP/2'(srv) {
    const session = http2.connect(`http://127.0.0.1:${srv.port}`);
    session.on('error', () => {});
    const stream = session.request({ ':path': '/h2?q=2', 'x-secret': 'h2' });
    stream.on('error', () => {});
    let body = '';
    stream.on('data', (d) => (body += d));
    await new Promise((r) => stream.on('end', r));
    assert.match(body, /"path":"\/h2"/);
    session.destroy();
  },
  async 'nothing at all'(srv) {
    const c = await connect(srv.port);
    c.socket.end();
    await waitFor(() => c.closed, 'closed');
  },
};

describe('the next connection', () => {
  const servers = [];
  after(() => servers.forEach((s) => s.close()));

  // What a client that is the first of all would get.
  async function isNew(srv, tag, options) {
    const c = await connect(srv.port, options);
    c.socket.write(get(`/${tag}`));
    await waitFor(() => text(c).includes('}'), () => `${tag} is answered: ${text(c)}`);
    const [head, body] = text(c).split('\r\n\r\n');
    assert.match(head, /^HTTP\/1\.1 200 OK\r\n/);
    assert.ok(!/connection:/i.test(head), head);
    assert.deepEqual(JSON.parse(body), { path: `/${tag}`, query: '', names: ['host'], body: null });
    c.got = Buffer.alloc(0);
    c.socket.write(`POST /${tag}/2 HTTP/1.1${CRLF}Host: t${CRLF}Content-Length: 5${CRLF}${CRLF}hello`);
    await waitFor(() => text(c).includes('}'), 'and answered again');
    assert.equal(JSON.parse(text(c).split('\r\n\r\n')[1]).body, 'hello');
    return c;
  }

  for (const [name, end] of Object.entries(endings)) {
    it(`... behind one that ended like this: ${name}`, T, async () => {
      const srv = start();
      servers.push(srv);
      for (let round = 0; round < 3; round++) {
        await Promise.all([end(srv), end(srv), end(srv)]);
        await delay(10);
        const list = await Promise.all([0, 1, 2, 3].map((i) => isNew(srv, `n${round}${i}`)));
        list.forEach((c) => c.socket.destroy());
      }
      // An answer that comes too late for its client is nobody else's.
      const held = srv.state.held.splice(0);
      const c = await connect(srv.port);
      for (const reqId of held) engine.respond(reqId, 200, null, 'a late answer');
      await delay(10);
      assert.equal(c.got.length, 0);
      c.socket.destroy();
    });
  }

  it('... in any order, on two servers of the thread, one with TLS', T, async () => {
    const plain = start();
    const secure = start({ ssl: sslFileOptions(), http2: undefined });
    servers.push(plain, secure);
    let seed = 7;
    const random = (n) => (seed = (seed * 48271) % 2147483647) % n;
    const all = Object.values(endings);
    for (let round = 0; round < 25; round++) {
      await Promise.all(Array.from({ length: 4 }, () => all[random(all.length)](plain)));
      const list = await Promise.all([isNew(plain, `p${round}`), isNew(secure, `s${round}`, { secure: true }), isNew(plain, `q${round}`)]);
      list.forEach((c) => (random(2) ? c.socket.destroy() : c.socket.end()));
    }
  });

  it('... after hundreds have been closed at once', T, async () => {
    const srv = start();
    servers.push(srv);
    for (let round = 0; round < 3; round++) {
      // (A hundred at a time, and the next when those have been let in: the
      // listen queue of macOS takes 128.)
      const list = [];
      while (list.length < 700) {
        const more = await Promise.all(Array.from({ length: 100 }, () => connect(srv.port)));
        more.forEach((c, i) => c.socket.write(get(`/${list.length + i}`)));
        await waitFor(() => more.every((c) => text(c).includes('}')), 'answered');
        list.push(...more);
      }
      list.forEach((c, i) => assert.equal(JSON.parse(text(c).split('\r\n\r\n')[1]).path, `/${i}`));
      list.forEach((c) => (round % 2 ? c.socket.destroy() : c.socket.end()));
      await waitFor(() => list.every((c) => c.closed), 'closed');
    }
    (await isNew(srv, 'last')).socket.destroy();
  });
});

describe('nothing stays behind', () => {
  const descriptors = () => {
    try {
      return readdirSync('/proc/self/fd').length;
    } catch {
      return undefined;
    }
  };

  it('no descriptors', { ...T, skip: descriptors() === undefined }, async () => {
    const srv = start();
    for (let k = 0; k < 3; k++) await Promise.all(Object.values(endings).map((end) => end(srv)));
    await delay(50);
    const was = descriptors();
    for (let k = 0; k < 30; k++) await Promise.all(Object.values(endings).map((end) => end(srv)));
    await waitFor(() => descriptors() <= was, () => `descriptors: ${was} before, ${descriptors()} now`);
    srv.close();
  });

  // (A socket with an error to report has bytes to read as well, more than
  // one read takes: it has to be looked at again. A WebSocket, as an answer
  // written to a client that is gone would end the connection first.)
  // (On Linux: macOS does not always report a reset that comes behind bytes
  // nobody has read yet.)
  it('what a client sent ahead of its reset is read, all of it', { ...T, skip: process.platform !== 'linux' }, async () => {
    const got = [];
    const closed = [];
    const sid = engine.serve({ onRequest() {}, onWsOpen() {}, onWsMessage: (_ws, data) => got.push(data), onWsClose: (_ws, code) => closed.push(code) });
    engine.setWsAutoUpgrade(sid, true);
    const port = engine.listen(sid, '127.0.0.1', 0);
    // What the kernel has for the server's end of a connection.
    const hex = (n) => n.toString(16).toUpperCase().padStart(4, '0');
    const waiting = (c) => {
      const line = readFileSync('/proc/net/tcp', 'utf8').split('\n').map((l) => l.trim().split(/\s+/)).find((f) => f[1]?.endsWith(`:${hex(port)}`) && f[2]?.endsWith(`:${hex(c.socket.localPort)}`));
      return parseInt(line[4].split(':')[1], 16);
    };
    try {
      for (let k = 1; k <= 4; k++) await oneOfThem(k);
    } finally {
      engine.close(sid);
    }
    async function oneOfThem(k) {
      const c = await connect(port);
      c.socket.write(upgrade());
      await waitFor(() => text(c).includes('101'), 'open');
      const sent = Array.from({ length: 3000 }, (_, i) => `${k}:${i} ${'.'.repeat(60)}`);
      const bytes = Buffer.concat(sent.map((m) => frame(m)));
      // (The kernel lets a client have as much on its way as its peer has shown
      // to take: what does not fit goes with the reset.)
      for (let warm = 1; warm <= 12; warm++) {
        c.socket.write(bytes);
        await waitFor(() => got.length === 3000 * warm, 'warm');
      }
      got.length = 0;
      // In one go: the reset is there before the server looks.
      c.socket.write(bytes);
      let there = waiting(c);
      c.socket.resetAndDestroy();
      await waitFor(() => closed.length === k, 'closed');
      assert.equal(closed[k - 1], 1006);
      assert.deepEqual(got, sent.slice(0, got.length));
      let whole = 0;
      while (whole < sent.length && there >= frame(sent[whole]).length) there -= frame(sent[whole++]).length;
      assert.ok(got.length >= whole, `${got.length} messages read of ${whole} that were there`);
      got.length = 0;
    }
  });

  const child = (script) =>
    new Promise((resolve, reject) => {
      const p = spawn(process.execPath, ['--input-type=module', '-e', script], { env: { ...process.env, NODE_OPTIONS: '' }, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      p.stdout.on('data', (d) => (out += d));
      p.stderr.on('data', (d) => (out += d));
      const t = setTimeout(() => p.kill('SIGKILL'), 20000);
      p.on('error', reject);
      p.on('close', (code, signal) => (clearTimeout(t), resolve({ code, signal, out })));
    });
  const session = `
    import engine from ${ENGINE};
    import net from 'node:net';
    const serve = () => { const sid = engine.serve({ onRequest: (reqId) => engine.respond(reqId, 200, null, 'x') }); return [sid, engine.listen(sid, '127.0.0.1', 0)]; };
    const visit = (port, n) => Promise.all(Array.from({ length: n }, () => new Promise((r) => { const s = net.connect(port, '127.0.0.1'); s.on('connect', () => s.write('GET / HTTP/1.1\\r\\nHost: t\\r\\n\\r\\n')); s.on('data', () => s.destroy()); s.on('close', r); s.on('error', () => {}); })));`;

  // The kernel gives the number of a closed descriptor to the next one, and
  // what is kept of a closed connection had such a number. (The clients are here
  // and the server is not, so that the numbers are the server's own.)
  it('trimMemory() leaves everything alone that is open, whatever number it has', T, async () => {
    const database = net.createServer((s) => (s.on('error', () => {}), s.on('data', (d) => s.write(`rows for ${d}`))));
    await new Promise((r) => database.listen(0, '127.0.0.1', r));
    const p = spawn(process.execPath, ['--input-type=module', '-e', `
      import engine from ${ENGINE};
      import net from 'node:net';
      let out;
      const ask = (text) => new Promise((r) => { out.once('data', (d) => r(String(d))); out.write(text); });
      const sid = engine.serve({ async onRequest(reqId, _m, path) {
        let body = path;
        if (path === '/dial') { out = net.connect(${database.address().port}, '127.0.0.1'); out.on('error', () => {}); body = await ask('dial'); }
        if (path === '/ask') body = await ask('ask');
        if (path === '/listen') { const more = engine.serve({ onRequest: (id) => engine.respond(id, 200, null, 'the second server') }); body = String(engine.listen(more, '127.0.0.1', 0)); }
        if (path === '/trim') engine.trimMemory();
        engine.respond(reqId, 200, null, body);
      } });
      console.log(engine.listen(sid, '127.0.0.1', 0));`], { env: { ...process.env, NODE_OPTIONS: '' }, stdio: ['ignore', 'pipe', 'inherit'] });
    try {
      const port = Number(await new Promise((r) => p.stdout.once('data', (d) => r(String(d)))));
      const says = async (c, path) => {
        c.got = Buffer.alloc(0);
        c.socket.write(get(path));
        await waitFor(() => text(c).includes('\r\n\r\n') && text(c).split('\r\n\r\n')[1].length > 0, `an answer to ${path}`, 5000);
        return text(c).split('\r\n\r\n')[1];
      };
      const control = await connect(port);
      for (let round = 0; round < 3; round++) {
        const first = await Promise.all(Array.from({ length: 20 }, () => connect(port)));
        await Promise.all(first.map((c) => says(c, '/first')));
        first.forEach((c) => c.socket.destroy());
        await delay(50);
        // Their numbers are free, and taken by all sorts of things.
        assert.equal(await says(control, '/dial'), 'rows for dial');
        const second = Number(await says(control, '/listen'));
        const list = await Promise.all(Array.from({ length: 14 }, () => connect(port)));
        assert.deepEqual(await Promise.all(list.map((c, i) => says(c, `/${i}`))), list.map((_c, i) => `/${i}`));
        assert.equal(await says(control, '/trim'), '/trim');
        await delay(30);
        assert.deepEqual(await Promise.all(list.map((c, i) => says(c, `/again${i}`))), list.map((_c, i) => `/again${i}`));
        assert.equal(await says(control, '/ask'), 'rows for ask');
        assert.equal(await says(await connect(second), '/'), 'the second server');
        assert.equal(await says(await connect(port), '/new'), '/new');
        list.forEach((c) => c.socket.destroy());
      }
    } finally {
      p.kill('SIGKILL');
      database.close();
      database.closeAllConnections?.();
    }
  });

  it('a process whose server is closed ends by itself, and close() has said so', T, async () => {
    const r = await child(`${session}
      const [sid, port] = serve();
      await visit(port, 40); await visit(port, 40);
      const open = net.connect(port, '127.0.0.1'); open.on('error', () => {}); await new Promise((q) => open.on('connect', q));
      engine.close(sid, () => console.log('closed'));`);
    assert.deepEqual(r, { code: 0, signal: null, out: 'closed\n' });
  });

  it('a server after another one, and none in between', T, async () => {
    const r = await child(`${session}
      for (let k = 0; k < 20; k++) { const [sid, port] = serve(); await visit(port, 12); await new Promise((q) => engine.close(sid, q)); }
      console.log('done');`);
    assert.deepEqual(r, { code: 0, signal: null, out: 'done\n' });
  });

  it('a thread that ends, by itself or stopped, with a server open or closed', T, async () => {
    const code = `
      import { parentPort, workerData } from 'node:worker_threads';
      const { default: engine } = await import(workerData.engine);
      const sid = engine.serve({ onRequest: (reqId) => engine.respond(reqId, 200, null, 'x') });
      parentPort.on('message', (m) => { if (m === 'close') engine.close(sid); if (m === 'exit') process.exit(0); parentPort.unref(); });
      parentPort.postMessage(engine.listen(sid, '127.0.0.1', 0));`;
    const r = await child(`${session}
      import { Worker } from 'node:worker_threads';
      for (const how of ['close', 'exit', 'terminate', 'close', 'terminate', 'exit']) {
        const w = new Worker(new URL('data:text/javascript,' + encodeURIComponent(${JSON.stringify(code)})), { workerData: { engine: ${ENGINE} } });
        const port = await new Promise((q) => w.once('message', q));
        await visit(port, 30);
        const ended = new Promise((q) => w.on('exit', q));
        if (how === 'terminate') w.terminate(); else w.postMessage(how);
        await ended;
        console.log(how);
      }`);
    assert.deepEqual(r, { code: 0, signal: null, out: 'close\nexit\nterminate\nclose\nterminate\nexit\n' });
  });
});

// Some addons make an asynchronous call look synchronous by turning the event
// loop themselves until it is done. In a handler, that is with the engine in the
// middle of a connection - which may be over by the time the handler returns.
describe('a handler that turns the event loop itself', { skip: engine.probe().testFaults ? false : 'needs a test build (node tools/build.mjs --sanitize)' }, () => {
  // One turn of the loop with `n` connections ready: the first one's handler
  // does `body`, turns the loop for a while, and returns.
  const scene = (n, kind, body, after, sent = '') => `
    import engine from ${ENGINE};
    import net from 'node:net';
    import crypto from 'node:crypto';
    import { createRequire } from 'node:module';
    const turnWhile = (f, ms = 5000) => { const end = Date.now() + ms; while (Date.now() < end && f()) binding._testRunLoop(); };
    const log = [];
    let live = false;
    let over = false;
    const others = [];
    const handler = (what, answer) => {
      if (!live) return answer();
      log.push('in ' + what);
      if (what !== '0' || over) return answer();
      over = true;
      ${body}
      log.push('out');
    };
    let buffers;
    const callbacks = {
      onRequest: (reqId, _m, path) => handler(path.slice(1), () => engine.respond(reqId, 200, null, path.slice(1))),
      ...(${JSON.stringify(kind)} === 'onRequestBatch' && { onRequestBatch(count) {
        const { descriptors: d, control, paths } = (buffers ??= engine.getBatchBuffers(sid));
        for (let i = 0; ; ) {
          const reqId = d[3 * i], path = paths[d[3 * i + 2]];
          handler(path.slice(1), () => engine.respond(reqId, 200, null, path.slice(1)));
          const next = control[0];
          if (next === i) return i + 1;
          if (next >= count) return count;
          i = next;
        }
      } }),
      onAborted() { log.push('gone away'); },
      onWsOpen() {},
      onWsMessage: (ws, data) => handler(data, () => engine.wsSend(ws, data, false)),
      onWsClose() { log.push('gone away'); },
    };
    const ws = ${JSON.stringify(kind)} === 'onWsMessage';
    const start = (cb) => { const id = engine.serve(cb); engine.setWsAutoUpgrade(id, true); return id; };
    const sid = start(callbacks);
    const binding = Object.entries(createRequire(${ENGINE}).cache).find(([k]) => /moro_engine_[^/]*\\.node$/.test(k))[1].exports;
    const second = engine.serve({ onRequest: (reqId) => engine.respond(reqId, 200, null, 'second') });
    const port = engine.listen(sid, '127.0.0.1', 0);
    const secondPort = engine.listen(second, '127.0.0.1', 0);
    const get = (path, extra = '') => 'GET ' + path + ' HTTP/1.1\\r\\nHost: t\\r\\n' + extra + '\\r\\n';
    const frame = (t) => Buffer.concat([Buffer.from([0x81, 0x80 | t.length, 0, 0, 0, 0]), Buffer.from(t)]);
    const bytes = (what) => (ws ? frame(String(what)) : get('/' + what));
    const connect = (to) => new Promise((r) => { const s = net.connect(to, '127.0.0.1', () => r(s)); s.got = ''; s.over = false; s.on('data', (d) => (s.got += d.toString('latin1'))); s.on('close', () => (s.over = true)); s.on('error', () => {}); });
    const until = async (f) => { const end = Date.now() + 5000; while (!f()) { if (Date.now() > end) { console.log('waited in vain:', log.join(), String(f)); process.exit(9); } await new Promise((r) => setTimeout(r, 2)); } };
    const open = async (n) => {
      const all = await Promise.all(Array.from({ length: n }, () => connect(port)));
      if (ws) { all.forEach((s) => s.write(get('/', 'Upgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Version: 13\\r\\nSec-WebSocket-Key: ' + crypto.randomBytes(16).toString('base64') + '\\r\\n'))); await until(() => all.every((s) => s.got.includes('101'))); all.forEach((s) => (s.got = '')); }
      return all;
    };
    const list = await open(${n});
    for (let i = 0; i < 3; i++) others.push(await connect(secondPort));
    const all = [...list, ...others];
    list.forEach((s) => s.write(bytes('warm'))); others.forEach((s) => s.write(get('/')));
    await until(() => all.every((s) => s.got));
    all.forEach((s) => (s.got = ''));
    live = true;
    list.forEach((s, i) => s.write(bytes(i))); others.forEach((s) => s.write(get('/')));
    ${sent}
    await until(() => log.includes('out'));
    ${after}
    console.log('well');
    process.exit(0);`;
  const served = `
    await until(() => list.slice(1).every((s) => s.got.endsWith(String(list.indexOf(s)))));
    const more = await open(3); more.forEach((s) => s.write(bytes('new'))); await until(() => more.every((s) => s.got.endsWith('new')));`;
  const scenes = {
    'its client goes away meanwhile': ['list[0].destroy(); turnWhile(() => true, 40); answer();', `${served} await until(() => others.every((s) => s.got.endsWith('second')));`],
    'its client goes away with the answer': ['answer(); list[0].destroy(); turnWhile(() => true, 40);', `${served} await until(() => others.every((s) => s.got.endsWith('second')));`],
    'it has closed the server': ['let gone = false; engine.close(sid, () => { log.push("gone"); gone = true; }); turnWhile(() => true, 40); if (gone) log.push("too early"); answer();', `await until(() => log.includes('gone') && list.every((s) => s.over)); if (log.includes('too early')) throw new Error('gone while its handler ran'); await until(() => others.every((s) => s.got.endsWith('second')));`],
    'it waits until another server is gone, whose requests are next': ['let gone = false; engine.close(second, () => (gone = true)); turnWhile(() => !gone); log.push(gone ? "gone" : "in vain"); answer();', `${served.replace('slice(1)', 'slice(0)')} if (log.includes('in vain')) throw new Error('waited in vain'); await until(() => others.every((s) => s.over));`],
    'the next request of its client is served in it': ['answer(); list[0].write(bytes("next")); turnWhile(() => !log.includes("in next")); log.push(log.includes("in next") ? "next" : "in vain");', `${served} if (log.includes('in vain')) throw new Error('waited in vain'); list[0].write(bytes('last')); await until(() => list[0].got.endsWith('last'));`],
  };
  for (const [how, leaves] of Object.entries({ closes: 'list[0].destroy()', 'half closes': 'list[0].end()', resets: 'list[0].resetAndDestroy()' })) {
    scenes[`it hears that its client is gone, which ${how} the connection right behind its request`] = ['turnWhile(() => !log.includes("gone away")); log.push(log.includes("gone away") ? "heard" : "in vain"); answer();', `${served} if (log.includes('in vain')) throw new Error('waited in vain');`, `${leaves};`];
  }
  // (With io_uring the loop serves nobody while a handler of ours turns it: it
  // is in the middle of the ring.)
  const inside = Object.keys(scenes).filter((what) => /waits until|is served in it|hears that/.test(what));
  for (const [what, [body, after, sent]] of Object.entries(scenes)) {
    it(`and ${what}`, { ...T, skip: engine.probe().transport === 'uring' && inside.includes(what) }, async () => {
      const cases = ['onRequest', 'onRequestBatch', 'onWsMessage'].flatMap((kind) => [1, 4].map((n) => [n, kind]));
      const results = await Promise.all(
        cases.map(([n, kind]) => new Promise((resolve) => {
          const p = spawn(process.execPath, ['--input-type=module', '-e', scene(n, kind, body, after, sent)], { env: { ...process.env, NODE_OPTIONS: '' }, stdio: ['ignore', 'pipe', 'pipe'] });
          let out = '';
          p.stdout.on('data', (d) => (out += d));
          p.stderr.on('data', (d) => (out += d));
          p.on('close', (code, signal) => resolve(`${kind}, ${n} ready: ${code ?? signal} ${out.slice(0, 3000)}`));
        })),
      );
      assert.deepEqual(results, cases.map(([n, kind]) => `${kind}, ${n} ready: 0 well\n`));
    });
  }

  // The server in a process of its own and its clients here: what they send
  // arrives while its handler for '/turn' (or the message that says so) turns the
  // loop. It says when that begins, and keeps a list of what reached a handler.
  async function serverThatWaits({ batch = false, ms = 250, options = '{}' } = {}) {
    const p = spawn(process.execPath, ['--input-type=module', '-e', `
      import engine from ${ENGINE};
      import { createRequire } from 'node:module';
      import { sslFileOptions } from ${JSON.stringify(new URL('./tls-helpers.mjs', import.meta.url).href)};
      const calls = [];
      const names = new Map();
      const wait = () => { process.send('in'); const end = Date.now() + ${ms}; while (Date.now() < end) binding._testRunLoop(); calls.push('|'); process.send('out'); };
      const handle = (reqId, path) => {
        const who = engine.getHeader(reqId, 'x-client');
        if (path === '/calls') return engine.respond(reqId, 200, null, calls.join(' '));
        if (path !== '/warm') calls.push(path + ':' + who);
        if (path === '/turn') wait();
        engine.respond(reqId, 200, null, path + ' for ' + who);
      };
      let buffers;
      const sid = engine.serve({
        onRequest: (reqId, _m, path) => handle(reqId, path),
        ...(${batch} && { onRequestBatch(count) {
          const { descriptors: d, control, paths } = (buffers ??= engine.getBatchBuffers(sid));
          for (let i = 0; ; ) {
            const pi = d[3 * i + 2];
            handle(d[3 * i], pi === 0xffffffff ? engine.getPath(d[3 * i]) : paths[pi]);
            const next = control[0];
            if (next === i) return i + 1;
            if (next >= count) return count;
            i = next;
          }
        } }),
        onAborted() {},
        onWsOpen: (ws, path) => names.set(ws, path.slice(1)),
        onWsMessage(ws, data) { calls.push((typeof data === 'string' ? data.slice(0, 12).replaceAll(' ', '_') : 'binary') + ':' + names.get(ws)); if (String(data).startsWith('turn')) wait(); },
        onWsClose() {},
      }, ${options});
      engine.setWsAutoUpgrade(sid, true);
      const port = engine.listen(sid, '127.0.0.1', 0);
      const binding = Object.entries(createRequire(${ENGINE}).cache).find(([k]) => /moro_engine_[^/]*\\.node$/.test(k))[1].exports;
      process.send(port);`], { env: { ...process.env, NODE_OPTIONS: '' }, stdio: ['ignore', 'ignore', 'inherit', 'ipc'] });
    const said = [];
    let ended = false;
    p.on('message', (m) => said.push(m));
    p.on('exit', (code, signal) => (ended = `${code ?? signal}`));
    const hears = (what) => waitFor(() => said.includes(what) || ended, `the server says "${what}"`).then(() => assert.equal(ended, false, 'the server is up'));
    await waitFor(() => said.length > 0 || ended, 'the server listens');
    return { port: said[0], hears, stop: () => p.kill('SIGKILL'), ended: () => ended };
  }

  // A longer frame, masked with zeros.
  const long = (payload, op) => Buffer.concat([Buffer.from([op, 0x80 | 126, payload.length >> 8, payload.length & 255, 0, 0, 0, 0]), payload]);

  it('what is behind a message in the same read is its own client\'s, whatever another one sends meanwhile', T, async () => {
    const srv = await serverThatWaits();
    try {
      const [a, b] = [await connect(srv.port), await connect(srv.port)];
      a.socket.write(upgrade().replace('/ws', '/a'));
      b.socket.write(upgrade().replace('/ws', '/b'));
      await waitFor(() => [a, b].every((c) => text(c).includes('101')), 'open');
      // (Longer than the messages that are handed over together: the second one
      // is still in the receive buffer while the handler of the first runs.)
      const first = long(Buffer.from('turn' + '.'.repeat(5000)), 0x81);
      a.socket.write(Buffer.concat([first, frame('second of a')]));
      await srv.hears('in');
      // At the place of it in a read: a whole frame, in the payload of another.
      const forged = Buffer.concat([Buffer.from([0x81, 0x80 | 11, 0, 0, 0, 0]), Buffer.from('forged by b')]);
      b.socket.write(long(Buffer.concat([Buffer.alloc(first.length - 8, 'b'), forged]), 0x82));
      await srv.hears('out');
      const c = await connect(srv.port);
      await delay(50);
      c.socket.write(get('/calls'));
      await waitFor(() => /\r\n\r\n.+/s.test(text(c)), 'the list');
      const calls = text(c).split('\r\n\r\n')[1].split(' ').filter((x) => x !== '|');
      assert.deepEqual([...calls].sort(), ['binary:b', 'second_of_a:a', 'turn........:a']);
    } finally {
      srv.stop();
    }
  });

  // (Short messages of one read are handed to JavaScript together, longer ones
  // each by itself, and one in fragments out of the parser's own memory.)
  const second = frame('second');
  const reads = {
    'a short message with another one behind it': [Buffer.concat([frame('turn'), frame('second')]), ['turn', '|', 'second', 'third', 'fourth']],
    'a long message with another one behind it': [Buffer.concat([long(Buffer.from(`turn${'.'.repeat(5000)}`), 0x81), frame('second')]), ['turn........', '|', 'second', 'third', 'fourth']],
    'a message in fragments': [Buffer.concat([frame('tu', 0x01), frame('rn', 0x80)]), ['turn', '|', 'third', 'fourth']],
    // (That part is with the parser by the time the handler is called.)
    'a message and a part of the next': [Buffer.concat([frame('turn'), second.subarray(0, 7)]), ['turn', 'second', 'third', 'fourth', '|'], second.subarray(7)],
    'one message': [frame('turn'), ['turn', 'third', 'fourth', '|']],
    'one long message': [long(Buffer.from(`turn${'.'.repeat(5000)}`), 0x81), ['turn........', 'third', 'fourth', '|']],
  };
  for (const [what, [read, want, rest]] of Object.entries(reads)) {
    it(`${what} in a read, and its client sends more meanwhile: all of it, in order`, T, async () => {
      const srv = await serverThatWaits();
      try {
        const a = await connect(srv.port);
        a.socket.write(upgrade().replace('/ws', '/a'));
        await waitFor(() => text(a).includes('101'), 'open');
        a.socket.write(read);
        await srv.hears('in');
        if (rest) a.socket.write(rest);
        a.socket.write(frame('third'));
        await delay(20);
        a.socket.write(frame('fourth'));
        await srv.hears('out');
        await delay(50);
        const c = await connect(srv.port);
        c.socket.write(get('/calls'));
        await waitFor(() => /\r\n\r\n.+/s.test(text(c)), 'the list');
        const calls = text(c).split('\r\n\r\n')[1].split(' ').map((x) => x.split(':')[0]);
        // (At once where nothing is ahead of them, and with io_uring not before
        // the handler has returned.)
        if (engine.probe().transport !== 'uring') assert.deepEqual(calls, want);
        const only = (l) => l.filter((x) => x !== '|');
        assert.deepEqual(only(calls), only(want));
        assert.equal(a.closed, false);
      } finally {
        srv.stop();
      }
    });
  }

  for (const batch of [false, true]) {
    const by = batch ? 'onRequestBatch' : 'onRequest';
    for (const what of ['others ask', 'the same client asks', 'its client takes requests back', 'its client goes away']) {
      it(`over HTTP/2, and ${what}: every request reaches a handler once, and has its own answer (${by})`, T, async () => {
        const srv = await serverThatWaits({ batch, options: '{ http2: true }' });
        const sessions = [];
        try {
          const open = () => new Promise((resolve, reject) => {
            const s = http2.connect(`http://127.0.0.1:${srv.port}`);
            sessions.push(s);
            s.on('error', reject);
            s.once('connect', () => resolve(s));
          });
          const answers = {};
          const ask = (s, who, path) => {
            const q = s.request({ ':path': path, 'x-client': who });
            let got = '';
            q.on('data', (d) => (got += d));
            q.on('error', () => {});
            q.on('close', () => (answers[path] = got));
            q.end();
            return q;
          };
          const [a, b] = [await open(), await open()];
          ask(a, 'a', '/warm');
          ask(b, 'b', '/warm');
          await waitFor(() => '/warm' in answers, 'warm');
          await delay(20);
          const mine = ['/a0', '/turn', '/a2', '/a3', '/a4'];
          const asked = mine.map((path) => ask(a, 'a', path));
          await srv.hears('in');
          const others = ['/b0', '/b1', '/b2', '/b3'];
          let whole = [...mine];
          if (what === 'others ask') others.forEach((path) => ask(b, 'b', path));
          if (what === 'the same client asks') others.forEach((path) => ask(a, 'a', path));
          if (what === 'its client takes requests back') {
            for (const i of [1, 2, 4]) asked[i].close(http2.constants.NGHTTP2_CANCEL);
            whole = ['/a0', '/a3'];
          }
          if (what === 'its client goes away') {
            a.destroy();
            whole = [];
            others.forEach((path) => ask(b, 'b', path));
          }
          const later = ['others ask', 'the same client asks', 'its client goes away'].includes(what) ? others : [];
          await srv.hears('out');
          await waitFor(() => [...whole, ...later].every((path) => path in answers) || srv.ended(), () => `answers: ${JSON.stringify(answers)}`);
          assert.equal(srv.ended(), false);
          for (const path of [...whole, ...later]) assert.equal(answers[path], `${path} for ${path[1] === 'b' && what !== 'the same client asks' ? 'b' : 'a'}`);
          const c = await open();
          ask(c, 'c', '/calls');
          await waitFor(() => '/calls' in answers, 'the list');
          const calls = answers['/calls'].split(' ').filter((x) => x !== '|').map((x) => x.split(':')[0]);
          assert.equal(new Set(calls).size, calls.length, `none twice: ${calls}`);
          for (const path of [...whole, ...later, '/turn']) assert.ok(calls.includes(path), `${path} in ${calls}`);
        } finally {
          sessions.forEach((s) => (s.removeAllListeners('error'), s.on('error', () => {}), s.destroy()));
          srv.stop();
        }
      });
    }
  }

  const http3 = engine.probe().capabilities.http3 === true;
  for (const batch of [false, true]) {
    for (const what of ['others ask', 'its client goes away']) {
      it(`over HTTP/3, and ${what} (${batch ? 'onRequestBatch' : 'onRequest'})`, { ...T, skip: http3 ? false : 'no HTTP/3 in this binary' }, async () => {
        // (Longer than the sweep takes to come by: what is over is deleted there.)
        const srv = await serverThatWaits({ batch, ms: 1200, options: '{ ssl: sslFileOptions(), http3: true, requestTimeoutMs: 1000 }' });
        const clients = [];
        try {
          const open = async () => (clients.push(await H3Client.connect({ port: srv.port })), clients.at(-1));
          const [a, b] = [await open(), await open()];
          const said = async (c, who, path) => String((await c.request({ path, headers: [['x-client', who]] })).body);
          assert.equal(await said(a, 'a', '/warm'), '/warm for a');
          assert.equal(await said(b, 'b', '/warm'), '/warm for b');
          const mine = ['/a0', '/turn', '/a2', '/a3'].map((path) => said(a, 'a', path).catch(() => 'gone'));
          await srv.hears('in');
          let later = [];
          if (what === 'others ask') later = ['/b0', '/b1', '/b2'].map((path) => said(b, 'b', path));
          else a.close();
          await srv.hears('out');
          if (what === 'others ask') {
            assert.deepEqual(await Promise.all(mine), ['/a0 for a', '/turn for a', '/a2 for a', '/a3 for a']);
            assert.deepEqual(await Promise.all(later), ['/b0 for b', '/b1 for b', '/b2 for b']);
          }
          await delay(300);
          const calls = (await said(await open(), 'c', '/calls')).split(' ').filter((x) => x !== '|').map((x) => x.split(':')[0]);
          assert.equal(new Set(calls).size, calls.length, `none twice: ${calls}`);
          assert.equal(srv.ended(), false);
        } finally {
          clients.forEach((c) => c.destroy());
          srv.stop();
        }
      });
    }
  }
});
