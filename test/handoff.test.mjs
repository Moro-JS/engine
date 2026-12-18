// Connections handed from a busy thread's server to idle ones (src/handoff.h;
// servers of one address with reusePort, on every transport; not on Windows,
// which has no reusePort).
//
//   - work that arrives on the connections of one thread ends up answered by
//     the others as well, every request answered once and by its own path,
//     and what the servers gave is what the servers took
//   - the quiet connections of that thread, and everybody else's, still work
//   - with `handoff: false` every connection stays with the thread that
//     accepted it
//   - a thread that is terminated while connections are on their way to it,
//     or from it, takes nothing else down
//   - a server without reusePort is in no group
//
// Run with: node --test

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { Worker } from 'node:worker_threads';
import { loadEngine, delay } from './helpers.mjs';

const engine = await loadEngine();
const probe = engine ? engine.probe() : null;
const skip = !engine
  ? '@morojs/engine native binding not usable yet — handoff suite skipped'
  : probe.capabilities.handoff !== true
    ? 'connections are not handed over on this platform'
    : false;

const T = { timeout: 60000 };
const ENGINE_ENTRY = new URL('../packages/engine/index.mjs', import.meta.url).href;

// A worker that serves on `port` and answers with its thread and the path it
// was asked for. A path under /work/ costs it about `spinMs` of its thread.
function workerSource(port, options, spinMs = 0.4) {
  return `
    import { parentPort, threadId } from 'node:worker_threads';
    const { default: engine } = await import(${JSON.stringify(ENGINE_ENTRY)});
    const spin = (ms) => { const end = performance.now() + ms; while (performance.now() < end) {} };
    const sid = engine.serve({
      onRequest(reqId) {
        const path = engine.getPath(reqId);
        if (path.startsWith('/work/')) spin(${spinMs});
        engine.respond(reqId, 200, null, threadId + ' ' + path);
      },
      onAborted() {},
    }, ${JSON.stringify(options)});
    engine.listen(sid, '127.0.0.1', ${port});
    parentPort.on('message', (m) => {
      if (m === 'probe') {
        const p = engine.probe();
        parentPort.postMessage({ type: 'probe', threadId, transport: p.transport, handoff: p.handoff, open: p.connections.open });
      }
    });
    parentPort.postMessage({ type: 'listening', threadId });
  `;
}

function spawnWorker(src) {
  const url = new URL(`data:text/javascript,${encodeURIComponent(src)}`);
  const worker = new Worker(url, { stdout: false, stderr: false });
  const waiters = [];
  worker.on('message', (m) => {
    for (let i = 0; i < waiters.length; i++) {
      if (waiters[i].type === m.type) {
        waiters.splice(i, 1)[0].resolve(m);
        return;
      }
    }
  });
  const errors = [];
  worker.on('error', (e) => errors.push(e));
  const exit = new Promise((resolve) => worker.on('exit', resolve));
  const next = (type) => new Promise((resolve) => waiters.push({ type, resolve }));
  return {
    worker,
    errors,
    exit,
    next,
    async probe() {
      const answer = next('probe');
      worker.postMessage('probe');
      return answer;
    },
  };
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

// A keep-alive connection that sends one request at a time and reads its
// answer by Content-Length. `closed` once the socket has ended or failed.
function openClient(port) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1');
    let buf = Buffer.alloc(0);
    let waiting = null;
    const client = {
      closed: false,
      request(path) {
        return new Promise((res, rej) => {
          if (client.closed) return rej(new Error('closed'));
          waiting = { res, rej };
          sock.write(`GET ${path} HTTP/1.1\r\nHost: t\r\n\r\n`);
        });
      },
      destroy() {
        sock.destroy();
      },
    };
    const fail = (err) => {
      client.closed = true;
      if (waiting) {
        const w = waiting;
        waiting = null;
        w.rej(err);
      }
    };
    sock.on('data', (d) => {
      buf = buf.length ? Buffer.concat([buf, d]) : d;
      const end = buf.indexOf('\r\n\r\n');
      if (end < 0) return;
      const head = buf.subarray(0, end).toString('latin1');
      const len = Number(/content-length: *(\d+)/i.exec(head)?.[1] ?? 0);
      if (buf.length < end + 4 + len) return;
      const body = buf.subarray(end + 4, end + 4 + len).toString('latin1');
      buf = buf.subarray(end + 4 + len);
      const status = Number(head.slice(9, 12));
      const space = body.indexOf(' ');
      const w = waiting;
      waiting = null;
      if (w) w.res({ status, thread: Number(body.slice(0, space)), path: body.slice(space + 1), extra: buf.length });
    });
    sock.on('error', (e) => fail(e));
    sock.on('close', () => fail(new Error('closed')));
    sock.once('connect', () => resolve(client));
    sock.once('error', reject);
  });
}

// `threads` workers on one port, and `count` connections to it, each asked
// once so that the thread it was dealt to is known.
async function setup(threads, count, options) {
  const port = await freePort();
  const workers = [];
  for (let i = 0; i < threads; i++) {
    const w = spawnWorker(workerSource(port, options));
    workers.push(w);
    await w.next('listening');
  }
  const clients = [];
  for (let i = 0; i < count; i++) {
    const c = await openClient(port);
    const r = await c.request(`/hello/${i}`);
    assert.equal(r.status, 200);
    assert.equal(r.path, `/hello/${i}`);
    c.home = r.thread;
    clients.push(c);
  }
  // The thread with the most connections is the one that gets the work.
  const byThread = new Map();
  for (const c of clients) byThread.set(c.home, (byThread.get(c.home) ?? 0) + 1);
  let busiest = 0;
  for (const [thread, n] of byThread) if (busiest === 0 || n > byThread.get(busiest)) busiest = thread;
  return { port, workers, clients, busiest, mine: clients.filter((c) => c.home === busiest) };
}

async function teardown(ctx) {
  for (const c of ctx.clients) c.destroy();
  await Promise.all(ctx.workers.map((w) => w.worker.terminate()));
}

// Every connection of `clients` asks again as soon as it is answered, until
// `until()` says stop. Returns what was answered, in order of arrival.
async function drive(clients, until, onAnswer) {
  let seq = 0;
  const failures = [];
  await Promise.all(
    clients.map(async (c, i) => {
      while (!until() && !c.closed) {
        const path = `/work/${i}/${seq++}`;
        let r;
        try {
          r = await c.request(path);
        } catch {
          return;  // the connection went away (a terminated thread)
        }
        if (r.status !== 200 || r.path !== path || r.extra !== 0) failures.push({ path, r });
        onAnswer(c, r);
      }
    })
  );
  return failures;
}

describe('connections handed over', { skip }, () => {

  it('work on one thread\'s connections is spread over the others', T, async () => {
    const ctx = await setup(4, 64, { reusePort: true });
    try {
      assert.ok(ctx.mine.length >= 8, `the busiest thread has connections enough: ${ctx.mine.length}`);
      for (const w of ctx.workers) {
        const p = await w.probe();
        assert.equal(p.handoff.servers, 1, 'each server is in the group of its address');
      }
      const start = Date.now();
      let answers = 0;
      let recent = new Map();  // thread -> answers in the current window
      let windowStart = start;
      let spreadAt = 0;
      const failures = await drive(
        ctx.mine,
        () => (spreadAt !== 0 && Date.now() - spreadAt > 400) || Date.now() - start > 8000,
        (c, r) => {
          answers++;
          recent.set(r.thread, (recent.get(r.thread) ?? 0) + 1);
          const now = Date.now();
          if (now - windowStart >= 200) {
            if (spreadAt === 0 && recent.size >= 3) spreadAt = now;
            recent = new Map();
            windowStart = now;
          }
        }
      );
      assert.deepEqual(failures, [], 'every request was answered once, by its own path');
      assert.ok(spreadAt !== 0, `the work was being answered by three threads or more within 8 s (${answers} answers)`);
      let given = 0;
      let taken = 0;
      let open = 0;
      for (const w of ctx.workers) {
        const p = await w.probe();
        given += p.handoff.given;
        taken += p.handoff.taken;
        open += p.open;
      }
      assert.ok(given >= 2, `connections were given: ${given}`);
      assert.equal(taken, given, 'what was given was taken');
      assert.equal(open, ctx.clients.length, 'and every connection is still open, on one thread or another');
      // The quiet connections, and the ones that moved, all still answer.
      for (let i = 0; i < ctx.clients.length; i++) {
        const r = await ctx.clients[i].request(`/again/${i}`);
        assert.equal(r.status, 200);
        assert.equal(r.path, `/again/${i}`);
      }
    } finally {
      await teardown(ctx);
    }
  });

  it('with handoff: false a connection stays with the thread that accepted it', T, async () => {
    const ctx = await setup(4, 48, { reusePort: true, handoff: false });
    try {
      const start = Date.now();
      const strays = [];
      const failures = await drive(
        ctx.mine,
        () => Date.now() - start > 1200,
        (c, r) => {
          if (r.thread !== c.home) strays.push([c.home, r.thread]);
        }
      );
      assert.deepEqual(failures, []);
      assert.deepEqual(strays, [], 'no answer came from another thread');
      for (const w of ctx.workers) {
        const p = await w.probe();
        assert.deepEqual(p.handoff, { servers: 0, given: 0, taken: 0 });
      }
    } finally {
      await teardown(ctx);
    }
  });

  it('a thread terminated while connections are moving takes nothing else down', T, async () => {
    for (let round = 0; round < 6; round++) {
      const ctx = await setup(4, 48, { reusePort: true });
      try {
        const start = Date.now();
        let answers = 0;
        // One of the other threads goes while the work is being spread; on
        // odd rounds the busy one goes instead.
        const victim =
          round % 2 === 0 ? ctx.workers.find((w, i) => i !== 0) : ctx.workers[0];
        const kill = delay(150 + round * 40).then(() => victim.worker.terminate());
        const failures = await drive(
          ctx.mine,
          () => Date.now() - start > 900,
          () => {
            answers++;
          }
        );
        await kill;
        assert.deepEqual(failures, [], 'what was answered was answered rightly');
        assert.ok(answers > 0);
        // The threads that are left answer new connections.
        for (let i = 0; i < 8; i++) {
          const c = await openClient(ctx.port);
          const r = await c.request(`/after/${i}`);
          assert.equal(r.status, 200);
          c.destroy();
        }
        for (const w of ctx.workers) assert.deepEqual(w.errors, []);
      } finally {
        await teardown(ctx);
      }
    }
  });

  it('a server without reusePort is in no group', T, async () => {
    const port = await freePort();
    const w = spawnWorker(workerSource(port, {}));
    try {
      await w.next('listening');
      const p = await w.probe();
      assert.deepEqual(p.handoff, { servers: 0, given: 0, taken: 0 });
    } finally {
      await w.worker.terminate();
    }
  });
});
