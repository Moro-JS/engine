// A soak of HTTP/3 beside HTTP/2: servers and clients that do anything at any
// time, for a while. Made for the sanitizer build, which it gives the orders of
// events nobody writes a test for - a server closed from inside a handler or an
// abort while its clients lose packets, change ports, take nothing, give
// requests up and leave; workers that are terminated or exit in the middle of
// it. What it checks itself: that an answer which is complete is the one to its
// own request, and that nothing is left when everybody has gone.
//
//   node test/soak/http3.mjs [seconds] [seed]     (40 s; what happens is the
//   seed's, when it happens is the machine's)
import http2 from 'node:http2';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { loadEngine, startFixtureServer, delay } from '../helpers.mjs';
import { sslFileOptions } from '../tls-helpers.mjs';
import { H3, H3Client } from '../http3-client.mjs';
import { frame } from '../quic-client.mjs';

const seconds = Number(process.argv[2] ?? 40);
const seed = Number(process.argv[3] ?? Date.now() % 100000);
const ENGINE = fileURLToPath(new URL('../../packages/engine/index.js', import.meta.url));
const engine = await loadEngine();
if (!engine?.probe().capabilities.http3) {
  console.log('http3-soak: this binary has no HTTP/3');
  process.exit(0);
}

let x = seed >>> 0;
const random = () => ((x = (Math.imul(x, 1664525) + 1013904223) >>> 0), x / 2 ** 32);
const pick = list => list[Math.floor(random() * list.length)];
const chance = p => random() < p;
const some = n => Math.floor(random() * n);

const counts = { servers: 0, workers: 0, requests: 0, answered: 0, closedInHandler: 0, closedInAbort: 0, wrong: 0 };
const wrong = (what, more) => {
  counts.wrong++;
  process.exitCode = 1;
  console.error(`WRONG: ${what}: ${more}`);
};

// A request says in its path what is to become of it, which one it is, and how
// long the answer is; the answer is the path over and over.
let asked = 0;
function anyPath() {
  const size = pick([2, 2, 100, 3000, 40000, 300000]);
  return { path: `/${pick(['now', 'now', 'now', 'later', 'pieces', 'never'])}/${++asked}/${size}`, size };
}
const answerTo = (path, size) => Buffer.alloc(size, path.padEnd(32, '.'));
function check({ path, size }, status, body, over) {
  if (status !== 200 || !body.equals(answerTo(path, size))) return wrong('answer', `${over}, ${path}: ${status}, ${body.length} bytes: ${body.subarray(0, 40)}`);
  counts.answered++;
}

function anyOptions() {
  return {
    ssl: sslFileOptions(),
    http2: true,
    http3: pick([true, true, { retryThreshold: 0 }, { maxConcurrentStreams: 3 }, { initialWindowSize: 2000, connectionWindowSize: 5000 }]),
    ...pick([
      {},
      {},
      { responseBackpressureLimit: 30000 },
      { memoryBudget: 3 << 20, maxBodySize: 1 << 20, wsMaxMessageSize: 65536 },
      { maxConnections: 5 },
      { requestTimeoutMs: 300 },
      { responseTimeoutMs: 500 },
    ]),
  };
}

async function inPieces(ctx, body) {
  ctx.writeHead(200, null);
  for (let at = 0; at < body.length && !ctx.isAborted(); at += 7000) {
    const more = ctx.write(body.subarray(at, at + 7000));
    if (!more && !ctx.isAborted()) await Promise.race([ctx.waitWritable(), delay(300)]);
  }
  ctx.end();
}

async function quicClient(port, clients) {
  const loss = [pick([0, 0, 0.05, 0.2]), pick([0, 0, 0.05, 0.2])];
  const c = new H3Client({
    port,
    resendMs: 80,
    lose: { in: () => chance(loss[0]), out: () => chance(loss[1]) },
    ...(chance(0.2) ? { autoWindow: false, window: 30000, streamWindow: 5000 } : {}),
  });
  clients.push(c);
  await c.start();
  const up = await Promise.race([c.ready.then(() => true, () => false), delay(3000).then(() => false)]);
  if (!up) return;
  c.openControl();
  for (let i = 0; i < 12 && !c.closedWith; i++) {
    for (let n = some(8); n > 0 && c.canOpen(); n--) {
      const ask = anyPath();
      counts.requests++;
      const st = c.begin({
        path: ask.path,
        ...(chance(0.3) ? { method: 'POST', body: Buffer.alloc(pick([10, 5000, 60000])), end: chance(0.8) } : {}),
      });
      c.response(st).then(
        res => res.reset === null && !res.closed && res.status === 200 && check(ask, res.status, res.body, 'HTTP/3'),
        error => wrong('response', error.stack)
      );
      if (chance(0.1)) {
        const how = pick([
          () => st.reset(H3.REQUEST_CANCELLED),
          () => st.stop(H3.REQUEST_CANCELLED),
          () => c.send([frame.stopSending(st.id, H3.REQUEST_CANCELLED), frame.resetStream(st.id, H3.REQUEST_CANCELLED, st.sendOffset)]),
        ]);
        setTimeout(() => c.closedWith || how(), some(30));
      }
    }
    if (chance(0.05)) await c.rebind({ newId: chance(0.5) });
    if (chance(0.04)) c.updateKeys();
    if (chance(0.03)) return c.close();
    if (chance(0.03)) return c.destroy();
    await delay(some(25));
  }
}

async function http2Client(port, clients) {
  const session = http2.connect(`https://127.0.0.1:${port}`, { rejectUnauthorized: false });
  session.on('error', () => {});
  clients.push(session);
  for (let i = 0; i < 20 && !session.closed && !session.destroyed; i++) {
    const ask = anyPath();
    counts.requests++;
    const parts = [];
    let status = 0;
    const r = session.request({ ':path': ask.path });
    r.on('response', headers => (status = headers[':status']));
    r.on('data', d => parts.push(d));
    r.on('error', () => {});
    // (When it is over. One cut off by the end of its connection has an 'end'
    // as well, and nothing here says that it was cut: what there is of it has
    // to be right all the same.)
    r.on('close', () => {
      if (status !== 200 || r.rstCode !== 0 || r.aborted || !r.readableEnded) return;
      const body = Buffer.concat(parts);
      const cut = session.destroyed && body.length < ask.size;
      if (!cut) check(ask, status, body, 'HTTP/2');
      else if (!body.equals(answerTo(ask.path, body.length))) wrong('part of an answer', `HTTP/2, ${ask.path}: ${body.subarray(0, 40)}`);
    });
    if (chance(0.1)) setTimeout(() => r.close(http2.constants.NGHTTP2_CANCEL), some(20));
    await delay(some(15));
  }
}

async function aServer() {
  counts.servers++;
  const closeAt = chance(0.25) ? some(40) : -1;
  const closeInAbort = chance(0.15);
  let seen = 0;
  const server = await startFixtureServer(
    engine,
    ctx => {
      const [, mode, , size] = ctx.path.split('/');
      const body = answerTo(ctx.path, Number(size));
      const answer = () => ctx.respond(200, null, body);
      if (seen++ === closeAt) {
        counts.closedInHandler++;
        if (chance(0.5)) answer();
        server.close();
        return answer(); // (to nobody)
      }
      if (mode === 'never') return;
      if (mode === 'later') return void setTimeout(answer, some(60));
      if (mode === 'pieces') return inPieces(ctx, body);
      answer();
    },
    anyOptions()
  );
  if (closeInAbort) {
    server.aborted.push = () => {
      counts.closedInAbort++;
      server.close();
    };
  }
  const clients = [];
  const work = Promise.allSettled([
    ...Array.from({ length: 1 + some(5) }, () => quicClient(server.port, clients)),
    ...Array.from({ length: some(3) }, () => http2Client(server.port, clients)),
  ]);
  if (chance(0.3)) {
    await delay(some(200));
    if (chance(0.5)) {
      engine.stopListening(server.serverId);
      await delay(some(200));
    }
    server.close();
  }
  await work;
  await delay(some(80));
  server.close();
  await delay(some(80));
  for (const c of clients) c.destroy();
}

async function aWorker() {
  counts.workers++;
  const w = new Worker(
    `const { parentPort, workerData } = require('node:worker_threads');
     const engine = require(workerData.engine);
     let n = 0;
     const id = engine.serve({
       onRequest(reqId) {
         const answer = () => engine.respond(reqId, 200, null, Buffer.alloc(n % 3 ? 100 : 200000));
         if (n++ % 2) setTimeout(answer, 5);
         else answer();
         if (n === workerData.exitAt) process.exit(0);
         if (n === workerData.closeAt) engine.close(id);
       },
       onAborted() {},
     }, { ssl: workerData.ssl, http3: true });
     parentPort.postMessage(engine.listen(id, '127.0.0.1', 0));
     setInterval(() => {}, 1000);`,
    { eval: true, workerData: { engine: ENGINE, ssl: sslFileOptions(), exitAt: pick([0, 0, 7]), closeAt: pick([0, 0, 9]) } }
  );
  w.on('error', error => wrong('worker', error.stack));
  const port = await new Promise(resolve => w.once('message', resolve));
  const clients = (await Promise.all([0, 1, 2].map(() => H3Client.connect({ port, resendMs: 80 }).catch(() => null)))).filter(Boolean);
  const ended = delay(some(250)).then(() => w.terminate());
  for (let i = 0; i < 6; i++) {
    for (const c of clients) if (!c.closedWith) c.begin();
    await delay(some(20));
  }
  await ended;
  for (const c of clients) c.destroy();
}

const end = Date.now() + seconds * 1000;
await Promise.all(
  Array.from({ length: 6 }, async () => {
    while (Date.now() < end) await (chance(0.08) ? aWorker() : aServer());
  })
);
for (let i = 0; i < 100 && engine.probe().connections.open > 0; i++) await delay(100);
const { connections, bufferBudget } = engine.probe();
if (connections.open !== 0 || bufferBudget.held !== 0) wrong('left behind', JSON.stringify({ connections, bufferBudget }));
if (counts.answered < counts.servers) wrong('answers', 'hardly any');
console.log(`http3-soak: seed ${seed}, ${JSON.stringify(counts)}`);
