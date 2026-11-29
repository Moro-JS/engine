// The socket budget (1.2.5, Linux): what the kernel queues for a thread's
// connections to read is bounded with them. While the connections fit with
// the receive buffer the system gives a socket, no socket is touched; past
// that, each one's buffer is set to its part of the budget (twice the
// thread's buffer budget), smaller as more arrive and never below 16 KiB, and
// raised again at the sweep when the crowd has gone.
//
// probe().bufferBudget reports the thread's connections, its socket budget,
// the buffer a connection may have now and how often a socket's buffer was
// set, which is what these tests watch - together with requests and bodies
// going through sockets whose buffers have been made small.
import { describe, it } from 'node:test';
import assert from 'node:assert';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import engine from '../packages/engine/index.mjs';

const CRLF = '\r\n';
const KiB = 1024;
const MiB = 1024 * KiB;
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
const budget = () => engine.probe().bufferBudget;

const skip = engine.probe().capabilities?.socketBudget ? false : 'the socket budget is Linux\'s';

// The receive buffer the system gives a socket (tcp_rmem's middle figure),
// and the buffer `conns` connections may have in a budget of `sockets`.
const systemBuffer = skip ? 0 : Number(fs.readFileSync('/proc/sys/net/ipv4/tcp_rmem', 'utf8').trim().split(/\s+/)[1]);
function expected(sockets, conns) {
  if (conns <= Math.floor(sockets / systemBuffer)) return 0;
  const each = Math.floor(sockets / conns);
  let size = 16 * KiB;
  while (size < 128 * KiB && size * 2 <= each) size *= 2;
  return size;
}

async function waitFor(predicate, message, timeout = 5000) {
  const end = Date.now() + timeout;
  for (;;) {
    if (predicate()) return;
    if (Date.now() > end) assert.fail(`${message} (bufferBudget: ${JSON.stringify(budget())})`);
    await delay(10);
  }
}

function connect(port) {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1');
    const c = { socket: s, received: Buffer.alloc(0), closed: false };
    s.on('data', (d) => (c.received = Buffer.concat([c.received, d])));
    s.on('error', () => {});
    s.on('close', () => (c.closed = true));
    s.once('error', reject);
    s.once('connect', () => resolve(c));
  });
}
const open = (port, n) => Promise.all(Array.from({ length: n }, () => connect(port)));

// Answers every request with the SHA-256 of its body and the body's length.
function serve(options) {
  const sid = engine.serve(
    {
      onRequest(reqId) {
        const raw = engine.getBody(reqId);
        const body = raw ? Buffer.from(raw) : Buffer.alloc(0);
        engine.respond(reqId, 200, null, `${body.length} ${crypto.createHash('sha256').update(body).digest('hex')}`);
      },
      onAborted() {},
    },
    // A sweep every 250 ms, and no timeout that closes an idle connection.
    { idleTimeoutMs: 0, requestTimeoutMs: 0, responseTimeoutMs: 500, maxBodySize: 4 * MiB, ...options }
  );
  return { sid, port: engine.listen(sid, '127.0.0.1', 0) };
}

async function post(c, body) {
  const before = c.received.length;
  c.socket.write(`POST /sum HTTP/1.1${CRLF}Host: t${CRLF}Content-Length: ${body.length}${CRLF}${CRLF}`);
  c.socket.write(body);
  await waitFor(() => c.received.subarray(before).includes('\r\n\r\n') && /\d+ [0-9a-f]{64}$/.test(c.received.toString('latin1')), 'the upload is answered', 20000);
  return c.received.subarray(before).toString('latin1').split('\r\n\r\n')[1];
}

describe('socket budget', { skip }, () => {
  it('a server whose connections fit leaves every socket to the system', async () => {
    const server = serve({ memoryBudget: 64 * MiB });
    try {
      const before = budget();
      assert.equal(before.sockets, 128 * MiB, 'twice the buffer budget');
      const clients = await open(server.port, 40);
      await waitFor(() => budget().connections === 40, 'the connections are counted');
      assert.equal(budget().receiveBuffer, 0);
      await delay(600);  // two sweeps
      assert.equal(budget().resized, before.resized, 'no socket was touched');
      for (const c of clients) c.socket.destroy();
      await waitFor(() => budget().connections === 0, 'the count goes down with them');
    } finally {
      engine.close(server.sid);
    }
  });

  it('past what fits, every connection has its part of the budget, down to 16 KiB', async () => {
    const server = serve({ memoryBudget: MiB });
    try {
      const { sockets, resized } = budget();
      assert.equal(sockets, 2 * MiB);
      const clients = [];
      for (const total of [64, 140, 200]) {
        clients.push(...(await open(server.port, total - clients.length)));
        await waitFor(() => budget().connections === total, `${total} connections are counted`);
        assert.equal(budget().receiveBuffer, expected(sockets, total), `the buffer of each of ${total}`);
      }
      assert.equal(budget().receiveBuffer, 16 * KiB, 'never below 16 KiB');
      assert.ok(budget().resized - resized >= 200, 'every socket was set, the ones open before the crowd too');
      for (const c of clients) c.socket.destroy();
      await waitFor(() => budget().connections === 0, 'the connections are gone');
    } finally {
      engine.close(server.sid);
    }
  });

  it('requests and large bodies go through sockets with small buffers unchanged', { timeout: 60000 }, async () => {
    const server = serve({ memoryBudget: MiB });
    try {
      const clients = await open(server.port, 160);
      await waitFor(() => budget().connections === 160, 'the connections are counted');
      assert.equal(budget().receiveBuffer, 16 * KiB);
      // Larger than the buffers, so they arrive a buffer at a time: on the
      // loopback interface that is five buffers a second, a few seconds here.
      const bodies = Array.from({ length: 8 }, (_, i) => crypto.randomBytes(150 * KiB + i * 1000));
      const answers = await Promise.all(bodies.map((b, i) => post(clients[i * 20], b)));
      answers.forEach((a, i) => {
        assert.equal(a, `${bodies[i].length} ${crypto.createHash('sha256').update(bodies[i]).digest('hex')}`);
      });
      // And a second request on the same connections.
      assert.equal(await post(clients[0], Buffer.from('again')), `5 ${crypto.createHash('sha256').update('again').digest('hex')}`);
      for (const c of clients) c.socket.destroy();
      await waitFor(() => budget().connections === 0, 'the connections are gone');
    } finally {
      engine.close(server.sid);
    }
  });

  it('when the crowd has gone, the buffers that were set are raised once and then left alone', async () => {
    const server = serve({ memoryBudget: MiB });
    try {
      const clients = await open(server.port, 160);
      await waitFor(() => budget().connections === 160, 'the connections are counted');
      const staying = clients.slice(0, 4);
      for (const c of clients.slice(4)) c.socket.destroy();
      await waitFor(() => budget().connections === 4, 'four are left');
      assert.equal(budget().receiveBuffer, 0, 'four connections fit');
      const before = budget().resized;
      await waitFor(() => budget().resized === before + 4, 'the four are raised at the sweep');
      await delay(800);  // three more sweeps
      assert.equal(budget().resized, before + 4, 'and not set again');
      assert.equal(await post(staying[0], Buffer.alloc(300 * KiB, 7)), `${300 * KiB} ${crypto.createHash('sha256').update(Buffer.alloc(300 * KiB, 7)).digest('hex')}`);
      for (const c of staying) c.socket.destroy();
      await waitFor(() => budget().connections === 0, 'the connections are gone');
    } finally {
      engine.close(server.sid);
    }
  });

  it('a count that moves about a boundary does not set every socket at every sweep', async () => {
    const server = serve({ memoryBudget: MiB });
    try {
      const sockets = budget().sockets;
      // 2 MiB over 64 connections is 32 KiB each; over 60 it is still 32 KiB,
      // over 70 it is 16 KiB.
      const clients = await open(server.port, 70);
      await waitFor(() => budget().connections === 70, 'the connections are counted');
      assert.equal(budget().receiveBuffer, expected(sockets, 70));
      for (const c of clients.splice(60)) c.socket.destroy();
      await waitFor(() => budget().connections === 60, 'ten have gone');
      assert.equal(budget().receiveBuffer, expected(sockets, 60));
      assert.ok(expected(sockets, 60) > expected(sockets, 70), 'the boundary is between them');
      await delay(600);
      const settled = budget().resized;
      await delay(800);
      assert.equal(budget().resized, settled, 'one step of room is not a reason to set a socket again');
      for (const c of clients) c.socket.destroy();
      await waitFor(() => budget().connections === 0, 'the connections are gone');
    } finally {
      engine.close(server.sid);
    }
  });

  it('the servers of a thread share one count', async () => {
    const a = serve({ memoryBudget: 4 * MiB });
    const b = serve({ memoryBudget: 4 * MiB });
    try {
      const sockets = budget().sockets;
      assert.equal(sockets, 8 * MiB);
      const half = Math.floor(sockets / systemBuffer / 2) + 8;  // neither server is crowded alone
      const clients = [...(await open(a.port, half)), ...(await open(b.port, half))];
      await waitFor(() => budget().connections === 2 * half, 'both servers\' connections are counted');
      assert.equal(budget().receiveBuffer, expected(sockets, 2 * half));
      assert.notEqual(budget().receiveBuffer, 0);
      for (const c of clients) c.socket.destroy();
      await waitFor(() => budget().connections === 0, 'the connections are gone');
    } finally {
      engine.close(a.sid);
      engine.close(b.sid);
    }
  });

  // What a connection had sent before it was accepted is charged to the
  // process the moment it is accepted, whatever buffer is set then. On a
  // crowded thread a connection that brings more than 16 KiB, when what such
  // connections have brought and not had read yet has reached a quarter of
  // the socket budget, is closed at accept; one that brings a small request
  // gets in whatever the others brought.
  //
  // The burst (thirty requests with a body of 100 KiB, and one small one)
  // comes from another process: this one's loop is the server's, and it is
  // held in a request handler for as long as the other process takes to
  // connect and send, so that every connection of the burst waits in the
  // listen queue with what it sent. The two processes tell each other where
  // they are with two files and not with the clock, so a slow start of the
  // other process (a sanitizer build, a loaded machine) changes nothing.
  async function burstWhileBusy(options, idleCount) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'moro-burst-'));
    const go = path.join(dir, 'go');
    const sent = path.join(dir, 'sent');
    const sid = engine.serve(
      {
        onRequest(reqId, _method, target) {
          if (target === '/busy') {
            fs.writeFileSync(go, '');  // the other process connects now
            const end = performance.now() + 30000;
            while (!fs.existsSync(sent) && performance.now() < end);  // and nothing is accepted until it has sent
          }
          const raw = engine.getBody(reqId);
          engine.respond(reqId, 200, null, String(raw ? raw.byteLength : 0));
        },
        onAborted() {},
      },
      { idleTimeoutMs: 0, requestTimeoutMs: 0, responseTimeoutMs: 500, maxBodySize: 4 * MiB, ...options }
    );
    const port = engine.listen(sid, '127.0.0.1', 0);
    const burst = `
      const net = require('node:net');
      const fs = require('node:fs');
      const body = Buffer.alloc(${100 * KiB}, 0x61);
      const out = { answered: 0, closedUnanswered: 0, small: false };
      const report = () => { console.log(JSON.stringify(out)); process.exit(0); };
      let left = 31;
      let begun = 0;
      // Every connection is established (by the kernel: nothing accepts yet) and has written what it
      // sends, or has failed: the server may go on.
      const began = () => { if (++begun === 31) setTimeout(() => fs.writeFileSync(${JSON.stringify(sent)}, ''), 200); };
      const one = (head, payload, isSmall) => {
        let connected = false;
        let settled = false;
        let got = '';
        const s = net.connect(${port}, '127.0.0.1', () => { connected = true; s.write(head); if (payload) s.write(payload); began(); });
        const settle = (ok) => {
          if (!connected) { connected = true; began(); }
          if (settled) return;
          settled = true;
          if (isSmall) out.small = ok; else if (ok) out.answered++; else out.closedUnanswered++;
          s.destroy();
          if (--left === 0) report();
        };
        s.on('data', (d) => { got += d; if (got.includes('\\r\\n\\r\\n')) settle(got.startsWith('HTTP/1.1 200')); });
        s.on('error', () => settle(false));
        s.on('close', () => settle(false));
      };
      const waiting = setInterval(() => {
        if (!fs.existsSync(${JSON.stringify(go)})) return;
        clearInterval(waiting);
        for (let i = 0; i < 30; i++) one('POST /sum HTTP/1.1\\r\\nHost: t\\r\\nContent-Length: ' + body.length + '\\r\\n\\r\\n', body, false);
        one('GET /small HTTP/1.1\\r\\nHost: t\\r\\n\\r\\n', null, true);
      }, 5);
      setTimeout(report, 50000);
    `;
    try {
      const before = budget();
      const idle = await open(port, idleCount);
      await waitFor(() => budget().connections === idleCount, 'the idle connections are counted');
      const child = spawn(process.execPath, ['-e', burst], { stdio: ['ignore', 'pipe', 'inherit'] });
      let printed = '';
      child.stdout.on('data', (d) => (printed += d));
      const exited = new Promise((r) => child.once('exit', r));
      const trigger = await connect(port);
      trigger.socket.write(`GET /busy HTTP/1.1${CRLF}Host: t${CRLF}${CRLF}`);
      await exited;
      const out = JSON.parse(printed.trim().split('\n').pop());
      const refused = budget().refused - before.refused;
      await waitFor(() => budget().fresh === 0, 'what was brought has been read');
      for (const c of [...idle, trigger]) c.socket.destroy();
      await waitFor(() => budget().connections === 0, 'the connections are gone');
      return { out, refused, sockets: before.sockets };
    } finally {
      engine.close(sid);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it('a crowded thread refuses connections that arrive with more than it has room for', { timeout: 90000 }, async () => {
    // Forty idle connections make the thread crowded: more than fit with the system's buffer each.
    const { out, refused, sockets } = await burstWhileBusy({ memoryBudget: MiB }, 40);
    assert.equal(sockets, 2 * MiB);  // a quarter of it, 512 KiB, is what fresh connections may bring
    const seen = `${JSON.stringify(out)}, refused ${refused}`;
    assert.equal(out.answered + out.closedUnanswered, 30, seen);
    assert.equal(out.closedUnanswered, refused, `the refused ones, and only they, saw a close and no response: ${seen}`);
    // The first of them finds nothing brought yet and gets in on any transport.
    assert.ok(out.answered > 0, `the ones there was room for were served: ${seen}`);
    assert.equal(out.small, true, 'the small request got in and was answered');
    // How many more get in is the transport's business. epoll and io_uring
    // accept everything that waits before they read any of it: each
    // connection brings what the kernel took of its 100 KiB while it waited
    // (64 KiB or more), so five to eight fit in 512 KiB and the rest are
    // refused. libuv accepts one connection a loop turn and reads the ones it
    // has in between, so what is unread at an accept depends on how much a
    // read took of what the one before brought: from one refusal to
    // twenty-two of the thirty, by the kernel's buffer size. The next test
    // is the one that pins a refusal on every transport.
    if (engine.probe().transport !== 'uv') assert.ok(refused >= 10, `most were refused: ${seen}`);
  });

  it('a connection that brings more than the whole allowance is refused on every transport', { timeout: 90000 }, async () => {
    // A socket budget of 64 KiB: a quarter of it is 16 KiB, which is what a
    // connection may bring whatever else has been brought. So every one of
    // the thirty is refused by what it brings itself, however the transport
    // takes them, and the small one is not.
    const { out, refused, sockets } = await burstWhileBusy({ memoryBudget: 32 * KiB }, 0);
    assert.equal(sockets, 64 * KiB);
    assert.equal(refused, 30, `${JSON.stringify(out)}, refused ${refused}`);
    assert.deepEqual(out, { answered: 0, closedUnanswered: 30, small: true });
  });

  it('memoryBudget: Infinity is no socket budget either', async () => {
    const server = serve({ memoryBudget: Infinity });
    try {
      const before = budget();
      assert.equal(before.sockets, Infinity);
      const clients = await open(server.port, 200);
      await waitFor(() => budget().connections === 200, 'the connections are counted');
      assert.equal(budget().receiveBuffer, 0);
      await delay(600);
      assert.equal(budget().resized, before.resized);
      for (const c of clients) c.socket.destroy();
      await waitFor(() => budget().connections === 0, 'the connections are gone');
    } finally {
      engine.close(server.sid);
    }
  });
});
