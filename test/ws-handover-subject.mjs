// Child process for test/ws-handover.test.mjs, and the raw client it shares
// with that file.
//
// Every scenario drives a server of its own over raw sockets, with several
// WebSocket messages to a read, and notes whatever could tell an application
// or a peer how the messages were handed over: each callback in its order
// with its arguments, what runs between and behind them, and every frame a
// client was sent. The parent runs it with the hand-over on and off and
// compares the two.

import net from 'node:net';
import tls from 'node:tls';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { loadEngine } from './helpers.mjs';
import { sslInlineOptions } from './tls-helpers.mjs';

export const OP = { CONT: 0, TEXT: 1, BINARY: 2, CLOSE: 8, PING: 9, PONG: 10 };
const CRLF = '\r\n';

export function frame(op, payload = '', { fin = true, rsv1 = false, rsv2 = false, masked = true } = {}) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const n = body.length;
  const head = [(fin ? 0x80 : 0) | (rsv1 ? 0x40 : 0) | (rsv2 ? 0x20 : 0) | op];
  const bit = masked ? 0x80 : 0;
  if (n < 126) head.push(bit | n);
  else if (n < 65536) head.push(bit | 126, n >> 8, n & 255);
  else head.push(bit | 127, 0, 0, 0, 0, (n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255);
  if (!masked) return Buffer.concat([Buffer.from(head), body]);
  const key = crypto.randomBytes(4);
  const out = Buffer.from(body);
  for (let i = 0; i < n; i++) out[i] ^= key[i & 3];
  return Buffer.concat([Buffer.from(head), key, out]);
}
export const text = (s) => frame(OP.TEXT, s);
export const closeFrame = (code) => frame(OP.CLOSE, Buffer.from([code >> 8, code & 255]));

export const handshake = (extra = '') =>
  `GET /ws HTTP/1.1${CRLF}Host: t${CRLF}Upgrade: websocket${CRLF}Connection: Upgrade${CRLF}` +
  `Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}${CRLF}Sec-WebSocket-Version: 13${CRLF}${extra}${CRLF}`;

/** The frames in `buf` and where they end; server frames are never masked. */
export function decode(buf) {
  const frames = [];
  let at = 0;
  while (buf.length - at >= 2) {
    let n = buf[at + 1] & 0x7f;
    let head = 2;
    if (n === 126) {
      if (buf.length - at < 4) break;
      n = buf.readUInt16BE(at + 2);
      head = 4;
    } else if (n === 127) {
      if (buf.length - at < 10) break;
      n = Number(buf.readBigUInt64BE(at + 2));
      head = 10;
    }
    if (buf.length - at < head + n) break;
    frames.push({ op: buf[at] & 0x0f, rsv1: (buf[at] & 0x40) !== 0, payload: buf.subarray(at + head, at + head + n) });
    at += head + n;
  }
  return { frames, end: at };
}

/** A client that has sent its handshake, with whatever is to go out behind it
 *  in the same write. `frames` fills up as they arrive. */
export async function connect(port, { secure = false, extra = '', early = [] } = {}) {
  const socket = secure
    ? tls.connect({ port, host: '127.0.0.1', rejectUnauthorized: false })
    : net.connect({ port, host: '127.0.0.1' });
  await new Promise((resolve, reject) => {
    socket.once(secure ? 'secureConnect' : 'connect', resolve);
    socket.once('error', reject);
  });
  socket.setNoDelay(true);
  const client = { socket, frames: [], head: null, closed: false, waiting: [] };
  let buf = Buffer.alloc(0);
  const look = () => {
    client.waiting = client.waiting.filter((w) => !w());
  };
  socket.on('error', () => {});
  socket.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    if (client.head === null) {
      const i = buf.indexOf('\r\n\r\n');
      if (i < 0) return;
      client.head = buf.subarray(0, i).toString('latin1');
      buf = buf.subarray(i + 4);
    }
    const { frames, end } = decode(buf);
    client.frames.push(...frames);
    buf = buf.subarray(end);
    look();
  });
  socket.on('close', () => {
    client.closed = true;
    look();
  });
  client.until = (check, what) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`${what}: not within 20 s`)), Number(process.env.WS_WAIT ?? 20000));
      const w = () => {
        if (!check()) return false;
        clearTimeout(timer);
        resolve();
        return true;
      };
      if (!w()) client.waiting.push(w);
    });
  client.opened = () => client.until(() => client.head !== null, 'handshake');
  client.gone = () => client.until(() => client.closed, 'close');
  client.send = (...parts) => socket.write(Buffer.concat(parts.flat()));
  socket.write(Buffer.concat([Buffer.from(handshake(extra)), ...early]));
  return client;
}

const digest = (data) => {
  const b = typeof data === 'string' ? Buffer.from(data) : Buffer.from(data);
  return b.length <= 40 && typeof data === 'string' ? data : `${b.length}:${crypto.createHash('sha1').update(b).digest('hex').slice(0, 12)}`;
};

/** A server whose sockets are numbered in the order they opened. */
export function serve(engine, options, on) {
  const log = [];
  const ids = [];
  const nr = (wsId) => ids.indexOf(wsId);
  const parked = [];
  const cb = {
    onRequest(reqId, _method, path) {
      if (on.request && on.request(reqId, path, parked)) return;
      if (engine.upgradeToWebSocket(reqId) === -1) engine.respond(reqId, 400, null, 'no');
    },
    onAborted() {},
    onWritable() {},
    onWsOpen(wsId) {
      ids.push(wsId);
      log.push(['open', nr(wsId)]);
    },
    onWsMessage(wsId, data, isBinary) {
      log.push(['message', nr(wsId), typeof data, data instanceof ArrayBuffer, isBinary, digest(data)]);
      if (on.message) on.message(wsId, data, isBinary, { log, nr, ids, parked, self: this, count: arguments.length });
      else engine.wsSend(wsId, data, isBinary);
    },
    onWsClose(wsId, code) {
      log.push(['close', nr(wsId), code]);
      if (on.close) on.close(wsId, code, { log, nr, ids });
    },
  };
  if (on.noClose) delete cb.onWsClose;
  const id = engine.serve(cb, options);
  const port = engine.listen(id, '127.0.0.1', 0);
  let open = true;
  return {
    id,
    port,
    log,
    ids,
    close() {
      if (open) engine.close(id);
      open = false;
    },
    /** Until onWsClose has been called for the socket of that number. */
    async noticed(n) {
      const end = Date.now() + 20000;
      while (!log.some((e) => e[0] === 'close' && e[1] === n)) {
        if (Date.now() > end) throw new Error(`the close of socket ${n}: not within 20 s`);
        await new Promise((resolve) => setTimeout(resolve, 1));
      }
    },
  };
}

const wire = (client) => client.frames.map((f) => [f.op, f.rsv1, digest(f.payload)]);
const deflated = (s) => zlib.deflateRawSync(Buffer.from(s), { finishFlush: zlib.constants.Z_SYNC_FLUSH }).subarray(0, -4);

const TEXTS = ['', 'a', 'seven..', 'eight...', 'nine.....', 'x'.repeat(31), 'y'.repeat(32), 'z'.repeat(33), 'p'.repeat(124), 'q'.repeat(125), 'r'.repeat(126), 's'.repeat(127), 'é', 'ÿ'.repeat(62), '日本語', 'ascii then é', '😀'.repeat(31), '😀'.repeat(40), 't'.repeat(4096), 'u'.repeat(4097), 'v'.repeat(9000)];
const BINARIES = [0, 1, 7, 8, 9, 125, 126, 4096, 4097, 9000].map((n) => Buffer.from(Array.from({ length: n }, (_, i) => (i * 37 + n) & 255)));

export const scenarios = {
  // Every size and kind of message between the ways the parser and the
  // hand-over treat them, twice over, with a fragmented one, a Ping and a Pong.
  async everyKind(engine, secure) {
    const s = serve(engine, options(secure), {});
    const c = await connect(s.port, { secure });
    await c.opened();
    const all = [];
    for (let i = 0; i < Math.max(TEXTS.length, BINARIES.length); i++) {
      if (i < TEXTS.length) all.push(text(TEXTS[i]));
      if (i < BINARIES.length) all.push(frame(OP.BINARY, BINARIES[i]));
      if (i === 5) all.push(frame(OP.PING, 'one'), frame(OP.PONG, 'nobody asked'));
      if (i === 7) all.push(frame(OP.TEXT, 'fragm', { fin: false }), frame(OP.PING, 'between'), frame(OP.CONT, 'ented'));
    }
    c.send(all);
    c.send(all, text('end'));
    await c.until(() => c.frames.at(-1)?.payload.toString() === 'end', 'the last echo');
    return done(s, c);
  },
  async many(engine, secure) {
    const s = serve(engine, options(secure), {});
    const c = await connect(s.port, { secure, early: Array.from({ length: 70 }, (_, i) => text(`early ${i}`)) });
    await c.opened();
    c.send(Array.from({ length: 1000 }, (_, i) => (i % 7 === 3 ? frame(OP.BINARY, Buffer.from([i & 255, i >> 8])) : text(`message ${i}`))));
    await c.until(() => c.frames.length === 1070, 'every echo');
    return done(s, c);
  },
  // The handler closes its socket at the fifth of ten messages: a reply before
  // that goes out, the five behind are not delivered, a Ping is not answered.
  async closedByItsHandler(engine, secure) {
    let n = 0;
    const s = serve(engine, options(secure), {
      message(wsId, data) {
        engine.wsSend(wsId, `re ${data}`, false);
        if (++n === 5) engine.wsClose(wsId, 4001, 'enough');
        if (n >= 5) engine.wsSend(wsId, 'too late', false);
      },
    });
    const c = await connect(s.port, { secure });
    await c.opened();
    c.send(Array.from({ length: 10 }, (_, i) => text(`m${i}`)), frame(OP.PING, 'late'), text('behind'));
    await c.gone();
    return done(s, c);
  },
  // The same with a message behind it that is handed over by itself: one too
  // long to be kept, and one the engine put together from fragments and gives
  // away without a copy.
  async closedInFrontOfALongOne(engine, secure) {
    const out = {};
    for (const [name, long] of Object.entries({
      long: [text('l'.repeat(9000))],
      fragments: [frame(OP.BINARY, Buffer.alloc(20000, 1), { fin: false }), frame(OP.CONT, Buffer.alloc(20000, 2))],
    })) {
      for (const at of ['m1', 'nobody']) {
        const s = serve(engine, options(secure), {
          message(wsId, data) {
            if (data === at) return engine.wsClose(wsId, 4003, '');
            engine.wsSend(wsId, typeof data === 'string' ? data : 'binary', false);
          },
        });
        const c = await connect(s.port, { secure });
        await c.opened();
        c.send(text('m0'), text('m1'), long, text('m2'), text('m3'));
        if (at === 'm1') await c.gone();
        else await c.until(() => c.frames.length === 5, 'every reply');
        out[`${name}, closed by ${at}`] = done(s, c);
      }
    }
    return out;
  },
  // The whole server is closed by the handler of a message.
  async serverClosedByAHandler(engine, secure) {
    let n = 0;
    const s = serve(engine, options(secure), { message: () => ++n === 3 && s.close() });
    const c = await connect(s.port, { secure });
    await c.opened();
    c.send(Array.from({ length: 6 }, (_, i) => text(`m${i}`)));
    await c.gone();
    return done(s, c);
  },
  async closedWithoutAnOnWsClose(engine, secure) {
    let n = 0;
    const s = serve(engine, options(secure), { noClose: true, message: (wsId) => ++n === 2 && engine.wsClose(wsId, 1000, '') });
    const c = await connect(s.port, { secure });
    await c.opened();
    c.send(Array.from({ length: 6 }, (_, i) => text(`m${i}`)));
    await c.gone();
    return done(s, c);
  },
  async handlersThatThrow(engine, secure) {
    const s = serve(engine, options(secure), {
      message(wsId, data) {
        if (data === 'm2') throw new Error('thrown by m2');
        if (data === 'm4') throw 'a string from m4';
        engine.wsSend(wsId, data, false);
      },
    });
    const c = await connect(s.port, { secure });
    await c.opened();
    c.send(Array.from({ length: 6 }, (_, i) => text(`m${i}`)));
    await c.until(() => c.frames.length === 4, 'the echoes');
    return done(s, c);
  },
  // What is wrong with a frame comes after the messages in front of it, and
  // nothing behind it is delivered.
  async violations(engine, secure) {
    const bad = {
      rsv: frame(OP.TEXT, 'x', { rsv1: true }),
      rsv2: frame(OP.TEXT, 'x', { rsv2: true }),
      unmasked: frame(OP.TEXT, 'x', { masked: false }),
      opcode: frame(3, 'x'),
      continuation: frame(OP.CONT, 'x'),
      notUtf8: text(Buffer.from([0x61, 0xff, 0x62])),
      cutUtf8: text(Buffer.from([0x61, 0xe2, 0x82])),
      surrogate: text(Buffer.from([0xed, 0xa0, 0x80])),
      tooBig: text('b'.repeat(1001)),
      tooBigShort: text('b'.repeat(101)),
      newMessageInside: Buffer.concat([frame(OP.TEXT, 'x', { fin: false }), text('y')]),
      ping: frame(OP.PING, 'p'.repeat(126)),
    };
    const out = {};
    for (const [name, wrong] of Object.entries(bad)) {
      const s = serve(engine, options(secure, { wsMaxMessageSize: name === 'tooBigShort' ? 100 : 1000 }), {});
      const c = await connect(s.port, { secure });
      await c.opened();
      c.send(text('one'), text('two'), wrong, text('three'), frame(OP.PING, 'late'));
      await c.gone();
      out[name] = done(s, c);
    }
    return out;
  },
  async clientCloses(engine, secure) {
    const s = serve(engine, options(secure), {});
    const c = await connect(s.port, { secure });
    await c.opened();
    c.send(text('one'), text('two'), closeFrame(1001), text('three'));
    await c.gone();
    return done(s, c);
  },
  // What handlers queue runs when the read is through, and everything the
  // handlers of a read do comes before it.
  async whatHandlersQueue(engine, secure) {
    const s = serve(engine, options(secure), {
      message(wsId, data, _isBinary, { log }) {
        process.nextTick(() => log.push(['nextTick', data]));
        Promise.resolve().then(() => {
          log.push(['microtask', data]);
          engine.wsSend(wsId, `later ${data}`, false);
        });
        engine.wsSend(wsId, `now ${data}`, false);
      },
    });
    const c = await connect(s.port, { secure });
    await c.opened();
    c.send(text('a'), text('b'), text('c'));
    await c.until(() => c.frames.length === 6, 'six replies');
    return done(s, c);
  },
  async howItIsCalled(engine, secure) {
    const s = serve(engine, options(secure), {
      message: (wsId, _data, _isBinary, { log, count, self }) => {
        log.push(['called', count, self === globalThis]);
        engine.wsSend(wsId, 'ok', false);
      },
    });
    const c = await connect(s.port, { secure });
    await c.opened();
    c.send(text('a'), frame(OP.BINARY, 'b'), text('c'));
    await c.until(() => c.frames.length === 3, 'three replies');
    return done(s, c);
  },
  // Socket 0 is in the middle of its messages when a handler answers the
  // handshake of socket 1, which had frames behind it: those are delivered
  // there and then, and the handler of one of them closes socket 0.
  async oneReadInsideAnother(engine, secure) {
    const s = serve(engine, options(secure), {
      request(reqId, _path, parked) {
        if (s.ids.length === 0) return false;
        parked.push(reqId);
        return true;
      },
      message(wsId, data, _isBinary, { parked, ids, log }) {
        engine.wsSend(wsId, `re ${data}`, false);
        if (data === 'answer') {
          log.push(['answering']);
          engine.upgradeToWebSocket(parked.pop());
          log.push(['answered']);
        }
        if (data === 'close the other') engine.wsClose(ids[0], 4002, '');
      },
    });
    const a = await connect(s.port, { secure });
    await a.opened();
    const b = await connect(s.port, { secure, early: [text('b1'), text('close the other'), text('b3'), text('b4')] });
    await new Promise((resolve) => setTimeout(resolve, 150));
    a.send(text('a1'), text('answer'), text('a3'), text('a4'));
    await a.gone();
    await b.until(() => b.frames.length === 4, 'the replies to the second socket');
    const out = { ...done(s, a), other: wire(b) };
    b.socket.destroy();
    return out;
  },
  // Each message goes to two sockets, in the middle of messages of either.
  async sendsToAnotherSocket(engine, secure) {
    const s = serve(engine, options(secure), {
      message: (_wsId, data, _isBinary, { ids }) => ids.forEach((id, i) => engine.wsSend(id, `${i} ${data}`, false)),
    });
    const a = await connect(s.port, { secure });
    await a.opened();
    const b = await connect(s.port, { secure });
    await b.opened();
    a.send(text('m0'), text('m1'), frame(OP.PING, 'p'), text('m2'));
    await a.until(() => a.frames.length === 4, 'the replies to the first');
    await b.until(() => b.frames.length === 3, 'the replies to the second');
    // One after the other: a server that closes ends its sockets in no
    // particular order.
    b.socket.destroy();
    await s.noticed(1);
    return { ...done(s, a), other: wire(b) };
  },
  // A binary message the engine had to buffer (it arrives over many reads)
  // among short ones that arrive with its ends.
  async aLargeOneAmongThem(engine, secure) {
    const s = serve(engine, options(secure), {});
    const c = await connect(s.port, { secure });
    await c.opened();
    const large = frame(OP.BINARY, Buffer.alloc(300000, 7));
    c.send(text('a'), text('b'), large.subarray(0, 1000));
    await c.until(() => c.frames.length === 2, 'the first replies');
    c.send(large.subarray(1000), text('c'), text('d'));
    await c.until(() => c.frames.length === 5, 'all replies');
    return done(s, c);
  },
  async compressed(engine, secure) {
    const extra = `Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; server_no_context_takeover${CRLF}`;
    const out = {};
    const z = (s) => frame(OP.TEXT, deflated(s), { rsv1: true });
    for (const [name, wrong] of Object.entries({
      good: z('fine'),
      notDeflate: frame(OP.TEXT, Buffer.from([0xff, 0xff, 0xff]), { rsv1: true }),
      notUtf8: frame(OP.TEXT, deflated(Buffer.from([0x61, 0xff])), { rsv1: true }),
      bomb: z('0'.repeat(60000)),
    })) {
      const s = serve(engine, options(secure, { wsMaxMessageSize: 20000, wsDeflate: { threshold: 16 } }), {});
      const c = await connect(s.port, { secure, extra });
      await c.opened();
      c.send(z('one'), text('two'), z('three '.repeat(20)), wrong, z('four'), frame(OP.PING, 'ping'), text('five'));
      if (name === 'good') await c.until(() => c.frames.length === 7, 'all replies');
      else await c.gone();
      out[name] = { log: s.log, frames: c.frames.map((f) => [f.op, f.rsv1, f.rsv1 ? digest(zlib.inflateRawSync(Buffer.concat([f.payload, Buffer.from([0, 0, 0xff, 0xff])]), { finishFlush: zlib.constants.Z_SYNC_FLUSH })) : digest(f.payload)]) };
      c.socket.destroy();
      s.close();
    }
    return out;
  },
};

function options(secure, more = {}) {
  return secure ? { ...more, ssl: sslInlineOptions() } : more;
}

function done(server, client) {
  client.socket.destroy();
  server.close();
  return { log: server.log, frames: wire(client) };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const engine = await loadEngine();
  const out = {};
  for (const secure of [false, true]) {
    for (const [name, run] of Object.entries(scenarios)) {
      if (secure && !engine.probe().capabilities.tls) continue;
      out[secure ? `${name}, TLS` : name] = await run(engine, secure);
    }
  }
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
}
