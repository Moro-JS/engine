// A QUIC v1 client for the tests: RFC 9000, 9001 and the TLS 1.3 handshake
// (RFC 8446) on node:crypto and node:dgram, nothing else.
//
// It is here for two reasons. It shares no code with what it tests - the
// engine's QUIC is ngtcp2's - so that the two agreeing means something; and it
// does as it is told: any frame can be put in any packet (send()), datagrams
// can be lost on purpose in either direction (lose), the socket can be changed
// under the connection (rebind()), keys can be updated and tokens replayed.
//
// It is not a client for anything but a test on the loopback interface: it
// does not verify certificates, its loss recovery is "send again after a
// while", and its congestion control is a fixed window.

import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { EventEmitter } from 'node:events';

const { createHmac, createHash, createCipheriv, createDecipheriv } = crypto;

// ---- bytes ------------------------------------------------------------------

export function varint(v) {
  const n = BigInt(v);
  if (n < 64n) return Buffer.from([Number(n)]);
  if (n < 16384n) {
    const b = Buffer.alloc(2);
    b.writeUInt16BE(Number(n) | 0x4000);
    return b;
  }
  if (n < 1n << 30n) {
    const b = Buffer.alloc(4);
    b.writeUInt32BE((Number(n) | 0x80000000) >>> 0);
    return b;
  }
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(n | (3n << 62n));
  return b;
}

/** Reads QUIC's encodings from a buffer, in order. */
export class Reader {
  constructor(buf) {
    this.buf = buf;
    this.at = 0;
  }
  get left() {
    return this.buf.length - this.at;
  }
  u8() {
    if (this.left < 1) throw new RangeError('out of bytes');
    return this.buf[this.at++];
  }
  u16() {
    return (this.u8() << 8) | this.u8();
  }
  u24() {
    return (this.u8() << 16) | this.u16();
  }
  u32() {
    return this.u16() * 65536 + this.u16();
  }
  bytes(n) {
    if (this.left < n) throw new RangeError('out of bytes');
    const b = this.buf.subarray(this.at, this.at + n);
    this.at += n;
    return b;
  }
  rest() {
    return this.bytes(this.left);
  }
  varint() {
    const size = 1 << (this.buf[this.at] >> 6);
    const b = this.bytes(size);
    let v = BigInt(b[0] & 0x3f);
    for (let i = 1; i < size; i++) v = (v << 8n) | BigInt(b[i]);
    return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
  }
}

const u16 = v => Buffer.from([v >> 8, v & 0xff]);
const u24 = v => Buffer.from([v >> 16, (v >> 8) & 0xff, v & 0xff]);
const vec8 = b => Buffer.concat([Buffer.from([b.length]), b]);
const vec16 = b => Buffer.concat([u16(b.length), b]);
const cat = (...parts) => Buffer.concat(parts);

// ---- the key schedule -------------------------------------------------------

const hmac = (hash, key, data) => createHmac(hash, key).update(data).digest();
function expand(hash, prk, info, len) {
  let out = Buffer.alloc(0);
  let t = Buffer.alloc(0);
  for (let i = 1; out.length < len; i++) {
    t = hmac(hash, prk, cat(t, info, Buffer.from([i])));
    out = cat(out, t);
  }
  return out.subarray(0, len);
}
const label = (hash, secret, name, context, len) =>
  expand(hash, secret, cat(u16(len), vec8(Buffer.from(`tls13 ${name}`)), vec8(context)), len);

const SUITES = {
  0x1301: { name: 'aes-128-gcm', key: 16, hash: 'sha256', size: 32, hp: 'aes-128-ecb' },
  0x1302: { name: 'aes-256-gcm', key: 32, hash: 'sha384', size: 48, hp: 'aes-256-ecb' },
  0x1303: { name: 'chacha20-poly1305', key: 32, hash: 'sha256', size: 32, hp: null },
};
export const CIPHERS = { aes128: 0x1301, aes256: 0x1302, chacha20: 0x1303 };

// What version 2 (RFC 9369) does differently: the salt, the labels, the types
// of long packets and the Retry key.
export const V2 = 0x6b3343cf;
const VERSIONS = {
  1: {
    salt: '38762cf7f55934b34d179ae6a4c80cadccbb7f0a',
    prefix: 'quic',
    types: { initial: 0, handshake: 2, retry: 3 },
    retry: ['be0c690b9f66575a1d766b54e368c84e', '461599d35d632bf2239825bb'],
  },
  [V2]: {
    salt: '0dede3def700a6db819381be6e269dcbf9bd2ed9',
    prefix: 'quicv2',
    types: { initial: 1, handshake: 3, retry: 0 },
    retry: ['8fb4b01b56ac48e260fbcbcead7ccc92', 'd86969bc2d7c6d9990efb04a'],
  },
};

class PacketKeys {
  constructor(v, suite, secret, hp = null) {
    this.v = v;
    this.suite = suite;
    this.secret = secret;
    const none = Buffer.alloc(0);
    this.key = label(suite.hash, secret, `${v.prefix} key`, none, suite.key);
    this.iv = label(suite.hash, secret, `${v.prefix} iv`, none, 12);
    this.hp = hp ?? label(suite.hash, secret, `${v.prefix} hp`, none, suite.key);
  }
  next() {
    return new PacketKeys(this.v, this.suite, label(this.suite.hash, this.secret, `${this.v.prefix} ku`, Buffer.alloc(0), this.suite.size), this.hp);
  }
  nonce(pn) {
    const n = Buffer.from(this.iv);
    let v = BigInt(pn);
    for (let i = 11; v > 0n; i--, v >>= 8n) n[i] ^= Number(v & 0xffn);
    return n;
  }
  seal(pn, aad, plain) {
    const c = createCipheriv(this.suite.name, this.key, this.nonce(pn), { authTagLength: 16 });
    c.setAAD(aad, { plaintextLength: plain.length });
    return cat(c.update(plain), c.final(), c.getAuthTag());
  }
  open(pn, aad, sealed) {
    const d = createDecipheriv(this.suite.name, this.key, this.nonce(pn), { authTagLength: 16 });
    const n = sealed.length - 16;
    d.setAAD(aad, { plaintextLength: n });
    d.setAuthTag(sealed.subarray(n));
    return cat(d.update(sealed.subarray(0, n)), d.final());
  }
  mask(sample) {
    if (this.suite.hp) {
      const c = createCipheriv(this.suite.hp, this.hp, null);
      c.setAutoPadding(false);
      return c.update(sample);
    }
    return createCipheriv('chacha20', this.hp, sample).update(Buffer.alloc(5));
  }
}

function initialKeys(v, dcid) {
  const secret = hmac('sha256', Buffer.from(v.salt, 'hex'), dcid);
  const none = Buffer.alloc(0);
  return {
    tx: new PacketKeys(v, SUITES[0x1301], label('sha256', secret, 'client in', none, 32)),
    rx: new PacketKeys(v, SUITES[0x1301], label('sha256', secret, 'server in', none, 32)),
  };
}

// ---- frames -----------------------------------------------------------------

export const frame = {
  padding: n => Buffer.alloc(n),
  ping: () => Buffer.from([0x01]),
  crypto: (offset, data) => cat(varint(0x06), varint(offset), varint(data.length), data),
  stream: (id, offset, data, fin = false) =>
    cat(varint(0x08 | 0x04 | 0x02 | (fin ? 1 : 0)), varint(id), varint(offset), varint(data.length), data),
  resetStream: (id, code, finalSize) => cat(varint(0x04), varint(id), varint(code), varint(finalSize)),
  stopSending: (id, code) => cat(varint(0x05), varint(id), varint(code)),
  maxData: v => cat(varint(0x10), varint(v)),
  maxStreamData: (id, v) => cat(varint(0x11), varint(id), varint(v)),
  maxStreams: (v, uni = false) => cat(varint(uni ? 0x13 : 0x12), varint(v)),
  newConnectionId: (seq, retirePriorTo, id, token) =>
    cat(varint(0x18), varint(seq), varint(retirePriorTo), vec8(id), token),
  retireConnectionId: seq => cat(varint(0x19), varint(seq)),
  pathChallenge: data => cat(varint(0x1a), data),
  pathResponse: data => cat(varint(0x1b), data),
  close: (code, app = true, reason = '') =>
    app
      ? cat(varint(0x1d), varint(code), varint(reason.length), Buffer.from(reason))
      : cat(varint(0x1c), varint(code), varint(0), varint(reason.length), Buffer.from(reason)),
};

export const TP = {
  maxIdleTimeout: 0x01,
  maxUdpPayloadSize: 0x03,
  maxData: 0x04,
  maxStreamDataBidiLocal: 0x05,
  maxStreamDataBidiRemote: 0x06,
  maxStreamDataUni: 0x07,
  maxStreamsBidi: 0x08,
  maxStreamsUni: 0x09,
  activeConnectionIdLimit: 0x0e,
  initialScid: 0x0f,
};

// ---- the client -------------------------------------------------------------

const INITIAL = 0;
const HANDSHAKE = 1;
const APP = 2;

// Bytes of a connection that may be on their way without an acknowledgment:
// at first, and at the least once some were late (_tick).
const MOST_UNDER_WAY = 256 * 1024;
const LEAST_UNDER_WAY = 8 * 1200;
// Half of what a test has (T in the suites): a client that nobody answers says
// so, and the test does not end as one that ran out of time.
const CONNECT_LIMIT = Number(process.env.MORO_TEST_LIMIT_MS ?? 30000) / 2;

class Space {
  constructor() {
    this.keys = null;
    this.next = 0; // packet number
    this.largest = -1; // ...received
    this.seen = new Set();
    this.ackDue = false;
    this.cryptoOut = 0;
    this.cryptoIn = 0;
    this.cryptoParts = new Map();
    this.sent = new Map(); // pn -> {frames, size, at}
    this.queue = []; // frames to go
  }
}

/** A stream as the client sees it: write(), and what came back. */
export class QuicStream extends EventEmitter {
  constructor(conn, id) {
    super();
    this.conn = conn;
    this.id = id;
    this.sendOffset = 0;
    this.pending = []; // {data, fin} behind flow control
    this.maxSend = 0;
    this.recvOffset = 0;
    this.parts = new Map();
    this.chunks = [];
    this.ended = false;
    this.resetCode = null;
    this.stopCode = null;
    this.granted = 0;
    this.done = new Promise(resolve => (this._finish = resolve));
  }
  /** Queues data; `fin` ends our side. Sent by the connection's next flush. */
  write(data, fin = false) {
    this.pending.push({ data: Buffer.from(data ?? []), fin });
    this.conn._pump(this);
    this.conn.flush();
    return this;
  }
  end(data) {
    return this.write(data, true);
  }
  reset(code) {
    this.pending.length = 0;
    this.conn.send(frame.resetStream(this.id, code, this.sendOffset));
  }
  stop(code) {
    this.conn.send(frame.stopSending(this.id, code));
  }
  get data() {
    return Buffer.concat(this.chunks);
  }
  _receive(offset, data, fin) {
    if (fin) this.finalSize = offset + data.length;
    // (Sent again it may be cut into smaller pieces. The longer one is kept: it
    // was acknowledged, so what is missing from the shorter need not come.)
    const more = data.length > (this.parts.get(offset)?.length ?? -1);
    if (more && (offset + data.length > this.recvOffset || (data.length === 0 && fin))) this.parts.set(offset, data);
    for (;;) {
      let moved = false;
      for (const [at, part] of this.parts) {
        if (at > this.recvOffset) continue;
        this.parts.delete(at);
        const fresh = part.subarray(Math.max(0, this.recvOffset - at));
        if (fresh.length > 0) {
          this.recvOffset += fresh.length;
          this.chunks.push(fresh);
          this.conn._consumed(this, fresh.length);
          this.emit('data', fresh);
        }
        moved = true;
      }
      if (!moved) break;
    }
    if (this.finalSize === this.recvOffset && !this.ended) {
      this.ended = true;
      this.emit('end');
      this._finish({ data: this.data, reset: null });
    }
  }
  _reset(code) {
    this.resetCode = code;
    this.emit('reset', code);
    this._finish({ data: this.data, reset: code });
  }
}

export class QuicClient extends EventEmitter {
  /**
   * Options: host, port, alpn (['h3']), cipher (CIPHERS.*), version,
   * transportParams ({id: number|Buffer|null}), window / streamWindow (what the
   * server may send ahead of being read), autoWindow (false: windows are only
   * opened by hand), token (for the first packet), lose ({in, out}: functions
   * (n, datagram) -> boolean), cidLength, cert / key (client certificate),
   * session (from a previous connection's .session), idleMs, wire (a function
   * (datagram, send) in front of the socket: to delay, repeat or reorder).
   */
  constructor(options = {}) {
    super();
    this.setMaxListeners(0);
    this.o = { host: '127.0.0.1', alpn: ['h3'], cipher: CIPHERS.aes128, version: 1, window: 1 << 20, streamWindow: 1 << 20, autoWindow: true, cidLength: 8, ...options };
    this.spaces = [new Space(), new Space(), new Space()];
    this.streams = new Map();
    this.opened = [0, 0]; // bidi, uni
    this.maxStreams = [0, 0];
    this.peerStreams = [];
    this.maxData = 0;
    this.sentData = 0;
    this.receivedData = 0;
    this.windowEdge = this.o.window;
    this.inflight = 0;
    this.room = MOST_UNDER_WAY;
    this.rtt = 0; // what an acknowledgment takes, in ms
    this.patience = 1;
    this.slowedAt = 0;
    this.scid = crypto.randomBytes(this.o.cidLength);
    this.scids = [this.scid]; // every id of ours the server may use
    this.retired = new Set(); // ...and which of them it is done with, by number
    this.originalDcid = crypto.randomBytes(8);
    this.dcid = this.originalDcid;
    this.dcids = []; // {seq, id, token}
    this.dcidSeq = 0;
    this.given = new Set([0]); // every one the server has given us, by number
    this.tokens = []; // NEW_TOKEN
    this.token = this.o.token ?? Buffer.alloc(0);
    this.transcript = [];
    this.handshakeDone = false;
    this.confirmed = false;
    this.alpn = null;
    this.keyPhase = 0;
    this.closedWith = null;
    this.datagramsIn = 0;
    this.datagramsOut = 0;
    this.bytesIn = 0;
    this.bytesOut = 0;
    this.pathChallenges = [];
    this.versionsOffered = null;
    this.retried = false;
    this.closed = new Promise(resolve => (this._closed = resolve));
    this.ready = new Promise((resolve, reject) => {
      this._ready = resolve;
      this._failed = reject;
    });
    this.ready.catch(() => {});
    this.v = VERSIONS[this.o.version] ?? VERSIONS[1]; // (a version nobody has is written like version 1)
    this.spaces[INITIAL].keys = initialKeys(this.v, this.dcid);
  }

  /** Those that are not closed. A test that ran out of time leaves its own
   *  behind: destroyAll() after each keeps them out of the next. */
  static live = new Set();
  static destroyAll() {
    for (const c of QuicClient.live) c.destroy();
  }

  static connect(options) {
    return new QuicClient(options).open();
  }

  /** Starts the connection, and waits for it as long as a test can. Resolves
   *  to this client - or to another one that took its place (_giveUp). */
  async open(limit = CONNECT_LIMIT) {
    await this.start();
    const timer = setTimeout(() => this._giveUp(limit), limit);
    try {
      await this.ready;
    } catch (err) {
      if (this.next === undefined) throw err;
      return this.next;
    } finally {
      clearTimeout(timer);
    }
    return this;
  }

  // No handshake in the time there is for one. On Windows it has happened, to
  // one client in some hundred thousand, that it heard nothing at all, and which
  // end was deaf nobody could tell afterwards. So that is found out here: whether
  // this socket hears another one, and whether the server answers another client.
  // If it does, the test goes on with that client, and the run has a warning. A
  // server that answers nobody fails the test.
  async _giveUp(limit) {
    let what = `no handshake in ${limit} ms, port ${this.port} to ${this.o.port}: ${this.datagramsOut} datagrams sent, ${this.datagramsIn} received`;
    if (this.datagramsIn === 0 && limit === CONNECT_LIMIT) {
      const hears = await this._hears();
      this.next = await new this.constructor(this.o).open(limit / 5).catch(() => undefined);
      what += `; its socket ${hears ? 'hears' : 'does not hear'} another one, the next client was ${this.next ? '' : 'not '}answered`;
      if (this.next) console.log(`${process.env.GITHUB_ACTIONS ? '::warning title=an HTTP/3 client heard nothing::' : ''}${what}`);
    }
    this._end({ local: true, error: what });
  }
  _hears() {
    const other = dgram.createSocket(this.o.host.includes(':') ? 'udp6' : 'udp4');
    return new Promise(resolve => {
      this.socket.once('message', () => resolve(true));
      setTimeout(resolve, 500, false);
      this.socket.disconnect(); // (connected, it hears its server only)
      other.send('?', this.port, this.o.host, () => {});
    }).finally(() => other.close());
  }

  async start() {
    QuicClient.live.add(this);
    this.socket = await this._socket();
    this._clientHello();
    this.timer = setInterval(() => this._tick(), 25);
    this.flush();
  }

  async _socket() {
    const v6 = this.o.host.includes(':');
    for (;;) {
      const s = dgram.createSocket(v6 ? 'udp6' : 'udp4');
      s.on('error', () => {});
      s.on('message', m => this._datagram(m));
      const done = act => new Promise((resolve, reject) => (s.once('error', reject), act(resolve)));
      // On the loopback address itself, and never on the server's own port.
      // Windows gives a socket on every address the port of one that is on
      // 127.0.0.1 only (and the other way round), and what is sent to
      // 127.0.0.1 is then the other's: a client that was given the number of
      // its server, one in some thousands, never heard an answer.
      if (/^(127\.|::1$)/.test(this.o.host)) await done(ok => s.bind(0, v6 ? '::1' : '127.0.0.1', ok));
      // Connected: a send is then made at once, not after a name lookup, and
      // the last packet of a connection leaves before its socket is closed.
      await done(ok => s.connect(this.o.port, this.o.host, ok));
      this.port = s.address().port;
      if (this.port !== this.o.port) return s;
      s.close();
    }
  }

  /** The same connection from another port, as after a NAT forgot about it. */
  async rebind({ newId = false } = {}) {
    const old = this.socket;
    this.socket = await this._socket();
    old.close();
    if (newId && this.dcids.length > 0) {
      const next = this.dcids.shift();
      const old = this.dcidSeq;
      this.dcid = next.id;
      this.dcidSeq = next.seq;
      this.send(frame.retireConnectionId(old)); // (in a packet with the new one on it: 19.16)
    }
  }

  // ---- sending ----

  /** Any frames at all, in the next packet of a level. */
  send(frames, level = this.handshakeDone ? APP : this.spaces[HANDSHAKE].keys ? HANDSHAKE : INITIAL) {
    this.spaces[level].queue.push(...(Array.isArray(frames) ? frames : [frames]));
    this.flush();
  }

  openBidi() {
    return this._open(0);
  }
  openUni() {
    return this._open(1);
  }
  _open(kind) {
    const id = this.opened[kind]++ * 4 + (kind === 1 ? 2 : 0);
    const st = new QuicStream(this, id);
    st.maxSend = kind === 1 ? this.peerParam(TP.maxStreamDataUni) : this.peerParam(TP.maxStreamDataBidiRemote);
    st.granted = this.o.streamWindow;
    this.streams.set(id, st);
    return st;
  }
  /** Whether another stream may be opened within what the server allows. */
  canOpen(kind = 0) {
    return this.opened[kind] < this.maxStreams[kind];
  }
  peerParam(id) {
    const v = this.peerParams?.get(id);
    return v && v.length > 0 ? Number(new Reader(v).varint()) : 0;
  }

  // Moves what a stream has waiting into frames, as far as the windows go.
  _pump(st) {
    while (st.pending.length > 0) {
      const p = st.pending[0];
      const room = Math.min(st.maxSend - st.sendOffset, this.maxData - this.sentData, 1100);
      if (p.data.length > 0 && room <= 0) return;
      const take = p.data.subarray(0, Math.max(0, room));
      const last = take.length === p.data.length;
      this.spaces[APP].queue.push(frame.stream(st.id, st.sendOffset, take, p.fin && last));
      st.sendOffset += take.length;
      this.sentData += take.length;
      if (last) st.pending.shift();
      else p.data = p.data.subarray(take.length);
    }
  }

  _ackFrame(space) {
    const seen = [...space.seen].sort((a, b) => b - a);
    const ranges = [];
    for (const pn of seen) {
      const r = ranges[ranges.length - 1];
      if (r && r[1] - 1 === pn) r[1] = pn;
      else ranges.push([pn, pn]);
    }
    const out = [varint(0x02), varint(ranges[0][0]), varint(0), varint(Math.min(ranges.length, 32) - 1), varint(ranges[0][0] - ranges[0][1])];
    for (let i = 1; i < Math.min(ranges.length, 32); i++) {
      out.push(varint(ranges[i - 1][1] - ranges[i][0] - 2), varint(ranges[i][0] - ranges[i][1]));
    }
    return Buffer.concat(out);
  }

  flush() {
    if (this.closedWith || !this.socket) return;
    for (;;) {
      const packets = [];
      let size = 0;
      for (const level of [INITIAL, HANDSHAKE, APP]) {
        const space = this.spaces[level];
        if (!space.keys || (level === APP && !this.appKeys)) continue;
        const frames = [];
        let n = 0;
        if (space.ackDue && !this.o.noAcks) {
          const a = this._ackFrame(space);
          frames.push(a);
          n += a.length;
          space.ackDue = false;
        }
        const sent = [];
        while (space.queue.length > 0 && (n === 0 || size + n + space.queue[0].length <= 1200 - 80) && (level !== APP || this.inflight < this.room)) {
          const f = space.queue.shift();
          frames.push(f);
          sent.push(f);
          n += f.length;
          if (size + n > 1200 - 80) break;
        }
        if (frames.length === 0) continue;
        const p = this._packet(level, Buffer.concat(frames), sent);
        packets.push(p);
        size += p.length;
        if (size > 1000) break;
      }
      if (packets.length === 0) return;
      let datagram = Buffer.concat(packets);
      // A datagram that holds an Initial is at least 1200 bytes long. (Bytes
      // that are no packet follow the last one: a receiver ignores them.)
      if ((datagram[0] & 0xf0) === (0xc0 | (this.v.types.initial << 4)) && datagram.length < 1200) datagram = cat(datagram, Buffer.alloc(1200 - datagram.length));
      this._transmit(datagram);
    }
  }
  _transmit(datagram) {
    const n = this.datagramsOut++;
    this.bytesOut += datagram.length;
    if (this.o.lose?.out?.(n, datagram)) return;
    if (this.o.wire) this.o.wire(datagram, d => this.raw(d));
    else this.raw(datagram);
  }

  /** A datagram as it is, on the connection's socket. */
  raw(datagram) {
    try {
      this.socket.send(datagram, () => {});
    } catch {
      // closed meanwhile
    }
  }

  _packet(level, payload, frames) {
    const space = this.spaces[level];
    const pn = space.next++;
    const pnBytes = Buffer.alloc(4);
    pnBytes.writeUInt32BE(pn >>> 0);
    if (payload.length < 4) payload = cat(payload, Buffer.alloc(4)); // enough for the sample
    let head;
    if (level === APP) {
      head = cat(Buffer.from([0x40 | (this.keyPhase << 2) | 3]), this.dcid, pnBytes);
    } else {
      const version = Buffer.alloc(4);
      version.writeUInt32BE(this.o.version >>> 0);
      head = cat(
        Buffer.from([0xc0 | ((level === INITIAL ? this.v.types.initial : this.v.types.handshake) << 4) | 3]),
        version,
        vec8(this.dcid),
        vec8(this.scid),
        level === INITIAL ? cat(varint(this.token.length), this.token) : Buffer.alloc(0),
        varint(4 + payload.length + 16),
        pnBytes
      );
    }
    const keys = level === APP ? this.appKeys.tx : space.keys.tx;
    const sealed = keys.seal(pn, head, payload);
    const out = cat(head, sealed);
    const at = head.length - 4;
    const mask = keys.mask(out.subarray(at + 4, at + 20));
    out[0] ^= mask[0] & (level === APP ? 0x1f : 0x0f);
    for (let i = 0; i < 4; i++) out[at + i] ^= mask[1 + i];
    if (frames.length > 0) {
      space.sent.set(pn, { frames, size: out.length, at: Date.now() });
      if (level === APP) this.inflight += out.length;
    }
    return out;
  }

  // What has not been acknowledged for a while is sent again. How long that
  // is depends on what an acknowledgment takes, and doubles while none comes;
  // and less is under way at a time. A slow server has the first of it still
  // to read, and the same once more is only more to read: with everything
  // sent again every 200 ms, sixteen uploads to one took 570,000 datagrams
  // where 8,000 do, and never ended.
  _tick() {
    if (this.closedWith) return;
    const now = Date.now();
    const wait = Math.max(this.o.resendMs ?? 200, 3 * this.rtt) * this.patience;
    let late = false;
    for (const [level, space] of this.spaces.entries()) {
      for (const [pn, p] of space.sent) {
        if (now - p.at < wait) continue;
        space.sent.delete(pn);
        if (level === APP) this.inflight -= p.size;
        if (space.keys) space.queue.push(...p.frames);
        late = true;
      }
    }
    if (late && now - this.slowedAt >= wait) {
      this.slowedAt = now;
      this.patience = Math.min(2 * this.patience, 16);
      this.room = Math.max(this.room / 2, LEAST_UNDER_WAY);
    }
    this.flush();
  }

  /** Our keys move to the next generation; the server has to follow. */
  updateKeys() {
    this.appKeys.tx = this.appKeys.tx.next();
    this.appKeys.oldRx = this.appKeys.rx;
    this.appKeys.rx = this.appKeys.rx.next();
    this.keyPhase ^= 1;
  }

  close(code = 0x100, app = true) {
    if (this.closedWith) return;
    const level = this.appKeys ? APP : INITIAL;
    this.spaces[level].queue = [frame.close(code, level === APP && app)];
    this.flush();
    this._end({ local: true, code });
  }
  /** Gone without a word. */
  destroy() {
    this._end({ local: true });
  }
  _end(how) {
    if (this.closedWith) return;
    this.closedWith = how;
    QuicClient.live.delete(this);
    clearInterval(this.timer);
    for (const st of this.streams.values()) st._finish({ data: st.data, reset: st.resetCode, closed: how });
    try {
      this.socket.close();
    } catch {
      // closed already
    }
    this._closed(how);
    this._failed(new Error(`connection closed: ${JSON.stringify(how, (k, v) => (typeof v === 'bigint' ? String(v) : v))}`));
    this.emit('close', how);
  }

  // ---- receiving ----

  _datagram(m) {
    const n = this.datagramsIn++;
    this.bytesIn += m.length;
    if (this.closedWith || this.o.lose?.in?.(n, m)) return;
    let at = 0;
    while (at < m.length && !this.closedWith) {
      const used = this._readPacket(m.subarray(at), m);
      if (used <= 0) break;
      at += used;
    }
    this.flush();
  }

  _readPacket(b, whole) {
    if ((b[0] & 0x80) === 0) {
      this._readShort(b, whole);
      return b.length;
    }
    const r = new Reader(b);
    const first = r.u8();
    const version = r.u32();
    const dcid = r.bytes(r.u8());
    const scid = r.bytes(r.u8());
    if (version === 0) {
      if (this.serverNamed) return b.length; // too late to mean anything (6.2)
      this.versionsOffered = [];
      while (r.left >= 4) this.versionsOffered.push(r.u32());
      this._end({ versionNegotiation: this.versionsOffered, scid });
      return b.length;
    }
    if (!this.scids.some(id => id.equals(dcid))) return b.length;
    const type = (first >> 4) & 3;
    if (type === this.v.types.retry) {
      this._retry(b, scid);
      return b.length;
    }
    const level = type === this.v.types.initial ? INITIAL : HANDSHAKE;
    if (level === INITIAL) r.bytes(r.varint());
    const length = r.varint();
    const end = r.at + length;
    const space = this.spaces[level];
    if (!space.keys) return end; // keys not yet known, or gone
    // From its first packet on the server is called what it calls itself (7.2).
    if (level === INITIAL && !this.serverNamed) {
      this.serverNamed = true;
      this.dcid = Buffer.from(scid);
    }
    const payload = this._open_(space.keys.rx, space, b.subarray(0, end), r.at, 0x0f);
    if (payload) this._frames(payload, level);
    return end;
  }

  _open_(keys, space, packet, at, bits) {
    const b = Buffer.from(packet);
    const mask = keys.mask(b.subarray(at + 4, at + 20));
    b[0] ^= mask[0] & bits;
    const size = (b[0] & 3) + 1;
    let pn = 0;
    for (let i = 0; i < size; i++) {
      b[at + i] ^= mask[1 + i];
      pn = pn * 256 + b[at + i];
    }
    // The full number is the one nearest the next expected (RFC 9000 A.3).
    const window = 2 ** (8 * size);
    const expected = space.largest + 1;
    let full = Math.floor(expected / window) * window + pn;
    if (full <= expected - window / 2) full += window;
    else if (full > expected + window / 2 && full >= window) full -= window;
    let payload;
    try {
      payload = keys.open(full, b.subarray(0, at + size), b.subarray(at + size));
    } catch {
      return null;
    }
    this.lastFirstByte = b[0];
    if (space.seen.has(full)) return null;
    space.seen.add(full);
    space.largest = Math.max(space.largest, full);
    return payload;
  }

  _readShort(b, whole) {
    const at = 1 + this.scid.length;
    if (this.appKeys && b.length >= at + 20) {
      const space = this.spaces[APP];
      let payload = this._open_(this.appKeys.rx, space, b, at, 0x1f);
      if (!payload && this.appKeys.oldRx) payload = this._open_(this.appKeys.oldRx, space, b, at, 0x1f);
      if (!payload) {
        // The server's own key update, if it began one.
        const next = this.appKeys.rx.next();
        payload = this._open_(next, space, b, at, 0x1f);
        if (payload) {
          this.updateKeys();
          this.serverKeyUpdate = true;
        }
      }
      if (payload) return this._frames(payload, APP);
    }
    const tail = whole.subarray(whole.length - 16);
    if (this.resetTokens?.some(t => t.equals(tail))) this._end({ statelessReset: true });
  }

  _retry(b, scid) {
    if (this.retried) return;
    this.retried = true;
    const tag = b.subarray(b.length - 16);
    const pseudo = cat(vec8(this.originalDcid), b.subarray(0, b.length - 16));
    const d = createCipheriv('aes-128-gcm', ...this.v.retry.map(x => Buffer.from(x, 'hex')));
    d.setAAD(pseudo);
    d.final();
    if (!d.getAuthTag().equals(tag)) throw new Error('bad Retry integrity tag');
    const r = new Reader(b);
    r.bytes(5);
    r.bytes(r.u8());
    r.bytes(r.u8());
    this.token = Buffer.from(r.bytes(r.left - 16));
    this.dcid = Buffer.from(scid);
    const space = this.spaces[INITIAL];
    space.keys = initialKeys(this.v, this.dcid);
    for (const p of space.sent.values()) space.queue.push(...p.frames);
    space.sent.clear();
    this.flush();
  }

  _frames(payload, level) {
    const space = this.spaces[level];
    const r = new Reader(payload);
    let eliciting = false;
    while (r.left > 0) {
      const type = r.varint();
      if (type !== 0 && type !== 2 && type !== 3 && type !== 0x1c && type !== 0x1d) eliciting = true;
      switch (type) {
        case 0x00:
          break;
        case 0x01:
          break;
        case 0x02:
        case 0x03: {
          let largest = r.varint();
          r.varint();
          const count = r.varint();
          let low = largest - r.varint();
          this._acked(space, level, low, largest);
          for (let i = 0; i < count; i++) {
            largest = low - r.varint() - 2;
            low = largest - r.varint();
            this._acked(space, level, low, largest);
          }
          if (type === 3) for (let i = 0; i < 3; i++) r.varint();
          break;
        }
        case 0x04: {
          const st = this._stream(r.varint());
          const code = r.varint();
          r.varint();
          st._reset(code);
          break;
        }
        case 0x05: {
          const st = this._stream(r.varint());
          st.stopCode = r.varint();
          st.emit('stop', st.stopCode);
          break;
        }
        case 0x06: {
          const offset = r.varint();
          this._crypto(level, offset, r.bytes(r.varint()));
          break;
        }
        case 0x07: {
          const token = Buffer.from(r.bytes(r.varint()));
          if (this.tokens.some(t => t.equals(token))) break;
          this.tokens.push(token);
          this.emit('token');
          break;
        }
        case 0x10:
          this.maxData = Math.max(this.maxData, r.varint());
          for (const st of this.streams.values()) this._pump(st);
          break;
        case 0x11: {
          const st = this._stream(r.varint());
          st.maxSend = Math.max(st.maxSend, r.varint());
          this._pump(st);
          break;
        }
        case 0x12:
        case 0x13:
          this.maxStreams[type - 0x12] = Math.max(this.maxStreams[type - 0x12], r.varint());
          this.emit('streams');
          break;
        case 0x14:
        case 0x16:
        case 0x17:
          r.varint();
          break;
        case 0x15:
          r.varint();
          r.varint();
          break;
        case 0x18: {
          const seq = r.varint();
          r.varint();
          const id = Buffer.from(r.bytes(r.u8()));
          const token = Buffer.from(r.bytes(16));
          // (Again: it may be in use by now, or retired. It is not a new one.)
          if (this.given.has(seq)) break;
          this.given.add(seq);
          this.dcids.push({ seq, id, token });
          this.resetTokens.push(token);
          break;
        }
        case 0x19: {
          // The server is done with one of ours: it gets another. Once: the
          // frame comes again when our acknowledgement of it was late, and one
          // id more than the server has room for ends the connection (5.1.1).
          const seq = r.varint();
          if (this.retired.has(seq)) break;
          this.retired.add(seq);
          const id = crypto.randomBytes(this.o.cidLength);
          this.scids.push(id);
          space.queue.push(frame.newConnectionId(this.scids.length - 1, 0, id, crypto.randomBytes(16)));
          break;
        }
        case 0x1a: {
          const data = Buffer.from(r.bytes(8));
          this.pathChallenges.push(data);
          if (!this.o.ignorePathChallenge) space.queue.unshift(frame.pathResponse(data));
          break;
        }
        case 0x1b:
          this.emit('pathResponse', Buffer.from(r.bytes(8)));
          break;
        case 0x1c:
        case 0x1d: {
          const code = r.varint();
          if (type === 0x1c) r.varint();
          const reason = r.bytes(r.varint()).toString();
          return this._end({ code, app: type === 0x1d, reason });
        }
        case 0x1e:
          this.confirmed = true;
          this.spaces[INITIAL].keys = this.spaces[HANDSHAKE].keys = null;
          this.emit('confirmed');
          break;
        default:
          if (type >= 0x08 && type <= 0x0f) {
            const id = r.varint();
            const offset = type & 4 ? r.varint() : 0;
            const data = type & 2 ? r.bytes(r.varint()) : r.rest();
            this._stream(id)._receive(offset, Buffer.from(data), (type & 1) !== 0);
            break;
          }
          throw new Error(`frame type 0x${type.toString(16)} from the server`);
      }
    }
    if (eliciting) space.ackDue = true;
  }

  _acked(space, level, low, high) {
    const now = Date.now();
    for (const [pn, p] of space.sent) {
      if (pn >= low && pn <= high) {
        space.sent.delete(pn);
        this.rtt += (now - p.at - this.rtt) / 8;
        this.patience = 1;
        if (level === APP) {
          this.inflight -= p.size;
          this.room = Math.min(this.room + p.size, MOST_UNDER_WAY);
        }
      }
    }
  }

  _stream(id) {
    let st = this.streams.get(id);
    if (!st) {
      st = new QuicStream(this, id);
      st.granted = this.o.streamWindow;
      this.streams.set(id, st);
      this.peerStreams.push(st);
      this.emit('stream', st);
    }
    return st;
  }

  // Bytes were read: the windows are opened by as much, a half at a time.
  _consumed(st, n) {
    this.receivedData += n;
    if (!this.o.autoWindow) return;
    if (this.windowEdge - this.receivedData < this.o.window / 2) {
      this.windowEdge = this.receivedData + this.o.window;
      this.spaces[APP].queue.push(frame.maxData(this.windowEdge));
    }
    if (st.granted - st.recvOffset < this.o.streamWindow / 2 && st.finalSize === undefined) {
      st.granted = st.recvOffset + this.o.streamWindow;
      this.spaces[APP].queue.push(frame.maxStreamData(st.id, st.granted));
    }
  }

  // ---- TLS 1.3 ----

  _transportParams() {
    const p = new Map([
      [TP.maxIdleTimeout, varint(this.o.idleMs ?? 30000)],
      [TP.maxUdpPayloadSize, varint(1472)],
      [TP.maxData, varint(this.o.window)],
      [TP.maxStreamDataBidiLocal, varint(this.o.streamWindow)],
      [TP.maxStreamDataBidiRemote, varint(this.o.streamWindow)],
      [TP.maxStreamDataUni, varint(this.o.streamWindow)],
      [TP.maxStreamsBidi, varint(0)],
      [TP.maxStreamsUni, varint(16)],
      [TP.activeConnectionIdLimit, varint(8)],
      [TP.initialScid, this.scid],
    ]);
    for (const [id, v] of Object.entries(this.o.transportParams ?? {})) {
      if (v === null) p.delete(Number(id));
      else p.set(Number(id), Buffer.isBuffer(v) ? v : varint(v));
    }
    return Buffer.concat([...p].map(([id, v]) => cat(varint(id), varint(v.length), v)));
  }

  _clientHello() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
    this.privateKey = privateKey;
    const share = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
    const ext = (type, body) => cat(u16(type), vec16(body));
    const list = [
      ext(0, vec16(cat(Buffer.from([0]), vec16(Buffer.from(this.o.serverName ?? 'localhost'))))),
      ext(10, vec16(u16(0x001d))),
      ext(13, vec16(Buffer.concat([0x0403, 0x0804, 0x0401, 0x0807, 0x0503, 0x0805, 0x0806].map(u16)))),
      ext(43, vec8(u16(0x0304))),
      ext(45, vec8(Buffer.from([1]))),
      ext(51, vec16(cat(u16(0x001d), vec16(share)))),
    ];
    if (this.o.alpn) list.push(ext(16, vec16(Buffer.concat(this.o.alpn.map(a => vec8(Buffer.from(a)))))));
    if (!this.o.noTransportParams) list.push(ext(57, this._transportParams()));
    const suite = this.o.cipher;
    const session = this.o.session;
    const random = crypto.randomBytes(32);
    const hello = extensions => {
      const body = cat(u16(0x0303), random, vec8(Buffer.alloc(0)), vec16(u16(suite)), vec8(Buffer.from([0])), vec16(Buffer.concat(extensions)));
      return cat(Buffer.from([1]), u24(body.length), body);
    };
    let message;
    if (session) {
      // The binder covers the hello up to itself (RFC 8446 4.2.11.2).
      const s = SUITES[session.suite];
      const age = Buffer.alloc(4);
      age.writeUInt32BE((Date.now() - session.at + session.ageAdd) >>> 0);
      const identity = vec16(cat(vec16(session.ticket), age));
      const withBinder = b => hello([...list, ext(41, cat(identity, vec16(vec8(b))))]);
      const blank = withBinder(Buffer.alloc(s.size));
      const early = hmac(s.hash, Buffer.alloc(s.size), session.psk);
      const none = createHash(s.hash).digest();
      const binderKey = label(s.hash, early, 'res binder', none, s.size);
      const finished = label(s.hash, binderKey, 'finished', Buffer.alloc(0), s.size);
      const truncated = blank.subarray(0, blank.length - (2 + 1 + s.size));
      message = withBinder(hmac(s.hash, finished, createHash(s.hash).update(truncated).digest()));
    } else {
      message = hello(list);
    }
    this.transcript.push(message);
    this._sendCrypto(INITIAL, message);
  }

  _sendCrypto(level, data) {
    const space = this.spaces[level];
    for (let at = 0; at < data.length; at += 1000) {
      const part = data.subarray(at, at + 1000);
      space.queue.push(frame.crypto(space.cryptoOut, part));
      space.cryptoOut += part.length;
    }
  }

  _crypto(level, offset, data) {
    const space = this.spaces[level];
    if (data.length > (space.cryptoParts.get(offset)?.length ?? -1)) space.cryptoParts.set(offset, Buffer.from(data));
    space.cryptoBuffer ??= Buffer.alloc(0);
    for (let moved = true; moved; ) {
      moved = false;
      for (const [at, part] of space.cryptoParts) {
        if (at > space.cryptoIn) continue;
        space.cryptoParts.delete(at);
        const fresh = part.subarray(space.cryptoIn - at);
        space.cryptoIn += Math.max(0, fresh.length);
        space.cryptoBuffer = cat(space.cryptoBuffer, fresh);
        moved = true;
      }
    }
    while (space.cryptoBuffer.length >= 4) {
      const n = 4 + ((space.cryptoBuffer[1] << 16) | (space.cryptoBuffer[2] << 8) | space.cryptoBuffer[3]);
      if (space.cryptoBuffer.length < n) break;
      const message = space.cryptoBuffer.subarray(0, n);
      space.cryptoBuffer = space.cryptoBuffer.subarray(n);
      this._handshake(level, message);
    }
  }

  _hash(...upTo) {
    const h = createHash(this.suite.hash);
    for (const m of upTo.length > 0 ? upTo : this.transcript) h.update(m);
    return h.digest();
  }

  _handshake(level, message) {
    const type = message[0];
    const r = new Reader(message.subarray(4));
    if (type === 4) {
      // NewSessionTicket
      r.u32();
      const ageAdd = r.u32();
      const nonce = r.bytes(r.u8());
      const ticket = Buffer.from(r.bytes(r.u16()));
      const psk = label(this.suite.hash, this.resumption, 'resumption', nonce, this.suite.size);
      this.session = { ticket, ageAdd, psk, suite: this.suiteId, at: Date.now() };
      this.emit('session');
      return;
    }
    if (type === 2) {
      r.u16();
      r.bytes(32);
      r.bytes(r.u8());
      this.suiteId = r.u16();
      this.suite = SUITES[this.suiteId];
      r.u8();
      const ext = new Reader(r.bytes(r.u16()));
      let share = null;
      this.resumed = false;
      while (ext.left > 0) {
        const id = ext.u16();
        const body = new Reader(ext.bytes(ext.u16()));
        if (id === 51) {
          body.u16();
          share = body.bytes(body.u16());
        }
        if (id === 41) this.resumed = true;
      }
      this.transcript.push(message);
      const spki = cat(Buffer.from('302a300506032b656e032100', 'hex'), share);
      const shared = crypto.diffieHellman({ privateKey: this.privateKey, publicKey: crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' }) });
      const { hash, size } = this.suite;
      const none = createHash(hash).digest();
      const zero = Buffer.alloc(size);
      const early = hmac(hash, zero, this.resumed ? this.o.session.psk : zero);
      const hs = hmac(hash, label(hash, early, 'derived', none, size), shared);
      const th = this._hash();
      this.clientHs = label(hash, hs, 'c hs traffic', th, size);
      this.serverHs = label(hash, hs, 's hs traffic', th, size);
      this.master = hmac(hash, label(hash, hs, 'derived', none, size), zero);
      this.spaces[HANDSHAKE].keys = { tx: new PacketKeys(this.v, this.suite, this.clientHs), rx: new PacketKeys(this.v, this.suite, this.serverHs) };
      return;
    }
    if (type === 8) {
      const ext = new Reader(r.bytes(r.u16()));
      while (ext.left > 0) {
        const id = ext.u16();
        const body = new Reader(ext.bytes(ext.u16()));
        if (id === 16) {
          body.u16();
          this.alpn = body.bytes(body.u8()).toString();
        }
        if (id === 57) {
          this.peerParams = new Map();
          while (body.left > 0) {
            const p = body.varint();
            this.peerParams.set(p, Buffer.from(body.bytes(body.varint())));
          }
          this.maxData = this.peerParam(TP.maxData);
          this.maxStreams = [this.peerParam(TP.maxStreamsBidi), this.peerParam(TP.maxStreamsUni)];
          this.resetTokens = [this.peerParams.get(0x02)].filter(Boolean);
        }
      }
    }
    if (type === 13) this.certificateRequested = true;
    if (type === 11) this.serverCertificate = message;
    if (type !== 20) {
      this.transcript.push(message);
      return;
    }
    // The server's Finished.
    const { hash, size } = this.suite;
    const key = label(hash, this.serverHs, 'finished', Buffer.alloc(0), size);
    if (!hmac(hash, key, this._hash()).equals(message.subarray(4))) throw new Error('bad Finished from the server');
    this.transcript.push(message);
    const th = this._hash();
    const cAp = label(hash, this.master, 'c ap traffic', th, size);
    const sAp = label(hash, this.master, 's ap traffic', th, size);
    if (this.certificateRequested) this._clientCertificate();
    const mine = hmac(hash, label(hash, this.clientHs, 'finished', Buffer.alloc(0), size), this._hash());
    const finished = cat(Buffer.from([20]), u24(size), mine);
    this.transcript.push(finished);
    this._sendCrypto(HANDSHAKE, finished);
    this.resumption = label(hash, this.master, 'res master', this._hash(), size);
    this.appKeys = { tx: new PacketKeys(this.v, this.suite, cAp), rx: new PacketKeys(this.v, this.suite, sAp) };
    this.spaces[APP].keys = this.appKeys;
    this.handshakeDone = true;
    // More ids for the server to call us by: it needs an unused one to follow
    // us to another address (9.5).
    if (this.o.cidLength > 0) {
      const most = this.peerParam(TP.activeConnectionIdLimit) || 2;
      for (let seq = 1; seq < most; seq++) {
        const id = crypto.randomBytes(this.o.cidLength);
        this.scids.push(id);
        this.spaces[APP].queue.push(frame.newConnectionId(seq, 0, id, crypto.randomBytes(16)));
      }
    }
    this._ready(this);
  }

  _clientCertificate() {
    const der = this.o.cert ? new crypto.X509Certificate(this.o.cert).raw : null;
    const list = der ? cat(u24(der.length), der, u16(0)) : Buffer.alloc(0);
    const body = cat(Buffer.from([0]), u24(list.length), list);
    const certificate = cat(Buffer.from([11]), u24(body.length), body);
    this.transcript.push(certificate);
    this._sendCrypto(HANDSHAKE, certificate);
    if (!der) return;
    const key = crypto.createPrivateKey(this.o.key);
    const signed = cat(Buffer.alloc(64, 0x20), Buffer.from('TLS 1.3, client CertificateVerify\0'), this._hash());
    const rsa = key.asymmetricKeyType === 'rsa';
    const signature = crypto.sign('sha256', signed, rsa ? { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 } : key);
    const verify = cat(u16(rsa ? 0x0804 : 0x0403), vec16(signature));
    const message = cat(Buffer.from([15]), u24(verify.length), verify);
    this.transcript.push(message);
    this._sendCrypto(HANDSHAKE, message);
  }
}
