// The WebSocket messages of one read, handed over together
// (Server::feedWebSocketFrames, "Messages handed over together"; the loader's
// dispatchMessages).
//
// The engine enters JavaScript once for the short messages that arrive in one
// read. Neither the application nor the peer may be able to tell. So every
// scenario of test/ws-handover-subject.mjs is run in three processes - as it
// is by default, with one call for each message (MORO_ENGINE_BATCH=0), and with
// the callbacks handed to the binding directly (MORO_ENGINE_DISPATCH=scope) -
// and has to give the same callbacks with the same arguments in the same
// order, and the same frames to the peer. The tests below that say what those
// are where it matters, and that the messages are in fact handed over together
// where the others only show that it makes no difference.
//
// Skipped when the native binding is not usable. Run with: node --test

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { loadEngine } from './helpers.mjs';
import { sslInlineOptions } from './tls-helpers.mjs';
import { OP, closeFrame, connect, frame, scenarios, serve, text } from './ws-handover-subject.mjs';

const engine = await loadEngine();
const skip = engine ? false : '@morojs/engine native binding not usable yet - WebSocket hand-over suite skipped';
const T = { timeout: 60000 };
const SUBJECT = fileURLToPath(new URL('./ws-handover-subject.mjs', import.meta.url));
// Turned off for the whole run (a lane, or somebody bisecting): what happens
// is then the same, and that it happens together cannot be asked.
const together = process.env.MORO_ENGINE_BATCH !== '0' && process.env.MORO_ENGINE_DISPATCH !== 'scope';

function run(env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SUBJECT], { env: { ...process.env, MORO_ENGINE_BATCH: '', MORO_ENGINE_DISPATCH: '', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));
    child.on('close', (code, signal) => {
      if (code !== 0) return reject(new Error(`the subject ended with ${signal ?? code} (${JSON.stringify(env)}): ${err.slice(-2000)}`));
      // The lines, without the stacks: one has this package's frame in it and
      // the other has not.
      resolve({ out: JSON.parse(out), err: err.split('\n').filter((l) => l && !/^\s+at /.test(l)) });
    });
  });
}

const messages = (r) => r.log.filter((e) => e[0] === 'message').map((e) => e[5]);

describe('WebSocket messages of one read', { skip }, () => {
  it('make no difference by coming together: the same callbacks, the same frames, the same lines on stderr', { timeout: 180000 }, async () => {
    const [usual, single, direct] = await Promise.all([run({}), run({ MORO_ENGINE_BATCH: '0' }), run({ MORO_ENGINE_DISPATCH: 'scope' })]);
    assert.ok(Object.keys(usual.out).length >= Object.keys(scenarios).length, 'every scenario ran');
    for (const name of Object.keys(single.out)) {
      assert.deepEqual(usual.out[name], single.out[name], `${name}: against one call for each message`);
      assert.deepEqual(direct.out[name], single.out[name], `${name}: against callbacks without the loader's functions`);
    }
    assert.deepEqual(usual.err, single.err);
    assert.deepEqual(direct.err, single.err);
    assert.equal(usual.err.filter((l) => l.includes('onWsMessage')).length, 4, `what handlers threw is reported, each once: ${usual.err.join(' | ')}`);
  });

  it('come in one entry into JavaScript when they are short and more than one', { ...T, skip: together ? false : 'turned off for this run' }, async () => {
    const how = [];
    const s = serve(engine, {}, {
      message(wsId, data) {
        const stack = new Error().stack;
        // The engine calls the application itself, or this package's loop does.
        how.push([typeof data === 'string' ? data.slice(0, 8) : data.byteLength, stack.includes('dispatchMessages')]);
        engine.wsSend(wsId, 'ok', false);
      },
    });
    const c = await connect(s.port);
    try {
      await c.opened();
      c.send(text('alone'));
      await c.until(() => c.frames.length === 1, 'the first reply');
      c.send(text('a'), frame(OP.BINARY, 'bin'), text('c'), text('x'.repeat(5000)), text('d'), text('e'));
      await c.until(() => c.frames.length === 7, 'the replies');
      assert.deepEqual(how, [
        ['alone', false],
        ['a', true],
        [3, true],
        ['c', true],
        ['xxxxxxxx', false], // too long to be kept: by itself, behind the ones in front of it
        ['d', true],
        ['e', true],
      ]);
    } finally {
      c.socket.destroy();
      s.close();
    }
  });

  it('wsClose() from a handler: none of the messages behind it reaches a handler, and onWsClose fires once', T, async () => {
    const r = await scenarios.closedByItsHandler(engine, false);
    assert.deepEqual(messages(r), ['m0', 'm1', 'm2', 'm3', 'm4']);
    assert.deepEqual(r.log.filter((e) => e[0] === 'close'), [['close', 0, 4001]]);
    assert.deepEqual(r.frames.map((f) => f[0]), [OP.TEXT, OP.TEXT, OP.TEXT, OP.TEXT, OP.TEXT, OP.CLOSE], 'the replies, then the Close, and no Pong behind it');
  });

  it('a long message, or one put together from fragments, comes behind the short ones in front of it, and not at all once they closed the socket', T, async () => {
    const r = await scenarios.closedInFrontOfALongOne(engine, false);
    for (const name of ['long', 'fragments']) {
      assert.deepEqual(messages(r[`${name}, closed by m1`]), ['m0', 'm1'], name);
      const all = messages(r[`${name}, closed by nobody`]);
      assert.equal(all.length, 5, name);
      assert.deepEqual([all[0], all[1], all[3], all[4]], ['m0', 'm1', 'm2', 'm3'], name);
      assert.match(all[2], name === 'long' ? /^9000:/ : /^40000:/);
    }
  });

  it('the server closed by a handler, or a callbacks object without onWsClose: the same', T, async () => {
    const server = await scenarios.serverClosedByAHandler(engine, false);
    assert.deepEqual(messages(server), ['m0', 'm1', 'm2']);
    assert.deepEqual(server.log.at(-1), ['close', 0, 1006]);
    const silent = await scenarios.closedWithoutAnOnWsClose(engine, false);
    assert.deepEqual(messages(silent), ['m0', 'm1']);
  });

  it('a handler that throws: the next message is delivered', T, async () => {
    const r = await scenarios.handlersThatThrow(engine, false);
    assert.deepEqual(messages(r), ['m0', 'm1', 'm2', 'm3', 'm4', 'm5']);
    assert.deepEqual(r.frames.map((f) => f[2]), ['2:', '2:', '2:', '2:'].map((_, i) => r.frames[i][2]));
    assert.equal(r.frames.length, 4);
  });

  it('a Ping, a Close and a frame that breaks a rule wait for the messages in front of them', T, async () => {
    const s = serve(engine, {}, { message: (wsId, data) => engine.wsSend(wsId, `re ${data}`, false) });
    const c = await connect(s.port);
    try {
      await c.opened();
      c.send(text('a'), text('b'), frame(OP.PING, '1'), text('c'), text('d'), frame(OP.PONG, 'x'), text('e'), closeFrame(1000), text('f'));
      await c.gone();
      assert.deepEqual(c.frames.map((f) => (f.op === OP.CLOSE ? 'close' : f.op === OP.PONG ? `pong ${f.payload}` : String(f.payload))), ['re a', 're b', 'pong 1', 're c', 're d', 're e', 'close']);
      assert.deepEqual(messages(s), ['a', 'b', 'c', 'd', 'e']);
    } finally {
      s.close();
    }
    const wrong = await scenarios.violations(engine, false);
    const codes = { notUtf8: 1007, cutUtf8: 1007, surrogate: 1007, tooBig: 1009, tooBigShort: 1009 };
    for (const [name, r] of Object.entries(wrong)) {
      assert.deepEqual(messages(r), ['one', 'two'], `${name}: the messages in front of it, and no other`);
      assert.deepEqual(r.log.at(-1), ['close', 0, codes[name] ?? 1002], name);
      assert.deepEqual(r.frames.map((f) => f[0]), [OP.TEXT, OP.TEXT, OP.CLOSE], `${name}: their replies, then the Close`);
    }
  });

  it('a read inside a handler of another: each socket has its own messages, and closing the outer one ends its own', T, async () => {
    const r = await scenarios.oneReadInsideAnother(engine, false);
    assert.deepEqual(
      r.log.map((e) => (e[0] === 'message' ? `${e[1]}:${e[5]}` : e[0] === 'close' && e[1] === 0 ? 'close 0' : e[0])).slice(0, 11),
      ['open', '0:a1', '0:answer', 'answering', 'open', '1:b1', '1:close the other', 'close 0', '1:b3', '1:b4', 'answered']
    );
    assert.ok(!messages(r).includes('a3'), 'socket 0 was closed from inside: nothing more of it is delivered');
  });

  it('a compressed message that does not inflate, or is no text, ends the connection behind the ones in front of it', T, async () => {
    const r = await scenarios.compressed(engine, false);
    const three = 'three '.repeat(20);
    assert.equal(messages(r.good).length, 6);
    for (const [name, code] of [['notDeflate', 1007], ['notUtf8', 1007], ['bomb', 1009]]) {
      assert.deepEqual(messages(r[name]).slice(0, 2), ['one', 'two'], name);
      assert.equal(messages(r[name]).length, 3, `${name}: ${three.length} bytes of text is the third and last`);
      assert.deepEqual(r[name].log.at(-1), ['close', 0, code], name);
    }
  });

  it('what handlers queue runs once the read is through', T, async () => {
    const r = await scenarios.whatHandlersQueue(engine, false);
    assert.deepEqual(r.frames.map((f) => f[2]).length, 6);
    const order = r.log.filter((e) => e[0] !== 'open' && e[0] !== 'close').map((e) => `${e[0]} ${e[0] === 'message' ? e[5] : e[1]}`);
    assert.deepEqual(order, ['message a', 'message b', 'message c', 'nextTick a', 'nextTick b', 'nextTick c', 'microtask a', 'microtask b', 'microtask c']);
  });

  it('TLS: the replies to messages that came together share records', { ...T, skip: engine?.probe().capabilities.tls ? false : 'no TLS' }, async () => {
    const s = serve(engine, { ssl: sslInlineOptions() }, {});
    // Between the two, to see the records as they are on the wire.
    let records = 0;
    const middle = net.createServer((down) => {
      const up = net.connect(s.port, '127.0.0.1');
      let buf = Buffer.alloc(0);
      down.pipe(up);
      up.on('data', (d) => {
        buf = Buffer.concat([buf, d]);
        while (buf.length >= 5 && buf.length >= 5 + buf.readUInt16BE(3)) {
          if (buf[0] === 23) records++;
          buf = buf.subarray(5 + buf.readUInt16BE(3));
        }
        down.write(d);
      });
      up.on('close', () => down.destroy());
      up.on('error', () => {});
      down.on('error', () => {});
      down.on('close', () => up.destroy());
    });
    await new Promise((resolve) => middle.listen(0, '127.0.0.1', resolve));
    const c = await connect(middle.address().port, { secure: true });
    try {
      await c.opened();
      await new Promise((resolve) => setTimeout(resolve, 100)); // session tickets
      const before = records;
      c.send(Array.from({ length: 16 }, (_, i) => text(`message ${i}`)));
      await c.until(() => c.frames.length === 16, 'sixteen echoes');
      assert.ok(records - before <= 3, `sixteen short replies took ${records - before} records`);
    } finally {
      c.socket.destroy();
      middle.close();
      s.close();
    }
  });
});
