// ESM wrapper for @morojs/engine.
//
// The core loader (index.js) is CJS because loading a .node addon is
// require-based, and it exposes the native API through a lazy Proxy. Node's
// CJS->ESM interop can only surface a Proxy's *default* export (cjs-module-lexer
// cannot enumerate dynamic props), so this wrapper restates the named surface
// declared in index.d.ts for ESM consumers.
//
// Every function is a lazy pass-through that touches the native binding only
// when CALLED, so a bare `import` never loads the addon and never throws on a
// platform without a prebuilt binary. probe() stays non-throwing.
//
// The first successful call REBINDS the export to the native function itself
// (`export let` bindings are live for importers): every later call from a
// `import { respond } from '@morojs/engine'` site goes straight to the addon
// with no wrapper frame and a constant call target, which is what lets V8
// inline-cache the site and take the engine's fast-call path. If the addon
// fails to load, the assignment never happens and the wrapper keeps throwing
// the loader's error on every call.
//
// Maintenance: `npm run check:exports` diffs this list against the binding.
//
// The loader is taken through require(), not `import engine from './index.js'`.
// For an ESM import of a CommonJS file Node first runs its JavaScript lexer
// over the whole source to guess the export names (which this wrapper does
// not use: it restates them below). The loader is long enough for V8 to
// start optimising that lexer in the middle of the run, and what the
// optimising compiler allocates stays in the process: 5 to 18 MB of resident
// memory on Node 20, 22 and 24.11, for nothing. require() skips the lexer
// and returns the same module instance a CommonJS consumer gets.
//
// Under Node the loader is the file beside this one, and whatever goes wrong
// while it loads is its own error to report. Bundled into one file there is
// no such file: the installed package's loader is required by name then,
// from where the bundle runs - which is also where the loader finds the
// platform package with the binary. Two things tell a bundle from the
// package: a CommonJS bundle has no import.meta.url, and an index.js that
// merely sits beside an ESM bundle (the bundle's CommonJS twin, say) does
// not open with the loader's header line.
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url || __filename);

function loaderBesideThisFile() {
  if (!import.meta.url) return null;
  let file;
  try {
    file = require.resolve('./index.js');
  } catch (err) {
    if (err.code !== 'MODULE_NOT_FOUND') throw err;
    return null;
  }
  // fs through require() as well: importing it would have Node build the
  // ESM face of the whole fs module, about 2 MB for three functions.
  const { closeSync, openSync, readSync } = require('node:fs');
  let fd;
  try {
    fd = openSync(file, 'r');
    const head = Buffer.alloc(160);
    readSync(fd, head, 0, head.length, 0);
    return head.includes('@morojs/engine loader') ? file : null;
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

const engine = require(loaderBesideThisFile() ?? '@morojs/engine');

export default engine;

// probe() lives on the loader itself (never loads the binding) - safe to alias.
export const probe = engine.probe;
// selectTls() is the loader's too: it decides which binary gets loaded.
export const selectTls = engine.selectTls;

export let serve = (...a) => (serve = engine.serve)(...a);
export let listen = (...a) => (listen = engine.listen)(...a);
export let close = (...a) => (close = engine.close)(...a);
export let stopListening = (...a) => (stopListening = engine.stopListening)(...a);
export let updateSsl = (...a) => (updateSsl = engine.updateSsl)(...a);
export let getMethod = (...a) => (getMethod = engine.getMethod)(...a);
export let getBatchBuffers = (...a) => (getBatchBuffers = engine.getBatchBuffers)(...a);
export let getPath = (...a) => (getPath = engine.getPath)(...a);
export let getQuery = (...a) => (getQuery = engine.getQuery)(...a);
export let getHeaders = (...a) => (getHeaders = engine.getHeaders)(...a);
export let getHeader = (...a) => (getHeader = engine.getHeader)(...a);
export let getBody = (...a) => (getBody = engine.getBody)(...a);
export let getBodyType = (...a) => (getBodyType = engine.getBodyType)(...a);
export let getBodyText = (...a) => (getBodyText = engine.getBodyText)(...a);
export let getBodyLent = (...a) => (getBodyLent = engine.getBodyLent)(...a);
export let getRemoteAddress = (...a) => (getRemoteAddress = engine.getRemoteAddress)(...a);
export let isAborted = (...a) => (isAborted = engine.isAborted)(...a);
export let respond = (...a) => (respond = engine.respond)(...a);
export let writeHead = (...a) => (writeHead = engine.writeHead)(...a);
export let write = (...a) => (write = engine.write)(...a);
export let end = (...a) => (end = engine.end)(...a);
export let setStaticRoute = (...a) => (setStaticRoute = engine.setStaticRoute)(...a);
export let clearStaticRoutes = (...a) => (clearStaticRoutes = engine.clearStaticRoutes)(...a);
export let setParamRoute = (...a) => (setParamRoute = engine.setParamRoute)(...a);
export let clearParamRoutes = (...a) => (clearParamRoutes = engine.clearParamRoutes)(...a);
export let prepareResponse = (...a) => (prepareResponse = engine.prepareResponse)(...a);
export let releaseTemplates = (...a) => (releaseTemplates = engine.releaseTemplates)(...a);
export let respondPrepared = (...a) => (respondPrepared = engine.respondPrepared)(...a);
export let respondPreparedEmpty = (...a) => (respondPreparedEmpty = engine.respondPreparedEmpty)(...a);
export let respondPreparedCompressed = (...a) => (respondPreparedCompressed = engine.respondPreparedCompressed)(...a);
export let respondCompressed = (...a) => (respondCompressed = engine.respondCompressed)(...a);
export let compress = (...a) => (compress = engine.compress)(...a);
export let writeHeadPrepared = (...a) => (writeHeadPrepared = engine.writeHeadPrepared)(...a);
export let endWith = (...a) => (endWith = engine.endWith)(...a);
export let endWithTrailers = (...a) => (endWithTrailers = engine.endWithTrailers)(...a);
export let resetRequest = (...a) => (resetRequest = engine.resetRequest)(...a);
export let getGrpcInbox = (...a) => (getGrpcInbox = engine.getGrpcInbox)(...a);
export let setGrpcStreaming = (...a) => (setGrpcStreaming = engine.setGrpcStreaming)(...a);
export let grpcOpen = (...a) => (grpcOpen = engine.grpcOpen)(...a);
export let grpcRead = (...a) => (grpcRead = engine.grpcRead)(...a);
export let grpcTake = (...a) => (grpcTake = engine.grpcTake)(...a);
export let grpcRespond = (...a) => (grpcRespond = engine.grpcRespond)(...a);
export let grpcWrite = (...a) => (grpcWrite = engine.grpcWrite)(...a);
export let upgradeToWebSocket = (...a) => (upgradeToWebSocket = engine.upgradeToWebSocket)(...a);
export let wsSend = (...a) => (wsSend = engine.wsSend)(...a);
export let wsClose = (...a) => (wsClose = engine.wsClose)(...a);
export let setWsAutoUpgrade = (...a) => (setWsAutoUpgrade = engine.setWsAutoUpgrade)(...a);
export let wsGetHeaders = (...a) => (wsGetHeaders = engine.wsGetHeaders)(...a);
export let wsGetQuery = (...a) => (wsGetQuery = engine.wsGetQuery)(...a);
export let wsGetRemoteAddress = (...a) => (wsGetRemoteAddress = engine.wsGetRemoteAddress)(...a);
export let trimMemory = (...a) => (trimMemory = engine.trimMemory)(...a);
export let asyncContext = (...a) => (asyncContext = engine.asyncContext)(...a);
