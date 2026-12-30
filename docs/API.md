# @morojs/engine — Native Binding API (M1/M2)

The Moro-shaped boundary: **one JS crossing per request in, one out** for the
common case. Everything else is lazy, fetched only when the handler asks.

All functions are exported by the native addon (and re-exported by the
`@morojs/engine` meta package). Request handles (`reqId`) are opaque uint32s,
valid from the `onRequest` call until `respond()`/`end()` returns or
`onAborted` fires — after that every call with the id is a safe no-op
(returns undefined/false).

```ts
// ---- server lifecycle ----
serve(callbacks: {
  onRequest(reqId: number, methodIdx: number, path: string): void;
  onRequestBatch?(count: number): number;   // see "Batched pipelined dispatch"
  onAborted(reqId: number): void;      // client disconnected / server tore the request down
  onWritable(reqId: number): void;     // write() backpressure drained
  // onAborted / onWritable are delivered on a LATER loop turn, never re-entrantly
  // from inside a respond()/writeHead()/write()/end() call (a write failure or a
  // responseBackpressureLimit trip inside respond() surfaces after respond()
  // returned; isAborted(reqId) is already true inside onAborted). The one
  // exception: close() delivers the onAborted of every in-flight request
  // synchronously, before close() returns. capabilities.asyncNotify; the
  // MORO_ENGINE_NOTIFY=sync env var restores the pre-1.1.6 re-entrant delivery
  // for bisecting (probe().notify reports which mode is active).
  onReadable?(reqId: number): void;    // 1.4.2: a gRPC call whose messages are taken as they
                                       // come has more of them, or its end (see "gRPC")
}, options?: {
  maxBodySize?: number;        // default 10MB; larger bodies 413 natively
  idleTimeoutMs?: number;      // default 120000; 0 disables (resets on any byte). Not applied
                               // while a response is still being written to the peer: that is
                               // responseTimeoutMs' business, unless responseTimeoutMs is 0
                               // (capabilities.idleSparesDrainingResponse)
  requestTimeoutMs?: number;   // default 300000; 0 disables. Budget for receiving ONE
                               // complete request from its first byte - does NOT reset
                               // on activity (slow-drip slowloris defense). Expiry: 408 + close.
                               // Both are full budgets: the timeout never comes before the
                               // time has passed, and comes within two sweep intervals after
                               // it (an interval is half the shortest timeout set, between
                               // 250 ms and 1 s)
  responseTimeoutMs?: number;  // default 300000; 0 disables. Budget for DELIVERING queued
                               // outbound bytes: resets on drain progress (the write queue
                               // shrank since the last sweep, or a write completed), so only a
                               // drain making NO progress for the whole budget is closed -
                               // steady slow readers of large responses are never shed
                               // (slow-read / zero-window DoS defense; capabilities.responseLimits).
                               // On HTTP/2 it also covers response bytes held back by the peer's
                               // flow-control windows: none of them sent for the budget -> close.
                               // On HTTP/3: none of what the client is owed acknowledged by it
  maxConnections?: number;     // default 0 = unlimited. TCP and QUIC connections together (see "HTTP/3")
  maxPendingBytes?: number;    // default maxHeadSize + maxBodySize. Cap on input buffered
                               // while it cannot be dispatched (a handler is running, or the
                               // responses already given are waiting on the peer), counted
                               // across responses; over it the connection is closed
  memoryBudget?: number;       // 1.2.4 (capabilities.bufferBudget). Bytes the PROCESS may hold in
                               // buffers for its peers, all connections of all servers together.
                               // Default: an eighth of the memory the process may use (its cgroup
                               // limit, or the machine's). Infinity = no budget. See "Memory".
                               // 1.2.5, Linux: twice this is what the kernel may queue for the
                               // connections to read (see "The socket budget")
  reusePort?: boolean;         // default false. SO_REUSEPORT so several engine instances
                               // (cluster workers / worker threads) share one port with
                               // kernel-balanced accepts. POSIX only; ignored on Windows.
  handoff?: boolean;           // 1.3.0 (capabilities.handoff), default true. With reusePort (so
                               // not on Windows): the servers of one address, on the
                               // threads of one process, hand plain HTTP/1.1 connections that
                               // are between requests to one another when one thread is busy
                               // and others are not. false: a connection stays with the thread
                               // that accepted it. See "Work that lands on one thread"
  // Runtime-configurable limits (previously compile-time constants).
  // Values are defaults, not caps; nonsense values (0 where 0 is meaningless)
  // are ignored in favor of the default.
  maxHeadSize?: number;        // default 65536; request line + all headers (431 over)
  maxHeaders?: number;         // default 100 (431 over)
  maxUriSize?: number;         // default 0 = no dedicated cap (maxHeadSize still bounds the
                               // head with 431); set to answer 414 for over-long targets
  allowNonAsciiTarget?: boolean; // default false: a request-target or :path with a byte of
                               // 0x80 or above is 400. true hands such bytes over undecoded,
                               // as before 1.2.2
  responseBackpressureLimit?: number; // default 0 = unlimited. Opt-in hard cap on the
                               // not-yet-flushed HTTP outbound queue; over it the connection
                               // is closed immediately (HTTP mirror of wsBackpressureLimit).
                               // Leave 0 unless response sizes are bounded: one large
                               // respond() legitimately queues its whole body. Memory note:
                               // a queued response holds an engine-side copy (~2x body peak
                               // for one slow drain, bounded in time by responseTimeoutMs) -
                               // apps serving large payloads to untrusted clients should set
                               // this cap or stream via writeHead()/write() chunks instead.
  wsMaxMessageSize?: number;   // default 16MB; reassembled WS message cap (close 1009 over)
  wsBackpressureLimit?: number;// default 1MB; a WS consumer that is not draining is shed with 1013
                               // (see "WebSocket": one message of any size is never shed for
                               // its size). 0 = unlimited
  writeHighWaterMark?: number; // default 262144; write()/wsSend() report backpressure above
                               // it, and no further pipelined request is taken from a
                               // connection whose unsent response bytes have reached it
  backlog?: number;            // default 512; TCP listen backlog

  // In-process TLS termination (probe().capabilities.tls). Both
  // MoroJS ssl shapes are accepted; inline PEM wins over a file path for the
  // same slot. Config errors THROW from serve() (never a silent plaintext
  // boot). HTTPS and WSS both work; ALPN negotiates http/1.1.
  ssl?: {
    key_file_name?, cert_file_name?, ca_file_name?: string;     // file shape
    key?, cert?, ca?: string | Buffer | ArrayBuffer;            // inline PEM
    crl?: string | Buffer | ArrayBuffer; // PEM revocation lists for client certificates
                                       // (capabilities.tlsCrl); with any given, the CRL of
                                       // every CA in a client's chain must be here
    passphrase?: string;               // for an encrypted key
    minVersion?: 'TLSv1.2'|'TLSv1.3';  // default TLSv1.2 (TLSv1.3 under node --tls-min-v1.3)
    maxVersion?: 'TLSv1.2'|'TLSv1.3';  // default: the library's newest (TLSv1.2 under node --tls-max-v1.2)
    requestCert?: boolean;             // mutual TLS
    rejectUnauthorized?: boolean;      // default true
    // A policy option of the wrong type (requestCert: 1, minVersion: 1.3,
    // ciphers: [...]) THROWS from serve(): it is not read as unset.
    // Options of Node's tls that are not listed here are not read.
    // Explicit cipher/group policy (capabilities.tlsPolicy) for compliance
    // baselines. Same semantics as Node's tls.createSecureContext; invalid
    // values THROW from serve(). Unset = the list node was started with
    // (--tls-cipher-list), else the TLS library's own set, AES-128-GCM
    // ahead of AES-256-GCM, ChaCha20 for a client that lists it first. On the
    // bundled BoringSSL (probe().tls.library) `ciphersuites` can name the three
    // suites it has and `ciphers` has no DHE/CCM; see docs/TLS.md.
    ciphers?: string;                  // TLS <= 1.2 cipher list
    ciphersuites?: string;             // TLS 1.3 suites (colon-separated)
    ecdhCurve?: string;                // key-share groups, e.g. 'X25519:P-256'; 'auto' = default
  };

  // HTTP/2 (RFC 9113; feature-detect via probe().capabilities.http2). Off by
  // default. With `ssl`, negotiated by ALPN ("h2" offered ahead of
  // "http/1.1"); without it, spoken to a client that opens with the HTTP/2
  // connection preface (prior knowledge). HTTP/1.1 is served beside it on
  // the same port. A request on a stream reaches onRequest exactly as an
  // HTTP/1 request does and is answered with the same calls. Not offered:
  // WebSocket over HTTP/2, server push, CONNECT.
  http2?: boolean | {
    maxConcurrentStreams?: number;   // default 256
    initialWindowSize?: number;      // per-stream receive window, default 1 MiB
    maxFrameSize?: number;           // default 16384
    maxHeaderListSize?: number;      // default: maxHeadSize
    headerTableSize?: number;        // default 4096
    // 1.4.2 (capabilities.grpc), all off unless set; see "HTTP/2 connections that last"
    pingIntervalMs?: number;         // ask a client that has sent nothing for this long for a
                                     // sign of life (PING), and close the connection
    pingTimeoutMs?: number;          // when there is none for this long; default 20000
    maxConnectionAgeMs?: number;     // tell a connection this old to open no more requests
                                     // (GOAWAY), and close it when those it has are done,
    maxConnectionAgeGraceMs?: number;// or after this long; default 0 = however long they take
  };

  // gRPC (1.4.2; feature-detect via probe().capabilities.grpc), over HTTP/2 and
  // HTTP/3. Off by default. A POST whose content type is application/grpc is
  // then a call: onRequest and onRequestBatch get 8 for its method index, and
  // it is read and answered as "gRPC" says. Without it such a request is one
  // like any other.
  grpc?: boolean | {
    maxMessageSize?: number;         // default 4 MiB. The longest message a client may send;
                                     // for calls it takes the place of maxBodySize
  };

  // HTTP/3 (RFC 9114) over QUIC; 1.4.0, feature-detect via
  // probe().capabilities.http3 - which is about the binary that was loaded:
  // the one that carries BoringSSL has it, the one on node's OpenSSL does not
  // (see "HTTP/3"). Off by default. Served beside HTTP/1.1 (and HTTP/2, with
  // `http2`) at the same address: they on the TCP port, it on the UDP port of
  // the same number. Needs `ssl` with TLS 1.3 allowed. A request on a stream
  // reaches onRequest exactly as an HTTP/1 request does and is answered with
  // the same calls. serve() THROWS when it cannot be had
  // (MORO_ENGINE_HTTP3_NEEDS_TLS, _NEEDS_TLS13, _UNAVAILABLE), listen() when
  // the UDP port is taken: it is never left out in silence. Not offered:
  // 0-RTT, WebSocket over HTTP/3, server push, CONNECT.
  http3?: boolean | {
    altSvc?: boolean | string;       // default true: HTTP/1.1 responses, and the first ones of an
                                     // HTTP/2 connection, carry Alt-Svc: h3=":<port>"; ma=86400,
                                     // which is how a browser learns that there is HTTP/3. false:
                                     // none. A string: that
                                     // value (behind a proxy or a port mapping, where the port
                                     // clients see is another one)
    maxConcurrentStreams?: number;   // requests at once on a connection, default 256
    initialWindowSize?: number;      // receive window of a request, default 1 MiB
    connectionWindowSize?: number;   // ...and of a connection, default 8 MiB
    maxHeaderListSize?: number;      // default: maxHeadSize
    qpackMaxTableCapacity?: number;  // default 4096; 0 = no dynamic table
    congestionControl?: 'cubic' | 'reno' | 'bbr';  // default 'cubic'
    retryThreshold?: number;         // handshakes, on a thread, of clients that have not shown that
                                     // they are at their address, before new ones have to do so
                                     // first (a round trip more for them); default 256, and at
                                     // most a quarter of maxConnections; 0 = always
    socketBufferSize?: number;       // asked for as the UDP socket's receive and send buffer,
                                     // default 4 MiB. Linux gives at most net.core.rmem_max and
                                     // wmem_max (see "HTTP/3")
  };

  // WebSocket permessage-deflate (RFC 7692; feature-detect via
  // probe().capabilities.wsDeflate). Off by default (preserves the
  // compression-oracle-free posture). boolean to enable with defaults, or an
  // options object.
  wsDeflate?: boolean | {
    serverNoContextTakeover?, clientNoContextTakeover?: boolean;
    serverMaxWindowBits?, clientMaxWindowBits?: number;   // 9..15 (an 8-bit window is never negotiated)
    threshold?: number;             // min message bytes to compress a send (default 1024)
    maxDecompressedSize?: number;   // inflate cap / zip-bomb defense (default wsMaxMessageSize)
    sharedCompressor?: boolean;     // one compressor for the server, reset after every message,
                                    // instead of one (about 260 KB) per connection; default false
  };
}): number;   // -> serverId

listen(serverId: number, host: string, port: number): number; // -> actual port; throws Error w/ .code (e.g. 'EADDRINUSE') on bind error.
                                       // One listener per server: a second listen(), or one after
                                       // stopListening()/close(), throws with code 'EINVAL'
stopListening(serverId: number): void; // stop accepting, keep serving existing connections
                                       // (graceful-shutdown drain phase; then close())
updateSsl(serverId: number, ssl): void; // certificate rotation (capabilities.tlsReload): validate a
                                       // NEW context from the full ssl shape above and use it for
                                       // every handshake from now on; established connections keep
                                       // theirs. Throws (current context untouched) on bad material
                                       // or a server not started with ssl. ticketKeys carry over
                                       // when omitted; sessions issued before the update resume
                                       // after it only if the policy (minVersion, ciphers,
                                       // client-certificate settings and CAs) is unchanged.
close(serverId: number, callback?: () => void): void;
                                 // full teardown: stop accepting AND close every live
                                 // connection; in-flight requests get onAborted. The callback
                                 // (1.4.0, capabilities.closeCallback) is called when all of
                                 // it is gone and the ports are free: a moment later, or with
                                 // HTTP/3 when its clients have what they were answered (see
                                 // "HTTP/3"). A second close() with a callback is told, too.
                                 // Never before a callback of this server that is still
                                 // running has returned (1.4.5), even if that one turns the
                                 // event loop itself: it cannot wait for its own server

// ---- request data (lazy; single crossing each) ----
// methodIdx indexes METHODS = ['GET','POST','PUT','DELETE','PATCH','HEAD','OPTIONS','OTHER']
getMethod(reqId): string | undefined;     // canonical method name; the extra crossing is
                                          // only NEEDED for methodIdx 7 (OTHER)
getQuery(reqId): string;                  // raw query string, '' if none
getHeaders(reqId): string[];              // flat [k1,v1,k2,v2,...], keys lowercased
getHeader(reqId, lowercaseName: string): string | undefined;
getBody(reqId): ArrayBuffer | null;       // engine buffers bodies natively; onRequest
                                          // fires AFTER the body is complete (or 413s natively)
getBodyType(reqId): string | null;        // Content-Type; '' with a body and no header,
                                          // null with no body
getBodyText(reqId): string | null;        // an all-ASCII body as a string (its exact bytes,
                                          // on the JS heap); null otherwise - use getBody
getBodyLent(reqId): ArrayBuffer | null;   // no copy; detached and freed when the response
                                          // completes; getBody (or transfer) for bytes to keep.
                                          // Nothing may still be working on the bytes by then:
                                          // an fs or socket write, a zlib or crypto job that was
                                          // handed them and has not finished keeps a pointer to
                                          // the memory, not the buffer, and goes on to read
                                          // memory that is free or holds another request's body.
                                          // Let it finish before the response is completed
getRemoteAddress(reqId): string;

// ---- response ----
// Body accepts string | ArrayBuffer | Uint8Array | Buffer (Buffer is a Uint8Array).
// Terminal single-shot (the fast path - status+headers+body in one cork):
respond(reqId, status: number, headersFlat: string[] | null, body: string | ArrayBuffer | Uint8Array | Buffer | null): void;

// Streaming (SSE, files, chunked):
writeHead(reqId, status: number, headersFlat: string[] | null): void;
write(reqId, chunk: string | ArrayBuffer | Uint8Array | Buffer): boolean; // false = backpressure, wait for onWritable
end(reqId, chunk?: string | ArrayBuffer | Uint8Array | Buffer): void;

isAborted(reqId): boolean;

// end() with fields behind the body (RFC 9110 6.5), after `chunk` when one is given
// (1.4.2, capabilities.trailers). `trailers` is a flat list like the headers of respond(), or the
// id of a template made of one, whose status is then not used. When nothing of the response has
// been sent, and there is no chunk, the fields are its head and its end at once: a 200 without a
// body, in one header block. HTTP/1.1 has room for trailers behind a chunked body only: a response
// with a Content-Length goes without them.
endWithTrailers(reqId, trailers: string[] | number, chunk?: string | ArrayBuffer | Uint8Array | Buffer): void;
// No response is coming, or no more of one (1.4.2, capabilities.grpc). `code` is an HTTP/2 error
// code (RFC 9113 7), default 2, INTERNAL_ERROR; on HTTP/3 it is sent as its counterpart there, and
// on HTTP/1.1 the connection is closed. The request is over: onAborted is not called for it.
resetRequest(reqId, code?: number): void;

// ---- gRPC (capabilities.grpc, 1.4.2; see "gRPC") ----
getGrpcInbox(serverId): { info: Uint32Array, chunk: ArrayBuffer }; // where the next three put what a call has sent
setGrpcStreaming(serverId, path: string, streamed?: boolean): void;  // hand calls of this method over with their head
grpcOpen(reqId): number;                         // what has come of a call, and its header fields: offset in the chunk
grpcRead(reqId): number;                         // what has come since
grpcTake(serverId): ArrayBuffer | null;          // ...when it was too long for the chunk (-1)
grpcRespond(reqId, headId: number, message, trailersId: number, compressed?: boolean): void; // a whole answer
grpcWrite(reqId, message, compressed?: boolean): boolean;                                    // one message; as write()

// ---- static routes (capabilities.staticRoutes) ----
// A fixed response for one (method, path), answered entirely inside the engine:
// no JS call, no routing, no per-request header building. Header block + body are
// materialised ONCE here with the same code respond() uses, so the bytes on the
// wire are identical to respond(status, headersFlat, body). Only an exact method
// match short-circuits (a HEAD against a registered GET still reaches onRequest,
// so method policy stays in JS); re-registering a (method, path) replaces it.
// method is the engine's index: GET 0, POST 1, PUT 2, DELETE 3, PATCH 4, HEAD 5, OPTIONS 6.
setStaticRoute(serverId, method: number, path: string, status?: number,
               headersFlat?: string[] | null, body?: string | ArrayBuffer | Uint8Array | Buffer | null): void;
clearStaticRoutes(serverId): void;

// ---- parameter routes (capabilities.paramRoutes) ----
// A route with ONE variable path segment whose body is that segment, answered inside the
// engine like a static route: `/user/:id` is prefix "/user/" and suffix ""; `/files/:name.json`
// is prefix "/files/", suffix ".json". The segment must be non-empty and contain no '/'
// (`/user/` and `/user/1/2` still reach onRequest) and goes out undecoded.
// Header block materialised once; bytes identical to
// respond(status, headersFlat, segment). Method policy stays in JS, as for static routes.
setParamRoute(serverId, method: number, prefix: string, suffix: string, status?: number,
              headersFlat?: string[] | null): void;
clearParamRoutes(serverId): void;
// Both kinds go through the engine's fast lane (1.1.10). A request that arrives whole in one
// read on a connection with nothing queued in either direction is parsed in place - no copy,
// every header validated and the framing ones interpreted, none stored - routed, and answered
// from the route's prepared response head (rebuilt when the Date second changes). Every
// request is parsed and routed; a route-table change (setStaticRoute/clearStaticRoutes/
// setParamRoute/clearParamRoutes) takes effect on the very next request. A request whose
// head is still arriving when the tables change is routed by the tables as they are when it
// completes; if it matched an engine route that is gone by then, it is answered 500 and the
// connection closed (its headers were not kept, so it cannot be handed to onRequest).

// ---- prepared response templates (capabilities.responseTemplates) ----
// The part of a response that never varies - status + the app header block - is
// materialised ONCE with the same header builder respond() uses and replayed per
// request with a body; the bytes on the wire are identical to
// respond(status, headersFlat, body), the per-request header walk is gone. Ids
// are per server (dense from 1) and valid until releaseTemplates()/close().
// An INVALID id (0, released, another server's) answers 500 with an empty body
// and keeps the connection's keep-alive state - never a throw, never a hung request.
prepareResponse(serverId, status: number, headersFlat: string[] | null): number; // -> tplId; RangeError when the 4096/server store is full
releaseTemplates(serverId): void;
respondPrepared(reqId, tplId: number, body: string | ArrayBuffer | Uint8Array | Buffer | null): void;
respondPreparedEmpty(reqId, tplId: number): void;     // Content-Length: 0
writeHeadPrepared(reqId, tplId: number): void;        // then write()/end() as usual
endWith(reqId, chunk: string | ArrayBuffer | Uint8Array | Buffer): void; // exactly end(reqId, chunk)

// ---- compressed responses (capabilities.compression, 1.4.1; see "Compressed responses") ----
// encoding: 1 = gzip, 2 = br. The headers name it; the engine adds nothing to them.
// false: nothing was sent, the body would not have become smaller. Answer as usual then.
respondCompressed(reqId, status: number, headersFlat: string[] | null, body, encoding: 1 | 2): boolean;
respondPreparedCompressed(reqId, tplId: number, body, encoding: 1 | 2): boolean;
compress(body, encoding: 1 | 2): ArrayBuffer | undefined; // the bytes alone

// ---- diagnostics ----
// On success: { ok: true, version, abi, platform, arch, capabilities }
// On failure (no binary for this platform/ABI): { ok: false, abi, platform, arch, error }
// capabilities (absent = all false): feature flags for consumers to
// gate option passing on instead of version-sniffing:
//   { limits: boolean, tls: boolean, http2: boolean, wsDeflate: boolean,
//     http3: boolean,           // 1.4.0: the http3 option can be used - with THIS binary (see "HTTP/3")
//     trailers: boolean,        // 1.4.2: endWithTrailers()
//     grpc: boolean,            // 1.4.2: the grpc option and what goes with it (see "gRPC"),
//                               // resetRequest(), and the ping and age options of http2
//     responseLimits: boolean,  // responseTimeoutMs / responseBackpressureLimit / maxUriSize parsed
//     tlsPolicy: boolean,       // ssl.ciphers / ssl.ciphersuites / ssl.ecdhCurve parsed
//     tlsReload: boolean,       // updateSsl(serverId, ssl) available
//     tlsCrl: boolean,          // ssl.crl and ssl.maxVersion honoured
//     staticRoutes: boolean,    // setStaticRoute() / clearStaticRoutes()
//     responseTemplates: boolean, // prepareResponse() & co.
//     compression: boolean,     // 1.4.1: respondCompressed() & co. work on this processor
//     callbackScope: boolean,   // JS callbacks run in a Node callback scope: nextTicks + microtasks drain on return
//     batchDispatch: boolean,   // onRequestBatch / getBatchBuffers() / getPath()
//     wsAutoUpgrade: boolean,   // setWsAutoUpgrade() and the wsGet*() handshake accessors
//     wsAutoUpgradeBatch: boolean, // setWsAutoUpgrade() may be combined with onRequestBatch (see "WebSocket")
//     memoryTrim: boolean,      // trimMemory() exists
//     restingConnections: boolean, // a connection between requests holds no parser or request buffers
//     bufferBudget: boolean,    // 1.2.4: the memoryBudget option and probe().bufferBudget (see "Memory")
//     socketBudget: boolean,    // 1.2.5: kernel receive buffers are held to a budget too (Linux; see
//                               // "The socket budget")
//     idleSparesDrainingResponse: boolean, // idleTimeoutMs never closes a connection whose response is
//                               // still being written to a peer that reads it (responseTimeoutMs governs
//                               // that). Without the flag (before 1.2.0) a response given before the
//                               // handler returned counted as idle once framed: set idleTimeoutMs only
//                               // above the longest download, or leave it off
//     fastCalls: boolean }      // V8 fast API calls installed on the hot entry points (informational)
// fastApi: { compiled, installed, reason, compiledV8, runtimeV8 } - why fast calls are on/off
//   reason: 'ok' | 'not-compiled' | 'env-disabled' (MORO_ENGINE_FASTCALL=0) |
//           'sync-notify' (MORO_ENGINE_NOTIFY=sync) | 'v8-mismatch'
// connections: { open, resting } - the calling thread's servers: connections held, and how many
//                               // are between requests (see "Memory")
// requestStates: { pooled, bytes } - 1.2.4: request states kept for the requests to come (the
//                               // calling thread's servers), and the buffer storage they hold
//                               // (see "Memory"); absent on engines before 1.2.4
// bufferBudget: { held, limit, shed, evicted } - 1.2.4: the calling thread's buffer budget: bytes
//                               // its connections hold in buffers for their peers, the thread's
//                               // share of memoryBudget (Infinity when there is none), and the
//                               // connections closed for it (see "Memory")
//   + { connections, sockets, receiveBuffer, resized } - 1.2.5: the thread's open connections,
//                               // its share for what the kernel queues for them, the size each
//                               // one's receive buffer is held to now (0: the system's own) and
//                               // how often a buffer was set (see "The socket budget")
// turns: { cut, waiting } - 1.2.4: the calling thread's loop under load: turns that used up their
//                               // time slice, and sockets waiting for a later turn now (see "A
//                               // loop that falls behind"); zeros unless the transport is epoll
//   + { batches, held, early } - 1.4.0: the batches its busy turns were served in, the writes
//                               // held in them and sent together, and the times those were sent
//                               // before their batch was done (see "A busy turn is served in
//                               // batches")
//   + { shared, sharedSockets } - 1.4.5: calls into JavaScript that served several sockets of
//                               // a turn, and how many they served (see "The sockets of a turn
//                               // share a call into JavaScript")
// handoff: { servers, given, taken } - 1.3.0: the calling thread's servers that share their
//                               // address with servers on other threads, and the connections
//                               // they have handed to those and been handed by them (see "Work
//                               // that lands on one thread"); zeros where nothing is handed over
// fastCallStats: { <fn>: { fast, slow } } - only with MORO_ENGINE_FASTCALL_STATS=1 at load
// transport: 'epoll' | 'uring' | 'uv' - the I/O transport: epoll on Linux by default (the
//   engine's own readiness loop), io_uring when MORO_ENGINE_TRANSPORT=uring and the kernel and
//   sandbox permit it, libuv elsewhere or when MORO_ENGINE_TRANSPORT=uv; transportReason says
//   why ('ok' for io_uring).
// transportMode: 'uv' | 'epoll' | 'defer-taskrun' | 'coop-taskrun' - the transport, or for
//   io_uring its ring mode (defer: task work batched inside the engine's own enter, woken via a
//   registered eventfd; coop: the 1.1.6 mode). The probe tries defer first;
//   MORO_ENGINE_URING_TASKRUN=coop|defer pins one. Behaviour and wire bytes are identical.
//     asyncNotify: boolean,     // onAborted/onWritable delivered on a later turn (never re-entrant)
//     workerThreads: boolean,   // servers left open at thread/env teardown are closed by a cleanup hook
//     closeCallback: boolean }  // 1.4.0: close(serverId, callback)
// notify: 'deferred' | 'sync' - the onAborted/onWritable delivery mode in effect
probe(): { ok: boolean, version?: string, abi, platform, arch,
           capabilities?: { limits: boolean, tls: boolean, http2: boolean, http3: boolean, wsDeflate: boolean,
                            responseLimits: boolean, tlsPolicy: boolean, tlsReload: boolean, staticRoutes: boolean,
                            responseTemplates: boolean, callbackScope: boolean, asyncNotify: boolean, workerThreads: boolean, closeCallback: boolean,
                            batchDispatch: boolean, wsAutoUpgrade: boolean, wsAutoUpgradeBatch: boolean,
                            idleSparesDrainingResponse: boolean, fastCalls: boolean },
           notify?: 'deferred' | 'sync',
           fastApi?: { compiled: boolean, installed: boolean, reason: string, compiledV8: string, runtimeV8: string },
           fastCallStats?: { [fn: string]: { fast: number, slow: number } },
           transport?: 'uv' | 'uring' | 'epoll', transportReason?: string, transportMode?: string,
           tls?: { library: 'boringssl' | 'openssl', version: string, date?: string,
                   reason: string, fallbackReason?: string },
           quic?: { library: 'ngtcp2', version: string },   // 1.4.0; absent where http3 is false
           binary?: { path: string, version?: string },
           error?: string };
// binary: the .node file that was loaded and the version of the platform
//   package it came from, which is always `version` above: a platform package
//   of another release, or one found outside the node_modules tree this
//   package is installed in, is not loaded (probe().error says so).
version: string;

// Which TLS library (1.1.20). Two binaries ship per platform and ABI: one
// carries BoringSSL (the default), one links the running node's OpenSSL.
// selectTls() chooses before the binding is loaded on this thread - the first
// probe() or serve(); for the other library after that it throws
// (code MORO_ENGINE_TLS_LOADED). 'auto' is BoringSSL unless node's OpenSSL is
// configured (FIPS, --openssl-config and friends, OPENSSL_CONF). The
// environment variable MORO_ENGINE_TLS takes the same values. probe().tls
// reports the library loaded, its version (BoringSSL: the pinned upstream tag
// and its date) and the reason. docs/TLS.md has the whole story.
// Passing the ssl options about to be served lets the load check that
// BoringSSL accepts them and settle on OpenSSL if not (reason 'fallback').
selectTls(library: 'boringssl' | 'openssl' | 'auto', ssl?: ServeOptions['ssl']): 'boringssl' | 'openssl' | 'auto';
```

## Engine-side guarantees

- **Keep-alive** and connection lifecycle are engine concerns; the adapter
  never sees them. `Connection: close` / HTTP/1.0 handled natively.
- **The last response of a connection** (`Connection: close`, HTTP/1.0, an
  error response, an HTTP/2 `GOAWAY` after a connection error) is followed
  by the server's FIN, not by a close: the socket stays open with its input
  discarded until the peer has closed its side, for at most two seconds
  (RFC 9112 §9.6). A peer that is still sending - the rest of an upload that
  was answered 413, requests pipelined behind the response - therefore reads
  the response instead of a connection reset. Over TLS (1.2.4) the server's
  `close_notify` goes out first, then the FIN, and the same wait: what the
  peer sends meanwhile is dropped as it arrives, without being decrypted.
  Up to 1.2.3 a TLS connection was closed right after its `close_notify`.
- **Entering a callback**: `onRequest`, `onRequestBatch`, `onAborted` and
  `onWritable` are called with `this` the global object, inside a Node
  callback scope (`capabilities.callbackScope`) with a resource object of its
  own (1.4.3: what `AsyncLocalStorage.enterWith()` is given ends with the
  callback; the requests of one `onRequestBatch` call share it, and an
  application that runs code of others for each puts an `AsyncResource` around
  every one. From 1.4.4 on it need not, for as long as `asyncContext()` returns
  what it did before the first: `undefined` while no `AsyncLocalStorage` holds
  anything, else one opaque object until one of them changes. It takes a
  nanosecond, an `AsyncResource` fifteen and an object for the garbage collector.
  Before Node.js 24, and with `--no-async-context-frame`, it returns a new object
  each time). What one of them throws is caught and
  logged to stderr (`[morojs-engine] handler threw: …`, or
  `[morojs-engine] onRequestBatch threw: …`); the request stays open and can
  still be answered. The loader enters them through a small function of its
  own, so a stack taken inside a handler shows one loader frame
  (`dispatchRequest`, `dispatchBatch` or `dispatchNotice`) below the
  handler's own, and a second (`dispatchShared`) where several sockets are
  served in one call (1.4.5, see "The sockets of a turn share a call into
  JavaScript"; that they are is not to be seen otherwise, but for the resource
  object, which is then the same for them). A stack taken behind an `await`, or
  in a `nextTick` callback, then has that one below it as well, and Node's
  `runNextTicks`. `onWsClose` has one as well (`dispatchClose`), and
  `onWsMessage` where several messages came in one read
  (`dispatchMessages`, see "WebSocket"). `MORO_ENGINE_DISPATCH=scope` makes
  the engine call them directly instead (diagnostics).
- **Strings are sent as UTF-8**, encoded as `Buffer.from(string)` does it: half
  of a surrogate pair, which `slice()` leaves of an emoji it cuts in two, is
  U+FFFD (on Node.js 20 and 22 from 1.4.1 on).
- **Content-Length** is added automatically by `respond()`/`end()`;
  streaming responses without an explicit `content-length` header use
  chunked transfer encoding automatically. The engine owns response framing:
  a `respond()` body always ships with its ACTUAL length (an app-supplied
  mismatching Content-Length is ignored, except on a HEAD response and a 304,
  where a would-be entity length is legitimate); streaming `write()`s beyond
  a declared Content-Length are clamped; `end()`ing short of it forces
  `Connection: close` so the client sees truncation instead of consuming the
  next response's bytes.
- **Statuses without content** (RFC 9110 §6.4.1, §8.6, §15.3.6): a 1xx, 204
  or 304 response never carries a body, whatever the handler passes; a 1xx or
  204 never carries `Content-Length` either, and a 304 carries the handler's
  if it gave one. A 205 is sent with `Content-Length: 0` and no body, whatever
  body or length the handler gave. The same on HTTP/2.
- **HTTP/1.0 clients**: a streamed response without a declared length is not
  chunked for them (they cannot read it): the body is sent as it is, with
  `Connection: close`, and the end of the connection ends it. With a declared
  length, and with `respond()`, an HTTP/1.0 keep-alive connection persists as
  before. An HTTP/1.0 request is never sent `100 Continue`, and one that
  carries `Transfer-Encoding` is answered and the connection then closed
  (RFC 9112 §6.1).
- **Reason phrases**: every status in the IANA registry is sent with its
  registered phrase (`429 Too Many Requests`, `502 Bad Gateway`, ...), and
  418 with `I'm a Teapot`; any other code is sent with `OK`. The engine has
  no API to set one.
- **Response-splitting defense**: header entries whose name is not an
  RFC 9110 token, or whose value contains CR/LF/control bytes, are dropped
  before reaching the wire (the same class Node's http core rejects).
- `write()` before `writeHead()` synthesizes an implicit 200 chunked head
  (Node behavior) rather than emitting raw bytes with no status line.
- `respond()` (or `respondPrepared()`) after `writeHead()` or `write()`, on
  HTTP/1: the head is already on the wire and a response has only one, so the
  status, headers and body given are not sent. The response ends where it is
  and the connection is closed behind it, which the client sees as a response
  cut short (a chunked body without its last chunk, a declared length not
  reached). The request is over, as after any `respond()`. A streamed
  response is finished with `end()`. On HTTP/2 and HTTP/3 the status and
  headers given are not sent either; the body given is sent as the rest of the
  stream and ends it, as `end(body)` would.
- Out-of-range status codes are clamped to 500 (the status line grammar
  allows exactly three digits).
- **Date header** injected automatically (cached, refreshed 1/sec).
- HEAD requests: engine suppresses the response body bytes automatically
  (status/headers/content-length still sent as computed).
- **Request smuggling defenses** (hard 400, connection closed): both
  Content-Length and Transfer-Encoding present; conflicting duplicate
  Content-Length; invalid chunk framing. Limits (all configurable via
  serve() options): 64KB request head, 100 headers max, maxBodySize (413).
- **Chunked request bodies** (RFC 9112 §7.1): the chunk size is hex digits
  from the first byte of its line; every line of the framing - size lines,
  the last chunk, trailer lines, the final blank line - ends in CRLF (a bare
  LF is accepted as a line end in the request line and the header fields
  only); a chunk-size line, extensions included, is at most 16 KiB up to its
  LF, whether it arrives in one read or several; a chunk extension is not
  interpreted and may hold no control byte; trailer lines must be field lines
  and are then dropped, never merged into the headers. Anything else is a
  400. The trailer section is bounded by `maxHeadSize` (431).
- **Request line** (RFC 9112 §3). The method is a token of at most 64 bytes;
  a longer one is 501, as soon as that many bytes of it have arrived. The
  request-target has one of the four forms of §3.2 and is 400 otherwise:
  origin-form, which begins with `/` (what every request to an origin server
  but the next three carries); absolute-form, a scheme followed by `://`
  (`GET http://host/path`), which is accepted and handed over as it came -
  path and query are split at the first `?`, and routing on it is the
  application's business; authority-form for `CONNECT`, whose target is
  handed over as it came; and asterisk-form, exactly `*`, for `OPTIONS` and
  no other method. So `GET abc`, `GET *x`, `GET ?q`, `GET *` and `*?q` with
  any method (a query makes it something other than asterisk-form) are 400,
  and a handler that is given a path is given one that begins with `/`
  unless the request was `OPTIONS *`, a `CONNECT`, or carried an absolute
  URI. The target is ASCII: a byte of 0x80 or above, like a control byte, is
  400 unless `allowNonAsciiTarget` is set. The version is `HTTP/1.` and a
  digit (any other major version is 505).
  On HTTP/2 the same rules hold for `:method` and `:path`, and a request that
  breaks one is malformed (`RST_STREAM(PROTOCOL_ERROR)`; the connection goes
  on): a `:method` of more than 64 bytes, and a `:path` that neither begins
  with `/` nor is the `*` of an `OPTIONS` request. There is no absolute-form
  there (the scheme and authority have pseudo-header fields of their own) and
  no authority-form (`CONNECT` is not served).
  With `http2` on, a cleartext connection whose first line is neither the
  HTTP/2 preface nor an HTTP/1 request line (it has no HTTP-version in it)
  is closed without a reply: there is no protocol to answer in. Only the
  first line: once a request has been parsed on a connection - whether a
  handler or an engine route answered it - the connection has spoken HTTP/1,
  and a later line of that kind is answered 400 behind the responses already
  given.
- **Host** (RFC 9112 §3.2): exactly one on an HTTP/1.1 request, at most one
  on HTTP/1.0, and its value must be `uri-host [ ":" port ]` - a name or
  IPv4 address, or an IPv6 address in brackets, optionally followed by a
  colon and digits - else 400. Underscores, a trailing dot and an empty port
  are accepted; an empty value, a port with no host before it, whitespace,
  `/`, `?`, `#`, `@`, `\`, non-ASCII bytes and an unbracketed IPv6 address
  are not.
  On HTTP/2 the `Host` a handler reads is the request's `:authority`, or its
  `host` field when it sent no `:authority`; each is checked the same way,
  except that an empty one makes the request malformed
  (`RST_STREAM(PROTOCOL_ERROR)`), and so does an `http` or `https` request
  with neither (RFC 9110 §7.2), `OPTIONS *` included; a request with another
  scheme and neither is delivered without `Host`. `cookie` fields sent
  separately (RFC 9113 §8.2.3) are delivered as one, joined with `; `.
- A rejected request (400/408/413/414/431/505) ends the connection: one error
  response with `Connection: close`, and nothing the client sends afterwards
  is read, not even while that response is still waiting behind earlier ones.
  Which status a request gets does not depend on how its bytes were split
  across reads: 431 for the first line that takes the head over
  `maxHeadSize` (or `maxHeaders`), whatever that line contains; 400 (414,
  505) for a malformed line before that point; 413 for a chunk that would
  take the body over `maxBodySize`, at its size line, before its data is
  received.
- The last response of a connection (`Connection: close`, HTTP/1.0, a
  streamed response to an HTTP/1.0 client) ends its input the same way:
  a request that arrives while that response is still being written is
  dropped, as one that arrives after it always was.
- `Expect: 100-continue` answered automatically (HTTP/1.1 requests only).
- One request in flight per connection: behind a handler that answers
  later, the next pipelined request is not dispatched until that response
  has been written out. Handlers that answer before they return are run back
  to back and their responses written together, until the bytes the peer has
  not taken reach `writeHighWaterMark`: then nothing more is parsed or
  dispatched on that connection until they drain. What the client sends
  meanwhile is buffered up to `maxPendingBytes`.

## Threading

Everything runs on the loop of the thread that called `serve()` (uv handles
registered on `node::GetCurrentEventLoop`) — the main loop, or a
`worker_threads` loop. Callbacks are invoked from I/O events on that loop — a
single-threaded on-loop model per thread. No locks, no cross-thread
marshaling. Registries (serverIds, reqIds, wsIds) are per thread; an id never
crosses threads.

**Worker threads** (`capabilities.workerThreads`): each thread may run its own
engine (with `reusePort` several threads share one port). A server still open
when its thread's environment is torn down — `worker.terminate()`,
`process.exit()` inside the worker, an uncaught error — is closed by an
environment cleanup hook the engine registers per `serve()`, and its uv
handles are reaped before Node closes the loop. Without that hook Node would
abort the whole process (`uv_loop_close() while having open handles`). No
JS callback runs during that teardown (Node forbids JS execution there).

**Delivery timing.** `onAborted` and `onWritable` are delivered on a later
loop turn, never re-entrantly from inside a binding call: a `respond()` that
fails its write (or trips `responseBackpressureLimit`) returns first, and the
abort arrives from a `uv_async` callback afterwards. `close()` is the one
exception — it delivers every pending `onAborted` synchronously before
returning, so a caller may drop its per-request routing state right after.
`MORO_ENGINE_NOTIFY=sync` (diagnostics only) restores the pre-1.1.6 re-entrant
delivery; `probe().notify` reports the mode.

One case is re-entrant rather than driven by a fresh I/O event:
`upgradeToWebSocket()` calls `onWsOpen` (and, for frames pipelined in the
handshake segment, `onWsMessage`) synchronously **from within the
`upgradeToWebSocket()` call itself**, before it returns. The adapter therefore
sees the socket opened — and possibly its first message — while still inside its
`onRequest` handler. Still single-threaded and lock-free; just delivered on the
same call stack instead of the next loop turn (see the WebSocket section).

## WebSocket (M4 surface, see src/websocket.h)

```ts
upgradeToWebSocket(reqId): number | -1;   // -1 if not a valid upgrade request; else wsId
wsSend(wsId, data: string | ArrayBuffer | Uint8Array | Buffer, isBinary: boolean): boolean;
wsClose(wsId, code?: number, reason?: string): void;
setWsAutoUpgrade(serverId, on: boolean): void;   // the engine answers handshakes itself
wsGetHeaders(wsId): string[] | undefined;        // the handshake's headers, query and peer,
wsGetQuery(wsId): string | undefined;            // for the socket's lifetime
wsGetRemoteAddress(wsId): string | undefined;
trimMemory(): void;                              // once per isolate after start-up: see "Memory"
asyncContext(): object | undefined;              // 1.4.4: what the AsyncLocalStorages hold: see "Entering a callback"
// serve() callbacks gain: onWsOpen(wsId, path), onWsMessage(wsId, data, isBinary),
// onWsClose(wsId, code)
```

**The handshake (RFC 6455 §4.2.1).** A request is upgraded when it is a `GET`
over HTTP/1.1 with `Upgrade: websocket`, an `Upgrade` token in `Connection`,
exactly one `Sec-WebSocket-Key` (the base64 of 16 bytes) and exactly one
`Sec-WebSocket-Version: 13`. Anything else is an ordinary request:
`upgradeToWebSocket()` returns `-1`, the request stays open, and the caller
answers it. That covers a `POST` or any other method carrying the upgrade
headers, an HTTP/1.0 request, and a request that repeats the key or the
version line (§11.3.1, §11.3.5). No subprotocol is selected and `Origin` is
not interpreted; both are the application's to check before it upgrades.

**Engine-side upgrades (`setWsAutoUpgrade`, `capabilities.wsAutoUpgrade`).**
With it on, a valid handshake never reaches `onRequest`: the engine sends the
101 and calls `onWsOpen`, and the handshake stays readable through
`wsGetHeaders()`, `wsGetQuery()` and `wsGetRemoteAddress()`. A handshake that
is valid in every respect but its version is answered by the engine as well,
as §4.2.2 and §4.4 require: `426 Upgrade Required` with `Upgrade: websocket`
and `Sec-WebSocket-Version: 13`, on a connection that stays open for the
client's next attempt. Every other request is surfaced to `onRequest` (or
`onRequestBatch`) as usual. With `onRequestBatch` registered, turn it on only
when `probe().capabilities.wsAutoUpgradeBatch` is true. Engines 1.1.15 to
1.1.21 report `wsAutoUpgrade` and `batchDispatch` without that flag: on
them a process abort could occur with pipelined WebSocket handshakes when
batch dispatch and engine-side upgrades were both enabled (fixed in 1.2.0).

**`wsSend()`** returns `false` when the frame did not go out (the socket is
gone or closing, or `data` is not a string or bytes) and when it went out
into a write queue that is over `writeHighWaterMark`. A frame for a peer that
has reset the connection is dropped, not queued; `onWsClose` reports that
socket (1006) on the next loop turn, and a send made before then may still
return `true`.

**Send backpressure (`wsBackpressureLimit`, default 1 MiB, `0` = off).** A
consumer that is not keeping up is shed with close code 1013 instead of
being buffered without bound: a `wsSend()` that finds bytes of an earlier
send still waiting for the socket, and leaves more than the limit queued,
closes it (`wsSend()` returns `false`; the Close goes out, behind what is
already queued, on the next loop turn, and `onWsClose` reports 1013). Until
then a further send to that socket returns `false` and is not queued. A
single message is never shed for its size: sent to a socket with nothing
waiting it is queued whole, however large, and the socket stays open; if the
peer has not drained it by the next send, that send sheds the socket. A peer
that stops reading with one message in flight is closed when
`responseTimeoutMs` (default 300 s) passes without any progress.

The memory this leaves a stalled peer able to hold, per socket: up to
`wsBackpressureLimit` accumulated across sends, or one message of whatever
size the application sends, whichever is larger, plus the send that sheds
it. The engine sets no maximum on the size of one outgoing message - that
bound is the application's: one that sends multi-megabyte messages to
untrusted peers should cap them, or lower `responseTimeoutMs`. Bytes the
kernel's socket buffers have already taken are not counted.

On Windows that is more than a buffer's worth. Winsock reports a send
complete once it has copied it into the socket's kernel buffer, and it copies
the first two sends outstanding on a socket whatever their size (Microsoft,
"Design issues - Sending small data segments over TCP with Winsock"). One or
two messages sent to a peer that is not reading are then held by the system,
not by the engine: `wsSend()` does not report them as queued, the next send
does not find them waiting - the socket is shed once a third send is
outstanding and the limit is passed - and `responseTimeoutMs`, which times
writes the system has not completed, does not close that peer. The same holds
for an HTTP response: one the system took whole is delivered as far as the
engine can tell, and a peer that never reads it is closed by `idleTimeoutMs`
instead. A WebSocket has no idle timeout: on Windows an application that
sends large messages to peers it does not trust should cap them and close a
socket whose peer has stopped answering.

**`wsClose(wsId, code = 1000, reason = '')`** sends a Close frame and ends the
connection. The frame is legal whatever it is given (§5.5, §7.4):

| `code` | on the wire |
| --- | --- |
| 1000-1003, 1007-1014, 3000-4999 | the code, as given |
| 1005 ("no status code was present") | a Close frame with no status and no reason |
| anything else: 1004, 1006, 1015, below 1000, 1016-2999, 5000 and above | 1011 |

`reason` is cut to 123 bytes of UTF-8 (a control frame carries 125, two of
them the code), at a character boundary. `onWsClose` reports `code` as it was
passed.

**`onWsClose(wsId, code)`** fires exactly once per socket: with the peer's
Close code (1005 when its Close had none), 1006 when the peer went away
without a Close, the code of a protocol failure, or the code `wsClose()` was
called with. Inside the callback the socket is already closing - `wsSend()`
returns `false`, `wsClose()` does nothing - and the three `wsGet*()`
accessors still answer; they return `undefined` afterwards.

**Closing (§7.1.1).** Once its Close frame is out - the echo of the peer's,
`wsClose()`, or the Close of a protocol failure (1002; 1007 for invalid
UTF-8; 1009 for a message over `wsMaxMessageSize`) - the server half-closes
the connection and keeps reading, discarding what arrives, until the peer
has closed its side; a peer that never does is cut after two seconds (the
same lingering close an HTTP `Connection: close` response ends with). A peer
that was still sending therefore receives the Close and its status code
instead of a connection reset. Nothing that arrives after the Close is
delivered. A TLS connection ends the same way (1.2.4): its `close_notify`
goes out behind the Close frame and ahead of the FIN.

**Several messages in one read.** `onWsMessage` is called once for each
message, in the order they were sent. When a client sends faster than the
server reads, several arrive in one read; the engine then enters JavaScript
once for all of them (1.4.1; 64 at the most, each of 4 KiB or less) and the
loader makes the calls: an entry for each was most of what a short message cost.
Nothing else about them differs from messages that arrive one by
one: a `Ping` or `Close` between two of them is answered between the replies
to them; one that throws is logged and the next is delivered; once the socket
is closed - by `wsClose()` in a handler, by `close()`, by a frame that breaks
the protocol - nothing more of it is; and what the handlers queue
(`process.nextTick`, promises) runs when the read is through, as it always
has. The replies to the messages of one read leave in one write, and over TLS
the short ones share a record. `MORO_ENGINE_BATCH=0` goes back to one entry
for each message (diagnostics).

**Delivery guarantee (re-entrant open).** `upgradeToWebSocket()` invokes
`onWsOpen` **synchronously and re-entrantly**: the callback has already run by
the time `upgradeToWebSocket()` returns the `wsId`. Register any per-socket
state inside `onWsOpen` (or immediately after the call returns) — never on a
later turn — because inbound frames can arrive at once. In particular, frames
the client pipelined in the **same TCP segment** as the handshake are handed to
`onWsMessage` right after `onWsOpen`, also synchronously within that same
`upgradeToWebSocket()` call, so a client that sends its first frame together
with the Upgrade is never dropped.

permessage-deflate (RFC 7692) is opt-in via options.wsDeflate (off by default,
which declines the extension). Feature-detect support with
`probe().capabilities.wsDeflate` rather than by version. When enabled, the
engine inflates inbound compressed messages (with a zip-bomb output cap → close
1009; bytes that are not a deflate stream → close 1007) and compresses
outbound sends over the threshold. Inbound text is UTF-8-validated after
inflate (→ close 1007 on failure). Once a message has failed either check,
the frames behind it in the same read are not delivered.

Compression makes the size of what is sent depend on its content. Leave it
off for sockets on which a secret and bytes that someone else chooses are
sent together: in one message, or, with context takeover (the default), in
any two messages of one connection, since each message is compressed against
the ones before it. `serverNoContextTakeover` or `sharedCompressor` confine
that to a single message. Each connection that negotiates the extension
holds a compressor of about 260 KB from its handshake on (measured: 207 KiB
resident against 7 KiB for a socket without it); with `sharedCompressor`
there is one for the whole server.

An offer is declined - the 101 carries no `Sec-WebSocket-Extensions` and the
connection works uncompressed - when RFC 7692 §7 says so: an unknown
parameter, the same parameter twice, a value on `server_no_context_takeover`
or `client_no_context_takeover`, or window bits outside 9..15 or written with
a leading zero. The next offer in the list is then considered. Several
`Sec-WebSocket-Extensions` lines are read as one list (RFC 6455 §9.1).

## HTTP/2 connections that last

**A header is sent once.** A response says much of what the one before it said:
its content type, the security headers an application sets, the date. HTTP/2
lets a server send such a field once and name it by a number from then on
(HPACK, RFC 7541), and from 1.4.2 on the engine does: a field it has told a client is
one byte in every later response on the connection. The header block of a small
JSON answer is 4 bytes where it was 72, and with a dozen security headers in it
17 where it was 727.

- What is numbered: the headers of prepared responses, the `Date`, statuses,
  a `Content-Length` that comes twice in a row, and of the headers given to
  `respond()` and `writeHead()` those that have been seen before. A value that
  never comes again (a request id) is never kept.
- `Set-Cookie` never is, and is marked so that no proxy keeps it either.
- A client that allows no table, or one smaller than the usual 4,096 bytes, gets
  every field in full.

**A client can be gone without a word**: a phone out of reach, a laptop that was
shut. TCP tells a server nothing while it has nothing to send, so whatever such
a client had open stays open: long polls, event streams, calls. With
`pingIntervalMs` a client that has sent nothing for that long is asked for a
sign of life, and one that gives none within `pingTimeoutMs` is closed. Every
client answers by itself. (A connection with no request on it is asked only
where `idleTimeoutMs` is 0: that ends it otherwise.) The question goes out at the first sweep after the
time has passed (a sweep comes every half of the shortest timeout, between a
quarter of a second and four seconds).

**A connection can be too old**: behind a load balancer that spreads
connections, those that last stay where they were made, and a server added
later gets none of them. With `maxConnectionAgeMs` a connection of that age is
told to open no more requests (GOAWAY). What it has is served to the end, or for
`maxConnectionAgeGraceMs`, and the client opens another.

## gRPC

With `grpc: true` a server takes gRPC calls beside its other requests, on the
same port: over HTTP/2, in cleartext or TLS, and over HTTP/3. The engine does
what is the same for every service - tells calls from requests, puts messages
together and cuts them apart, holds clients to a length, reads the deadline,
sends trailers - and knows nothing of services, Protocol Buffers or what a
status means: that is for what is built on it.

```js
const id = engine.serve({
  onRequest(reqId, method, path) {
    if (method === 8) return call(reqId, path);
    // ...any other request
  },
  onReadable(reqId) { more(reqId); },      // only for methods given to setGrpcStreaming()
  onAborted(reqId) {}, onWritable(reqId) {},
}, { http2: true, grpc: { maxMessageSize: 4 * 1024 * 1024 } });

let { info, chunk } = engine.getGrpcInbox(id);
const HEAD = engine.prepareResponse(id, 200, ['content-type', 'application/grpc']);
const OK = engine.prepareResponse(id, 200, ['grpc-status', '0']);

function call(reqId, path) {
  let at = engine.grpcOpen(reqId);
  if (at === -3) {                         // the chunk is full: nothing was taken
    chunk = engine.getGrpcInbox(id).chunk;
    at = engine.grpcOpen(reqId);
  }
  if (at === -2) return;                   // the client is gone
  const [size, head] = info;
  if (size === 0) return engine.endWithTrailers(reqId, ['content-type', 'application/grpc', 'grpc-status', '13']); // no message
  const bytes = at === -1 ? Buffer.from(engine.grpcTake(id)) : Buffer.from(chunk, at, size + head);
  // bytes[0] says whether the message is compressed, the four behind it how long it is
  const answer = methods.get(path)?.(bytes.subarray(5, size));
  if (answer) engine.grpcRespond(reqId, HEAD, answer, OK);
  else engine.endWithTrailers(reqId, ['content-type', 'application/grpc', 'grpc-status', '12']);
}
```

**What is a call.** A POST with the content type `application/grpc`, alone or with
something behind it (`application/grpc+proto`). `application/grpc-web` is another
protocol and a request like any other, and so is every POST over HTTP/1.1.

**What it brings** is copied into a chunk of 32 KB that JavaScript reads from:
an `ArrayBuffer` for each message would cost more than all the rest of a call.
`grpcOpen()` returns where, and `info` says what is there:

| `info` | |
| --- | --- |
| 0 | bytes of messages: whole ones, each behind its prefix of five bytes. 0: there is none, and nothing of one at the offset |
| 1 | bytes of header text behind them: `name:value\n` for each field, and before those `:peer`, the client's address and port. Only from `grpcOpen()` |
| 2 | 1: there will be no more messages; 2: the call has a deadline; 4: it has one that is not valid; 8: its last message ended half-way. Added up |
| 3 | the time it has left, in milliseconds, counted from when its head arrived. This and the next two only from `grpcOpen()` |
| 4 | the compression its messages are in: 0 none, 1 gzip, 2 deflate, 3 another |
| 5 | those the client takes: 1 gzip, 2 deflate, added up |
| 6 | the length of a message that was longer than `maxMessageSize`, or 0 |

A chunk is written once: a view of it stays what it was, for as long as it is
kept. (It keeps the whole chunk alive. Copy a few bytes that are to be kept for
long.) Messages of more than 4 KB are not copied: `grpcOpen()` returns -1, and
`grpcTake()` hands over a buffer with the same content.

**Methods that take a stream of messages.** Every call is handed over when it is
complete, except those of a method that `setGrpcStreaming()` has named: they are
handed over with their head. `onReadable` says that there are messages where the
handler had taken all, or that there will be no more, and `grpcRead()` takes
what there is. A handler that is not ready for more does not ask, and the client
is stopped by flow control once the stream's window (`initialWindowSize`) is
full; other calls on its connection go on. A message longer than the window is
received all the same. `setGrpcStreaming(id, '*')` is for every method that is not
named, `setGrpcStreaming(id, path, false)` for one that takes a single message: a
call of a method that does not exist can then be answered at once, where its
client is waiting for that before it ends its side. The call can be open for as long as both sides like; a
message that has begun has `requestTimeoutMs` to be complete, or the call is
reset and `onAborted` follows.

**The answer** of a method with one message is one call, `grpcRespond()`: the
head, the message behind its prefix, the trailers. For several messages it is
`writeHeadPrepared()` or `writeHead()`, `grpcWrite()` for each - false means wait
for `onWritable`, as with `write()` - and `endWithTrailers()`. A call that fails
before anything was sent is answered with `endWithTrailers()` alone, which is
one header block and the form that gRPC's retry policies look for. The head of
an answer has the fields it is given and no `Date` of the engine's: clients show
their application every field as metadata, and gRPC's own servers send none.

**A message that is too long** is refused by its prefix, before it is received:
the client gets the status RESOURCE_EXHAUSTED (8), and nothing reaches the
handler. In a stream of messages the ones before it are handed over, and then
`info[6]` says how long it would have been: the answer is the handler's.

What it costs, on one thread of an M2 Ultra under Linux, a call of a few bytes
each way: 0.9 us of CPU from the socket to the socket, about as much as an HTTP/2
GET.

## HTTP/3

`http3: true` serves HTTP/3 (RFC 9114) beside HTTP/1.1 and, with `http2`,
HTTP/2: at the same address, on the UDP port with the number of the TCP port.
A request on it is a request like any other - the same callbacks, the same
accessors, static and parameter routes, prepared responses, streaming, batched
dispatch - and nothing in a handler has to know (`getRemoteAddress()` is the
address the client has now: over QUIC it may change during a connection).

**What it takes.**

- `ssl`, with TLS 1.3 allowed (`maxVersion`): there is no HTTP/3 without TLS.
  Everything else in `ssl` holds for it as it does for TCP - ciphers and
  groups, client certificates and their CAs, revocation lists, ticket keys -
  and `updateSsl()` changes both.
- The binary that carries BoringSSL, which is the default one. The one on
  node's OpenSSL has no QUIC: with it `probe().capabilities.http3` is false
  and `serve({ http3 })` throws `MORO_ENGINE_HTTP3_UNAVAILABLE`. A process that
  needs OpenSSL (FIPS, an engine) serves HTTP/1.1 and HTTP/2 as before.
- UDP reaching the server: in the firewall and the security group, in a
  container's port mapping (`-p 443:443/tcp -p 443:443/udp`), through the load
  balancer. A client that gets no answer over UDP goes on over TCP. Behind a
  proxy that ends TLS (nginx, a CDN) HTTP/3 is the proxy's to serve, and the
  engine needs none.
- On Linux, room in the kernel's UDP buffers for traffic of any size. The
  engine asks for `socketBufferSize` (4 MiB) and gets at most
  `net.core.rmem_max` and `net.core.wmem_max`, 208 KiB on most distributions:
  enough for a small service, and lost packets for a busy one. Set both to
  4194304 or more on a host that serves HTTP/3 in earnest.

**How clients find it.** A browser asks over TCP first. The server's HTTP/1.1
responses, and the first sixteen of an HTTP/2 connection, carry
`Alt-Svc: h3=":<port>"; ma=86400`, and the browser comes over QUIC the next time,
for a day. `altSvc: false` leaves the
field out; a string takes its place, for a server whose clients see another
port than the one it listens on (`altSvc: 'h3=":443"; ma=86400'` behind a port
mapping). A response that brings an `Alt-Svc` of its own then has two.
Browsers do not take HTTP/3 from a server whose certificate they do not trust,
a self-signed one of `localhost` included; `curl --http3-only -k` does.

**Limits and timeouts** are the ones of `serve()`:

| | over QUIC |
| --- | --- |
| `idleTimeoutMs` | the idle timeout the server announces; a client may announce a shorter one. As over TCP, a connection is not idle while a handler holds one of its requests (since 1.4.2): its client is asked for a sign of life in time |
| `requestTimeoutMs` | for the handshake (ten seconds at the most), and then for each request by itself: one that is not whole by then is answered 408 and no longer read, and the connection goes on - if the client then ends the request, as it is told to, within as long again |
| `responseTimeoutMs` | how long a client may leave everything it is owed unacknowledged |
| `maxHeadSize`, `maxHeaders`, `maxUriSize`, `maxBodySize` | as on HTTP/1: 431, 414, 413, on the stream |
| `maxConnections` | TCP and QUIC connections together; a client over it is refused (CONNECTION_REFUSED). Handshakes of clients that have not shown that they are at their address take no room from TCP, and at most a quarter of it from other QUIC clients. Without it a process takes as many QUIC connections as it may have files open, which is what bounds TCP, and no more than fit into half of its memory (one at rest takes about 43 KB) |
| `writeHighWaterMark` | per response: `write()` returns false above it, and `onWritable` follows. Per connection: while more than this waits to be sent, the client's next requests wait too, except those it marked as more urgent (`priority: u=...`) and up to six it marked as usable in parts (`i`) |
| `responseBackpressureLimit` | per connection: it is closed when it is given more while over that many bytes of earlier answers wait that its client has not let the server send. One answer larger than the limit is delivered |
| `memoryBudget` | counts what QUIC connections hold as well: requests until a handler has them, what has arrived ahead of bytes that are missing, and answers until they are acknowledged |

A client may give up five hundred requests at once, and fifty a second after
that; one that goes on faster is closed with `H3_EXCESSIVE_LOAD` (the HTTP/2
rule, CVE-2023-44487).

**Several threads** (`reusePort`). Each thread has a socket on the port, and
the kernel picks one for a datagram by the addresses on it. The engine spreads
connections more evenly than that: a new one goes to the thread that has
fewest. A datagram that arrives at another thread than its connection's - the
client changed networks, or its NAT gave it another port - is handed to the one
that has it, and the connection goes on. Between processes (`cluster`) nothing
is handed over: there, a client whose address changes may have to connect
again.

**Stopping.** `stopListening()` refuses new connections and tells the clients
of the others to send no more requests (GOAWAY). What is in flight is answered;
a request sent after that is refused so that the client can send it elsewhere
(`H3_REQUEST_REJECTED`); and a connection with nothing left to answer is
closed. (In a cluster of processes the kernel goes on dealing new clients to one
that is stopping for as long as it has connections; they are refused, and try
again or use TCP. Threads of one process pass them on to each other.)
`close()` ends every connection. The requests handlers hold are aborted, as on
the other protocols; what has been answered in full is still delivered, which
over TCP is the kernel's doing: a connection with an answer on its way is closed
when its client has all of it, or after three seconds, and every other one at
once. Until then the process has something left to do, and the UDP port is in
use (a server that the same thread starts on it gets it all the same);
`close(serverId, callback)` says when it is over. `process.exit()` waits for
nobody - call it from that callback -: what can be sent at once is sent, and the
clients are told. Only a process that is killed leaves them to find out by
themselves: the next one does not know their connections, and - unlike a TCP
stack - cannot prove to them that it is the same server, so they wait for a
timeout and connect again.

**What it costs.** Most of QUIC happens in the process instead of the kernel:
each packet is encrypted, sent, acknowledged and accounted for here. A request
costs about half as much CPU again as over HTTP/2, for small responses and for
files. On Linux the engine sends and receives up to 64 packets with one
system call where the kernel can (`UDP_SEGMENT`, 4.18; `UDP_GRO`, 5.0);
elsewhere it is one call for each. HTTP/3 is worth it for clients on networks
that lose packets or change; between servers in one data centre it is not.

**What it is made of.** The QUIC transport is ngtcp2, linked into the binary
at a pinned commit like BoringSSL (`probe().quic` says which version;
`tools/ngtcp2.mjs`). The sockets, the timers, HTTP/3 and QPACK are the
engine's own (`docs/DESIGN.md`). Offered: QUIC versions 1 and 2, connection
migration, path MTU discovery, ECN, key updates, Retry and address tokens,
RFC 9218 priorities. Not offered: 0-RTT (its requests can be replayed),
WebSocket over HTTP/3 (RFC 9220; browsers use HTTP/1.1 for them), server push,
CONNECT, datagrams.

## Memory

**A connection between requests holds no request state**
(`capabilities.restingConnections`, 1.2.3). The parser, the snapshot of the
request a handler was given, and the buffers responses are built and batched
in belong to a request, not to a connection: a connection takes them from its
server's pool when bytes arrive and gives them back when it comes to rest
(nothing received and unparsed, nothing staged, no response being built or
written, no request a handler still holds; a connection that has sent
nothing yet, or only its TLS handshake, is at rest too). Measured on Linux, a held HTTP/1.1
keep-alive connection costs 480 bytes of engine memory where it cost about
1.8 KB (the connection structure was 1,376 bytes and its buffers stayed with
it), 136 MB less for every 100,000 connections held. A thread serves one read
at a time, so the states in use are the requests handlers are holding and the
responses still on their way out, and a busy thread parses in a handful of
warm ones. A WebSocket and an HTTP/2 connection keep theirs for as long as
they live. Nothing is configured, and nothing changes on the wire.

**What a pooled state may hold** (1.2.4). A state keeps the capacity of its
buffers for the next request, and the peer decides how far some of them grow:
the path, the query and the header fields of a request are each stored in a
buffer of their own, up to `maxHeadSize`, in the parser, in the snapshot a
handler reads and in each of the sixteen slots pipelined requests are staged
in. A state holding more than 128 KiB of buffer storage is freed instead of
kept: at once when its connection comes to rest behind a request head of more
than 16 KiB, and at the next sweep otherwise (the sweep measures every pooled
state, so many requests with smaller heads cannot add up past the bound
either). Up to 256 states are kept after a burst of requests held at once;
the sweep brings the pool back to 32, and the ones it keeps are the ones
holding least. `probe().requestStates` is `{ pooled, bytes }`: how many
states the calling thread's servers keep for the requests to come, and the
storage they hold. The request objects an HTTP/2 server keeps for reuse are
counted in it and held to the same bound.

**The buffer budget** (`memoryBudget`, `capabilities.bufferBudget`, 1.2.4).
Every limit above is a limit on one connection: `maxBodySize` on its request,
`maxPendingBytes` on its unread input, `wsMaxMessageSize` on its message, the
write high-water mark on its responses. A server accepts as many connections
as it has descriptors for, and ten thousand peers that each send most of a
10 MiB body, or each ask for a large response and read none of it, stay
within all of those and have the process hold a hundred gigabytes. So what
all connections hold together is counted as well:

- *What is counted.* For each connection, the storage of the request it is
  still receiving (the parser's input buffer and the body, input kept behind
  a response in flight, a WebSocket message being reassembled, the requests
  an HTTP/2 or HTTP/3 connection has in flight - the heads of those whose
  bodies are still arriving, by what they decode to, and the room set aside
  for the bodies - a header block still arriving in
  `CONTINUATION` frames and input it has kept) and of the response bytes
  its peer has not taken (the write queue, and what HTTP/2 flow control is
  holding back). Not counted: what a handler holds once a request is its
  own, the JS heap, and what the kernel buffers for a socket. On Windows
  the last of these is more than a buffer's worth: Winsock takes the first
  two sends outstanding on a socket whole, whatever their size, and reports
  them complete (see `wsSend`, "On Windows"), so a response the system has
  taken that way is held by the system and is in no queue of the engine's.
  It is not counted, a peer that never reads it is not closed by the rule
  for peers that stop (`idleTimeoutMs` closes it), and the count and both
  rules begin with the third send outstanding on a connection. Requests
  still arriving are counted there as everywhere.
- *The bound.* `memoryBudget` is for the process: unset, an eighth of the
  memory the process may use (the cgroup limit of its container when there
  is one, the machine's memory otherwise); `Infinity` for none. It is
  divided evenly among the threads that have a server listening, and a
  thread's share is never below the largest single message its servers
  accept (`maxHeadSize + maxBodySize`, or `wsMaxMessageSize`), so a request
  that was accepted before there was a budget is still accepted on an idle
  thread whatever the limits are set to - and a budget set below that is
  raised to it. Servers of one thread share its share; the largest
  `memoryBudget` among them is the one that counts.
- *Over it: requests.* Where a connection's read ends on a thread that is
  over its share, the connection is closed if what it has sent and no
  handler has been given yet comes to more than 16 KiB: an HTTP/1 request
  still arriving, with no response of that connection ahead of the answer,
  is answered `503` with `Connection: close` (and its buffers are released
  at once); a WebSocket whose message is being reassembled is closed with
  code 1013; an HTTP/2 connection is sent `GOAWAY`. What is measured there
  is the bytes the peer has sent, not the storage they are in, so a request
  of up to 16 KiB is never refused for the budget, whatever the buffers it
  is parsed into held for an earlier request: the small requests of a busy
  server, a health check among them, are served while it is full. Nor is a
  connection refused for the response bytes it is owed itself: a request
  pipelined behind a large response is refused only if the thread is over
  its share without them. Nothing waits for room: a connection made to wait
  keeps its descriptor and what the kernel has buffered for it, and when
  every holder is waiting none of them completes.
- *Over it: responses.* Response bytes are counted, and they are never the
  reason a connection is closed where they are queued: nothing says, at that
  moment, whether the peer is reading. A response of any size to a peer that
  takes it is delivered whole, as it was before there was a budget, also
  when it is larger than the thread's share. While it drains it is part of
  what the thread holds, so a thread kept over its share by responses
  refuses requests of more than 16 KiB on its other connections until they
  have gone out (`responseBackpressureLimit` is the cap on what one
  connection may be owed, for an application that wants one). A peer that
  takes none of what it is owed is closed at the sweep:
- *Peers that fill it and stop.* At each sweep, while less than an eighth of
  the share is free, a connection that has more than 4 KiB of requests still
  arriving or of responses not taken, and has moved nothing in either
  direction for a whole sweep interval, is closed - unless a handler holds
  its request and nothing is queued for it (on HTTP/2: unless a handler
  holds one of its requests and no response is waiting on a window). Moving
  is bytes read from the peer, a write that completed, a write queue shorter
  than at the sweep before, or an HTTP/2 window opened for a held response,
  with or without `responseTimeoutMs`: a download that keeps moving is not
  closed by this rule, and neither is an idle WebSocket for the buffer a
  delivered message left behind. For a response the kernel has the last
  word: a socket takes from the engine's queue in steps (on Linux, once a
  third of its send buffer is free: over a megabyte for a buffer that has
  grown), so the queue of a peer that reads a few hundred kilobytes a second
  can stand still for sweeps on end. Before such a connection is closed the
  engine asks the kernel how much of its output the peer has not
  acknowledged (Linux and macOS), and less than at the sweep before is
  movement: a peer that is reading is not closed for the size of those
  steps, and one that reads nothing - its window shut, the send buffer full
  - still is, at the same sweep as before. Two limits remain. On Windows
  there is no such count, and the queue alone is looked at. And nothing on a
  server shows a peer to be reading while that peer's own TCP stack keeps
  the news to itself: one that acknowledges nothing and opens no window for
  a whole sweep interval (the sweep runs every second at the default
  timeouts; some stacks announce a window only once a quarter of their
  receive buffer has been read) counts as having moved nothing, at a moment
  when the thread is nearly out of room. Only then: with room to spare
  nothing is closed by this rule, and `responseTimeoutMs` gives a slow
  reader its full time. Without the rule, a peer that
  sends most of a body and then nothing, or asks for responses and reads
  none of them, would keep the budget full until `requestTimeoutMs` or
  `responseTimeoutMs`, five minutes by default, and every connection that
  needed room in that time would be the one closed.

`probe().bufferBudget` is `{ held, limit, shed, evicted }` for the calling
thread: the bytes counted now (by the capacity of the buffers, which is what
is allocated), the thread's share (`Infinity` when it has none), connections
closed because their requests needed room there was none of, and
connections closed at the sweep for holding buffer memory without moving a
byte. A connection is counted where its read ends, when it then holds bytes
of its peer's or for it, and where a write is queued for it or completes;
the sweep counts every connection afresh, and with it the storage a request
state has kept from earlier requests (`probe().requestStates`), which is the
engine's and not a peer's doing. Nothing is paid for the budget on the path
of a request that is answered within the read that brought it: such a
connection is at rest when the read ends and has nothing counted.

**Responses nobody reads** (1.2.5). Response bytes close nothing where they
are queued, and the sweep's rule above needs two sweep intervals in which
the connection moved nothing in either direction - seconds, and never for a
peer that keeps sending. A request of a hundred bytes can ask for a megabyte,
so that is not a bound on a thread whose peers ask and do not read. While a
thread holds twice its share, the engine therefore looks four times a second
at every connection owed more than it may always hold, and closes the ones
whose peer has taken nothing at two looks running - no write completed, no
byte of its queue acknowledged (the engine's queue plus the kernel's send
queue), no held-back HTTP/2 bytes sent because a window opened - the one
owed most first, until the thread is within its share again. What the peer
sends does not count, and on a connection with responses behind a window a
completed write does not either. A peer that reads, at any speed, is not
closed; below twice the share none of this runs. They are counted in
`probe().bufferBudget.evicted`.

On a thread over its share, a connection's further requests wait once it has
that much response it has not taken, where the write high-water mark applies
otherwise. "That much" is 16 KiB, and each connection's part of half the
thread's share when the thread has more connections than that half has
16 KiB for, 4 KiB at the least: with the default budget in a 4 GiB container
and two threads, 16 KiB up to 8,192 connections a thread and 8 KiB at
16,384. Nothing is refused by it: a request of up to 16 KiB is never refused
for the budget, whatever the crowd.

**The socket budget** (`capabilities.socketBudget`, 1.2.5, Linux). The buffer
budget counts what the engine has read. What it has not read yet is in the
kernel: every connection has a receive buffer there, 128 KiB to begin with
at Linux defaults, the peer decides how full it is, and the memory is
charged to the process's cgroup like its own. Peers that send faster than a
server reads keep those buffers full, so it is the number of connections,
and nothing they are allowed to send, that decides how much that is: 32,768
of them can hold 4 GiB. The kernel does not refuse the packet that fills the
cgroup; the process is killed at its next page fault.

So the receive buffers of a thread's connections have a budget as well:
twice the thread's buffer budget, which is a quarter of the memory the
process may use unless `memoryBudget` is set, divided among the threads
that serve.

- While a thread's connections fit in it with the system's buffer each,
  nothing is done: no socket option is set, and the kernel sizes every
  buffer itself as it does for any server. In a 4 GiB container that is up
  to 8,192 connections; with 64 GiB, 131,072.
- Past that, each connection's receive buffer is set (`SO_RCVBUF`) to its
  part of the budget: the largest power of two that fits, 64 KiB at most and
  16 KiB at least. A new connection gets it when it is accepted; the ones
  already open get it at the accept that halves the part, or at the sweep.
  The peer is told of a smaller window and sends less.
- When connections have gone and there is room again, the buffers that were
  set are raised at the sweep, and with no crowd left to 128 KiB. (A buffer
  that has been set is no longer resized by the kernel, so such a
  connection keeps 128 KiB for the rest of its life, where one never
  touched may grow to the system's maximum under a fast upload.)

What a crowded thread's connections pay is the speed of a body larger than
the buffer, from a peer whose TCP segments are larger than the buffer, which
means a peer on the loopback interface (64 KiB segments): a sender does not
split a segment to fit a window, it waits for its probe timer, and the body
arrives one buffer at a time, about five a second. Measured there, a 1 MiB
body through 32 KiB buffers took 6.7 s and through 16 KiB buffers 13 s; a
body that fits the buffer, and any body at 64 KiB or with the system's
buffer, arrived at once. Peers on a network send segments of 1.5 KiB and are
not paced this way. A reverse proxy on the same host is a loopback peer, but
its connections are few, and buffers go below 64 KiB only past four
connections per MiB of the process's memory. (Measured on Linux 6.12.)

**What a connection brings** (1.2.6). A buffer set at accept bounds what
arrives afterwards; what arrived while the connection waited in the listen
queue - up to the listener's 128 KiB - is charged to the process the moment
`accept()` returns it. A server short of CPU accepts far faster than it
reads, so on a thread that is crowded (or, on epoll, behind) the engine asks
each accepted socket what it has waiting and counts it until it has been
read (`probe().bufferBudget.fresh`). A connection that brings more than
16 KiB when that count has reached a quarter of the thread's socket budget
is closed at accept with a reset (`refused`); one that brings 16 KiB or less
is never refused, so small requests and health checks get in.

`memoryBudget` is the one setting: a number moves both budgets (the socket
budget is twice it), `Infinity` turns both off. `probe().bufferBudget`
reports `connections` (the thread's), `sockets` (its share, `Infinity`
without one), `receiveBuffer` (what each connection's buffer is held to now,
0 while the system's own fits) and `resized` (how often a buffer was set).
The bound is conns x 16 KiB at the least, so past 16 KiB per connection of
the budget it is `maxConnections` that bounds what the kernel holds. On
macOS and Windows nothing is set and `receiveBuffer` is always 0.

**`trimMemory()`** (`capabilities.memoryTrim`, 1.2.3) gives back what an
isolate's start-up left behind: one memory-reducing collection of the calling
isolate's heap (V8's low-memory notification) and, on glibc, the allocator's
free pages. A heap that has just loaded an application holds about as much
committed-and-free memory as live memory and keeps it while the process is
quiet. Measured on a worker thread that had loaded a framework and an
application: 24.0 MB of heap before, 14.1 MB after. It is a synchronous
collection, so call it once per isolate after start-up, not on a request
path; the heap grows again as load needs it.

## Work that lands on one thread

(1.3.0; Linux and macOS, on every transport; `handoff`, on by default.)
Servers on several threads that listen on one address with `reusePort` are dealt its
connections by the kernel: by a hash of the peer's address and port, once,
when the connection is made. Connections come out even. The work does not
have to: a reverse proxy keeps a pool of a few connections and sends
everything down them, clients that all reconnected after a restart stay
where they landed, one caller is busy and a thousand are quiet. The threads
those connections were dealt to run flat out and their requests wait on one
another, while the threads beside them have nothing to do.

So the servers of one address, on the threads of one process, tell each
other every tenth of a second how many of their connections brought them
something to read and how much of the time their loop was not waiting. A
server whose loop was busy for three quarters of the time or more, and that
has more such connections than the servers have on average (by a quarter
and one), hands the excess to the servers whose loops were idle for half
the time or more and that have fewer than the average. Each of those gets
its share of what it lacks; when several servers give at once each gives
its share, worked out from the same figures, so the idle ones are filled
once.

What is handed over is a plain HTTP/1.1 connection between requests: one
with no request being read, parsed or answered, nothing written and not yet
sent, and no close under way. All there is of such a connection is its
socket; the thread that takes it treats it as one it accepted, and the
connection's next request is read there. Bytes the peer had already sent
wait in the socket and are read by the new thread. An application sees no
difference: the engine gives JS request ids, never a connection, and any
connection of the address could have been dealt to any of its threads to
begin with.

On macOS this matters more than on Linux: its kernel does not spread the
connections of a shared port at all and may give every one of them to the
same thread, so that a server of several threads there served on one.
Windows has no `reusePort`: a port has one thread, and there is nobody to
hand a connection to.

What does not move:

- a connection under TLS, an HTTP/2 connection, a WebSocket (there is more
  to them than a socket);
- a connection in the middle of a request, a response or a close;
- anything from a thread that keeps up, however its connections lie: nothing
  waits there;
- anything to a thread that is itself busy, however few connections it has;
- the one connection that keeps a thread busy by itself: a connection is not
  divided.

`maxConnections` is counted per server, and a server is not handed
connections beyond it as far as the giver can tell (the figure is a tenth
of a second old); one that arrives anyway is kept. `handoff: false` leaves a
server out, and `MORO_ENGINE_HANDOFF=0` every server of the process;
`probe().handoff` counts what a thread's servers have given and taken.
Servers in different processes (`cluster`) do not hand connections over.

## A loop that falls behind

(1.2.4, the epoll transport.) A loop turn serves every socket that has
something to read, and what a socket's service costs is whatever its bytes
ask for: one request, or a read buffer full of pipelined ones, or a body
whose handler takes milliseconds. With thousands of sockets ready at once a
turn takes seconds, and everything else the loop does waits for it: its
timers, the connections waiting to be accepted, the request of a client that
has just connected. A flood of requests that each look reasonable then makes
a server unreachable without exhausting anything.

So a turn has a time slice of 50 ms. A turn that fits in it - which is every
turn of a loop that is keeping up - is served exactly as before, and reads
the clock only once per 32 sockets served. A turn that does not fit ends
there, and until everything has been caught up with:

- sockets wait their turn on two queues. One for sockets that were not
  served in the turn before - a connection just accepted, or one that has
  been quiet: they go first, within half of each slice, taken from both
  ends of their queue - the oldest for the first half of that time, then
  the newest, and one from each end whatever the clock says (the newest
  since 1.2.7). One for the sockets that were served in the turn before
  and are ready again: oldest first, for the rest of the slice. So the
  busy connections take turns among themselves, and what a newcomer waits
  for is the first service of the newcomers around it, not the work the
  busy ones have brought. Nobody waits for ever behind connections that
  came later: when every service takes a slice by itself, a turn serves
  the oldest and the newest, and the oldest end moves every turn. The
  same holds for a process on a CPU quota (a container's CPU limit), which
  is stopped for the rest of a period in the middle of a turn and finds
  the slice over when it runs again: before 1.2.7 the newest then had no
  service at all, and a client that had just connected - a health check -
  waited for the whole queue ahead of it;
- a service reads less than a whole 64 KiB buffer once more than 256 sockets
  wait - proportionally less, down to 1 KiB - so that a round over all of
  them takes about as long whatever their number; the bytes not read stay in
  the socket for its next turn;
- the listener is given up to 1,024 connections per turn instead of 64, so
  that a wave of connects does not sit in the listen queue ahead of the
  client that connects next;
- a waiting socket is not polled (its turn comes from the queue), and the
  loop does not sleep while any waits.

Nothing is dropped, and nothing is served less often than the load allows:
the order of service is what changes, and only while turns do not fit their
slice. Nor is a connection timed out for the time its socket waits: a sweep
counts nothing towards `idleTimeoutMs` or `requestTimeoutMs`, towards the
deadline of an HTTP/2 window or towards the buffer budget's eviction against
a socket that has not had a turn since the sweep before, and the counts go
on once it has had one. `responseTimeoutMs` runs as ever for what is queued
on the socket itself - the sweep pushes that queue while the socket waits -
so a peer that has stopped reading is closed when it would have been.
`probe().turns` is `{ cut, waiting }`: how many turns ended on their
slice with sockets still to serve, and how many sockets are waiting now;
both stay zero on a loop that keeps up. `MORO_ENGINE_SERVE_DEBUG=1` logs a
line every quarter of a second while sockets wait. The libuv and io_uring
transports serve every turn in full, as before.

A connection nothing more is read from - one that is lingering after its
last response, or was answered with an error and is being closed - has what
its peer still sends discarded in the kernel (`MSG_TRUNC`), up to 1 MiB a
turn, instead of copied out and dropped: the rest of an upload that was
answered 413 costs the server no copy and does not sit in a receive buffer
while the connection lingers.

## A busy turn is served in batches

(1.4.0, the epoll transport.) When sixteen sockets or more have something to
read in one turn of the loop, they are served in batches: the responses of up
to sixteen of them are held as their handlers return, and sent one behind
another when the last of the batch has been served. The handlers then run
together and the sends run together, where every request used to take the
processor from one to the other and back; and a peer that has several
requests with the server - a proxy, a connection pool - is woken for their
responses once and not once for each.

Nothing about a response changes: not its bytes, not their order on any
connection, not what `respond()`, `write()` or `wsSend()` returns. What is
held is what a connection's own handlers have answered it with by the time
they return, up to 8 KiB of it. What a handler sends to other connections -
a WebSocket message to every member of a room, the answer to a request that
was waiting - goes out as it is sent, as before, and so does a response of
more than that, the last response of a connection, and everything on HTTP/2.

A response that is held waits for the sockets served right after its own:

- at most half of the sockets the turn began with, and never more than
  fifteen others;
- for two microseconds for each socket of the turn, and never more than a
  tenth of a millisecond, as long as handlers take about as long as the one
  before them. The clock is read after each socket, and what is held goes
  when another like the last would take it past that. (The time is counted
  from the return of the handler that gave the response.)
- and for a handler that turns out to take longer. It cannot be interrupted,
  so what was held when it began is sent when it returns. The engine keeps an
  account of this: over time, what responses have been held past their time
  may not exceed what batching saves, and while it does, turns are served one
  socket at a time, as they were before 1.4.0. An application with slow
  handlers among its fast ones is therefore not batched, or hardly; one whose
  handlers are all slow never has a response waiting for another; and an
  occasional pause (the garbage collector's) changes nothing.

A turn of fewer than sixteen sockets is not batched, so a server that is not
busy answers each request as soon as it can.

Three things to know when a handler does something unusual:

- One that blocks its thread (`Atomics.wait()`, `execSync()`) blocks
  everything on it, and that includes what was held when it began. It must
  not wait for another client to have *read* a response given on the same
  thread a moment ago.
- Over TLS a response given early in a handler used to leave before the
  handler returned, and on a batched turn it leaves after, as a response on a
  plaintext connection always has. (What is streamed with `write()` still
  leaves as it is given.)
- `process.exit()`, and an error that ends the process, send what is held
  first. A process that is killed or aborts takes it along: the responses of
  one batch at the most.

`probe().turns` counts it: `batches`, the writes `held` in them, and how
often those were sent `early`, before their batch was done.
`MORO_ENGINE_TURN_BATCH=0` turns it off for the process. It is also off where
reading the clock takes a quarter of a microsecond or more (a virtual machine
whose clock source the C library cannot read by itself), since the clock is
read once for every socket served. The libuv and io_uring transports send
each response as it is given.

## The sockets of a turn share a call into JavaScript

(1.4.5, the epoll transport, Node.js 24 and later.) When several sockets have
something for your callbacks in one turn of the loop, the engine goes into
JavaScript once and calls them there one after another. Going in and coming
back takes about as long as a short handler does: V8 and Node.js have a way in
each, and Node.js makes an object for every call from outside, sets up its
async context, and looks at what has been queued when it returns.

For a callback everything is as if it had been called by itself:

- The order is the same. A socket is read, its handler runs, what that has
  queued with `process.nextTick()` and promises runs, and its response goes out
  (or is held, as above). Only then is the next socket read. Node's own timers
  do the same between two of theirs.
- What a handler gives `AsyncLocalStorage.enterWith()` is not there for the
  next one.
- What a handler throws is reported as before, and the next one runs. What a
  `nextTick` callback throws, and a rejection nobody handles, reach
  `uncaughtException` and `unhandledRejection` ahead of the next handler.

Requests over HTTP/1.1 without TLS that arrive whole and one at a time are
handed over this way, and WebSocket messages of up to 4 KiB (those of one read
together, as before). Everything else has a call of its own, as it had: TLS,
HTTP/2 and HTTP/3, pipelined requests, uploads that take several reads until
the last of them, `Expect: 100-continue`, upgrades, the end of a connection.

One thing is shared: the object `async_hooks.executionAsyncResource()` returns.
An `AsyncLocalStorage` keeps nothing on it from Node.js 24 on. A tool with an
init hook of its own (`async_hooks.createHook({ init })`) might, so once there
is one, every callback has a call of its own again, for as long as the server
runs: the very next one, when the tool gets its hook inside a callback. (A
debugger that follows asynchronous calls has such a hook.) So it is before
Node.js 24 and with `--no-async-context-frame`.

`probe().turns` counts it: `shared` calls, and the `sharedSockets` they have
served. `MORO_ENGINE_SHARED=0` turns it off for the process.

## Adding a native export (maintainers)

A native function is declared in four places and `npm run check:exports`
fails until all four agree: `Initialize` in `src/binding.cpp`, the
`NATIVE_API` allow-list in `packages/engine/index.js` (a name missing there
reads as `undefined` without ever loading the addon), the live-binding
re-exports in `packages/engine/index.mjs`, and `packages/engine/index.d.ts`
(both the `export function` and the `declare const engine` block). A
capability flag is declared in `Probe()` (`setCap`) and in
`EngineCapabilities`; a `serve()` option in the option parser and in
`ServeOptions`. Document the behaviour here in the same change.

## Fast API calls (capabilities.fastCalls)

The hot entry points — `respondPrepared`, `respondPreparedEmpty`,
`writeHeadPrepared`, `write`, `end`, `endWith`, `isAborted`, `wsSend` — are
registered with a V8 fast-call target (`src/fast_api.h`): an optimised JS caller
(Maglev/TurboFan) invokes the engine's C++ directly, with no
`FunctionCallbackInfo`, no HandleScope and no argument boxing, whenever the
arguments already have the declared machine types (Smi ids, a sequential
one-byte string body). Anything else — a two-byte or cons string, a Buffer,
an unoptimised caller — takes the regular callback, which does exactly the
same work; the bytes on the wire never depend on which path ran. A fast
target can never call back into JS, which is why delivery of
`onAborted`/`onWritable` is deferred (above) and why fast calls are refused
under `MORO_ENGINE_NOTIFY=sync`. The fast-call ABI is per V8 version, so the
targets are installed only when the running V8's major.minor matches the one
the binary was compiled against (`probe().fastApi`); the plain callbacks are
always there. `MORO_ENGINE_FASTCALL=0` disables installation (diagnostics);
`MORO_ENGINE_FASTCALL_STATS=1` exposes per-function fast/slow hit counters in
`probe().fastCallStats`.

## Compressed responses

(1.4.1, `capabilities.compression`.) `respondCompressed()` and
`respondPreparedCompressed()` are `respond()` and `respondPrepared()` with the
body compressed on the way out, in gzip (RFC 1952) or Brotli (RFC 7932), by a
compressor the engine has of its own (`src/compress.h`). It is made for what an
API sends: a body of some kilobytes that is whole in memory. JSON takes it about
a fifth of the time that zlib and the Brotli library take to make it as short,
text and program code about half.

```js
const GZIP = 1, BROTLI = 2;
const json = JSON.stringify(rows);
const accepted = engine.getHeader(reqId, 'accept-encoding') ?? '';
const headers = ['Content-Type', 'application/json; charset=utf-8', 'Vary', 'Accept-Encoding'];
if (!(takesBrotli(accepted) &&   // yours: RFC 9110 12.5.3
      engine.respondCompressed(reqId, 200, [...headers, 'Content-Encoding', 'br'], json, BROTLI))) {
  engine.respond(reqId, 200, headers, json);
}
```

- **The choice is the caller's**, and so are the headers. The engine does not
  look at `Accept-Encoding`, adds neither `Content-Encoding` nor `Vary`, and
  sends what it is told to. `Content-Length` is that of the compressed body,
  whatever the headers say. A response to `HEAD` has the length and no body, as
  with `respond()`.
- **`false` means that nothing was sent**: the body would not have become
  smaller (it is short, or compressed already), the encoding is not 1 or 2, the
  request is gone, or there was no memory. The request is as it was, so answer
  it with `respond()`. After `true` it has been answered.
- **There is no level.** JSON comes out about as long as from zlib at level 4 or
  5 and from the Brotli library at quality 3 or 4 (the table below); HTML, text
  and code as from both at 3, give or take three percent. Brotli is some 4%
  shorter than gzip for JSON and takes a sixth more time. Whoever wants the last
  few percent of a file that is sent often compresses it once, ahead of time,
  with a library that searches longer.
- **It runs on the calling thread**, for 1.5 to 2 us per KB of JSON and up to 3.5
  of text. A body of 64 KB takes one to two tenths of a millisecond, one of a
  megabyte 1.5 to 3.5 ms, during which the thread does nothing else: give large
  bodies to `node:zlib`, whose asynchronous calls use other threads. MoroJS draws
  that line at 64 KB.
- **Nothing is remembered between two bodies.** The length of a response never
  depends on what was sent to somebody else. What one body says about itself is
  another matter: a response that has a secret in it and, beside it, text the
  client chose tells the length of the two together (the BREACH attack). That
  is so with every compressor; leave such responses uncompressed.
- The same body gives the same bytes on the same processor. They are not the
  same from one release or processor to the next, so do not compare them; an
  `ETag` that has to survive that is made from the body before it.
- The first call takes 0.4 MB for the thread, and 1.3 MB once a body is larger
  than 16 KB; `trimMemory()` gives it back. `false` from
  `capabilities.compression` means an x64 processor from before 2009 (it needs
  SSE4.2) or a 32-bit build: the calls are there and return `false`.

`compress(body, encoding)` returns the bytes instead of sending them, for a
body that is kept, or sent in another way. It gives a result also when that is
longer than the body, and `undefined` for a value that is no body.

Three hundred different JSON arrays of 6.7 KB on average, on an M2 Ultra, called
from JS (`compress()` here, `gzipSync()` and `brotliCompressSync()` for the
others):

| gzip | bytes | time | | Brotli | bytes | time |
| --- | --- | --- | --- | --- | --- | --- |
| the engine | 1,424 | 11 us | | the engine | 1,372 | 13 us |
| zlib, level 1 | 1,598 | 33 us | | quality 1 | 1,679 | 25 us |
| level 4 | 1,485 | 53 us | | quality 3 | 1,407 | 42 us |
| level 5 | 1,407 | 57 us | | quality 4 | 1,376 | 59 us |
| level 6 | 1,391 | 64 us | | quality 5 | 1,281 | 80 us |

## Batched pipelined dispatch (capabilities.batchDispatch)

Register `onRequestBatch(count)` alongside `onRequest` and the engine parses
complete pipelined requests ahead of the active one (up to 16 per
connection) and delivers them in ONE call instead of one `onRequest` per
request. The batch is described in the buffers `getBatchBuffers(serverId)`
returns once per server:

```js
const { descriptors, control, paths } = engine.getBatchBuffers(serverId);
// descriptors: Uint32Array, three per slot: reqId, methodIdx, pathIdx
// control:     Uint32Array(1) - the slot the engine has activated
// paths:       string[] - interned paths, indexed by pathIdx
onRequestBatch(count) {
  let i = 0;
  for (;;) {
    const reqId = descriptors[3 * i], methodIdx = descriptors[3 * i + 1], pi = descriptors[3 * i + 2];
    const path = pi === 0xffffffff ? engine.getPath(reqId) : paths[pi];
    handle(reqId, methodIdx, path);          // same code as onRequest
    const next = control[0];
    if (next === i) return i + 1;            // this handler is async: stop here
    if (next >= count) return count;         // every slot answered
    i = next;                                // continue at the slot the engine activated
  }
}
```

The buffers are the application's to keep. One whose `ArrayBuffer` it
transfers away (`.transfer()`, or a transfer list of `structuredClone` or
`postMessage`) goes with the transfer; the engine no longer writes into it
once `getBatchBuffers()` is called again, which returns views of new
storage that later batches are described in.

Only the active slot's reqId is live; the engine activates the next slot
(and advances `control`) when the previous response completes synchronously,
so responses stay in request order. A handler that goes async ends the
batch: the remaining slots are delivered later, in a new batch, when that
response completes - none are dropped or duplicated. A static route inside a
batch is answered by the engine (the control cell skips it). Four things end a
batch early with `control[0] >= count`, which the loop above already returns
on: the next request is a WebSocket handshake the engine answers itself
(`setWsAutoUpgrade`; it is upgraded once the call has returned, and the
handler never sees it); the connection was closed from inside the loop
(a handler closed the server), after which none of its remaining requests
reaches a handler; and the responses already given in the batch are waiting
on a peer that is not reading them (`writeHighWaterMark` of unsent bytes), in
which case the remaining slots are delivered in a later batch, once the peer
has read; and, only once the 32-bit id counter has come round on the thread,
a request that waited so long behind another that its id has since been given
to a different request - it is delivered in a batch of its own, under a new
id (which is why a slot's id is read from its descriptor when its turn comes,
never earlier). Requests that
are not pipelined arrive as batches of one. `onRequest` alone (no
`onRequestBatch`) keeps the one-call-per-request delivery. Byte parity with
sequential dispatch is proven by `test/batch-dispatch.test.mjs`.
`MORO_ENGINE_BATCH=0` turns the capability off (diagnostics), and with it the
hand-over of several WebSocket messages at once (see "WebSocket").

## I/O transports

Everything above runs on one of three transports, chosen once per process.
On Linux the epoll transport is the default since 1.1.10; libuv streams
are the default on macOS and Windows and available on request; io_uring is
opt-in (`MORO_ENGINE_TRANSPORT=uring`), for the reasons measured in
`docs/DESIGN.md` ("io_uring measurements"):

- **epoll** (`transport: 'epoll'`): Linux, the default. Every listening and
  accepted socket is a libuv poll handle on the loop's epoll, so the engine
  stays on Node's loop and one `epoll_wait` per loop turn delivers every
  event; accept, recv and send are made directly
  on plain non-blocking sockets, with writable interest armed only while a
  write is backpressured. It removes libuv's per-connection stream machinery
  (alloc/read callbacks, write requests, handle close) from the request
  path: the same syscalls as libuv, about a third less CPU around them.
  The sockets a loop turn reports readable are served in the check phase of
  that turn, in one of two orders: grouped by the CPU their peer's packets
  arrive on (`SO_INCOMING_CPU`: the peer thread's CPU over loopback, the
  receive queue's behind a NIC), so a peer driving many connections from one
  event loop gets its replies back to back and wakes once per group (the
  default); or as the kernel reported them (`MORO_ENGINE_SERVE_ORDER=arrival`);
  or, with `MORO_ENGINE_SERVE_ORDER=auto`, whichever of the two the loop
  measures the current peers answering faster (200 ms probe windows, an 8%
  margin, two agreeing probes to leave grouped, a stay on the winner that
  grows with the margin and with repeated wins and ends when the live rate
  moves 25% from what was probed or the peers reconnect en masse).
  `MORO_ENGINE_SERVE_DEBUG=1` logs the decisions. A turn of sixteen sockets
  or more is served in batches whose responses are sent together (1.4.0; "A
  busy turn is served in batches").
- **libuv streams** (`transport: 'uv'`): macOS, Windows, and Linux when
  `MORO_ENGINE_TRANSPORT=uv` (A/B runs, bisecting).
- **io_uring** (`transport: 'uring'`): Linux 6.1+, when `MORO_ENGINE_TRANSPORT=uring`
  is set and a feature probe and a behavioural self-test pass at startup
  (`src/uring.h`); any refusal falls back to libuv with the reason. One ring per loop
  thread, polled through a libuv poll handle so the engine stays on Node's
  loop; multishot accept, multishot receive into kernel-provided buffers,
  one outstanding send per connection, cancel-then-close on teardown. One
  `io_uring_enter` per loop iteration replaces the read/write/epoll trio per
  request and the accept/epoll_ctl/close set per connection.

Behaviour, timeouts, backpressure and the bytes on the wire are identical:
the transport is a syscall layer, selected silently, never required.
`MORO_ENGINE_TRANSPORT=uv|epoll|uring` pins one (an io_uring request the
kernel or sandbox refuses falls back to epoll, with the reason); `probe()`
reports which one is active and why.
