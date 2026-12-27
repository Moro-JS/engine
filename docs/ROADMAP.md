# @morojs/engine — Roadmap

Status snapshot (see `docs/DESIGN.md` for the full milestone definitions).
**Shipped in 1.0.0** — HTTP/1.1 + WebSocket (+ permessage-deflate) +
in-process TLS/HTTPS/WSS + full runtime limit configurability, hardened with
fuzzing and sanitizers. **Shipped in 1.1.19** — HTTP/2 (ALPN and prior
knowledge), the engine's own implementation.

| Milestone | Status | Notes |
|-----------|--------|-------|
| M0 bring-up | ✅ done | build driver, 6-ABI matrix (Node 20–26), packaging, probe() |
| M1 HTTP/1.1 core | ✅ done | parser + libuv engine + V8 binding; 21/21 conformance; **benchmark gate passed** (hello-world throughput ceiling met) |
| M2 streaming | ✅ done | writeHead/write/end, backpressure, chunked, HEAD, 100-continue, sendFile |
| M3 TLS | ✅ done | `serve()` `options.ssl` (both MoroJS shapes), OpenSSL from the host Node binary, memory-BIO transform (`src/tls.h`), ALPN, HTTPS+WSS conformance + hardening suites + `fuzz_tls_transport`. SNI multi-identity not implemented (one key/cert per server). |
| M4 WebSocket | ✅ done | RFC 6455 framing/handshake, integrated, `EngineWebSocketAdapter`; socket conformance green; failure closes carry 1002/1007/1009 per §7.4.1; permessage-deflate shipped (opt-in) |
| M5 hardening | ✅ done | libFuzzer harnesses + corpus, ASan/UBSan clean, idle/slowloris timeout, CI fuzz/sanitizer jobs, SECURITY.md + THREAT_MODEL.md; found+fixed a Content-Length overflow smuggling bug. As with any TLS-terminating software, a formal independent security audit is recommended for the highest-assurance untrusted-facing deployments. |
| M6 GA 1.0.0 | ✅ done | first published release; stable surface; every cap runtime-configurable via serve() options; `probe().capabilities` feature flags; MoroJS ships the engine as its default (`engine: 'moro'`) with Node fallback |
| v1.1.0 perf | ✅ done | pipelined response corking (one write per batch) + zero-allocation warm hot path (header slot reuse, snapshot swaps, scratch response buffer, zero-copy fast-path writes); ~3.7× pipelined throughput vs 1.0.0 |
| 1.1.6 JS boundary | ✅ done | prepared response templates + static routes, V8 fast API calls on the hot entry points, deferred `onAborted`/`onWritable`, zero-copy string bodies, worker-thread teardown hook, batched pipelined dispatch, io_uring transport opt-in, PGO release toolchain |
| 1.1.9 parameter routes | ✅ done | `setParamRoute`/`clearParamRoutes`: a route whose reply is one path segment is answered inside the engine |
| 1.1.10 engine-answered routes + epoll transport | ✅ done | static and parameter routes answered straight from the parser (scanned in place, reply framed from a prepared head, one cached-frame append); the engine's own socket path on libuv's epoll becomes the Linux default |
| 1.1.11 epoll transport | ✅ done | every listening and accepted socket a libuv poll handle on the loop's epoll: one `epoll_wait` per loop turn, sockets closed from their handle's close callback |
| 1.1.12 service order | ✅ done | each loop turn's readable sockets served in its check phase grouped by `SO_INCOMING_CPU` (the peer's CPU) and socket number, leading group rotating per turn; +25-40% under a six-thread generator and ~10% under the harness generator on a two-core Linux VM, a single-threaded client unchanged |
| 1.1.13 selectable order | ✅ done | the grouped order loses to arrival order when every request enters JS under a generator that oversubscribes its cores (−24% at 256 connections); `MORO_ENGINE_SERVE_ORDER=grouped|arrival|auto` selects the order, `auto` probing both (4 × 200 ms, 8% margin) and keeping the faster for a stay that grows with the margin and repeated wins, ending early when the live rate moves 25% or the peers reconnect; grouped stays the default |

## Beyond 1.0

1.0.0 is a complete HTTP/1.1 + WebSocket + TLS engine. On the list next:

- **HTTP/2** — shipped in 1.1.19 (`src/http2.h`, serve option `http2`). It was
  planned as a vendored nghttp2; it is the engine's own instead, in one
  header: no third-party code to track. Since 1.4.2 (`src/hpack_encoder.h`)
  the fields of a prepared response are known to every connection by a number,
  and sent in full only the first time. h2spec 146/146 over TLS. Still to come there: WebSocket over
  HTTP/2 (RFC 8441), RFC 9218 priorities.
- **HTTP/3** — shipped in 1.4.0 (serve option `http3`): HTTP/3 and QPACK are
  the engine's own (`src/http3.h`, `src/qpack.h`), the QUIC under them is
  ngtcp2, linked at a pinned commit like BoringSSL and followed by a scheduled
  workflow of its own. h3spec 85/85. RFC 9218 priorities are followed. Still to
  come there: WebSocket over HTTP/3 (RFC 9220), and handing a connection
  between the processes of a cluster. 0-RTT is left out on purpose.
- **gRPC** — shipped in 1.4.2 (`src/grpc.h`, serve option `grpc`): what is
  the same for every call, in the engine; services and messages are the
  framework's. Not there: compression of messages (handed over as they came,
  with the name of it), the client certificate of a call, gRPC-Web (it arrives
  as the plain request it is).
- **BoringSSL** — shipped in 1.1.20 as the default TLS library, as first
  planned for M3 (below), but linked from a pinned upstream snapshot rather
  than vendored, and with the binary on node's OpenSSL kept beside it
  (`docs/TLS.md`). A scheduled workflow follows upstream's snapshots and
  runs the whole CI gate against each one; a verified snapshot ships with the
  next release.
- **SNI multi-identity** — one key/cert per server today; per-SNI dispatch is future.
- **Formal independent security audit** — recommended, as with any TLS-terminating
  software, before the highest-assurance untrusted-facing deployments.

## How the 1.0 features landed

### TLS

Landed as designed, with two deviations from the sketch below: the entry point
is `serve()` `options.ssl` rather than a separate `serveTLS()` (additive, and
MoroJS passes one options object either way), and SNI multi-identity dispatch
was dropped from scope (one key/cert per server; run one server per identity).
The original plan, for the record:

1. **Link a TLS library.** BoringSSL as a vendored submodule (as planned), or
   — cheaper — link against the OpenSSL that Node already bundles and ships in
   its headers (`openssl/ssl.h` is available in the Node header tarball we
   already download). Using Node's OpenSSL avoids vendoring a large tree and a
   second build, at the cost of coupling to Node's OpenSSL version. Recommend
   **starting with Node's bundled OpenSSL** and revisiting BoringSSL only if a
   feature gap appears.
2. **TLS state machine in the Connection.** A `SSL*` per connection; on read,
   feed ciphertext into a memory BIO, pull plaintext out into the existing
   `HttpParser`/`WsParser`; on write, push plaintext through `SSL_write` and
   flush the output BIO to the socket. The read/write paths in `server.h`
   already funnel through `feedWebSocket`/`onRead` and `writeOut`, so this is a
   localized insertion (an "encrypt on the way out, decrypt on the way in"
   shim), not a rewrite.
3. **Handshake + SNI.** `SSL_accept` non-blocking, driven by socket readability;
   `SSL_CTX` built from `key_file_name`/`cert_file_name` (the config fields
   already exist and flow through `MoroEngineServer`'s `ssl` option, currently
   warned-as-unsupported). SNI via `SSL_CTX_set_tlsext_servername_callback`.
4. **`SSLApp`-equivalent entry point** in the binding: `serveTLS(callbacks,
   {key_file_name, cert_file_name, passphrase})`.

### permessage-deflate

WebSocket compression (RFC 7692) is now supported, opt-in via
`options.wsDeflate` (off by default preserves the declined-extension posture).
Per-connection zlib inflate/deflate over raw-deflate streams (`src/ws_deflate.h`),
negotiated at upgrade, with a hard inflate output cap (zip-bomb → 1009) and
post-inflate UTF-8 validation (→ 1007). zlib links the copy inside the host
Node binary, same model as TLS. Covered by `ws-deflate-unit.cpp`,
`ws-deflate-conformance.test.mjs`, and `fuzz_ws_deflate`.

### Hardening (done in 1.0; ongoing)

Completed for 1.0:
- libFuzzer harnesses (`test/fuzz/`) for both parsers + a seed corpus
  (`test/fuzz/corpus/{http,ws}`), run nightly in CI (`.github/workflows/fuzz.yml`)
  with a persisted/accumulating corpus.
- ASan/UBSan: the C++ unit tests build clean under sanitizers (CI
  `sanitizers.yml`); the parsers verified clean over millions of adversarial
  inputs; a functional load soak drives the connection lifecycle (concurrency,
  keep-alive, aborts, slowloris, streaming, smuggling, shutdown-with-live-conns)
  with no crash/hang/leak.
- Idle/slowloris timeout (`idleTimeoutMs`, adaptive unref'd sweep).
- `SECURITY.md` + `docs/THREAT_MODEL.md` (attack surface, mitigations mapped to
  code, honest limitations, reviewer quick-start).
- Fixed a real Content-Length integer-overflow → request-smuggling bug found via
  the threat-model pass (reject during digit accumulation, regression-tested).

Ongoing / recommended:
- **Formal independent security audit** — recommended, as with any TLS-terminating
  software, before the highest-assurance untrusted-facing deployments.

## Platform coverage

Binaries build locally for darwin/arm64 across all 6 ABIs. The CI matrix
(`.github/workflows/ci.yml`, mirrored by `release.yml`) covers darwin
x64+arm64, linux gnu x64+arm64 (clang-18 + lld in a glibc 2.28 image, so
they load on glibc 2.28 and later; PGO-trained in the release lane), linux
musl x64+arm64, and win32 x64 (MSVC), with a Node 20–26 smoke matrix on every
flavour, full conformance legs on Linux/macOS/Windows, ASan/UBSan lanes, an
in-repo h1spec job, and a strict PGO cycle.

## Transports: where they stand

Three transports sit behind one seam (`docs/API.md`, "transports"): the
engine's own socket path on libuv's epoll is the Linux default since 1.1.10,
libuv streams are the default on macOS and Windows, and io_uring (opt-in
since 1.1.6, `MORO_ENGINE_TRANSPORT=uring`) stays opt-in. Of the io_uring
follow-ups listed in 1.1.6, `DEFER_TASKRUN` behind a registered eventfd is
the ring's first-choice mode since 1.1.7, ring-batched sends were already
the case (one `io_uring_enter` submits a round's SQEs), and
`IORING_RECVSEND_BUNDLE` cannot help a one-request-in-flight keep-alive
shape. What is still open, in order of expected payoff:

- **Bare-metal Linux numbers.** Every transport comparison so far is from a
  Docker VM, where the numbers are relative only. The 1.1.12 service order in
  particular saves client wake-ups, which a VM makes unusually expensive, so
  its bare-metal size is the open measurement before any claim beyond "no
  regression" (its cost is a sort of a turn's ready sockets, nothing else).
- **The 1.1.12 service order on the ring.** io_uring reaps completions in
  ring order; the same peer-CPU grouping could be applied to a reap round.
- **Re-run `bench/transport-ab.sh`** epoll against io_uring on bare metal
  before any default change.
