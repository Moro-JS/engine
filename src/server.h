// TCP + HTTP/1.1 connection engine for @morojs/engine.
//
// Owns the libuv listener and per-connection state machine: accept, read, drive the HttpParser, and write responses. One request is in flight per connection at a time (RFC 9112 §9.3 - responses are returned in request order), so pipelining is handled structurally: the next buffered request is not surfaced until the current response ends.
//
// No V8 here - the binding layer (binding.cpp) supplies callbacks and reads request data / issues responses by reqId. Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <uv.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <memory>
#include <optional>

#include "flat_map.h"
#include "handoff.h"
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if !defined(_WIN32)
#include <sys/socket.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/sockios.h>
#ifndef SO_INCOMING_CPU
#define SO_INCOMING_CPU 49  // kernel 3.19+; older libc headers lack the name
#endif
#include "uring.h"
#endif

#include "http2.h"
#include "http_parser.h"
#if defined(MORO_HTTP3)
#include "quic.h"
#endif
#include "response_template.h"
#include "shrink.h"
#include "text.h"
#include "thread_state.h"
#include "tls.h"
#include "turn_batch.h"
#include "websocket.h"
#include "ws_deflate.h"

namespace moro {
namespace engine {

// Cached RFC 9110 §5.6.7 Date header, refreshed at most once per second.
// Holds the COMPLETE "Date: ...\r\n" line so the hot path appends it once.
// time(nullptr), not uv_now: uv_now is loop time, not wall-clock. The cache
// lives on the caller (one per Server, which is one per loop thread): a
// thread_local in a dlopen'd addon is a __tls_get_addr call per access, and
// this ran on every response.
// True when it was made anew.
inline bool refreshHttpDateLine(std::string& cached, time_t& cachedAt) {
  time_t now = time(nullptr);
  if (now != cachedAt || cached.empty()) {
    char buf[48];
    struct tm gmt;
#if defined(_WIN32)
    gmtime_s(&gmt, &now);
#else
    gmtime_r(&now, &gmt);
#endif
    // e.g. "Date: Sun, 06 Jul 2026 21:00:00 GMT\r\n"
    strftime(buf, sizeof(buf), "Date: %a, %d %b %Y %H:%M:%S GMT\r\n", &gmt);
    cached.assign(buf);
    cachedAt = now;
    return true;
  }
  return false;
}

// Append v in decimal - digits written backwards into a stack buffer, one
// append, no std::to_string temporary on the hot path.
inline void appendDecimal(std::string& out, unsigned long long v) {
  char buf[20];  // max digits of a 64-bit value
  char* p = buf + sizeof(buf);
  do {
    *--p = static_cast<char>('0' + (v % 10));
    v /= 10;
  } while (v != 0);
  out.append(p, static_cast<size_t>(buf + sizeof(buf) - p));
}

// Append the chunked-framing size line "<hex>\r\n" (lowercase, minimal
// digits - byte-identical to the snprintf("%zx\r\n") it replaces).
inline void appendChunkSize(std::string& out, size_t v) {
  char buf[sizeof(size_t) * 2 + 2];  // max hex digits + CRLF
  char* p = buf + sizeof(buf);
  *--p = '\n';
  *--p = '\r';
  do {
    *--p = "0123456789abcdef"[v & 0xF];
    v >>= 4;
  } while (v != 0);
  out.append(p, static_cast<size_t>(buf + sizeof(buf) - p));
}

// The reason phrase sent with a status code: the registered one (IANA HTTP
// Status Code Registry; 418 has the phrase everyone knows it by). A client
// must not act on it (RFC 9112 §4), but it is what a log line, `curl -i` and
// fetch()'s statusText show, and "429 OK" reads as success. A code the
// registry does not know keeps the "OK" it was always sent with.
inline const char* reasonPhrase(int status) {
  switch (status) {
    case 100: return "Continue";
    case 101: return "Switching Protocols";
    case 102: return "Processing";
    case 103: return "Early Hints";
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 203: return "Non-Authoritative Information";
    case 204: return "No Content";
    case 205: return "Reset Content";
    case 206: return "Partial Content";
    case 207: return "Multi-Status";
    case 208: return "Already Reported";
    case 226: return "IM Used";
    case 300: return "Multiple Choices";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 305: return "Use Proxy";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 402: return "Payment Required";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 406: return "Not Acceptable";
    case 407: return "Proxy Authentication Required";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 410: return "Gone";
    case 411: return "Length Required";
    case 412: return "Precondition Failed";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 416: return "Range Not Satisfiable";
    case 417: return "Expectation Failed";
    case 418: return "I'm a Teapot";
    case 421: return "Misdirected Request";
    case 422: return "Unprocessable Content";
    case 423: return "Locked";
    case 424: return "Failed Dependency";
    case 425: return "Too Early";
    case 426: return "Upgrade Required";
    case 428: return "Precondition Required";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 451: return "Unavailable For Legal Reasons";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    case 505: return "HTTP Version Not Supported";
    case 506: return "Variant Also Negotiates";
    case 507: return "Insufficient Storage";
    case 508: return "Loop Detected";
    case 510: return "Not Extended";
    case 511: return "Network Authentication Required";
    default: return "OK";
  }
}

class Server;
struct Connection;

// Exchange two request-snapshot strings (parser <-> staged slot <-> active
// request). Most requests have no query, no body and a known method, so both
// sides of those fields are empty and there is nothing to exchange; the test
// costs a few instructions where std::string::swap is an out-of-line call
// into libstdc++ that copies both small-string buffers.
inline void swapField(std::string& a, std::string& b) {
  if (a.empty() && b.empty()) return;
  a.swap(b);
}

// Request id counter + registry mapping a reqId (the binding's only handle)
// back to its Connection, across every Server on the calling thread: per
// thread (thread_state.h), since worker_threads + reusePort runs one engine
// per thread, each with its own uv loop, servers and connections, and a
// reqId only ever crosses the JS<->C++ boundary on the thread that created
// it - per-thread registries are race-free without locks.
inline uint32_t& globalReqCounter() { return threadState().reqCounter; }
#if defined(MORO_ENGINE_TEST_FAULTS)
// Test builds only (tools/build.mjs --sanitize defines it; no shipped binary
// does): with MORO_ENGINE_TEST_ID_PERIOD=N in the environment at load, the
// reqId and wsId counters start over after N-1 instead of after 2^32-1, so
// what happens when an id comes round again can be exercised in a test.
inline uint32_t testIdPeriod() {
  static const uint32_t period = [] {
    const char* env = std::getenv("MORO_ENGINE_TEST_ID_PERIOD");
    return env ? static_cast<uint32_t>(std::strtoul(env, nullptr, 10)) : 0u;
  }();
  return period;
}
#endif
// reqId registry: flat open-addressing map (see flat_map.h) - no per-op
// allocation where std::unordered_map paid a node malloc/free per request.
// Key 0 is the empty sentinel; reqIds are never 0 (surfaceRequest skips it).
using FlatReqMap = FlatMap<Connection*>;

inline FlatReqMap& globalRequests() { return threadState().requests; }

// WebSocket connections get their own id space + registry (a wsId outlives the reqId that created it). Same per-thread ownership rules as globalRequests().
inline uint32_t& globalWsCounter() { return threadState().wsCounter; }
inline FlatReqMap& globalWebSockets() { return threadState().webSockets; }

// Per-connection state.
// Which I/O transport a Server runs (decided once per process, see
// Server::preferredTransport): libuv streams everywhere, io_uring on Linux
// when the kernel and the sandbox allow it. Behaviour and wire bytes are
// identical; only the syscall layer differs.
enum class TransportKind : uint8_t { Uv, Uring, Epoll };

#if defined(__linux__)
// recv() and send() on a socket that never blocks, without the C library's
// part in them: both are places where a thread can be cancelled, and glibc and
// musl prepare for that and look for it around every call - two atomic
// operations up to glibc 2.40, three functions deep after that, more
// instructions than a WebSocket message takes to parse. Nobody cancels a
// thread of Node's. (The same system calls, and errno as usual. With a
// sanitizer it is the library's functions, which it watches.)
#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__) && defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define MORO_SOCKET_CALLS_WATCHED 1
#endif
#elif defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define MORO_SOCKET_CALLS_WATCHED 1
#endif
#if defined(MORO_SOCKET_CALLS_WATCHED)
inline ssize_t socketRecv(int fd, void* p, size_t n, int flags) { return ::recv(fd, p, n, flags); }
inline ssize_t socketSend(int fd, const void* p, size_t n, int flags) { return ::send(fd, p, n, flags); }
#else
inline ssize_t socketRecv(int fd, void* p, size_t n, int flags) {
  return ::syscall(SYS_recvfrom, fd, p, n, flags, nullptr, nullptr);
}
inline ssize_t socketSend(int fd, const void* p, size_t n, int flags) {
  return ::syscall(SYS_sendto, fd, p, n, flags, nullptr, 0);
}
#endif

// Per-connection state of the epoll transport (Server::EpollLoop): a plain
// non-blocking socket watched by a libuv poll handle, no libuv stream.
struct EpollConn {
  uv_poll_t poll;       // libuv's watcher on fd; stopped before fd is closed, and kept for the next connection (EpollLoop, "Closed connections")
  int fd;               // the accepted socket (owned)
  uint8_t state;        // 0 idle, 1 open, 2 closing/closed (events ignored, free pending/done), 3 nothing but its memory is left (EpollLoop::limbo)
  bool wantOut;         // writable interest armed: a queued write hit EAGAIN
  bool eofSeen;         // EOF/error already routed once
  bool inFlush;         // epollFlush is on the stack (re-entrant queueWrite just enqueues)
  bool completionPending;  // fully-sent WriteReqs wait for epollCompleteWrites (clean stack)
  bool readyQueued;     // already on EpollLoop::ready for this turn (see deferReady)
  int readyEvents;      // the events reported for it this turn, OR-ed
  uint32_t servedTurn;  // EpollLoop::iteration when it was last served (one service per loop turn)
  uint64_t waitSeq;     // its place on the queue it waits on, plus one (0: on neither); see EpollLoop, "time slice"
  bool waitNew;         // ...and which: EpollLoop::arrivals (true) or EpollLoop::backlog
  int recvFlags;        // what recv() is told: 0, and MSG_TRUNC once nothing more is read from the connection (Server::epollDiscard)
  size_t pendingBytes;  // queued write bytes the kernel has not accepted
  void* wqHead;         // WriteReq* queue (intrusive, FIFO; WriteReq::next / sent)
  void* wqTail;
  int peerCpu;          // SO_INCOMING_CPU: the CPU the peer's packets arrive on (-1 unknown); see EpollLoop::serve
  uint32_t reads;       // recv() calls that returned data; peerCpu is re-read every 1024
  int writeError;       // a hard send() error (negative errno) epollFlush met; epollCompleteWrites tears the connection down for it (clean stack)
  uint32_t heldAt;      // where the write held for it is while a batch is served (EpollLoop, "Batches"); 0: none is
  bool moving;          // closed here because another thread gets the descriptor (Server::epollHandOff)
};
#endif

// One pre-parsed pipelined request waiting behind the active one (batched
// dispatch, Server::dispatchBatch): the same snapshot fields the Connection
// carries for its active request; activateStaged swaps them in, so
// respond()/the accessors never know a request was staged.
struct StagedRequest {
  uint32_t reqId = 0;
  Method method = Method::OTHER;
  std::string methodStr;
  std::string path;
  std::string query;
  HeaderList headers;
  std::string body;
  bool isHead = false;
  bool reqKeepAlive = true;
  bool reqHttp11 = true;
  // Expect: 100-continue seen while no interim has been sent for it yet: the
  // 100 is written when the slot is activated (right before its own
  // response, after the responses ahead of it), as handleParse does for a
  // request the sequential loop surfaces.
  bool expectContinue = false;
  // Upgrade: websocket was seen while this request was parsed (the batch
  // ends with it): activateStaged may hand the handshake to the engine's own
  // upgrade (wsAutoUpgrade) before anything reaches JS.
  bool upgrade = false;
  // Connection::routeMissGen as it stood when this request was staged: the
  // route-table generation at which it is known to match no engine route
  // (0: not known).
  uint32_t routeMissGen = 0;
};

// What a connection needs only while it has a request: the parser, the
// snapshot of the request JS was handed, and the buffers responses are built
// and batched in. A connection between requests has none of it (Connection::rq
// is null): the state goes back to its server's pool when the connection
// comes to rest and is taken again when its next bytes arrive (Server::wake,
// Server::rest), so a held keep-alive connection costs the socket and its
// bookkeeping and nothing else, and the requests of a busy thread are parsed
// in a handful of warm objects instead of one cold one per connection.
// WebSockets and HTTP/2 keep theirs for as long as they live.
struct ReqState {
  HttpParser parser;
  // The engine route the parser's route hook matched for the request being
  // parsed (light mode): answerFromParser() replies from it without a second
  // lookup. Exactly one of the two is set; fastSeg points into parser.path.
  StaticRoute* fastStatic = nullptr;
  ParamRoute* fastParam = nullptr;
  const char* fastSeg = nullptr;
  size_t fastSegLen = 0;
  // The route-table generation (Server::routeGen_) at which the route hook
  // looked the parser's current request up and found no engine route for it;
  // that holds for as long as the tables are still at that generation. 0: the
  // hook did not consult the tables. Written by every hook call except a
  // match, and read only for a request that is not in light mode (a match
  // puts the parser in light mode, and those requests never read it).
  uint32_t routeMissGen = 0;
  std::string pending;         // bytes received while a response is in flight

  // Snapshot of the request currently surfaced to JS (valid for the reqId's lifetime; the parser is reset for the next request).
  Method method = Method::OTHER;
  std::string methodStr;
  std::string path;
  std::string query;
  HeaderList headers;
  std::string body;
  // The body once handed to JS (binding getBody): its storage, kept so a
  // second call hands over the same bytes again. Opaque here; cleared when
  // the next request is surfaced.
  std::shared_ptr<void> jsBody;
  // The body lent to JS (binding getBodyLent): the ArrayBuffer `body` was
  // moved into. Opaque here; released - which detaches the ArrayBuffer and
  // frees the bytes - wherever jsBody is, and before the connection closes.
  std::shared_ptr<void> jsLent;

  // Pipelined-response corking (see dispatchBatch): while `corked`, response bytes accumulate in corkBuf and are flushed with a single write once the buffered input drains - one syscall per pipelined batch instead of one per response. batchClose records a Connection: close response inside the batch (the flush-then-close is handled by the batch loop's tail).
  std::string corkBuf;

  // The staging ring of batched dispatch (Connection::stagedHead and stagedCount index it).
  std::vector<StagedRequest> staged;

  // Reusable response-build buffer: respond()/writeHead()/write()/end() build
  // frames here instead of a fresh local string, so a warm connection writes
  // responses with zero allocations (see writeOutView). Oversized capacity is
  // released after use so one huge response can't stay pinned per connection.
  std::string scratch;

  // The heap storage this state holds on to, used or not: what it costs to
  // keep for another request. The buffers a request is parsed into, staged
  // in and answered from keep their capacity for the next request, and the
  // peer decides how far the ones holding its path, query and header fields
  // grow (each up to maxHeadSize, in the parser, the snapshot and every slot
  // of the staging ring). Server::kRqKeepBytes is the bound on what a pooled
  // state may hold.
  size_t retained() const {
    const auto heap = &HttpParser::heapOf;
    size_t n = parser.retained() + heap(pending) + heap(methodStr) + heap(path) + heap(query) +
               headers.retained() + heap(body) + heap(corkBuf) + heap(scratch) +
               staged.capacity() * sizeof(StagedRequest);
    for (const StagedRequest& sr : staged) {
      n += heap(sr.methodStr) + heap(sr.path) + heap(sr.query) + sr.headers.retained() + heap(sr.body);
    }
    return n;
  }
  // An upper estimate of that (see HttpParser::retainedAtMost).
  size_t retainedAtMost() const {
    size_t n = parser.retainedAtMost() + pending.capacity() + methodStr.capacity() + path.capacity() +
               query.capacity() + headers.retained() + body.capacity() + corkBuf.capacity() + scratch.capacity() +
               staged.capacity() * sizeof(StagedRequest);
    for (const StagedRequest& sr : staged) {
      n += sr.methodStr.capacity() + sr.path.capacity() + sr.query.capacity() + sr.headers.retained() +
           sr.body.capacity();
    }
    return n;
  }
};

struct Connection {
  Server* server = nullptr;
  // Transport state - exactly ONE arm is live, chosen by server->kind_:
  //   uv:    the libuv stream handle. Recovered via handle.data (set in
  //          onConnection), never a &handle->Connection pointer cast, so its
  //          offset here is unconstrained.
  //   uring: the socket fd plus the ring's per-connection bookkeeping
  //          (uring.h UringConn), recovered from the CQE's tagged user_data.
  // Value-initialised with the Connection, so both arms start zeroed.
  union {
    uv_tcp_t handle;
#if defined(__linux__)
    uring::UringConn ring;
    EpollConn ep;
#endif
  };
#if defined(_WIN32)
  // Per-connection receive buffer (uninitialized on purpose - uv only reads
  // back what the socket filled). Windows/IOCP posts this into an overlapped
  // WSARecv that outlives the alloc callback, so it cannot be shared.
  std::unique_ptr<char[]> readBuf;
  size_t readBufSize = 0;
#endif

  // The request state; null while the connection is at rest (see ReqState).
  ReqState* rq = nullptr;
  // At rest and counted as such (Server::resting_): an accepted connection
  // that is still open and holds no request state.
  bool resting = false;
  // On Server::restQueue_: came to rest where its state could not be given
  // back yet (a response completed outside a read).
  bool restQueued = false;
  // (These two sit in what was padding: the structure is no larger for them.)
  // log2 of the size the socket's receive buffer was last set to, 0 while it
  // is the system's own (Server, "Socket budget").
  uint8_t rcvExp = 0;
  // A write of this connection's has completed since its thread last looked
  // at who is taking their responses (Server::onPress).
  bool outMoved = false;
  // What the connection had waiting in the kernel when it was accepted, in
  // KiB, less what has been read of it since (Server, "What a connection
  // brings"). 0 for one that was not asked, or brought 16 KiB or less.
  uint8_t freshKiB = 0;
  // The interval of its server in which something was last read from it
  // (Server::handTick_, "Handing connections over"). In the same padding.
  uint16_t handSeen = 0;
  // The kernel's count of this connection's output not yet acknowledged by
  // the peer, as the sweep numbered unsentSweep found it (Server::onSweep,
  // tKernelUnsent): looked at for a connection the stall rule is about to
  // close, and for no other.
  uint32_t unsentSeen = 0;
  uint32_t unsentSweep = 0;
  // What the connection holds in buffers for its peer, as its thread's
  // buffer budget has it counted (Server::account).
  size_t held = 0;
  // The request currently surfaced to JS (its snapshot is rq's).
  uint32_t reqId = 0;
  bool isHead = false;
  bool reqKeepAlive = true;
  // Snapshotted with reqKeepAlive (the parser may already be on a later
  // pipelined request by response time): governs whether persistence must be
  // affirmed on the wire (HTTP/1.0) or is the version default (HTTP/1.1).
  bool reqHttp11 = true;

  bool active = false;         // a request is surfaced, awaiting its response
  bool responseStarted = false;
  bool responseEnded = false;
  bool chunkedResponse = false;
  bool bodylessStatus = false;   // 1xx/204/304: body bytes are suppressed
  // Fixed-length streaming bookkeeping (writeHead with a Content-Length): ending short of the declared length forces Connection: close so the client sees truncation instead of consuming the next response's bytes as body.
  long long declaredLen = -1;    // -1: chunked/no declared Content-Length
  unsigned long long bodyBytesSent = 0;
  bool sentContinue = false;
  bool closing = false;
  bool wantDrain = false;
  bool abortNotified = false;  // onAborted delivered for the active request
  bool ageOver = false;        // (HTTP/2) has lived its time, and nothing on it is unfinished (h2Tend)
  bool finSent = false;        // our FIN already went with the last response bytes (tTryWriteLast)
  int pendingWrites = 0;       // outstanding uv_write_t
  bool closeAfterFlush = false;
  // Lingering close (RFC 9112 §9.6, the "TCP reset problem"): the last
  // response of a Connection: close exchange is out and our FIN with it; the
  // socket now stays open with its input discarded until the peer's FIN
  // arrives (or Server::kLingerMs passes, onSweep). See closeAfterResponse.
  bool lingering = false;
  uint32_t lingerTicks = 0;
  // Nothing this connection sends is read as HTTP any more; what arrives is
  // dropped (onTransportData). Set with `lingering`, and as soon as an error
  // response (400/408/413/414/431/505) has been written or queued: until
  // that response is flushed the connection is neither closing nor
  // lingering, and the request it answers must stay rejected whatever the
  // peer sends behind it.
  bool inputClosed = false;
  // Request intake is paused because response bytes are waiting on the peer
  // (Server::outputBacklogged): what it sends meanwhile is buffered in
  // `pending`, under the same cap as while a handler is running, and
  // dispatched once the write queue has drained below the high-water mark
  // (Server::resumeHeld). Only ever set while writes are pending.
  bool outHeld = false;
  // uv arm: the FIN for a queued (non-coalesced) last write. Made when one
  // is sent; it lives until the connection does (libuv holds it until its
  // callback, which a close brings forward).
  uv_shutdown_t* shutdownReq = nullptr;

  bool corked = false;
  bool batchClose = false;

  // Batched dispatch (Server::dispatchBatch): complete pipelined requests
  // parsed ahead of the active one - a FIFO ring over `staged` (one slot from
  // first use, Server::kMaxStaged once the connection pipelines; see
  // stageRequest). Ids are assigned at staging and
  // registered only on activation, so a staged id is a safe no-op for every
  // binding call until then. aheadComplete: the parser holds one more
  // complete request that found no free slot (HttpParser::parse cannot be
  // re-asked once Done, so the status is remembered here).
  uint32_t stagedHead = 0;
  alignas(8) uint32_t stagedCount = 0;
  // Whether `held` is not zero (Server::charge keeps the two in step).
  // Directly behind stagedCount, the pair on an 8-byte boundary: rest()
  // asks "nothing staged, nothing counted" of every request that leaves its
  // connection at rest, and reads the two as one word (stagedOrCounted).
  uint32_t counted = 0;
  uint32_t batchPos = 0;  // index of the active slot within the current batch call
  // The active request was activated after JS left its batch loop (see
  // completeCorkedResponse): no handler has seen it yet, dispatchBatch must
  // deliver it.
  bool undelivered = false;
  bool aheadComplete = false;


  // WebSocket state (after a successful Upgrade)
  bool isWebSocket = false;
  uint32_t wsId = 0;
  WsParser* wsParser = nullptr;
  bool wsClosing = false;
  bool wsShedPending = false;  // a 1013 Close is queued for this socket (wsSend backpressure)
  bool wsGonePending = false;  // its teardown is queued: a send could not be completed (closeForFailedSend)
  // permessage-deflate context (RFC 7692); null unless negotiated for this connection at upgrade time.
  PmdContext* pmd = nullptr;
  // Outbound compression goes through the Server's SharedDeflator instead of
  // this connection's pmd (which is then InflateOnly). Set at upgrade when
  // wsDeflate.sharedCompressor negotiated the server's full window.
  bool pmdShared = false;

  // TLS transform when the server terminates TLS; null on plaintext servers (the hot path pays exactly one null check).
  TlsSession* tls = nullptr;

  // HTTP/2 (http2.h, Server "HTTP/2" section). `proto` is settled by a
  // connection's first bytes or by ALPN: 0 undecided, 1 HTTP/1, 2 HTTP/2
  // (3 is HTTP/3, on a Connection that is made for a QUIC connection). A
  // connection speaking HTTP/2 owns a session, and each request on it is
  // surfaced on a Connection of its own - h2Parent set, no socket, no parser
  // in use - that carries the request snapshot and the response state, so
  // everything that answers a request by reqId works on it unchanged.
  uint8_t proto = 0;
  bool h2Feeding = false;            // (the connection) inside Server::h2Feed
  h2::Session* h2 = nullptr;         // (the connection) its session
  Connection* h2Parent = nullptr;    // (a request) the connection it arrived on
  h2::Stream* h2s = nullptr;         // (a request) its stream, while it has one
  // HTTP/3 (quic.h, http3.h, Server "HTTP/3" section), as h2 and h2s: the
  // connection's quic::Conn, a request's h3::Stream. A Connection that stands
  // for a QUIC connection has no socket and is not in Server::conns_.
  void* h3 = nullptr;
  uint32_t h2Gen = 0;                // (a request) the batch call it was delivered in
  // (a request) A gRPC call; one whose messages the application takes as they
  // come; that it has begun to (Server::openCall), and that it is about to be
  // told of more.
  bool call = false;
  bool streamed = false;
  bool opened = false;
  bool readableDue = false;
  bool h2Bye = false;                // (the connection) the closing frames were sent, or are pointless
  // (the connection) The slow-read defense for response bytes the session
  // holds for want of flow-control window: sweeps in a row in which they did
  // not move, and Session::heldSent() at the last sweep.
  uint32_t h2HeldTicks = 0;
  uint64_t h2LastSent = 0;

  // libuv transport: the bytes of the writes handed to uv_write() whose
  // callback has not run (Server::tOutputHeld; on Windows the whole of
  // Server::tPendingBytes).
  size_t uvQueued = 0;
  // Idle-sweep bookkeeping: reset to 0 on every read, incremented each sweep while not actively running a handler; closed when it exceeds the limit.
  uint32_t idleTicks = 0;
  // Sweeps since a byte last arrived on the connection or left it (it stops
  // counting at 255): a connection that holds buffer memory and moves
  // nothing is the first to go when its thread has none left. Next to
  // idleTicks, and as wide: a read clears both, with one store.
  uint32_t stallTicks = 0;
  // Request-timeout bookkeeping: incremented each sweep while a request is partially received; NOT reset by activity (slow-drip defense), only when the request completes or the connection goes back to idle keep-alive.
  uint32_t requestTicks = 0;
  // Write-progress bookkeeping (slow-read defense): writeTicks counts sweeps with uv writes pending and NO drain progress; it resets on any progress and the connection is closed once it spans the whole responseTimeoutMs budget. Progress = the outbound queue SHRANK since the previous sweep (lastWriteQueue), or a write completed (onWrite). Queue shrinkage - not completion alone - is the load-bearing signal: a single large respond() is ONE uv_write that only completes when the whole body has drained, so a steadily-reading slow client would never produce a completion and would be shed mid-transfer despite continuous progress. SIZE_MAX = no baseline yet (next sweep records one).
  uint32_t writeTicks = 0;
  size_t lastWriteQueue = SIZE_MAX;

  ~Connection() {
    delete rq;
    delete shutdownReq;
    delete wsParser;
    delete tls;
    delete pmd;
    delete h2;
  }
};

struct WriteReq {
  uv_write_t req;   // uv arm
  Connection* conn;
  std::string data;
  bool terminal;   // this write completes the response
  size_t sent = 0;          // uring arm: bytes the kernel has accepted so far
  WriteReq* next = nullptr; // uring arm: per-connection FIFO
};

// Callbacks into the binding layer. reqId is opaque; the binding maps it back to JS handlers.
struct ServerCallbacks {
  void* user = nullptr;
  void (*onRequest)(void* user, Connection* c) = nullptr;
  // Batched dispatch (Server::dispatchBatch): `count` requests are ready on
  // `c` - the active one plus count-1 staged behind it. The binding hands JS
  // their descriptors in one call; JS answers them in order and stops at the
  // first that goes async (the rest are re-surfaced when it completes).
  void (*onRequestBatch)(void* user, Connection* c, uint32_t count) = nullptr;
  // Delivered by reqId, never by Connection*: both are queued and handed to
  // the binding on a later loop turn (Server::queueNotify), by which time the
  // Connection may already have been freed. Never invoked re-entrantly from
  // inside a binding call (respond/writeHead/write/end).
  void (*onAborted)(void* user, uint32_t reqId) = nullptr;
  void (*onWritable)(void* user, uint32_t reqId) = nullptr;
  // A gRPC call whose messages are taken as they come has more of them, or
  // will have no more (Server, "gRPC"). From inside a read, never from inside
  // a binding call.
  void (*onReadable)(void* user, uint32_t reqId) = nullptr;
  // WebSocket lifecycle (RFC 6455). data lives only for the call.
  void (*onWsOpen)(void* user, Connection* c, const std::string& path) = nullptr;
  // `keep`: take the message, and hand it over with those that follow it when
  // onWsFlush is called. Only with onWsFlush set (Server::feedWebSocketFrames
  // decides which messages are kept, and when they are due).
  void (*onWsMessage)(void* user, Connection* c, const char* data, size_t len,
                      bool isBinary, bool keep) = nullptr;
  // The messages kept so far, all of `c` and at most Server::kWsKeep, are due.
  // Optional: without it every message is handed over by itself.
  void (*onWsFlush)(void* user, Connection* c) = nullptr;
  // A binary message handed over as the string that holds it: the callee
  // takes the string (swaps or moves it out) instead of copying its bytes.
  // Optional; used for a large message the engine had to buffer anyway, and
  // every other message goes to onWsMessage.
  void (*onWsBinaryOwned)(void* user, Connection* c, std::string& message) = nullptr;
  void (*onWsClose)(void* user, Connection* c, int code) = nullptr;
  // One read's worth of frames (Server::feedWebSocket). When set, the
  // binding is handed the buffer and must call Server::feedWebSocketFrames
  // with it exactly once from inside the call: that lets it open whatever a
  // JS call needs on its own stack once per read rather than once per frame
  // (onWsMessage/onWsClose then fire inside that frame). May nest: frames
  // that came with the upgrade request are fed from inside the request's
  // dispatch.
  void (*onWsRead)(void* user, Connection* c, char* data, size_t len) = nullptr;
  // Shared calls (EpollLoop, "Shared calls"): one call into JavaScript for
  // what several sockets have brought. All three or none.
  //  - Whether JavaScript can be called now, and that way.
  //  - Where JS finds the path of a request: an index, or kShareNoPath.
  //  - The call. JS does what `kind` says there is to do (Server::kShare...,
  //    and setShareInfo), then asks for more itself (Server::nextShared) until
  //    there is none.
  bool (*mayShare)(void* user) = nullptr;
  uint32_t (*sharePath)(void* user, const std::string& path) = nullptr;
  void (*onShared)(void* user, uint32_t kind) = nullptr;
  // Whether JavaScript is on the stack of this thread.
  bool (*insideJs)(void* user) = nullptr;
};

class Server {
 public:
  Server(uv_loop_t* loop, ServerCallbacks cb, HttpLimits limits)
      : loop_(loop), kind_(preferredTransport()), cb_(cb), limits_(limits) {
    // The uv listener handle is initialised for BOTH transports (an idle uv
    // handle costs nothing; the uring listener is a separate fd) so the
    // close()/liveHandles_ accounting is identical whichever arm runs.
    tcp_.data = this;
    uv_tcp_init(loop_, &tcp_);
    liveHandles_ = 1;  // the listener is a live uv handle from construction
    // Wakeup for deferred onAborted/onWritable delivery (queueNotify).
    // unref'd: a pending notification never keeps the process alive on its
    // own - the queue is only ever non-empty while a connection (a ref'd
    // handle) or the listener exists.
    notifyAsync_.data = this;
    uv_async_init(loop_, &notifyAsync_, onNotifyAsync);
    uv_unref(reinterpret_cast<uv_handle_t*>(&notifyAsync_));
    notifyAsyncLive_ = true;
    liveHandles_++;
    maxPending_ = limits_.maxPendingBytes ? limits_.maxPendingBytes
                                          : limits_.maxHeadSize + limits_.maxBodySize;
  }

  uv_loop_t* loop() const { return loop_; }
  TransportKind transportKind() const { return kind_; }
  static const char* transportName(TransportKind k) {
    return k == TransportKind::Uring ? "uring" : k == TransportKind::Epoll ? "epoll" : "uv";
  }

  // Decided ONCE per process: MORO_ENGINE_TRANSPORT=uv forces libuv
  // (diagnostics; `uring` is an accepted no-op hint); otherwise io_uring's
  // feature probe + behavioural self-test (uring.h) decides. EPERM (Docker's
  // default seccomp, io_uring_disabled), ENOSYS and EINVAL (< 6.1) all mean
  // libuv - silently, because the transport is never a requirement.
  // libuv unless MORO_ENGINE_TRANSPORT=uring asks for io_uring (then the
  // probe decides, and any refusal falls back to libuv with the reason).
  // Opt-in, not auto-selected, in 1.1.6: measured on the same binary and box
  // (docs/DESIGN.md, "io_uring measurements"), io_uring halves the syscalls
  // per request but costs more CPU per completion at low batching - it wins
  // keep-alive at 64 and 512 connections, loses at 256, loses connection
  // churn by 10-20% and burns ~40% more CPU per request at a fixed moderate
  // rate. The per-completion cost is what DEFER_TASKRUN behind an eventfd
  // (uring.h, "Ring modes") addresses; the default stays libuv until that
  // mode is measured to flip the go/no-go (docs/DESIGN.md).
#if defined(__linux__)
  // The io_uring ring mode the probe selected (uring.h, "Ring modes").
  static uring::RingMode& uringModeSlot() {
    static uring::RingMode m = uring::kModeCoop;
    return m;
  }
  // "uv", or the io_uring mode in use: "defer-taskrun" | "coop-taskrun".
  static const char* transportModeName() {
    return preferredTransport() == TransportKind::Uring ? uringModeSlot().name
                                                        : transportName(preferredTransport());
  }
#else
  static const char* transportModeName() { return "uv"; }
#endif

  static TransportKind preferredTransport() {
#if defined(__linux__)
    // Linux: epoll by default (the engine's own readiness loop on a uv_poll,
    // no libuv stream layer per connection), io_uring on request when the
    // kernel and sandbox allow it, libuv on request. Decided once per process.
    static const TransportKind kind = [] {
      const char* env = std::getenv("MORO_ENGINE_TRANSPORT");
      if (env && std::strcmp(env, "uv") == 0) {
        transportReasonSlot() = "MORO_ENGINE_TRANSPORT=uv";
        return TransportKind::Uv;
      }
      if (env && std::strcmp(env, "uring") == 0) {
        uring::ProbeResult pr = uring::probe();
        transportReasonSlot() = pr.reason;
        if (pr.ok) uringModeSlot() = pr.mode;
        return pr.ok ? TransportKind::Uring : TransportKind::Epoll;
      }
      transportReasonSlot() = (env && std::strcmp(env, "epoll") == 0)
                                  ? "MORO_ENGINE_TRANSPORT=epoll"
                                  : "default (epoll); io_uring is opt-in (MORO_ENGINE_TRANSPORT=uring)";
      return TransportKind::Epoll;
    }();
    return kind;
#else
    return TransportKind::Uv;
#endif
  }
  static const char* transportReason() {
    (void)preferredTransport();
    return transportReasonSlot();
  }

  // Notification delivery mode. Deferred (the default) hands onAborted /
  // onWritable to the binding from a uv_async callback, so no binding entry
  // point can re-enter JS - the precondition for V8 fast API calls. `sync`
  // restores the pre-1.1.6 re-entrant delivery for bisecting
  // (MORO_ENGINE_NOTIFY=sync); the binding then never installs fast calls.
  void setDeferredNotify(bool deferred) { notifyDeferred_ = deferred; }
  bool deferredNotify() const { return notifyDeferred_; }

  // Batched pipelined dispatch (capabilities.batchDispatch): on when the
  // binding registered onRequestBatch and MORO_ENGINE_BATCH is not 0;
  // otherwise requests are surfaced one at a time (dispatchBatchSequential).
  void setBatchDispatch(bool on) { batchOn_ = on && cb_.onRequestBatch != nullptr; }
  bool batchDispatch() const { return batchOn_; }
  // WebSocket upgrades performed by the engine itself (capabilities
  // wsAutoUpgrade): a valid handshake is answered and onWsOpen fired without
  // the request ever reaching onRequest; what the handshake carried stays
  // readable on the WebSocket through wsHeaders()/wsQuery()/remoteAddress().
  // An invalid handshake is surfaced to JS like any other request.
  // probe().connections, for this server: the connections it holds, and how
  // many of them are at rest.
  size_t openConnections() const { return conns_.size() + quicConnections(); }
  // Whether maxConnections leaves room for one more over TCP. QUIC handshakes
  // of clients that have not shown that they are at their address do not take
  // any of it: they are to QUIC what a SYN that nobody acknowledged is to TCP,
  // and anybody can send them in anybody's name.
  bool tcpFull() const { return limits_.maxConnections != 0 && tcpTaken() >= limits_.maxConnections; }
  size_t tcpTaken() const {
    size_t taken = openConnections();
#if defined(MORO_HTTP3)
    if (h3_ != nullptr) taken -= h3_->unprovenConnections();
#endif
    return taken;
  }
  // "Handing connections over": whether this server is in a group, and what
  // it has given to and taken from the others of it.
  bool handGrouped() const {
#if !defined(_WIN32)
    return handOpen_;
#else
    return false;
#endif
  }
  uint64_t handedOut() const { return handOut_; }
  uint64_t handedIn() const { return handIn_; }
  size_t restingConnections() const { return resting_; }
  // Request states kept for the next request (the pool, and the request
  // objects HTTP/2 keeps), and the heap storage they hold (probe()).
  size_t pooledStates() const { return rqPool_.size() + h2Free_.size(); }
  size_t pooledBytes() const {
    size_t n = 0;
    for (const ReqState* rq : rqPool_) n += rq->retained();
    for (const Connection* sc : h2Free_) n += sc->rq != nullptr ? sc->rq->retained() : 0;
    return n;
  }
  // probe().turns, for the calling thread's loop: loop turns that ended with
  // sockets still to serve (EpollLoop, "time slice"), and how many sockets
  // are waiting for a later turn now. Zero where the transport is not epoll.
  // What a connection of the calling thread may have as a receive buffer now
  // (bytes; 0 while the system's own fits). See "Socket budget".
  static size_t receiveBufferNow(const BufferBudget& m) {
#if defined(__linux__)
    const uint8_t e = rcvTarget(m);
    return e == 0 ? 0 : size_t{1} << e;
#else
    (void)m;
    return 0;
#endif
  }
  // And the batches its turns were served in (EpollLoop, "Batches"): how
  // many, the writes held in them, and the times those went before the batch
  // was done because their time was up. And its shared calls (EpollLoop,
  // "Shared calls").
  struct TurnStats {
    uint64_t cut = 0;
    size_t waiting = 0;
    uint64_t batches = 0;
    uint64_t held = 0;
    uint64_t early = 0;
    uint64_t shared = 0;         // shared calls into JS
    uint64_t sharedSockets = 0;  // ... and the sockets served in them
  };
  static TurnStats turnStats() {
    TurnStats t;
#if defined(__linux__)
    if (const EpollLoop* ep = EpollLoop::slot()) {
      t.cut = ep->sliceCuts;
      t.waiting = ep->waiting();
      t.batches = ep->batchCount;
      t.held = ep->batchHeld;
      t.early = ep->batchEarly;
      t.shared = ep->sharedCalls;
      t.sharedSockets = ep->sharedServed;
    }
#endif
    return t;
  }
  void setWsAutoUpgrade(bool on) { wsAutoUpgrade_ = on; }
  bool wsAutoUpgrade() const { return wsAutoUpgrade_; }
  // The handshake request's headers and query string, kept on the connection
  // for its WebSocket lifetime (nothing parses HTTP on it again).
  const HeaderList& wsHeaders(Connection* c) const { return c->rq->headers; }
  const std::string& wsQuery(Connection* c) const { return c->rq->query; }
  // The control cell JS polls between slots: the index of the slot that is
  // active within the current batch call, or the batch's count once every
  // slot has been answered. Owned by the binding (an ArrayBuffer's storage),
  // stable for the server's lifetime. So are the slots, three words each, in
  // which it describes the requests of a call.
  void setBatchControl(uint32_t* cell, uint32_t* slots) {
    batchControl_ = cell;
    batchSlots_ = slots;
  }

  // JS has returned from its batch loop. The binding calls this before the
  // Node callback scope of the call closes, because closing it runs the
  // microtask and nextTick queues: a response sent from there completes its
  // slot with nobody left reading the control cell, so the slot it uncovers
  // has to be delivered by another call (dispatchBatch, h2DispatchBatch),
  // not by the loop that has already ended.
  void batchLoopReturned() {
    batchLoopConn_ = nullptr;
    h2LoopOpen_ = false;
  }

  // ---- Shared calls (EpollLoop, "Shared calls"): what the binding uses ----
  //
  // What there is to do for JS: nothing more; a request, which is active, its
  // id, method and path index in the first three words of the info; the
  // message of a WebSocket, or several, its id in the first (sharedPieces()
  // has the messages).
  enum : uint32_t { kShareNone = 0, kShareRequest = 1, kShareMessage = 2, kShareMessages = 3 };
  static constexpr uint32_t kShareNoPath = 0xFFFFFFFFu;
  // A message, in the buffer it was read into: good until JS runs.
  struct SharedPiece {
    const char* data;
    uint32_t len;
    bool isBinary;
  };
  // The info is the binding's storage, good for the server's lifetime. Given
  // once, with callbacks that have the three functions; without it no call of
  // this server is a shared one.
  void setShareInfo(uint32_t* info) {
    shareInfo_ = info;
    sharing_ = info != nullptr;
  }
  const uint32_t* shareInfo() const { return shareInfo_; }
  // No call of this server is a shared one from here on.
  void stopSharing() { sharing_ = false; }
#if defined(__linux__)
  // From JS inside a shared call: what it was given last is done, and so is
  // all that this has queued. What is next? (kShare...)
  static uint32_t nextShared();
  // From JS inside a shared call, when the handlers of a WebSocket's messages
  // have returned: what they answered goes out, ahead of what they have
  // queued.
  static void sentShared();
  static const SharedPiece* sharedPieces(uint32_t& count);
  // The connections this thread keeps for the next ones (EpollLoop, "Closed
  // connections") are given back.
  static void dropSpareConnections();
#else
  static void dropSpareConnections() {}
  static uint32_t nextShared() { return kShareNone; }
  static void sentShared() {}
  static const SharedPiece* sharedPieces(uint32_t& count) {
    count = 0;
    return nullptr;
  }
#endif

  // A body buffer nothing refers to any more, handed back for reuse (the
  // binding, when a lent body is released; see recycleBodyBuffer).
  void returnBodyBuffer(std::string& b) { recycleBodyBuffer(b); }
  static constexpr uint32_t kMaxStaged = 16;

  // Turn on TLS termination with an already-validated context (the binding builds and validates it BEFORE constructing the Server, so a config error throws from serve() instead of leaving a half-built server behind).
  void adoptTls(TlsContext&& tctx) {
    tlsCtx_ = std::move(tctx);
    tlsEnabled_ = tlsCtx_.valid();
  }
  bool tlsEnabled() const { return tlsEnabled_; }
#if defined(MORO_HTTP3)
  // The same for HTTP/3: a context of its own, made from the same options
  // (SslConfig::quic).
  void adoptQuicTls(TlsContext&& tctx) {
    if (h3_ != nullptr) h3_->updateTls(std::move(tctx));
    else h3Tls_ = std::move(tctx);
  }
#endif
  bool http3Enabled() const { return limits_.http3.enabled; }
#if defined(MORO_HTTP3) && defined(MORO_ENGINE_TEST_FAULTS)
  quic::Endpoint* testEndpoint() { return h3_; }
#endif
  // Whether it was the UDP side that made listen() fail.
  bool udpRefused() const { return udpRefused_; }
  // The live context (updateSsl reads ticket keys / ALPN policy to carry over).
  const TlsContext& tls() const { return tlsCtx_; }

  // Returns the bound port, or 0 on failure. On failure, *uvErr (when non-null) receives the libuv error code (e.g. UV_EADDRINUSE) so the caller can throw a precise, code-bearing Error.
  int listen(const char* host, int port, int* uvErr = nullptr) {
    auto fail = [&](int code) {
      if (uvErr) *uvErr = code;
#if defined(MORO_HTTP3)
      if (h3_ != nullptr && !h3_->isOpen()) {  // no more than the port was taken: it is given back
        delete h3_;
        h3_ = nullptr;
      }
#endif
      return 0;
    };
    // One listener per server, for its whole life: a second listen(), or one
    // after stopListening()/close(), is refused - the answer libuv gives on
    // the uv transport (a bound handle cannot be bound again). The epoll and
    // io_uring transports own their listening socket and would otherwise
    // set up a second one over the first: the watcher of the first
    // initialised again while libuv still holds it, its completions counted
    // against the second.
    udpRefused_ = false;
    if (listenUp_ || listenerClosed_ || closeRequested_) return fail(UV_EINVAL);
    // uv_ip4_addr/uv_ip6_addr parse numeric addresses only, not hostnames. Map the common names callers pass (Node's default host is 'localhost') to their loopback address; an empty host binds all interfaces.
    std::string h = host ? host : "";
    if (h.empty() || h == "0.0.0.0" || h == "*") {
      h = "0.0.0.0";
    } else if (h == "localhost") {
      h = "127.0.0.1";
    } else if (h == "ip6-localhost" || h == "localhost6") {
      h = "::1";
    }

    struct sockaddr_storage addr;
    if (uv_ip4_addr(h.c_str(), port, reinterpret_cast<sockaddr_in*>(&addr)) != 0 &&
        uv_ip6_addr(h.c_str(), port, reinterpret_cast<sockaddr_in6*>(&addr)) != 0) {
      return fail(UV_EINVAL);
    }
#if defined(MORO_HTTP3)
    if (port == 0 && limits_.http3.enabled) {
      const uint16_t any = portFreeOnBoth(reinterpret_cast<const sockaddr*>(&addr));
      if (addr.ss_family == AF_INET6) reinterpret_cast<sockaddr_in6*>(&addr)->sin6_port = any;
      else reinterpret_cast<sockaddr_in*>(&addr)->sin_port = any;
    }
    // The UDP port first: a server is up on both or on neither, and this one
    // can be taken without anybody noticing.
    if (limits_.http3.enabled) {
      h3_ = new quic::Endpoint();
      const size_t buffer = limits_.http3.socketBufferSize ? limits_.http3.socketBufferSize : kUdpBuffer;
      if (const int r = h3_->claim(reinterpret_cast<const sockaddr*>(&addr), limits_.reusePort, buffer); r != 0) {
        udpRefused_ = true;
        return fail(r);
      }
      // TCP is to have the same number, or there is no server. (Where none was
      // found that is free on both, the two would each be given one of their
      // own, and HTTP/3 clients ask at the one of TCP.)
      const uint16_t taken = h3_->portAsBound();
      if (addr.ss_family == AF_INET6) reinterpret_cast<sockaddr_in6*>(&addr)->sin6_port = taken;
      else reinterpret_cast<sockaddr_in*>(&addr)->sin_port = taken;
    }
#endif
#if defined(__linux__)
    if (kind_ == TransportKind::Uring) {
      // Per-thread ring, created lazily by the first uring listener on this
      // loop; if it cannot be created (ENOMEM, uv_poll refusal) this server
      // simply runs the uv arm - a downgrade, never a failure.
      uring_ = UringLoop::get(loop_);
      if (!uring_) {
        kind_ = TransportKind::Epoll;
      } else {
        int r = uringListen(addr);
        if (r != 0) {
          uring_->retireIfUnused();  // (a ring set up for this listener alone)
          return fail(r);
        }
      }
    }
    if (kind_ == TransportKind::Epoll) {
      // Per-thread epoll loop, created lazily by the first epoll listener on
      // this uv loop; if it cannot be created this server runs the uv arm.
      epoll_ = EpollLoop::get(loop_);
      if (!epoll_) {
        kind_ = TransportKind::Uv;
      } else {
        int r = epollListen(addr);
        if (r != 0) return fail(r);
      }
    }
    if (kind_ == TransportKind::Uv) {
      // Linux: the listening socket is the engine's own on this transport
      // too, watched by a poll handle, and the engine makes the accept call
      // (uvListen). A libuv listener cannot be told to stop asking, which is
      // what a process at its descriptor limit needs (pauseAccept).
      int r = uvListen(addr);
      if (r != 0) return fail(r);
    }
#else
#if !defined(_WIN32)
    if (limits_.reusePort) {
      // uv_tcp_bind creates its socket lazily, so to set SO_REUSEPORT before bind we create + configure one explicitly and hand it to libuv.
      int fd = ::socket(addr.ss_family, SOCK_STREAM, 0);
      if (fd >= 0) {
        int on = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
        if (uv_tcp_open(&tcp_, fd) != 0) ::close(fd);
      }
    }
#endif
    int r = uv_tcp_bind(&tcp_, reinterpret_cast<sockaddr*>(&addr), 0);
    if (r != 0) return fail(r);
    r = uv_listen(reinterpret_cast<uv_stream_t*>(&tcp_), limits_.backlog, onConnection);
    if (r != 0) return fail(r);
#if !defined(_WIN32)
    {
      // TCP_NODELAY on the listener is inherited by every accepted socket
      // (Linux and XNU; test/sockopt-unit.cpp checks it), so the per-connection
      // uv_tcp_nodelay() setsockopt - one syscall on every accept - is not
      // needed on POSIX. Same trick as the io_uring listener (uringListen).
      uv_os_fd_t lfd;
      if (uv_fileno(reinterpret_cast<uv_handle_t*>(&tcp_), &lfd) == 0) {
        int on = 1;
        setsockopt(static_cast<int>(lfd), IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
      }
    }
#endif
#endif

    listenUp_ = true;
    joinBudget();
#if !defined(_WIN32)
    handJoin();
#endif

    // Start the connection sweep. Granularity adapts to the shortest enabled
    // timeout (capped at 4s, floored at 250ms) so short timeouts still fire
    // promptly. The lingering-close deadline (kLingerMs) is always enabled,
    // so the sweep always runs; unref'd, so the timer alone never keeps the
    // process alive - the listener (and any active connection) does that.
    if (!sweepActive_) {
      uint64_t shortest = kLingerMs;
      if (limits_.idleTimeoutMs > 0 && limits_.idleTimeoutMs < shortest)
        shortest = limits_.idleTimeoutMs;
      if (limits_.requestTimeoutMs > 0 && limits_.requestTimeoutMs < shortest)
        shortest = limits_.requestTimeoutMs;
      if (limits_.responseTimeoutMs > 0 && limits_.responseTimeoutMs < shortest)
        shortest = limits_.responseTimeoutMs;
      if (limits_.http2.enabled) {
        const Http2Options& o = limits_.http2;
        if (o.pingIntervalMs != 0) shortest = std::min<uint64_t>(shortest, std::min(o.pingIntervalMs, std::max(o.pingTimeoutMs, 1u)));
        if (o.maxConnectionAgeMs != 0) shortest = std::min<uint64_t>(shortest, o.maxConnectionAgeMs);
      }
      uint64_t half = shortest / 2;
      sweepMs_ = half < 250 ? 250 : (half > 4000 ? 4000 : half);
      sweepTimer_.data = this;
      uv_timer_init(loop_, &sweepTimer_);
      uv_unref(reinterpret_cast<uv_handle_t*>(&sweepTimer_));
      uv_timer_start(&sweepTimer_, onSweep, sweepMs_, sweepMs_);
      sweepActive_ = true;
      liveHandles_++;  // the sweep timer is now a live uv handle
      // The press clock ("Unread responses, far over the budget"): made here,
      // started only while the thread holds kPressAt times its share.
      pressTimer_.data = this;
      uv_timer_init(loop_, &pressTimer_);
      uv_unref(reinterpret_cast<uv_handle_t*>(&pressTimer_));
      pressInit_ = true;
      liveHandles_++;
    }

    // Resolve the actual bound port (supports port 0). Read the big-endian port bytes directly instead of ntohs(), which would drag ws2_32.lib (Winsock) into the Windows link for a trivial byte swap.
    auto bePort = [](uint16_t netOrder) -> uint16_t {
      const uint8_t* b = reinterpret_cast<const uint8_t*>(&netOrder);
      return static_cast<uint16_t>((static_cast<uint16_t>(b[0]) << 8) | b[1]);
    };
    struct sockaddr_storage bound = addr;
    int len = sizeof(bound);
    int got = port;
    if (tBoundName(&bound, &len)) {
      if (bound.ss_family == AF_INET) got = bePort(reinterpret_cast<sockaddr_in*>(&bound)->sin_port);
      if (bound.ss_family == AF_INET6) got = bePort(reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
    }
#if defined(MORO_HTTP3)
    if (limits_.http3.enabled) {
      if (const int r = h3Listen(got); r != 0) {  // (no memory, or no descriptor, for the loop's handles)
        stopListening();
        return fail(r);
      }
    }
#endif
    return got;
  }

  // Shut down: stop accepting, close the sweep timer and every live connection, and - once all uv handles are actually reaped (async) - delete this Server and invoke onClosed(user) so the binding can free its per-server JS state. Idempotent. Stop accepting new connections while existing ones keep being served - the first half of a graceful shutdown (drain in-flight work, then close()). Idempotent; close() remains the full teardown.
  void stopListening() {
    if (closeRequested_ || listenerClosed_) return;
    listening_ = false;
    listenerClosed_ = true;
    uv_close(reinterpret_cast<uv_handle_t*>(&tcp_), onServerHandleClosed);
    tCloseListener();
    // HTTP/2 connections are told to open no more streams (GOAWAY); what is
    // in flight on them completes. HTTP/1 connections learn it from the
    // Connection: close of their next response, as before.
    std::vector<Connection*> live(conns_.begin(), conns_.end());
    for (Connection* c : live) {
      if (c->h2 && !c->closing && !c->h2->goawaySent()) {
        c->h2->goaway();
        h2Flush(c);
      }
    }
#if defined(MORO_HTTP3)
    if (h3_ != nullptr) h3_->stopAccepting();
#endif
  }

  // `now`: the thread or the process is ending, and waits for nothing. (Also
  // for a server that is being closed already.)
  void close(void (*onClosed)(void*) = nullptr, void* user = nullptr, bool now = false) {
#if defined(MORO_HTTP3)
    if (closeRequested_ && now && h3_ != nullptr) h3_->close(/*now=*/true);
#endif
    if (closeRequested_) return;
    closeRequested_ = true;
    onClosed_ = onClosed;
    onClosedUser_ = user;
    listening_ = false;
    leaveBudget();

    if (!listenerClosed_) {
      listenerClosed_ = true;
      uv_close(reinterpret_cast<uv_handle_t*>(&tcp_), onServerHandleClosed);
      tCloseListener();
    }
    if (sweepActive_) {
      sweepActive_ = false;
      uv_timer_stop(&sweepTimer_);
      uv_close(reinterpret_cast<uv_handle_t*>(&sweepTimer_), onServerHandleClosed);
    }
    if (pressInit_) {
      pressInit_ = false;
      pressOn_ = false;
      pressSeen_.clear();
      uv_timer_stop(&pressTimer_);
      uv_close(reinterpret_cast<uv_handle_t*>(&pressTimer_), onServerHandleClosed);
    }
    // Streams stopped for this turn are closed below with every other
    // connection; nothing starts them again.
    uvStopped_.clear();
    if (uvResumeInit_) {
      uvResumeInit_ = false;
      uv_close(reinterpret_cast<uv_handle_t*>(&uvResume_), onServerHandleClosed);
    }
    // Close every live connection (doClose mutates conns_, so iterate a copy).
    std::vector<Connection*> live(conns_.begin(), conns_.end());
    for (Connection* c : live) doClose(c);
#if defined(MORO_HTTP3)
    // (The answers that have been given on QUIC connections still go out: the
    // server is closed when they have. See Endpoint::close.)
    if (h3_ != nullptr) h3_->close(now);
#endif
    // Deliver every onAborted the loop above queued BEFORE returning: the
    // caller (engine.close() in JS) drops its in-flight table right after
    // this returns, so a notification arriving a turn later would find no
    // handler to route to (leaked 'close' listeners, SSE intervals).
    drainNotifications();
    if (notifyAsyncLive_) {
      notifyAsyncLive_ = false;
      uv_close(reinterpret_cast<uv_handle_t*>(&notifyAsync_), onServerHandleClosed);
    }

    checkFullyClosed();  // handles the (rare) zero-handle case synchronously
  }

  // The process is about to exit, from wherever it is: what has been answered
  // over QUIC goes out, and its clients are told that the server is gone. (The
  // kernel does as much for a socket of TCP.)
  void leaveQuic() {
#if defined(MORO_HTTP3)
    if (h3_ != nullptr) h3_->farewell();
#endif
  }

  static Connection* lookup(uint32_t reqId) {
    return globalRequests().find(reqId);
  }

  std::string remoteAddress(Connection* c) { return peerAddress(c, /*withPort=*/false); }
  // The client of a call, address and port. Every call is given it, so a
  // connection over TCP asks the kernel once. (One over QUIC can move, and is
  // not asked about in the kernel.)
  const std::string& callPeer(Connection* sc) {
    Connection* p = sc->h2Parent;
    std::string& text = p != nullptr && p->h2 != nullptr ? p->h2->peer : peerText_;
    if (text.empty() || &text == &peerText_) text = peerAddress(sc, /*withPort=*/true);
    return text;
  }
  std::string peerAddress(Connection* c, bool withPort) {
    if (c->h2Parent) c = c->h2Parent;  // an HTTP/2 or HTTP/3 request: its connection's peer
    struct sockaddr_storage addr;
    int len = sizeof(addr);
#if defined(MORO_HTTP3)
    if (c->proto == 3) {
      const UdpAddr peer = quic::Endpoint::peerOf(h3Conn(c));
      memcpy(&addr, &peer.in6, peer.len);
    } else
#endif
    if (!tPeerName(c, &addr, &len)) return "";
    char ip[INET6_ADDRSTRLEN] = {0};
    uint16_t port = 0;
    if (addr.ss_family == AF_INET) {
      uv_ip4_name(reinterpret_cast<sockaddr_in*>(&addr), ip, sizeof(ip));
      port = reinterpret_cast<sockaddr_in*>(&addr)->sin_port;
    } else if (addr.ss_family == AF_INET6) {
      uv_ip6_name(reinterpret_cast<sockaddr_in6*>(&addr), ip, sizeof(ip));
      port = reinterpret_cast<sockaddr_in6*>(&addr)->sin6_port;
    }
    // (In network order. Not ntohs(): as in listen().)
    unsigned char b[2];
    memcpy(b, &port, 2);
    port = static_cast<uint16_t>(b[0] << 8 | b[1]);
    return withPort ? std::string(ip) + ":" + std::to_string(port) : std::string(ip);
  }

  // ---- prepared response templates (capabilities.responseTemplates) ----

  // Register a template (see response_template.h). Returns its id, 0 when
  // the store is full.
  uint32_t prepareTemplate(ResponseTemplate&& t) { return templates_.add(std::move(t)); }
  void releaseTemplates() { templates_.clear(); }
  size_t templateCount() const { return templates_.size(); }

  // respond()/writeHead() with a stored template instead of a header block.
  // An invalid id (0, released, another server's) must never crash or leave
  // the request hanging: it answers 500 with an empty body and keeps the
  // connection's keep-alive state intact, so the fault is visible to the
  // client and the app's abort/close bookkeeping still completes normally.
  void respondTemplate(Connection* c, uint32_t tplId, const char* body, size_t bodyLen) {
    const ResponseTemplate* t = templates_.get(tplId);
    if (!t) {
      respond(c, 500, emptyHeaders(), -1, nullptr, 0);
      return;
    }
    respond(c, t->status, t->headers, t->customCL, body, bodyLen, t);
  }
  const ResponseTemplate* templateFor(uint32_t tplId) const { return templates_.get(tplId); }
  void* callbackUser() const { return cb_.user; }
  void writeHeadTemplate(Connection* c, uint32_t tplId) {
    const ResponseTemplate* t = templates_.get(tplId);
    if (!t) {
      writeHead(c, 500, emptyHeaders(), -1);
      return;
    }
    writeHead(c, t->status, t->headers, t->customCL, t);
  }

  // ---- static routes (capabilities.staticRoutes) ----
  // A fixed (method, path) answered by the engine in surfaceRequest, before
  // the request reaches the binding: no JS call, no routing, no per-request
  // header building. Only an exact method match short-circuits (a HEAD against
  // a registered GET still reaches JS, which owns method policy).
  void setStaticRoute(int32_t method, std::string path, ResponseTemplate&& tpl,
                      std::string body) {
    routesChanged();
    auto& vec = staticRoutes_[std::move(path)];
    for (StaticRoute& existing : vec) {
      if (existing.method == method) {
        existing.tpl = std::move(tpl);
        existing.body = std::move(body);
        existing.frame.clear();  // the cached frame was the old reply
        existing.frameAt = 0;
        return;
      }
    }
    vec.push_back(StaticRoute{method, std::move(tpl), std::move(body)});
  }
  void clearStaticRoutes() {
    routesChanged();
    staticRoutes_.clear();
  }

  // ---- parameter routes (capabilities.paramRoutes) ----
  // A route with ONE variable path segment whose body IS that segment,
  // answered inside the engine exactly like a static route: `/user/:id` is
  // prefix "/user/" and suffix ""; `/files/:name.json` is prefix "/files/"
  // and suffix ".json". The segment must be non-empty and contain no '/', so
  // `/user/` and `/user/1/2` still reach JS. It goes out as it is on the wire,
  // undecoded (what uWS's writeParameterValue does) - a route that needs
  // decoding stays a JS route. Method policy is JS's, as for static routes.
  void setParamRoute(int32_t method, std::string prefix, std::string suffix, ResponseTemplate&& tpl) {
    routesChanged();
    for (ParamRoute& existing : paramRoutes_) {
      if (existing.method == method && existing.prefix == prefix && existing.suffix == suffix) {
        existing.tpl = std::move(tpl);
        existing.head.clear();  // the cached head carried the old template
        existing.headAt = 0;
        return;
      }
    }
    paramRoutes_.push_back(ParamRoute{method, std::move(prefix), std::move(suffix), std::move(tpl)});
  }
  void clearParamRoutes() {
    routesChanged();
    paramRoutes_.clear();
  }
  // Every change to either table starts a new generation: what a connection
  // remembers about a lookup (Connection::routeMissGen: that nothing matched)
  // is good for the generation it was made in and is looked up again after
  // it.
  void routesChanged() {
    if (++routeGen_ == 0) routeGen_ = 1;
  }
  // Any engine-answered route registered (static or parameter): the dispatch
  // sites test this once per request before trying either table.
  bool hasEngineRoutes() const { return !staticRoutes_.empty() || !paramRoutes_.empty(); }

  // ---- response API (called by the binding, by reqId->Connection) ----

  // Responses that never carry a body (RFC 9110 §6.4.1): 1xx informational,
  // 204 No Content, 304 Not Modified. None of them is framed with a length
  // of the engine's own; a length the handler supplies is sent only on a 304,
  // where it describes the representation a 200 would have carried (§8.6) -
  // a 1xx or 204 response must not have a Content-Length at all.
  static bool isBodyless(int status) {
    return status == 204 || status == 304 || (status >= 100 && status < 200);
  }
  // ... and 205 Reset Content, which has a body by framing and must not have
  // content (§15.3.6): it is sent as Content-Length: 0, whatever body or
  // length the handler gave it.
  static bool isContentless(int status) { return isBodyless(status) || status == 205; }

  // Single-shot terminal response (the fast path). customCL is an app-supplied Content-Length value, or -1 when none was given; the header block itself never contains Content-Length (the binding strips it).
  // `tpl`: the template the status and headers came from, when there is one
  // (its cached HTTP/2 header block is used on an HTTP/2 request).
  void respond(Connection* c, int status, const std::string& headersBlock,
               long long customCL, const char* body, size_t bodyLen,
               const ResponseTemplate* tpl = nullptr) {
    if (!c || c->closing) return;
    if (c->responseStarted) {
      if (c->responseEnded) return;  // already answered (a response that has ended has started)
      if (c->h2Parent) {
        if (isHttp3(c)) streamRespond<Http3Wire>(c, status, headersBlock, customCL, body, bodyLen, tpl);
        else streamRespond<Http2Wire>(c, status, headersBlock, customCL, body, bodyLen, tpl);
        return;
      }
      // The head of this response is already on the wire (writeHead() or
      // write() came first), so the status and headers given here cannot be
      // sent: a second status line would be read by the client as body bytes
      // of the response in progress, and on a keep-alive connection every
      // response after it would be read out of step. The response ends where
      // it is and the connection is closed behind it - a chunked body without
      // its last chunk, a declared length not reached - so the client sees a
      // response that was cut short, which is what happened.
      c->reqKeepAlive = false;
      c->responseEnded = true;
      writeOutView(c, std::string_view(), /*terminal=*/true);
      return;
    }
    if (c->h2Parent) {
      if (isHttp3(c)) streamRespond<Http3Wire>(c, status, headersBlock, customCL, body, bodyLen, tpl);
      else streamRespond<Http2Wire>(c, status, headersBlock, customCL, body, bodyLen, tpl);
      return;
    }

    const bool bodyless = isBodyless(status);
    if (bodyless || status == 205) bodyLen = 0;  // never emit a body for these statuses

    if (bodyLen >= kDirectBody && !c->tls &&
        respondDirect(c, status, headersBlock, customCL, body, bodyLen, tpl)) {
      return;
    }

    // Corked plaintext fast path: build the frame STRAIGHT INTO the cork
    // buffer - no scratch, no intermediate memcpy. This is the hot path for
    // every pipelined batch. (TLS must go through writeOutView so the frame is
    // encrypted before it reaches corkBuf.)
    if (c->corked && !c->tls) {
      c->rq->corkBuf.reserve(c->rq->corkBuf.size() + bodyLen + headersBlock.size() +
                         128);
      appendResponse(c->rq->corkBuf, c, status, headersBlock, customCL, body,
                     bodyLen, bodyless, tpl);
      c->responseStarted = true;
      c->responseEnded = true;
      completeCorkedResponse(c);
      if (c->rq->corkBuf.size() >= limits_.writeHighWaterMark) flushCork(c);
      return;
    }

    std::string& out = c->rq->scratch;
    out.clear();
    const size_t sendLen = (!c->isHead && !bodyless) ? bodyLen : 0;
    if (c->tls && sendLen > kTlsInlineBody) {
      // TLS, large body: the head is built in scratch and the body is
      // encrypted straight from the caller's bytes - two SSL_writes into one
      // ciphertext buffer, no plaintext copy of the body. The frame used to
      // be assembled whole in scratch, whose capacity was then released
      // again, so a large static file paid a copy and fresh pages per reply.
      // A small body still rides the head's record: one copy of a few
      // kilobytes costs less than a record of its own.
      appendResponseHead(out, c, status, headersBlock, customCL, bodyLen, bodyless, tpl);
      c->responseStarted = true;
      c->responseEnded = true;
      tlsWrite(c, out, std::string_view(body, sendLen), /*terminal=*/true);
      releaseScratch(c);
      return;
    }
    out.reserve(bodyLen + headersBlock.size() + 128);
    appendResponse(out, c, status, headersBlock, customCL, body, bodyLen,
                   bodyless, tpl);
    c->responseStarted = true;
    c->responseEnded = true;
    writeOutView(c, out, /*terminal=*/true);
    releaseScratch(c);
  }

  // A large body on a plaintext keep-alive connection with nothing queued
  // ahead of it: the head is framed (behind whatever the batch has corked so
  // far) and written together with the body in one gathered write, straight
  // from the caller's bytes. Framed whole first, a body this size was copied
  // once more than the kernel's own copy and, being over the capacity the
  // cork and scratch buffers keep, into memory allocated for this response
  // and released after it. The bytes on the wire are the same, and the
  // caller's are not referenced after the return.
  //
  // Inside a batch the write happens here only for its last reply, or when
  // the cork buffer would have been flushed for this reply anyway: several
  // bodies that fit under the high-water mark together still leave in one
  // write. Returns false when the reply is to be framed the usual way (TLS,
  // which encrypts from the caller's bytes on its own path; HEAD; the last
  // response of a connection, whose path sends the FIN with its last bytes;
  // a socket with writes already queued).
  MORO_NOINLINE bool respondDirect(Connection* c, int status, const std::string& headersBlock,
                                   long long customCL, const char* body, size_t bodyLen,
                                   const ResponseTemplate* tpl) {
    if (c->tls || c->isHead || !c->reqKeepAlive || c->pendingWrites != 0) return false;
    std::string& buf = c->corked ? c->rq->corkBuf : c->rq->scratch;
    if (!c->corked) {
      buf.clear();
    } else if ((c->stagedCount != 0 || c->aheadComplete) &&
               buf.size() + bodyLen < limits_.writeHighWaterMark) {
      return false;
    }
    appendResponseHead(buf, c, status, headersBlock, customCL, bodyLen, /*bodyless=*/false, tpl);
    c->responseStarted = true;
    c->responseEnded = true;
    writeBehind(c, buf, body, bodyLen, /*terminal=*/true);
    if (c->corked) {
      completeCorkedResponse(c);
      if (c->rq->corkBuf.size() >= limits_.writeHighWaterMark) flushCork(c);
    }
    return true;
  }

  // Append one complete response frame (status line through body) to `out`.
  // Framing belongs to the engine: a body-carrying response always declares
  // the ACTUAL body size (an app-supplied mismatch would desync every
  // follow-up response on a keep-alive connection). A HEAD response and a
  // 304 legitimately declare the would-be entity length (RFC 9110 §8.6), so
  // the app-supplied value is honored there, and only there: a 1xx or 204
  // carries no Content-Length, and a 205 always says 0. The caller passes
  // bodyLen 0 for a status without content (isContentless).
  void appendResponse(std::string& out, Connection* c, int status,
                      const std::string& headersBlock, long long customCL,
                      const char* body, size_t bodyLen, bool bodyless,
                      const ResponseTemplate* tpl = nullptr) {
    appendResponseHead(out, c, status, headersBlock, customCL, bodyLen, bodyless, tpl);
    if (!c->isHead && bodyLen) out.append(body, bodyLen);
  }

  // The status line and header block of appendResponse, without the body.
  void appendResponseHead(std::string& out, Connection* c, int status,
                          const std::string& headersBlock, long long customCL,
                          size_t bodyLen, bool bodyless,
                          const ResponseTemplate* tpl = nullptr) {
    if (tpl != nullptr && !bodyless) {
      // A prepared response: everything up to the length is the same bytes
      // for a whole second (the template's status and header block and the
      // Date line), kept on the template and appended in one piece.
      const std::string& date = dateLine();
      if (tpl->headAt != dateCachedAt_ || tpl->head.empty()) {
        tpl->head.clear();
        appendStatusLine(tpl->head, tpl->status);
        tpl->head += date;
        tpl->head += tpl->headers;
        tpl->head += "Content-Length: ";
        tpl->headAt = dateCachedAt_;
      }
      out += tpl->head;
      appendDecimal(out, (c->isHead && customCL >= 0 && status != 205)
                             ? static_cast<unsigned long long>(customCL)
                             : static_cast<unsigned long long>(bodyLen));
      out += "\r\n";
      out += connectionHeader(c);
      out += "\r\n";
      return;
    }
    appendStatusLine(out, status);
    out += dateLine();
    out += headersBlock;
    if (!bodyless) {
      const unsigned long long cl =
          (c->isHead && customCL >= 0 && status != 205)
              ? static_cast<unsigned long long>(customCL)
              : static_cast<unsigned long long>(bodyLen);
      out += "Content-Length: ";
      appendDecimal(out, cl);
      out += "\r\n";
    } else if (customCL >= 0 && status == 304) {
      out += "Content-Length: ";
      appendDecimal(out, static_cast<unsigned long long>(customCL));
      out += "\r\n";
    }
    out += connectionHeader(c);
    out += "\r\n";
  }

  // One huge response must not pin its capacity to an idle connection; small
  // (typical) responses keep theirs so the next build is allocation-free.
  static void releaseScratch(Connection* c) {
    if (c->rq->scratch.capacity() > 16384) {
      c->rq->scratch.clear();
      c->rq->scratch.shrink_to_fit();
    }
  }

  void writeHead(Connection* c, int status, const std::string& headersBlock,
                 long long customCL, const ResponseTemplate* tpl = nullptr) {
    if (!c || c->responseStarted || c->closing) return;
    if (c->h2Parent) {
      if (isHttp3(c)) streamWriteHead<Http3Wire>(c, status, headersBlock, customCL, tpl);
      else streamWriteHead<Http2Wire>(c, status, headersBlock, customCL, tpl);
      return;
    }
    c->responseStarted = true;
    c->bodylessStatus = isBodyless(status);
    c->bodyBytesSent = 0;
    if (status == 205) customCL = 0;  // no content: framed as an empty body, and write()/end() clamp to it
    if (c->bodylessStatus) {
      // No body framing at all; an app-supplied Content-Length is sent on a
      // 304 only (the would-be entity length), never on a 1xx or 204.
      c->chunkedResponse = false;
      c->declaredLen = 0;
    } else if (customCL < 0 && !c->reqHttp11) {
      // No declared length, and an HTTP/1.0 client: it cannot read chunked
      // framing (a response carries Transfer-Encoding only when the request
      // was HTTP/1.1, RFC 9112 §6.1), so the body goes out as it is and the
      // end of the connection ends it (§6.3). A HEAD response has no body to
      // delimit and leaves the connection as it was.
      c->chunkedResponse = false;
      c->declaredLen = -1;
      if (!c->isHead) c->reqKeepAlive = false;
    } else {
      c->chunkedResponse = customCL < 0;  // no CL -> chunked framing
      c->declaredLen = customCL;
    }

    std::string& out = c->rq->scratch;
    out.clear();
    appendStatusLine(out, status);
    out += dateLine();
    out += headersBlock;
    if (c->bodylessStatus) {
      if (customCL >= 0 && status == 304) {
        out += "Content-Length: ";
        appendDecimal(out, static_cast<unsigned long long>(customCL));
        out += "\r\n";
      }
    } else if (c->chunkedResponse) {
      out += "Transfer-Encoding: chunked\r\n";
    } else if (customCL >= 0) {
      out += "Content-Length: ";
      appendDecimal(out, static_cast<unsigned long long>(customCL));
      out += "\r\n";
    }
    out += connectionHeader(c);
    out += "\r\n";
    writeOutView(c, out, /*terminal=*/false);
    releaseScratch(c);
  }

  // Streaming chunk. Returns false on backpressure (wait for onWritable).
  bool write(Connection* c, const char* data, size_t len) {
    if (!c || c->responseEnded || c->closing) return false;
    if (c->h2Parent) {
      return isHttp3(c) ? streamWrite<Http3Wire>(c, data, len) : streamWrite<Http2Wire>(c, data, len);
    }
    // write() without writeHead(): synthesize an implicit 200 chunked head (Node behavior). Raw body bytes with no status line would corrupt this response and desync every follow-up response on a keep-alive socket.
    if (!c->responseStarted) {
      writeHead(c, 200, std::string(), -1);
      // The head may have closed the connection (a session that could not
      // encrypt it, a write over the response limit), and with notifications
      // delivered in place (MORO_ENGINE_NOTIFY=sync) the handler has been
      // told and has run: `data` is the caller's memory and is not read
      // after that.
      if (c->closing) return false;
    }
    // HEAD / 1xx / 204 / 304: suppress body bytes
    if (c->isHead || c->bodylessStatus || len == 0) return true;

    if (c->chunkedResponse) {
      // TLS has a path of its own (the test is the one writeOutView would
      // make), and so has a large chunk on either: it is written, or
      // encrypted, from the caller's bytes.
      if (c->tls || len >= kChunkDirect) return writeChunkApart(c, data, len);
      std::string& out = c->rq->scratch;
      out.clear();
      appendChunkSize(out, len);
      out.append(data, len);
      out += "\r\n";
      transportWriteView(c, out, /*terminal=*/false);
      releaseScratch(c);
    } else {
      // Fixed-length response: never let body bytes overflow the declared Content-Length - excess would be parsed as the next response.
      if (c->declaredLen >= 0) {
        const unsigned long long declared =
            static_cast<unsigned long long>(c->declaredLen);
        if (c->bodyBytesSent >= declared) return true;  // clamp: drop excess
        if (c->bodyBytesSent + len > declared)
          len = static_cast<size_t>(declared - c->bodyBytesSent);
      }
      c->bodyBytesSent += len;
      // No framing around the bytes of a fixed-length body: they are written
      // (or encrypted) from where the caller has them - writeOutView copies
      // only what it has to keep - and not staged in the scratch buffer.
      writeOutView(c, std::string_view(data, len), /*terminal=*/false);
    }
    bool ok = tPendingBytes(c) < limits_.writeHighWaterMark;
    if (!ok) c->wantDrain = true;
    return ok;
  }

  void end(Connection* c, const char* data, size_t len) {
    if (!c || c->responseEnded || c->closing) return;
    if (c->h2Parent) {
      if (isHttp3(c)) streamEnd<Http3Wire>(c, data, len);
      else streamEnd<Http2Wire>(c, data, len);
      return;
    }

    std::string& out = c->rq->scratch;
    out.clear();
    std::string_view direct;  // an unframed last piece, written from the caller's bytes
    if (!c->responseStarted) {
      // end() without writeHead(): a 200 with the given body as the full payload
      // (a large one exactly as respond() sends it: the same bytes, and the
      // body is not copied behind its head first).
      if (len >= kDirectBody && !c->isHead) {
        respond(c, 200, emptyHeaders(), -1, data, len);
        return;
      }
      appendStatusLine(out, 200);
      out += dateLine();
      out += "Content-Length: ";
      appendDecimal(out, c->isHead ? 0 : len);
      out += "\r\n";
      out += connectionHeader(c);
      out += "\r\n";
      if (!c->isHead && len) out.append(data, len);
    } else if (c->chunkedResponse) {
      if (!c->isHead && !c->bodylessStatus && len) {
        // A large last chunk, as in write(). (Not the last response of a
        // plaintext connection: its path sends the FIN with its last bytes.)
        if (len >= kChunkDirect && (c->tls || c->reqKeepAlive)) {
          c->responseEnded = true;
          if (c->tls) tlsWriteChunk(c, data, len, /*last=*/true);
          else writeChunkDirect(c, data, len, /*last=*/true);
          releaseScratch(c);
          return;
        }
        appendChunkSize(out, len);
        out.append(data, len);
        out += "\r\n";
      }
      // RFC 9110 §9.3.2: a HEAD response carries NO body — not even the chunked terminator. Emitting "0\r\n\r\n" here would be parsed by the client as the start of the next pipelined response, desyncing keep-alive.
      if (!c->isHead) out += "0\r\n\r\n";  // last chunk (RFC 9112 §7.1)
    } else {
      if (!c->isHead && !c->bodylessStatus && len) {
        // Same overflow clamp as write()
        if (c->declaredLen >= 0) {
          const unsigned long long declared =
              static_cast<unsigned long long>(c->declaredLen);
          if (c->bodyBytesSent >= declared)
            len = 0;
          else if (c->bodyBytesSent + len > declared)
            len = static_cast<size_t>(declared - c->bodyBytesSent);
        }
        c->bodyBytesSent += len;
        if (len) direct = std::string_view(data, len);  // as in write()
      }
      // Ending short of the declared Content-Length: the bytes owed can never arrive, so force the connection closed - the client then sees a truncated response (an error) instead of silently consuming the NEXT response's bytes as the remainder of this body.
      if (!c->isHead && c->declaredLen >= 0 &&
          c->bodyBytesSent < static_cast<unsigned long long>(c->declaredLen)) {
        c->reqKeepAlive = false;
      }
    }
    c->responseStarted = true;
    c->responseEnded = true;
    writeOutView(c, direct.empty() ? std::string_view(out) : direct, /*terminal=*/true);
    releaseScratch(c);
  }

  static Connection* lookupWs(uint32_t wsId) {
    return globalWebSockets().find(wsId);
  }

  // Upgrade the request's connection to a WebSocket (RFC 6455 §4.2.2). Returns the new wsId, or 0 if the request is not a valid upgrade.
  // `unsupportedVersion` (when given) is set for the one refusal RFC 6455
  // gives an answer of its own (§4.2.2, §4.4): a handshake that is valid in
  // every other respect and asks for a protocol version other than 13.
  uint32_t upgradeToWebSocket(Connection* c, bool* unsupportedVersion = nullptr) {
    if (!c || c->responseStarted || c->closing) return 0;
    if (c->h2Parent) return 0;  // no WebSockets over HTTP/2 or HTTP/3 (RFC 8441, RFC 9220 are not implemented)
    // RFC 6455 §4.2.1 item 1: the handshake is "an HTTP/1.1 or higher GET
    // request". Any other method, and HTTP/1.0, is an ordinary request
    // whatever headers it carries.
    if (c->rq->method != Method::GET || !c->reqHttp11) return 0;
    // Validate the upgrade (RFC 6455 §4.2.1): Upgrade: websocket, Connection: Upgrade, a Sec-WebSocket-Key, Version 13.
    std::string_view key;
    std::string_view extensions;
    bool haveExtensions = false;
    std::string extensionList;  // several Sec-WebSocket-Extensions lines, joined
    // §11.3.1, §11.3.5: Sec-WebSocket-Key and Sec-WebSocket-Version MUST NOT
    // appear more than once in a request; one that repeats either is refused
    // (which of two keys, or of two versions, would be the one meant?).
    unsigned keyLines = 0, versionLines = 0;
    bool hasUpgrade = false, hasConnUpgrade = false, ver13 = false;
    for (const Header h : c->rq->headers) {
      if (h.name == "upgrade" && iequals(trimOWS(h.value), "websocket"))
        hasUpgrade = true;
      else if (h.name == "connection") {
        // Connection is a comma-separated list of case-insensitive tokens
        // (RFC 9110 §7.6.1), e.g. "keep-alive, Upgrade" - tokenize and compare
        // each (same tokenization as finalizeHeaders): a substring match would
        // wrongly accept "not-upgrade", a case-sensitive one wrongly reject
        // "UPGRADE".
        std::string_view v = h.value;
        size_t pos = 0;
        while (pos <= v.size()) {
          size_t comma = v.find(',', pos);
          std::string_view tok = trimOWS(v.substr(
              pos, comma == std::string_view::npos ? v.size() - pos : comma - pos));
          if (iequals(tok, "upgrade")) hasConnUpgrade = true;
          if (comma == std::string_view::npos) break;
          pos = comma + 1;
        }
      } else if (h.name == "sec-websocket-key") {
        key = h.value;
        keyLines++;
      } else if (h.name == "sec-websocket-version") {
        versionLines++;
        if (trimOWS(h.value) == "13") ver13 = true;
      } else if (h.name == "sec-websocket-extensions") {
        // §9.1: the field may be split over several lines, which together
        // are one list of offers, in order.
        if (!haveExtensions) {
          extensions = h.value;
          haveExtensions = true;
        } else {
          if (extensionList.empty()) extensionList = std::string(extensions);
          extensionList += ", ";
          extensionList += h.value;
          extensions = extensionList;
        }
      }
    }
    if (!hasUpgrade || !hasConnUpgrade || keyLines != 1 || versionLines != 1) return 0;
    // RFC 6455 §4.1: the key must be the base64 of a 16-byte nonce; refuse
    // malformed/probing clients before the accept-key computation (§4.2.1).
    if (!isValidWsKey(key)) return 0;
    if (!ver13) {
      if (unsupportedVersion) *unsupportedVersion = true;
      return 0;
    }

    // permessage-deflate negotiation (RFC 7692), opt-in via options.wsDeflate.
    std::string extResp;
    std::optional<PmdParams> pmdParams;
    if (limits_.wsDeflate.enabled && haveExtensions) {
      pmdParams = parsePmdOffer(extensions, limits_.wsDeflate);
      if (pmdParams) {
        size_t cap = limits_.wsDeflate.maxDecompressedSize
                         ? limits_.wsDeflate.maxDecompressedSize
                         : limits_.wsMaxMessageSize;
        // wsDeflate.sharedCompressor: route this connection's outbound
        // compression through the ONE server-owned deflate stream instead of
        // a ~262 KB per-connection one. Only when the negotiated server
        // window equals the shared stream's window, i.e. the client did NOT
        // cap server_max_window_bits below the configured value: the shared
        // stream has one FIXED window, and re-negotiating it per client
        // would defeat the sharing - such clients keep today's
        // per-connection full PmdContext (honoring their cap).
        bool useShared =
            limits_.wsDeflate.sharedCompressor &&
            pmdParams->serverMaxWindowBits == limits_.wsDeflate.serverMaxWindowBits;
        if (useShared && !sharedDeflator_) {
          // Created lazily at the first eligible upgrade (not in the Server
          // constructor): a server that enables the option but never sees a
          // pmd client allocates nothing.
          sharedDeflator_.reset(
              new SharedDeflator(limits_.wsDeflate.serverMaxWindowBits));
          if (!sharedDeflator_->valid()) sharedDeflator_.reset();
        }
        if (useShared && !sharedDeflator_) useShared = false;  // zlib init failed
        if (useShared) {
          // The shared stream is reset after EVERY message, so the response
          // must advertise server_no_context_takeover - RFC 7692 §7.1.1.1
          // explicitly permits the server to include it even when the offer
          // didn't ask for it. Set BEFORE buildPmdResponse below.
          pmdParams->serverNoContextTakeover = true;
        }
        auto* ctx = new PmdContext(*pmdParams, cap,
                                   useShared ? PmdContext::Mode::InflateOnly
                                             : PmdContext::Mode::Full);
        if (ctx->valid()) {
          // The threshold lives on the context even in InflateOnly mode so
          // wsSend's threshold check is identical on both paths.
          ctx->setThreshold(limits_.wsDeflate.threshold);
          c->pmd = ctx;
          c->pmdShared = useShared;
          extResp = buildPmdResponse(*pmdParams);
        } else {
          delete ctx;  // zlib init failed - fall back to no compression
          pmdParams.reset();
        }
      }
    }

    // Send the 101 handshake response (with the negotiated extension, if any).
    std::string resp = buildHandshakeResponse(key, extResp);
    c->responseStarted = true;
    c->responseEnded = true;
    c->isWebSocket = true;
    c->reqKeepAlive = true;  // the socket stays open as a WS
    c->wsParser = new WsParser(
        WsParser::Limits{limits_.wsMaxMessageSize, /*pmdNegotiated=*/c->pmd != nullptr});
    // Skip any id still bound to a live connection: the uint32 counter wraps after 2^32 upgrades/requests, and a collision with a long-lived stream would silently rebind it to this connection.
    auto& wsMap = globalWebSockets();
    do {
      c->wsId = ++globalWsCounter();
#if defined(MORO_ENGINE_TEST_FAULTS)
      if (testIdPeriod() != 0 && c->wsId >= testIdPeriod()) c->wsId = globalWsCounter() = 0;
#endif
    } while (!wsMap.insertNew(c->wsId, c));
    // This request's reqId is done; the connection is now a WebSocket. The
    // id is zeroed as well: the per-request bookkeeping that runs on a
    // terminal frame (finishResponse, completeCorkedResponse) erases
    // c->reqId from the registry, and 0 is the one value that can never
    // name a live request there.
    globalRequests().erase(c->reqId);
    c->reqId = 0;
    c->active = false;
    c->rq->jsBody.reset();
    c->rq->jsLent.reset();
    writeOut(c, std::move(resp), /*terminal=*/false);

    const uint32_t wsId = c->wsId;
    if (cb_.onWsOpen) {
      const Calling js(this);
      cb_.onWsOpen(cb_.user, c, c->rq->path);
    }
    // Frames the client sent before the 101 went out must reach the WebSocket
    // parser (copied out first: feedWebSocket may tear the connection down on a
    // protocol error, after which c and its parser must not be touched; the
    // copy is also the mutable storage the parser's in-place unmasking needs).
    // Two sources, in receive order: bytes buffered in the HTTP parser from the
    // same segment as the handshake request (leftover), then any frames the
    // client sent in later segments while an async upgrade handler had not yet
    // responded (c->rq->pending). c->rq->pending's only other drain, finishResponse, is
    // unreachable once the 101 is written terminal=false, so without this it
    // would be silently dropped -> WS desync.
    std::string early(c->rq->parser.leftover());
    early.append(c->rq->pending);
    c->rq->pending.clear();
    c->rq->parser = HttpParser(limits_);  // HTTP is done on this connection
    if (!early.empty()) feedWebSocket(c, early.data(), early.size());
    return wsId;
  }

  // Send a WebSocket data frame (server frames are never masked, §5.1). permessage-deflate: when negotiated and the message is at least the configured threshold, compress it and set RSV1 (RFC 7692 §7.2.1).
  bool wsSend(Connection* c, const char* data, size_t len, bool isBinary) {
    if (!c || !c->isWebSocket || c->closing || c->wsClosing) return false;
#if defined(__linux__)
    // What is held for it goes first, so that what its socket makes of that is
    // known below.
    heldFirst(c);
#endif
    // Whether bytes of an earlier send are still waiting for the socket (see
    // the backpressure check below). pendingWrites is zero on a connection
    // that is keeping up, so the common case reads one field.
    const bool backlog = c->pendingWrites > 0 && tPendingBytes(c) > 0;
    // Already shed (below) and still not draining: the Close that ends it is
    // on its way, and nothing more is queued behind what the peer has not
    // read. Without this every send between the shed and its delivery on the
    // next loop turn - the replies to a whole read's worth of messages, when
    // the sends come from onWsMessage - joined the queue the limit had just
    // been enforced on.
    if (backlog && c->wsShedPending) return false;
    bool compressed = false;
    // The loop's buffer, not a string of this call: a send that is not
    // compressed never touches it, and one that is does not allocate.
    std::string& deflated = deflateScratch_;
    if (c->pmd && len >= c->pmd->threshold()) {
      // pmdShared connections deflate through the server-owned SharedDeflator
      // (their PmdContext is InflateOnly - see upgradeToWebSocket); the reset
      // after every message keeps interleaved connections independent.
      std::string_view in(data, len);
      compressed = c->pmdShared
                       ? (sharedDeflator_ && sharedDeflator_->deflateMessage(in, deflated))
                       : c->pmd->deflateMessage(in, deflated);
    }
    std::string_view payload = compressed ? std::string_view(deflated)
                                          : std::string_view(data, len);
    const WsOpcode opcode = isBinary ? WsOpcode::Binary : WsOpcode::Text;
    size_t gathered = 0;  // plaintext this batch still holds for its record (TLS)
    if (payload.size() >= kWsDirectPayload) {
      // A large message: only the frame header is built, and the payload
      // goes to the socket (or into the cipher) from where the caller has
      // it. Framed into a buffer first, every byte of it was copied once
      // more on its way out.
      wsSendDirect(c, opcode, payload, compressed);
    } else if (c->corked && !c->tls) {
      // Inside a read's batch (feedWebSocket) on a plaintext connection: the
      // frame is built straight into the cork buffer, the way respond() builds
      // a corked HTTP reply, so an echo costs one append and no scratch copy.
      // The flush at the high-water mark is the one transportWrite applies.
      encodeShortFrame(c->rq->corkBuf, opcode, payload, /*rsv1=*/compressed);
      if (c->rq->corkBuf.size() >= limits_.writeHighWaterMark) flushCork(c);
    } else {
      // Frame into the connection's reusable scratch buffer (same policy as
      // respond()'s non-corked path): a warm connection sends with zero
      // allocations, and releaseScratch keeps one huge frame from pinning its
      // capacity. Neither write keeps a reference past the call: the bytes
      // reach the kernel synchronously (uv_try_write) or are copied first -
      // into a queued WriteReq, the TLS ciphertext buffer (writePlain), or
      // on a TLS connection the batch's plaintext or its corkBuf.
      std::string& out = c->rq->scratch;
      out.clear();
      encodeShortFrame(out, opcode, payload, /*rsv1=*/compressed);
      if (c->tls) {
        tlsWrite(c, out, /*terminal=*/false);
        gathered = tlsGatheredBytes(c);
      } else {
        transportWriteView(c, out, /*terminal=*/false);
      }
      releaseScratch(c);
    }
    if (compressed && deflated.capacity() > kCipherScratchKeep) std::string().swap(deflated);
    // Frames corked for this read's batch (feedWebSocket) are queued too:
    // they leave with the flush, so the backpressure signal counts them.
    size_t q = tPendingBytes(c) + c->rq->corkBuf.size() + gathered;
    if (backlog && limits_.wsBackpressureLimit && q > limits_.wsBackpressureLimit) {
      // Slow/stalled consumer - shed it (1013 Try Again Later) so its queued
      // frames can't grow memory without bound (limits_.wsBackpressureLimit,
      // 0 = unlimited; maxBackpressure defense). Only a consumer that had
      // not taken an earlier send is slow: a message larger than the limit,
      // sent to a socket with nothing waiting, is over the limit the moment
      // it is queued whatever its reader does, so it goes out whole, and the
      // next send finds it here if the peer has not drained it. A peer that
      // stops reading with one such message in flight is closed by the
      // response-delivery deadline (responseTimeoutMs, onSweep).
      // The Close goes out on a later loop turn, through the same queue as
      // onAborted/onWritable: a synchronous onWsClose from inside wsSend()
      // would reach JS while the binding still borrows the payload's bytes
      // out of the V8 heap. Under sync notification (MORO_ENGINE_NOTIFY=sync)
      // the binding copies and the shed is immediate, as before.
      if (!c->wsShedPending) {
        c->wsShedPending = true;
        queueNotify(c->wsId, kNotifyWsShed);
      }
      return false;
    }
    return q < limits_.writeHighWaterMark;
  }

  // Send a Close frame (§5.5.1) and close the connection after it flushes.
  // The frame is legal whatever the application passed (closeFramePayload,
  // websocket.h): a code that may not appear on the wire is replaced (1005
  // by a Close without a status, anything else by 1011) and the reason is
  // cut to the 123 bytes a control frame has room for. onWsClose reports the
  // code as it was passed.
  void wsClose(Connection* c, int code, const char* reason, size_t rlen) {
    if (!c || !c->isWebSocket || c->wsClosing) return;
    c->wsClosing = true;
    // Notify JS exactly once. The wsClosing guard above + the check in feedWebSocket/onRead means no client-side or EOF path re-fires it, so server-initiated closes (disconnect/kick) no longer leak the JS wrapper.
    if (cb_.onWsClose) {
      const Calling js(this);
      cb_.onWsClose(cb_.user, c, code);
    }
    std::string payload;
    closeFramePayload(payload, code, std::string_view(reason, rlen));
    std::string out;
    encodeFrame(out, WsOpcode::Close, payload);
    c->reqKeepAlive = false;  // close the TCP socket once the frame flushes
    globalWebSockets().erase(c->wsId);
    writeOut(c, std::move(out), /*terminal=*/true);
  }

  bool listening_ = true;

 private:
  void appendStatusLine(std::string& out, int status) {
    // Hot statuses append a prebuilt literal (skips int formatting entirely).
    switch (status) {
      case 200: out += "HTTP/1.1 200 OK\r\n"; return;
      case 201: out += "HTTP/1.1 201 Created\r\n"; return;
      case 204: out += "HTTP/1.1 204 No Content\r\n"; return;
      case 304: out += "HTTP/1.1 304 Not Modified\r\n"; return;
      case 404: out += "HTTP/1.1 404 Not Found\r\n"; return;
      default: break;
    }
    // Clamp to the three-digit range the status line grammar allows (RFC 9112 §4): anything else would corrupt the wire format.
    if (status < 100 || status > 999) status = 500;
    out += "HTTP/1.1 ";
    out += std::to_string(status);
    out += ' ';
    out += reasonPhrase(status);
    out += "\r\n";
  }

  // String literal, not std::string: returning by value would heap-alloc per
  // response for the keep-alive variant (one byte past libc++'s SSO cap).
  // HTTP/1.1 persistence is the version default (RFC 9112 §9.3), so a 1.1
  // keep-alive response carries no Connection header at all - 24 fewer bytes
  // on every response. HTTP/1.0 keep-alive MUST still be affirmed explicitly
  // (for 1.0 the default is close; silence tells the client to hang up), and
  // every close path keeps its header.
  const char* connectionHeader(Connection* c) {
    if (!c->reqKeepAlive) return "Connection: close\r\n";
    return c->reqHttp11 ? "" : "Connection: keep-alive\r\n";
  }

  // libuv's uv_buf_t carries the length in an `unsigned` (32-bit) field and
  // uv_write/uv_try_write count bytes with an int, so a single buffer >= 4 GiB
  // truncates the length (silent corruption + a hung client, since
  // Content-Length then lies) and a >= 2 GiB completion check wraps. Response
  // bodies are app-controlled with no cap, so payloads past this watermark are
  // split into <= 1 GiB segments: the synchronous fast paths defer such a
  // payload to the queued path, and queueWrite hands the segments to ONE
  // uv_write (one WriteReq, one onWrite - terminal bookkeeping still fires
  // exactly once). 1 GiB < INT_MAX, so every length/return cast below a
  // segment boundary is exact.
  static constexpr size_t kMaxWriteChunk = static_cast<size_t>(1) << 30;
  // A TLS body up to this size rides in the head's record (one copy of a few
  // kilobytes); above it the body is encrypted from the caller's bytes.
  static constexpr size_t kTlsInlineBody = 8192;
  // Ciphertext scratch capacity kept between replies (see tlsWrite).
  static constexpr size_t kCipherScratchKeep = 1u << 20;
  // respond() on a plaintext connection: a body from this size on is written
  // from the caller's bytes (respondDirect). It is the capacity the cork and
  // scratch buffers give back after use, so a smaller body is framed into
  // memory that is already there.
  static constexpr size_t kDirectBody = 16384;
  // A buffered binary message in a string of more capacity than this is
  // handed to the application as that string (see feedWebSocketFrames): it
  // is the capacity above which the parser gives its buffer back after a
  // message, so nothing it would have kept is taken from it.
  static constexpr size_t kWsTakeMessage = 16384;
  // A WebSocket message from this size on is written as its frame header
  // and the caller's bytes (wsSendDirect).
  static constexpr size_t kWsDirectPayload = 32 * 1024;
  // A chunk of a streamed response from this size on is written
  // (writeChunkDirect) or encrypted (tlsWriteChunk) from the caller's bytes.
  static constexpr size_t kChunkDirect = 32 * 1024;
  // The small replies of one batch on a TLS connection share records
  // (tlsCork): a reply up to kTlsGatherMax is held as plaintext until
  // kTlsRecord of it has come together or the batch ends.
  static constexpr size_t kTlsGatherMax = 4096;
  static constexpr size_t kTlsRecord = 16384;  // a record's plaintext limit (RFC 8446 5.1)

  // Frame-level write: response/frame bytes from the HTTP/WS machinery. On a TLS connection the plaintext is encrypted first; `terminal` rides the (single) ciphertext buffer so the flush-then-finish semantics (onWrite -> finishResponse) are identical on both transports.
  void writeOut(Connection* c, std::string&& data, bool terminal) {
    if (c->closing) return;
    if (data.empty() && !terminal) return;
    if (c->tls) {
      tlsWrite(c, data, terminal);
      return;
    }
    transportWrite(c, std::move(data), terminal);
  }

  // TLS tail shared by writeOut and writeOutView: the plaintext is encrypted
  // into the server's one ciphertext scratch buffer (a fresh std::string per
  // reply was a malloc/free pair on every TLS response) and the transport is
  // handed a view of it, copying only what it cannot send right away. The
  // scratch is free again before anything below can reach JS: the view is
  // consumed by the send(), the cork append or the queued copy, all of which
  // happen ahead of finishResponse.
  void tlsWrite(Connection* c, std::string_view plain, bool terminal) {
    tlsWrite(c, plain, std::string_view(), terminal);
  }

  // Two plaintext pieces (a response head and its body) encrypted back to
  // back into the one ciphertext buffer and handed to the transport as one
  // write: the body is read where it lives, never copied behind the head.
  void tlsWrite(Connection* c, std::string_view head, std::string_view body, bool terminal) {
    if (c->corked) {
      // Inside a batch the ciphertext is bound for the cork buffer, so the
      // records are appended to it as they are produced. Through the scratch
      // buffer every reply was copied twice on its way to the socket, the
      // second time a full pass over the body for nothing.
      //
      // And when this reply is the batch - nothing in the cork buffer, nothing
      // queued on the socket, no further request staged behind this one - the
      // records go to the socket from where OpenSSL wrote them and are not
      // copied here at all (tlsDirect). Pipelined requests keep the cork: one
      // send for the batch is worth more than a copy saved per reply.
      //
      // A small reply that has company in its batch - pipelined responses,
      // the frames a WebSocket read provokes - is not encrypted here either:
      // its plaintext is gathered (tlsCork) and the batch is sealed as one
      // record per 16 KiB at the flush, where each reply used to be a record
      // of its own, with its own header, tag and pass through the cipher
      // set-up.
      std::string& cork = c->rq->corkBuf;
      const bool direct = cork.empty() && tlsDirectOk(c) && c->stagedCount == 0 &&
                          !c->aheadComplete && tlsGather_.conn != c;
#if defined(__linux__)
      // Or is held with the rest of a batch of the loop's turn. (The end of a
      // reply, that is. What a handler streams goes as it is given.)
      if (direct && terminal && tlsHold(c, head, body)) return;
#endif
      if (!direct && (tlsGather_.conn == c || tlsCompany(c))) {
        tlsCork(c, head, body, terminal);
        return;
      }
      const size_t mark = cork.size();
      if (direct) c->tls->beginDirect(&Server::tlsDirectSend, c);
      const bool ok =
          (head.empty() || c->tls->writePlain(head.data(), head.size(), cork, !body.empty())) &&
          (body.empty() || c->tls->writePlain(body.data(), body.size(), cork));
      if (direct) c->tls->endDirect();
      if (!ok) {
        cork.resize(mark);  // no part of a reply that could not be encrypted goes out
        closeForFailedSend(c, /*abort=*/false);
        return;
      }
      if (terminal) completeCorkedResponse(c);
      if (cork.size() >= limits_.writeHighWaterMark) flushCork(c);
      return;
    }
    std::string& cipher = cipherScratch_;
    cipher.clear();
    // Outside a batch (a reply sent later, a streamed chunk) the same holds:
    // with nothing queued ahead the records go straight to the socket, and
    // the scratch buffer is left with only what the socket did not take.
    const bool direct = tlsDirectOk(c);
    if (direct) c->tls->beginDirect(&Server::tlsDirectSend, c);
    const bool ok =
        (head.empty() || c->tls->writePlain(head.data(), head.size(), cipher, !body.empty())) &&
        (body.empty() || c->tls->writePlain(body.data(), body.size(), cipher));
    if (direct) c->tls->endDirect();
    if (!ok) {
      // Encrypting failed (session torn down / pre-handshake write): the response can never reach the peer - drop the connection.
      closeForFailedSend(c, /*abort=*/false);
      return;
    }
    transportWriteView(c, cipher, terminal);
    // The buffer is one per loop, so its capacity is kept up to a generous
    // watermark: released after every large reply (the old 64 KiB), a static
    // file's worth of pages was faulted in and zeroed again for each of them.
    if (cipher.capacity() > kCipherScratchKeep) {
      cipher.clear();
      cipher.shrink_to_fit();
    }
  }

  // ---- small TLS replies of one batch, sealed together ----
  //
  // tlsGather_ holds, for at most one connection at a time, the plaintext of
  // the replies its batch has produced so far (`plain`, less than a record's
  // worth) and the records already sealed from it (`sealed`). While a
  // connection has anything here its cork buffer is empty: flushCork, which
  // every batch ends with, finds nothing corked, looks here, and moves the
  // records into the cork buffer to write them. So nothing waits past the
  // batch that produced it, and a plaintext connection's flush never looks.
  //
  // Two batches can be in progress at once: a handler of one connection
  // answers the handshake of another that had frames behind it, and those are
  // delivered there and then. The first to gather keeps the buffers; the
  // replies of the other are encrypted one by one into its cork buffer.
  //
  // `conn` alone does not say whose the content is: a batch that ends on a
  // closing connection is not flushed, and the address may be given to a
  // later connection. The session carries the ticket it was given when it
  // took the buffers (TlsSession::gatherTicket, zero in a new session), and
  // only a connection whose session holds the current ticket owns them; what
  // anyone else finds here is discarded unread.
  struct TlsGather {
    Connection* conn = nullptr;
    uint32_t ticket = 0;
    std::string plain;
    std::string sealed;
  };

  // Whether more replies are due in the batch in progress on `c`: requests
  // staged behind the one being answered, input behind the WebSocket frame
  // being delivered, or several messages that are with the application
  // together. A reply without company is encrypted where it is, as it always
  // was; gathering it would only add a copy.
  bool tlsCompany(const Connection* c) const {
    if (c->isWebSocket) return c == wsHanding_ || (c->wsParser != nullptr && c->wsParser->moreInRead());
    return c->stagedCount != 0 || c->aheadComplete;
  }

  bool tlsGathering(const Connection* c) const {
    return tlsGather_.conn == c && c->tls != nullptr && c->tls->gatherTicket == tlsGather_.ticket;
  }

  // Plaintext and records of `c`'s batch that are held here and not yet in
  // its cork buffer (they count as queued for a backpressure decision).
  size_t tlsGatheredBytes(const Connection* c) const {
    return tlsGathering(c) ? tlsGather_.plain.size() + tlsGather_.sealed.size() : 0;
  }

  void tlsGatherDrop() {
    tlsGather_.conn = nullptr;
    tlsGather_.plain.clear();
    tlsGather_.sealed.clear();
  }

  // A reply inside a batch that has company (tlsCompany), or follows replies
  // already gathered. A small one is gathered. Any other is encrypted into
  // the cork buffer the way tlsWrite does it, behind what was gathered ahead
  // of it - sealed first, so the records keep the order of the replies.
  MORO_NOINLINE void tlsCork(Connection* c, std::string_view head, std::string_view body,
                             bool terminal) {
    TlsGather& g = tlsGather_;
    const size_t n = head.size() + body.size();
    const bool mine = tlsGathering(c);
    // (What a closing connection held is dropped when it closes, so that a
    // `conn` which is not `c` is a connection in the middle of its batch.)
    const bool taken = !mine && g.conn != nullptr && g.conn != c;
    if (n > kTlsGatherMax || (!mine && (taken || !c->rq->corkBuf.empty() || !c->tls->writable()))) {
      if (mine) {
        tlsUngather(c);
        if (c->closing) return;
      }
      std::string& cork = c->rq->corkBuf;
      const size_t mark = cork.size();
      const bool ok =
          (head.empty() || c->tls->writePlain(head.data(), head.size(), cork, !body.empty())) &&
          (body.empty() || c->tls->writePlain(body.data(), body.size(), cork));
      if (!ok) {
        cork.resize(mark);  // no part of a reply that could not be encrypted goes out
        closeForFailedSend(c, /*abort=*/false);
        return;
      }
      if (terminal) completeCorkedResponse(c);
      if (cork.size() >= limits_.writeHighWaterMark) flushCork(c);
      return;
    }
    if (!mine) {
      tlsGatherDrop();  // a batch that ended on a closing connection left it behind
      g.conn = c;
      if (++tlsGatherSeq_ == 0) tlsGatherSeq_ = 1;
      g.ticket = c->tls->gatherTicket = tlsGatherSeq_;
    } else if (g.plain.size() + n > kTlsRecord) {
      if (!tlsSeal(c, g.sealed)) return;
    }
    g.plain.append(head.data(), head.size());
    g.plain.append(body.data(), body.size());
    // The high-water mark applies to what is held here as it does to the
    // cork buffer, and ahead of the bookkeeping that asks whether the peer
    // is keeping up (completeCorkedResponse, holdForOutput).
    if (g.plain.size() + g.sealed.size() >= limits_.writeHighWaterMark) {
      flushCork(c);
      if (c->closing) return;
    }
    if (terminal) completeCorkedResponse(c);
  }

  // Encrypt the plaintext gathered for `c` into one record, appended to
  // `into`. False: the session could not, and the connection is being
  // closed.
  bool tlsSeal(Connection* c, std::string& into) {
    TlsGather& g = tlsGather_;
    if (g.plain.empty()) return true;
    const size_t mark = into.size();
    const bool ok = c->tls->writePlain(g.plain.data(), g.plain.size(), into);
    g.plain.clear();
    if (!ok) {
      into.resize(mark);  // no part of a record that could not be finished goes out
      tlsGatherDrop();
      closeForFailedSend(c, /*abort=*/false);
      return false;
    }
    return true;
  }

  // The gathering for `c` ends: what is left is sealed and the records move
  // to its cork buffer (empty until now - see TlsGather). False when there
  // is nothing to write: the connection is closing, the session failed, or
  // the buffers were not this connection's after all.
  MORO_NOINLINE bool tlsUngather(Connection* c) {
    TlsGather& g = tlsGather_;
    if (!tlsGathering(c) || c->closing) {
      tlsGatherDrop();
      return false;
    }
    // The usual batch is under a record's worth and nothing has been sealed
    // yet: it is encrypted straight into the cork buffer.
    if (g.sealed.empty() && c->rq->corkBuf.empty()) {
      if (!tlsSeal(c, c->rq->corkBuf)) return false;
      g.conn = nullptr;
      return !c->rq->corkBuf.empty();
    }
    if (!tlsSeal(c, g.sealed)) return false;
    g.conn = nullptr;
    if (c->rq->corkBuf.empty()) c->rq->corkBuf.swap(g.sealed);
    else c->rq->corkBuf.append(g.sealed);
    g.sealed.clear();
    // The buffers are one per loop and keep what a batch of small replies
    // needs; a batch that grew past that gives its memory back.
    if (g.sealed.capacity() > kCipherScratchKeep) std::string().swap(g.sealed);
    return !c->rq->corkBuf.empty();
  }

  MORO_NOINLINE void tlsFlushGathered(Connection* c) {
    if (tlsUngather(c)) flushCorked(c);
  }

  // One chunk of a chunked response on TLS (write(), and end() when `last`:
  // the last-chunk marker rides behind it). A small one is assembled in
  // scratch and encrypted from there, as on a plaintext connection. Of a
  // large one only the two ends are copied - the size line with enough of
  // the data to fill a record, and what is left over a whole number of
  // records with the CRLF - and the records between are encrypted from the
  // caller's bytes: the same bytes in the same number of records as when the
  // chunk was assembled whole first, less a pass over all of it.
  //
  // On a plaintext connection a large chunk is one gathered write
  // (writeChunkDirect).
  MORO_NOINLINE bool writeChunkApart(Connection* c, const char* data, size_t len) {
    if (!c->tls) {
      writeChunkDirect(c, data, len, /*last=*/false);
    } else if (len >= kChunkDirect) {
      tlsWriteChunk(c, data, len, /*last=*/false);
    } else {
      std::string& out = c->rq->scratch;
      out.clear();
      appendChunkSize(out, len);
      out.append(data, len);
      out += "\r\n";
      tlsWrite(c, out, /*terminal=*/false);
    }
    releaseScratch(c);
    const bool ok = tPendingBytes(c) < limits_.writeHighWaterMark;
    if (!ok) c->wantDrain = true;
    return ok;
  }

  // A large chunk on a plaintext connection: its size line (behind whatever
  // the batch has corked), the caller's bytes and the CRLF - with the
  // last-chunk marker when `last` - in one gathered write. Assembled in
  // scratch first, every byte of it was copied once more than the kernel's
  // own copy, into memory allocated for the chunk and released after it.
  void writeChunkDirect(Connection* c, const char* data, size_t len, bool last) {
    std::string& buf = c->corked ? c->rq->corkBuf : c->rq->scratch;
    if (!c->corked) buf.clear();
    appendChunkSize(buf, len);
    writeBehind(c, buf, data, len, /*terminal=*/last,
                last ? std::string_view("\r\n0\r\n\r\n", 7) : std::string_view("\r\n", 2));
    if (!c->corked) return;
    if (last) completeCorkedResponse(c);
    if (c->rq->corkBuf.size() >= limits_.writeHighWaterMark) flushCork(c);
  }

  void tlsWriteChunk(Connection* c, const char* data, size_t len, bool last) {
    std::string& out = c->rq->scratch;
    out.clear();
    out.reserve(2 * kTlsRecord + 32);  // both ends at their largest: one allocation
    appendChunkSize(out, len);
    const size_t fill = kTlsRecord - out.size();
    out.append(data, fill);
    const size_t first = out.size();
    const size_t whole = (len - fill) / kTlsRecord * kTlsRecord;
    out.append(data + fill + whole, len - fill - whole);
    out += last ? "\r\n0\r\n\r\n" : "\r\n";
    const std::string_view ends(out);
    tlsWrite3(c, ends.substr(0, first), std::string_view(data + fill, whole), ends.substr(first),
              /*terminal=*/last);
  }

  // tlsWrite for three pieces (the copied front of a large chunk, its middle
  // where the caller has it, its copied end), on the same two routes: into
  // the cork buffer inside a batch, behind whatever the batch has gathered;
  // through the ciphertext scratch, or straight to the socket, outside one.
  MORO_NOINLINE void tlsWrite3(Connection* c, std::string_view a, std::string_view b,
                               std::string_view t, bool terminal) {
    if (c->closing) return;
    if (c->corked && tlsGather_.conn == c) {
      tlsUngather(c);
      if (c->closing) return;
    }
    std::string& out = c->corked ? c->rq->corkBuf : cipherScratch_;
    if (!c->corked) out.clear();
    const size_t mark = out.size();
    const bool direct = mark == 0 && tlsDirectOk(c) &&
                        (!c->corked || (c->stagedCount == 0 && !c->aheadComplete));
    if (direct) c->tls->beginDirect(&Server::tlsDirectSend, c);
    const bool ok = c->tls->writePlain(a.data(), a.size(), out, /*more=*/true) &&
                    (b.empty() || c->tls->writePlain(b.data(), b.size(), out, /*more=*/true)) &&
                    c->tls->writePlain(t.data(), t.size(), out);
    if (direct) c->tls->endDirect();
    if (!ok) {
      if (c->corked) out.resize(mark);
      closeForFailedSend(c, /*abort=*/false);
      return;
    }
    if (c->corked) {
      if (terminal) completeCorkedResponse(c);
      if (out.size() >= limits_.writeHighWaterMark) flushCork(c);
      return;
    }
    transportWriteView(c, out, terminal);
    if (out.capacity() > kCipherScratchKeep) {
      out.clear();
      out.shrink_to_fit();
    }
  }

  // A send could not be completed and the connection cannot go on: the TLS
  // session failed to encrypt, or the transport refused the write outright.
  // An HTTP connection is closed here and now, as it always was - its
  // teardown calls nothing (onAborted is itself queued). The teardown of a
  // WebSocket calls onWsClose, and this may be running inside wsSend(), where
  // the binding may be reading the payload straight out of the V8 heap and no
  // JS may run. So its close is queued with the notifications
  // (kNotifyWsGone) and happens on a later loop turn, the way wsSend()'s shed
  // of a slow consumer does. A socket already in its closing handshake has
  // had its onWsClose and is closed at once. Under MORO_ENGINE_NOTIFY=sync
  // the queue delivers in place and the binding copies, as for the shed.
  void closeForFailedSend(Connection* c, bool abort) {
    if (c->isWebSocket && !c->wsClosing) {
      if (!c->wsGonePending) {
        c->wsGonePending = true;
        queueNotify(c->wsId, kNotifyWsGone);
      }
      return;
    }
    if (abort) abortConnection(c);
    else doClose(c);
  }

  // The socket of an open WebSocket refused a frame outright (the peer reset
  // the connection): the frame is dropped and the close queued, as for any
  // send that cannot be completed. Queued instead, the frame would wait for
  // the transport to report the failure on a later pass of the loop, and
  // until then every further frame for this socket - the replies to a whole
  // read's worth of messages - would be copied and held behind it.
  // Only the errors that say the peer is gone; any other keeps the queued
  // path, as does a socket already in its closing handshake (its Close
  // frame is the last thing written to it).
  bool wsPeerGone(Connection* c, int err) {
    if (!c->isWebSocket || c->wsClosing) return false;
    if (err != UV_EPIPE && err != UV_ECONNRESET && err != UV_ECONNABORTED && err != UV_ENOTCONN) return false;
    closeForFailedSend(c, /*abort=*/true);
    return true;
  }

  // Whether a TLS reply may be written to the socket record by record as it
  // is encrypted (TlsSession::beginDirect): an HTTP response with nothing
  // queued ahead of it. WebSocket frames keep their batch - a read's worth of
  // small frames is one send.
  bool tlsDirectOk(const Connection* c) const {
    return c->pendingWrites == 0 && !c->isWebSocket && !c->closing;
  }

  MORO_NOINLINE static long tlsDirectSend(void* user, const char* held, size_t heldLen,
                                          const char* data, size_t len, bool more) {
    Connection* c = static_cast<Connection*>(user);
    return c->server->tTryWrite2(c, held, heldLen, data, len, more);
  }

  // `held` and then `data` (and then `tail`), in one gathered write when the
  // socket is free. `held` is the connection's cork buffer inside a batch
  // (what the batch has corked so far, with the head, frame header or chunk
  // size line that goes in front of `data` appended) or its scratch buffer
  // outside one; `data` is the caller's and is not referenced after the
  // return; `tail` is what closes a chunk. What the socket does not take is
  // copied: it is what the cork buffer holds afterwards inside a batch (the
  // caller completes the reply and the batch flushes as usual), and is
  // queued outside one, where `terminal` completes the response as it does
  // for any write.
  void writeBehind(Connection* c, std::string& held, const char* data, size_t len, bool terminal,
                   std::string_view tail = std::string_view()) {
    const size_t heldLen = held.size();
    const size_t all = heldLen + len + tail.size();
    size_t sent = 0;
    if (c->pendingWrites == 0 && all <= kMaxWriteChunk) {
      // (tlsDirectSend is tTryWrite2 by the name the TLS session calls it.)
      const long n = tail.empty()
                         ? tlsDirectSend(c, held.data(), heldLen, data, len, /*more=*/false)
                         : tTryWrite3(c, held.data(), heldLen, data, len, tail.data(), tail.size());
      if (n > 0) {
        sent = static_cast<size_t>(n);
      } else if (n < 0 && n != UV_EAGAIN && wsPeerGone(c, static_cast<int>(n))) {
        held.clear();  // the frames of a socket whose peer is gone; its close is queued
        return;
      }
      // would block, or an error the queued write will meet again
    }
    if (sent == all) {
      held.clear();
    } else if (sent >= heldLen) {
      const size_t into = sent - heldLen;  // how far into `data` and `tail` the socket got
      if (into < len) {
        held.assign(data + into, len - into);
        held.append(tail);
      } else {
        held.assign(tail.substr(into - len));
      }
    } else {
      held.erase(0, sent);
      held.append(data, len);
      held.append(tail);
    }
    if (c->corked) return;
    if (held.empty()) {
      if (terminal) transportWriteView(c, std::string_view(), /*terminal=*/true);
      return;
    }
    std::string rest;
    rest.swap(held);
    queueWrite(c, std::move(rest), terminal);
  }

  // encodeFrame for a payload below kWsDirectPayload, expanded where wsSend
  // uses it: the 64-bit length form cannot occur and is not compiled in.
  static MORO_ALWAYS_INLINE void encodeShortFrame(std::string& out, WsOpcode opcode,
                                                  std::string_view payload, bool rsv1) {
    const size_t n = payload.size();
    if (n <= 125) {
      // In one piece: three calls into the string's code cost a short
      // message more than everything else its frame takes.
      char frame[2 + 125];
      frame[0] = char(uint8_t(0x80) | uint8_t(rsv1 ? 0x40 : 0x00) | uint8_t(opcode));
      frame[1] = char(uint8_t(n));
      if (n) std::memcpy(frame + 2, payload.data(), n);
      out.append(frame, 2 + n);
      return;
    }
    out += char(uint8_t(0x80) | uint8_t(rsv1 ? 0x40 : 0x00) | uint8_t(opcode));
    {
      out += char(126);
      out += char(uint8_t(n >> 8));
      out += char(uint8_t(n));
    }
    out.append(payload);
  }

  // A large WebSocket message: its frame header, and the payload from where
  // the caller has it - one gathered write on a plaintext connection (behind
  // whatever the read's batch has corked, so the frames keep their order),
  // the two-piece encrypt on TLS.
  MORO_NOINLINE void wsSendDirect(Connection* c, WsOpcode opcode, std::string_view payload,
                                  bool rsv1) {
    char bytes[10];
    const size_t n = encodeFrameHeader(bytes, opcode, payload.size(), /*fin=*/true, rsv1);
    if (c->tls) {
      tlsWrite(c, std::string_view(bytes, n), payload, /*terminal=*/false);
      return;
    }
    std::string& buf = c->corked ? c->rq->corkBuf : c->rq->scratch;
    if (!c->corked) buf.clear();
    buf.append(bytes, n);
    writeBehind(c, buf, payload.data(), payload.size(), /*terminal=*/false);
    if (c->corked && buf.size() >= limits_.writeHighWaterMark) flushCork(c);
  }

  // Transport-level write: bytes go to the socket verbatim (ciphertext on TLS connections, plaintext otherwise).
  //
  // Fast path (the "cork" equivalent): when nothing is already queued, hand the bytes straight to the kernel with uv_try_write - for a small response on a non-backpressured socket (the overwhelmingly common case) this skips the WriteReq heap allocation, libuv's write-request queue, AND the deferred completion callback entirely. Ordering is safe because the fast path only runs with an empty write queue (pendingWrites == 0; uv_try_write itself also refuses to interleave with queued data).
  //
  // A TERMINAL write completed synchronously must also complete the response (finishResponse - previously always deferred to onWrite). That is only taken when no pipelined bytes are buffered (c->rq->pending and the parser's leftover are empty), so finishResponse just resets per-request state and cannot re-enter a JS handler from inside the current respond()/end() crossing. With buffered pipelined data the write falls through to the queued path and completes on a clean stack, exactly as before.
  void transportWrite(Connection* c, std::string&& data, bool terminal) {
    if (c->closing) return;
    if (data.empty() && !terminal) return;

    // Corked (inside dispatchBatch): accumulate instead of writing. A terminal write completes the response's bookkeeping synchronously - safe because the batch loop surfaces the NEXT request only after the current handler returns, so this never re-enters JS from inside a respond()/end() crossing. The buffer is bounded: it flushes at the write high-water mark.
    if (c->corked) {
      if (!data.empty()) c->rq->corkBuf += data;
      if (terminal) completeCorkedResponse(c);
      if (c->rq->corkBuf.size() >= limits_.writeHighWaterMark) flushCork(c);
      return;
    }

    // The single-buffer uv_try_write fast path only handles payloads that fit
    // one uv_buf_t; an oversized body (>= 1 GiB) falls through to queueWrite,
    // which splits it into <= 1 GiB segments (see kMaxWriteChunk).
    if (c->pendingWrites == 0 && data.size() <= kMaxWriteChunk) {
      const bool canFinishSync =
          !terminal || (c->rq->pending.empty() && c->rq->parser.leftover().empty() &&
                        c->stagedCount == 0 && !c->aheadComplete);
      if (canFinishSync) {
        if (data.empty()) {
          // terminal with no bytes owed (e.g. HEAD chunked suppression)
          finishResponse(c);
          return;
        }
        int n = lastWrite(c, terminal) ? tTryWriteLast(c, data.data(), data.size())
                                       : tTryWrite(c, data.data(), data.size());
        if (n == static_cast<int>(data.size())) {
          if (terminal) finishResponse(c);
          return;
        }
        if (n < 0 && n != UV_EAGAIN && wsPeerGone(c, n)) return;
        if (n > 0) {
          // Partial write: queue only the remainder (ordering preserved - nothing else was queued).
          data.erase(0, static_cast<size_t>(n));
        }
        // n == UV_EAGAIN or an error: fall through to the queued path (a real socket error then surfaces through uv_write/onWrite as before).
      }
    }
    queueWrite(c, std::move(data), terminal);
  }

  // View-based frame write: the caller retains ownership of the bytes
  // (typically Connection::scratch, whose capacity is reused across
  // responses). The fast path writes straight from the view - zero copies,
  // zero allocations; only a queued/backpressured remainder is copied.
  void writeOutView(Connection* c, std::string_view data, bool terminal) {
    if (c->closing) return;
    if (data.empty() && !terminal) return;
    if (c->tls) {
      tlsWrite(c, data, terminal);
      return;
    }
    transportWriteView(c, data, terminal);
  }

  // Transport-level write from a view the caller owns (Connection::scratch,
  // the TLS ciphertext scratch): the corked and try-write paths read straight
  // from it, and only a queued or backpressured remainder is copied.
  void transportWriteView(Connection* c, std::string_view data, bool terminal) {
    if (c->closing) return;
    if (data.empty() && !terminal) return;  // nothing owed (a TLS reply that went out directly)
    if (c->corked) {
      if (!data.empty()) c->rq->corkBuf.append(data);
      if (terminal) completeCorkedResponse(c);
      if (c->rq->corkBuf.size() >= limits_.writeHighWaterMark) flushCork(c);
      return;
    }
    // See transportWrite: the single-buffer fast path is skipped for an
    // oversized payload so queueWrite can split it into <= 1 GiB segments.
    if (c->pendingWrites == 0 && data.size() <= kMaxWriteChunk) {
      const bool canFinishSync =
          !terminal || (c->rq->pending.empty() && c->rq->parser.leftover().empty() &&
                        c->stagedCount == 0 && !c->aheadComplete);
      if (canFinishSync) {
        if (data.empty()) {
          finishResponse(c);  // terminal with no bytes owed
          return;
        }
        int n = lastWrite(c, terminal) ? tTryWriteLast(c, data.data(), data.size())
                                       : tTryWrite(c, data.data(), data.size());
        if (n == static_cast<int>(data.size())) {
          if (terminal) finishResponse(c);
          return;
        }
        if (n < 0 && n != UV_EAGAIN && wsPeerGone(c, n)) return;
        if (n > 0) data.remove_prefix(static_cast<size_t>(n));
      }
    }
    queueWrite(c, std::string(data), terminal);
  }

#if defined(__linux__)
  // The part of a held write the socket did not take (EpollLoop::sendHeldOf).
  // queueWrite() for this one purpose: a limit on what may be queued is not
  // applied here, since this may run inside another write to the connection,
  // which is given its own look at it (or in EpollLoop::sendHeld, which looks).
  void queueUnsent(Connection* c, std::string&& data) {
    WriteReq* wr = new WriteReq{};
    wr->conn = c;
    wr->data = std::move(data);
    wr->terminal = false;
    c->pendingWrites++;
#if defined(MORO_ENGINE_TEST_FAULTS)
    // (A socket made to take only part of a write takes the rest when the
    // loop finds it writable, as a full one does, and not at once.)
    if (EpollLoop::testHeldSend() != SIZE_MAX) {
      c->ep.inFlush = true;  // (queued, and not pushed)
      epollQueueWrite(c, wr);
      c->ep.inFlush = false;
      epollWantOut(c, true);
      noteHeld(c);
      return;
    }
#endif
    epollQueueWrite(c, wr);
    noteHeld(c);  // the buffer budget: bytes the socket did not take
  }
#endif

  // Queued (owned) write: WriteReq holds the bytes until uv flushes them.
  void queueWrite(Connection* c, std::string&& data, bool terminal) {
    // A buffer that reaches the queue stays allocated until the peer has
    // taken what is in it, and the storage it was built in is often far
    // larger than that - a cork buffer grown by doubling, or one whose sent
    // part was erased. The budget counts the bytes (tOutputHeld), so the
    // allocation is brought down to them: measured under a flood of
    // pipelined requests nobody read the answers to, queued writes were 549
    // MiB allocated for 284 MiB counted on each thread. A copy of what is
    // queued, on the path of a socket that is full.
    if (data.capacity() - data.size() > data.size() / 4 + 256) shrinkToFit(data);
    WriteReq* wr = new WriteReq{};
    wr->conn = c;
    wr->data = std::move(data);
    wr->terminal = terminal;
    wr->req.data = wr;
    c->pendingWrites++;
#if defined(__linux__)
    if (kind_ == TransportKind::Uring || kind_ == TransportKind::Epoll) {
      if (kind_ == TransportKind::Uring) uringQueueWrite(c, wr);
      else epollQueueWrite(c, wr);
      if (limits_.responseBackpressureLimit && !c->isWebSocket &&
          tPendingBytes(c) > limits_.responseBackpressureLimit) {
        doClose(c);
      }
      if (!c->closing) noteHeld(c);  // the buffer budget: bytes the socket did not take
      return;
    }
#endif
    c->uvQueued += wr->data.size();  // until onWrite
    int r;
    if (wr->data.size() <= kMaxWriteChunk) {
      uv_buf_t buf = uv_buf_init(wr->data.empty() ? nullptr : &wr->data[0],
                                 static_cast<unsigned>(wr->data.size()));
      r = uv_write(&wr->req, reinterpret_cast<uv_stream_t*>(&c->handle),
                   &buf, 1, onWrite);
    } else {
      // Oversized payload: uv_buf_t's length is `unsigned`, so a single buf
      // would truncate a >= 4 GiB body. Split into <= 1 GiB segments handed to
      // ONE uv_write - the whole payload rides a single WriteReq and completes
      // with a single onWrite, so `terminal` still fires exactly once.
      std::vector<uv_buf_t> bufs;
      bufs.reserve((wr->data.size() / kMaxWriteChunk) + 1);
      for (size_t off = 0; off < wr->data.size(); off += kMaxWriteChunk) {
        size_t seg = std::min(kMaxWriteChunk, wr->data.size() - off);
        bufs.push_back(uv_buf_init(&wr->data[off], static_cast<unsigned>(seg)));
      }
      r = uv_write(&wr->req, reinterpret_cast<uv_stream_t*>(&c->handle),
                   bufs.data(), static_cast<unsigned>(bufs.size()), onWrite);
    }
    if (r != 0) {
      c->pendingWrites--;
      c->uvQueued -= wr->data.size();
      delete wr;
      closeForFailedSend(c, /*abort=*/true);
      return;
    }
    // Opt-in outbound hard cap (responseBackpressureLimit) - the HTTP mirror
    // of wsBackpressureLimit: a peer that lets queued response bytes pile
    // past the cap is shed immediately instead of holding WriteReq buffers
    // until the responseTimeoutMs deadline. WS frames are governed by
    // wsBackpressureLimit in wsSend/the Ping path instead.
    if (limits_.responseBackpressureLimit && !c->isWebSocket &&
        tPendingBytes(c) > limits_.responseBackpressureLimit) {
      doClose(c);
    }
    if (!c->closing) noteHeld(c);  // the buffer budget: bytes handed to libuv and not yet written
  }

  static void onWrite(uv_write_t* req, int status) {
    WriteReq* wr = static_cast<WriteReq*>(req->data);
    Connection* c = wr->conn;
    bool terminal = wr->terminal;
    c->uvQueued -= wr->data.size();
    delete wr;
    c->pendingWrites--;
    c->server->completeWrite(c, terminal, status);
  }

  // A queued write finished (uv: onWrite; uring: the WriteReq's last SEND
  // CQE). Shared core, in the exact order the uv callback always ran it.
  void completeWrite(Connection* c, bool terminal, int status) {
    c->writeTicks = 0;           // a write completed: the drain made progress
    c->lastWriteQueue = SIZE_MAX;  // re-baseline at the next sweep
    c->stallTicks = 0;
    c->outMoved = true;
    if (c->held != 0) noteHeld(c);

    if (status != 0) {
      abortConnection(c);
      return;
    }

    if (terminal) {
      finishResponse(c);
    } else if (c->wantDrain) {
      if (tPendingBytes(c) < limits_.writeHighWaterMark) {
        c->wantDrain = false;
        if (c->h2) h2Drained(c);
        else queueNotify(c->reqId, kNotifyWritable);
      }
    }
    if (c->outHeld) resumeHeld(c);
    if (c->closeAfterFlush && c->pendingWrites == 0) closeAfterResponse(c);
  }

  // Response bytes the transport has queued and the kernel has not taken, at
  // or past the write high-water mark: the peer is not reading as fast as
  // responses are produced. A response a handler gives before it returns is
  // complete the moment it is framed (completeCorkedResponse), not when its
  // bytes have left, so the dispatch loops ask this before they take the
  // next request: a peer that pipelines requests and reads nothing would
  // otherwise have every one of them answered into memory. One field read
  // when nothing is queued.
  // While the thread is over its buffer budget the mark is what every
  // connection may always hold (heldFree), not the write high-water mark:
  // a thread that has no room left does not answer further requests into
  // memory for a peer that has not taken the answers it already has. A peer
  // that reads is below either mark and is not held.
  bool outputBacklogged(Connection* c) {
    if (c->pendingWrites == 0) return false;
    size_t mark = limits_.writeHighWaterMark;
    if (mem_->held > mem_->limit) [[unlikely]] {
      const size_t free = heldFree();
      if (mark > free) mark = free;
    }
    return tOutputHeld(c) >= mark;
  }

  // ... and when it is, the connection's request intake is held (outHeld):
  // nothing more is parsed or handed to a handler, what arrives is buffered
  // (dispatchPlaintext), and completeWrite resumes once the queue is below
  // the mark again. Memory per connection stays at the high-water mark plus
  // the one response that crossed it, plus maxPendingBytes of input.
  bool holdForOutput(Connection* c) {
    if (!outputBacklogged(c)) return false;
    c->outHeld = true;
    return true;
  }

  // A write completed on a held connection: once the queue is below the
  // mark, dispatch what was held back - slots still staged first, then
  // whatever was buffered - exactly as finishResponse resumes behind a
  // response that was in flight. Always on a clean stack (write completions
  // are never delivered from inside a dispatch).
  void resumeHeld(Connection* c) {
    if (c->closing || outputBacklogged(c)) return;
    c->outHeld = false;
    if (c->h2 && !c->inputClosed && !c->closeAfterFlush) {
      // HTTP/2: the session goes on with the input it kept (h2Feed).
      c->h2->resume();
      h2Feed(c, "", 0);
      return;
    }
    if (c->active || c->inputClosed || c->closeAfterFlush || c->isWebSocket || c->h2) return;
    if (batchOn_ && (c->stagedCount > 0 || c->aheadComplete)) dispatchBatch(c, ParseStatus::NeedMore, /*parsed=*/false);
    else dispatchBatch(c, parseNext(c), /*parsed=*/true);
  }

  // The last response of the connection (Connection: close, HTTP/1.0, a
  // response that cannot be framed otherwise) has been given: close once it
  // is out. If bytes are still queued the close waits for them
  // (completeWrite), and from this moment nothing the peer sends is read:
  // the exchange is over, and a request that arrives while the last response
  // is draining gets the same treatment as one that arrives after it (see
  // closeAfterResponse) - dropped, not answered behind a response that said
  // "close".
  void closeOnceFlushed(Connection* c) {
    if (c->pendingWrites == 0) {
      closeAfterResponse(c);
      return;
    }
    c->closeAfterFlush = true;
    c->inputClosed = true;
  }

  // Response for the active request is fully flushed: either close or move on to the next pipelined request.
  void finishResponse(Connection* c) {
    if (c->closing) return;
    uint32_t oldId = c->reqId;
    reqMap_->erase(oldId);
    c->active = false;
    c->rq->jsBody.reset();  // a body JS kept lives on in JS; nothing pins it to an idle connection
    c->rq->jsLent.reset();
    recycleBody(c);

    if (!c->reqKeepAlive) {
      closeOnceFlushed(c);
      return;
    }

    // Reset per-request response state, keep any pipelined/buffered bytes.
    resetResponseState(c);
    if (batchOn_) {
      // Resume: slots still staged (or a parsed-ahead request) go first, with
      // no parse - the parser holds whatever follows them.
      if (c->stagedCount > 0 || c->aheadComplete) dispatchBatch(c, ParseStatus::NeedMore, /*parsed=*/false);
      else dispatchBatch(c, parseNext(c), /*parsed=*/true);
      queueRest(c);
      return;
    }
    c->rq->parser.reset();
    dispatchBatchSequential(c, parseNext(c));
    queueRest(c);
  }

  // Corked variant of finishResponse: same per-request bookkeeping, but no write happened yet (the bytes sit in corkBuf) and the next pipelined request is surfaced by dispatchBatch's loop, not from here. A Connection: close response just flags the batch; the loop's tail closes after the flush.
  void completeCorkedResponse(Connection* c) {
    reqMap_->erase(c->reqId);
    c->active = false;
    c->rq->jsBody.reset();
    c->rq->jsLent.reset();
    recycleBody(c);
    if (!c->reqKeepAlive) {
      c->batchClose = true;
      return;
    }
    resetResponseState(c);
    if (!batchOn_) {
      c->rq->parser.reset();
      return;
    }
    // Batched: the parser was reset when this request was staged and may
    // hold the next (partial or parsed-ahead) request - leave it. Hand JS the
    // next slot, or tell it the batch is done.
    if (c->stagedCount > 0) {
      // A handshake the engine answers itself (wsAutoUpgrade) is never
      // activated from here. Upgrading calls into JS - onWsOpen, and
      // onWsMessage for frames that came with the handshake - and this runs
      // inside the response call that completed the slot ahead of it, where
      // the binding may be reading the body straight out of the V8 heap and
      // nothing may run JS. The slot stays staged: JS's loop is told its
      // batch is over (a cell value of at least the count), and dispatchBatch
      // activates the slot once onRequestBatch has returned.
      //
      // Nor is the next slot activated while the responses already given
      // are waiting on the peer (holdForOutput): the slots stay staged, the
      // loop is told the same thing, and resumeHeld delivers them once the
      // write queue has drained. The response just completed is still in the
      // cork buffer; once that has reached the mark it is written out first
      // (the caller would do it next), so that the check counts it.
      if (c->rq->corkBuf.size() >= limits_.writeHighWaterMark) {
        flushCork(c);
        if (c->closing) return;  // the write failed or went over a limit; the loop has been told
      }
      if ((wsAutoUpgrade_ && c->rq->staged[c->stagedHead].upgrade) || holdForOutput(c)) {
        if (batchControl_ && batchLoopConn_ == c) *batchControl_ = c->batchPos + 1 + c->stagedCount;
        return;
      }
      c->batchPos++;
      if (batchControl_) *batchControl_ = c->batchPos;
      // Only JS's own loop over this connection's batch picks the next slot
      // up from the control cell. Past it (the response came from a microtask
      // or nextTick of the call, or from another connection's handler) the
      // slot is flagged for dispatchBatch to hand over.
      const bool inLoop = batchLoopConn_ == c;
      activateStaged(c);
      if (!inLoop) c->undelivered = true;
    } else if (batchControl_) {
      *batchControl_ = c->batchPos + 1;
    }
  }

  // Flush the accumulated batch with one write. Tries synchronously straight from corkBuf (a full write keeps the buffer's capacity for the next batch); only a partial/backpressured remainder is copied out and queued.
  //
  // The two tests are made where it is called, so a batch that corked
  // nothing - every read of a request body still arriving ends with one -
  // costs a comparison and no call.
  MORO_ALWAYS_INLINE void flushCork(Connection* c) {
    if (c->rq->corkBuf.empty() || c->closing) {
      // Nothing corked - unless the batch's small TLS replies are still to
      // be sealed (tlsCork): their records are put here, and written.
      if (tlsGather_.conn == c) tlsFlushGathered(c);
      return;
    }
    flushCorked(c);
  }

  // The last thing a dispatch does: the handlers of what was read from `c`
  // have returned, and what they answered goes out. Or, when `c` is the
  // socket being served in a batch of its loop's turn, is held to go with the
  // rest of the batch (EpollLoop, "Batches"). Here, and in tlsHold(), and
  // nowhere else: of the application's code only what `c`'s own handlers do
  // after they have answered can run between this and the batch's next look
  // at the clock (over TLS; and the continuations of a WebSocket's handlers,
  // which run when the scope of the read closes), and that is counted
  // (serveBatches).
  MORO_ALWAYS_INLINE void flushTail(Connection* c) {
#if defined(__linux__)
    if (kind_ == TransportKind::Epoll && epoll_->serving == c) {
      holdTail(c);
      return;
    }
#endif
    flushCork(c);
  }
#if defined(__linux__)
  MORO_NOINLINE void holdTail(Connection* c) {
    std::string& cork = c->rq->corkBuf;
    if (cork.empty() || c->closing) {
      // (As in flushCork: the batch's small TLS replies may still have to be
      // sealed into it.)
      if (tlsGather_.conn != c || !tlsUngather(c)) return;
    }
    // Not the last response of a connection, whose end goes with it.
    if (!c->batchClose && c->pendingWrites == 0 && epoll_->hold(c, cork.data(), cork.size())) {
      cork.clear();
      if (cork.capacity() > 16384) cork.shrink_to_fit();  // (as flushCorked does)
      return;
    }
    flushCorked(c);
  }
  // A TLS reply that is all of its dispatch, and would go to the socket record
  // by record as it is encrypted (tlsWrite), is held too when it is small and
  // the connection goes on after it. As it is given, and not at the end of
  // the dispatch: until 1.4.0 such a reply was the kernel's when respond()
  // returned, and a handler that then closes the server, ends the process or
  // turns the loop finds it where all of those look. False: it is not, and
  // nothing has been done with it.
  MORO_NOINLINE bool tlsHold(Connection* c, std::string_view head, std::string_view body) {
    if (kind_ != TransportKind::Epoll || epoll_->serving != c || !c->reqKeepAlive ||
        head.size() + body.size() + kTlsHoldExtra > HeldWrites<Connection>::kLargest || !epoll_->canHold(c)) {
      return false;
    }
    std::string& cipher = cipherScratch_;
    cipher.clear();
    const bool ok = (head.empty() || c->tls->writePlain(head.data(), head.size(), cipher, !body.empty())) &&
                    (body.empty() || c->tls->writePlain(body.data(), body.size(), cipher));
    if (!ok) {
      closeForFailedSend(c, /*abort=*/false);
      return true;
    }
    // (It fits. If a cipher suite ever adds more than was reckoned with, the
    // records leave with the end of the dispatch: they are numbered, and
    // cannot be made again.)
    if (!epoll_->hold(c, cipher.data(), cipher.size())) c->rq->corkBuf.append(cipher);
    completeCorkedResponse(c);
    return true;
  }
  // What two records add to their plaintext, with room to spare: header,
  // nonce or IV, tag or MAC, padding.
  static constexpr size_t kTlsHoldExtra = 256;
#endif

  MORO_NOINLINE void flushCorked(Connection* c) {
    // A single huge corked response (respond() appends the whole frame to
    // corkBuf) can exceed one uv_buf_t; defer it to the queued path below,
    // which splits into <= 1 GiB segments (see kMaxWriteChunk).
    if (c->pendingWrites == 0 && c->rq->corkBuf.size() <= kMaxWriteChunk) {
      int n = (c->batchClose && !c->tls && !c->isWebSocket)
                  ? tTryWriteLast(c, c->rq->corkBuf.data(), c->rq->corkBuf.size())
                  : tTryWrite(c, c->rq->corkBuf.data(), c->rq->corkBuf.size());
      if (n == static_cast<int>(c->rq->corkBuf.size())) {
        c->rq->corkBuf.clear();
        // Don't pin a large batch's capacity to an idle keep-alive connection
        // (same 16 KiB watermark as releaseScratch / the parser body / WS
        // message_).
        if (c->rq->corkBuf.capacity() > 16384) c->rq->corkBuf.shrink_to_fit();
        return;
      }
      if (n > 0) c->rq->corkBuf.erase(0, static_cast<size_t>(n));
      // UV_EAGAIN / error: queue the remainder below (a real socket error surfaces through uv_write/onWrite exactly as on the uncorked path).
    }
    std::string out;
    out.swap(c->rq->corkBuf);
    const bool was = c->corked;
    c->corked = false;  // the queued path, not the cork branch
    transportWrite(c, std::move(out), /*terminal=*/false);
    c->corked = was;
  }

  // A handler turns the event loop, and what it is waiting in may be a batch:
  // the slots and the cell that JavaScript goes on with afterwards are as they
  // were, whatever batches there have been in between.
  struct OuterBatch {
    explicit OuterBatch(Server* server) : s(server), open(server->h2LoopOpen_) {
      if (s->batchControl_ == nullptr) return;
      cell = *s->batchControl_;
      std::memcpy(slots, s->batchSlots_, sizeof slots);
    }
    ~OuterBatch() {
      s->h2LoopOpen_ = open;
      if (s->batchControl_ == nullptr) return;
      *s->batchControl_ = cell;
      std::memcpy(s->batchSlots_, slots, sizeof slots);
    }
    OuterBatch(const OuterBatch&) = delete;
    OuterBatch& operator=(const OuterBatch&) = delete;
    Server* const s;
    const bool open;
    uint32_t cell = 0;
    uint32_t slots[3 * kMaxStaged] = {};
  };
  // Batched variant of the sequential loop below (batchOn_): every complete
  // pipelined request already buffered is parsed into a staged slot FIRST
  // (bounded by kMaxStaged; a Connection: close or Upgrade request ends the
  // batch, as nothing after it may be parsed yet), then JS gets ONE
  // onRequestBatch call for the active request plus the staged ones. JS
  // answers them in order; each synchronous completion
  // (completeCorkedResponse) activates the next slot and advances the
  // control cell so JS knows to continue; the first handler that goes async
  // stops the loop and the remaining slots wait for that response
  // (finishResponse resumes them). Everything else - corking, the
  // close-after-batch tail, 100-continue for a trailing partial request, 400
  // on a parse error (both only once every staged request is answered, so
  // the wire order holds) - is the sequential loop's logic. `parsed`: whether
  // `st` describes the parser's current state (false when the caller has
  // not parsed yet, e.g. a resume with slots still staged).
  void dispatchBatch(Connection* c, ParseStatus st, bool parsed = true) {
    if (!batchOn_) {
      if (!parsed) st = parseNext(c);
      dispatchBatchSequential(c, st);
      return;
    }
    std::optional<OuterBatch> outerBatch;
    if (calls_ != 0) [[unlikely]] outerBatch.emplace(this);
    c->corked = true;
    c->batchClose = false;
    if (c->aheadComplete) {  // a parsed-ahead request: stage it first (FIFO order is kept)
      c->aheadComplete = false;
      st = ParseStatus::Complete;
      parsed = true;
    }
    for (;;) {
      // 1. Stage what is already complete. An engine route with no slot
      //    staged ahead of it is answered from the parser right here, in
      //    request order, and never occupies a slot.
      while (parsed && st == ParseStatus::Complete && c->stagedCount < kMaxStaged) {
        if (c->stagedCount == 0 && !c->tls && hasEngineRoutes() && answerFromParser(c)) {
          if (c->batchClose || c->closing) {  // Connection: close - nothing after it is parsed
            parsed = false;
            break;
          }
          if (holdForOutput(c)) {  // the rest waits for the peer to read
            parsed = false;
            break;
          }
          st = parseNext(c);
          continue;
        }
        if (c->rq->parser.light()) {  // see handleParse: its route is gone; never stage a headerless request
          sendErrorAndClose(c, 500);
          parsed = false;
          break;
        }
        if (stageRequest(c)) {  // close/upgrade: the batch ends here
          parsed = false;
          break;
        }
        st = parseNext(c);
      }
      c->aheadComplete = parsed && st == ParseStatus::Complete && c->stagedCount == kMaxStaged;
      if (c->stagedCount == 0) {
        if (parsed) handleParse(c, st);  // a partial request (100-continue) or an error
        break;
      }
      // 2. Activate the head slot (static routes answer right there, and
      //    may chain through several slots) and hand JS the rest as ONE
      //    batch: descriptors, the control cell and JS's slot index all
      //    count from the request that is active at the call.
      activateStaged(c);
      for (;;) {
        while (c->active) {
          c->batchPos = 0;
          if (batchControl_) *batchControl_ = 0;
          c->undelivered = false;
          Connection* const outer = batchLoopConn_;
          batchLoopConn_ = c;
          {
            const Calling js(this);
            cb_.onRequestBatch(cb_.user, c, 1 + c->stagedCount);
          }
          batchLoopConn_ = outer;
          // A slot activated after JS left its loop has reached no handler:
          // give it (and whatever is staged behind it) a call of its own.
          if (!c->undelivered || c->closing || c->isWebSocket || c->batchClose) break;
        }
        // A slot completeCorkedResponse held back - a handshake the engine
        // answers itself - is activated here, where no response call is on
        // the stack. One the engine turns down is active after that and gets
        // a call of its own, like any request.
        if (c->active || c->stagedCount == 0 || c->closing || c->isWebSocket || c->batchClose || c->outHeld) break;
        activateStaged(c);
      }
      if (c->closing || c->isWebSocket || c->batchClose) break;
      if (c->active) break;  // a handler went async; finishResponse resumes the rest
      if (c->outHeld || holdForOutput(c)) break;  // answered into a queue the peer is not draining; resumeHeld goes on
      // 3. Every slot answered synchronously: parse on.
      if (c->aheadComplete) {
        c->aheadComplete = false;
        st = ParseStatus::Complete;
      } else if (!parsed) {
        st = parseNext(c);
      }
      parsed = true;
      if (st != ParseStatus::Complete) {
        handleParse(c, st);
        break;
      }
#if defined(__linux__)
      // Another request, in a batch of its own (the one before it ended its
      // batch: an Upgrade nobody took). Over TLS the answer to that one may be
      // held (tlsHold), and does not wait for this one's handler.
      heldFirst(c);
#endif
    }
    c->corked = false;
    if (!c->closing) flushTail(c);
    if (c->batchClose && !c->closing) closeOnceFlushed(c);
  }

#if defined(__linux__)
  // ---- Shared calls (EpollLoop) ----
  //
  // The service of a socket in two halves, before and after JavaScript has had
  // what it brought. Each does what the functions named do on their way to the
  // call and back, for the reads a shared call takes; nothing here calls
  // JavaScript, except where it says so.

  // What a read of HTTP/1 is: a request for JavaScript, which is active; one
  // that the engine has answered from its routes, or a part of one, with
  // nothing left to do; or something else.
  enum class SharedRead : uint8_t { Request, Done, Left };
  // A read of `n` bytes, in readBuf_, from a connection that speaks HTTP/1:
  // onTransportData(), dispatchHttp1() and dispatchBatch() up to the call.
  // Left, when it is not one request and nothing else: the connection is then
  // as dispatchBatch(c, st) has to find it.
  MORO_ALWAYS_INLINE SharedRead shareRequest(Connection* c, size_t n, ParseStatus& st) {
    if (c->freshKiB != 0) [[unlikely]] freshTaken(c, n);
    if (!restQueue_.empty()) drainRest();
    wake(c);
    reading_ = c;
    c->idleTicks = 0;
    c->stallTicks = 0;
    handMark(c);
    c->proto = 1;
    HttpParser& p = c->rq->parser;
    st = p.parse(readBuf_.get(), n);
    if (st == ParseStatus::NeedMore && !p.expectContinue()) {
      // The rest comes with a later read.
      reading_ = nullptr;
      if (!rest(c)) settleHeld(c);
      return SharedRead::Done;
    }
    if (st != ParseStatus::Complete || !p.leftover().empty()) return SharedRead::Left;
    if (p.light()) {
      // One of the engine's routes, as of its request line; its headers were
      // not kept. Answered here when that was in this read (as fastLane()
      // does it); any other is dispatchBatch()'s to match again, or to refuse.
      if (!p.lightFresh() || !hasEngineRoutes() || !p.keepAlive || p.minorVersion < 1 || p.method == Method::HEAD ||
          !plainFrameable(c)) {
        return SharedRead::Left;
      }
      c->rq->method = p.method;
      answerPlain(c);
      p.reset();
      reading_ = nullptr;
      if (!rest(c)) settleHeld(c);
      return SharedRead::Done;
    }
    // (Routes that are not what they were at its request line: looked up again.)
    if (hasEngineRoutes() && c->rq->routeMissGen != routeGen_) return SharedRead::Left;
    if (p.hasUpgrade() || p.expectContinue()) return SharedRead::Left;
    c->corked = true;
    c->batchClose = false;
    if (batchOn_) {
      (void)stageRequest(c);
      activateStaged(c);
      c->batchPos = 0;
      if (batchControl_) *batchControl_ = 0;
      c->undelivered = false;
      batchLoopConn_ = c;
    } else {
      snapshotRequest(c);
    }
    shareInfo_[0] = c->reqId;
    shareInfo_[1] = static_cast<uint32_t>(c->rq->method);
    shareInfo_[2] = cb_.sharePath(cb_.user, c->rq->path);
    return SharedRead::Request;
  }
  // The rest of the same three functions.
  void sharedRequestDone(Connection* c) {
    if (batchLoopConn_ == c) batchLoopConn_ = nullptr;
    if (!c->closing && !c->isWebSocket && !c->batchClose && !c->active && !c->outHeld) (void)holdForOutput(c);
    c->corked = false;
    if (!c->closing) flushTail(c);
    if (c->batchClose && !c->closing) closeOnceFlushed(c);
    reading_ = nullptr;
    if (!rest(c)) settleHeld(c);
  }

  // A read of `n` bytes from a WebSocket, whole messages all of it:
  // onTransportData() and feedWebSocketFrames() up to where they are handed
  // over. (wsHanding_, which tells a TLS connection what may share a record,
  // is left alone: these are in the clear.)
  void shareMessages(Connection* c, size_t n) {
    if (c->freshKiB != 0) [[unlikely]] freshTaken(c, n);
    if (!restQueue_.empty()) drainRest();
    wake(c);
    reading_ = c;
    c->idleTicks = 0;
    c->stallTicks = 0;
    handMark(c);
    c->corked = true;
    c->batchClose = false;
    shareInfo_[0] = c->wsId;
  }
  // The rest of the two. (A Close behind the messages has been told to JS by
  // whoever sent it: the end of the connection here calls nobody.)
  void sharedMessagesDone(Connection* c) {
    c->wsParser->handing(false);
    c->corked = false;
    if (!c->closing) {
      flushTail(c);
      if (c->batchClose && !c->closing) {
        if (c->pendingWrites == 0) closeAfterResponse(c);
        else c->closeAfterFlush = true;
      }
    }
    reading_ = nullptr;
    charge(c);  // (settleHeld(), while the thread is within its budget)
  }
#endif

  // Parse the next request: the bytes buffered while a response was in
  // flight (swapped into a local, as the sequential loop does, so a huge
  // pipelined backlog's capacity is released at scope exit), else whatever
  // the parser still holds. (Inlined into the dispatch loops, where it runs
  // once per pipelined request.)
  MORO_ALWAYS_INLINE ParseStatus parseNext(Connection* c) {
    if (!c->rq->pending.empty()) {
      std::string p;
      p.swap(c->rq->pending);
      return c->rq->parser.parse(p.data(), p.size());
    }
    // Nothing buffered and no partial request: the next one comes with the
    // next read, which is what an empty parse() call would report.
    if (!c->rq->parser.midRequest()) return ParseStatus::NeedMore;
    return c->rq->parser.parse(nullptr, 0);
  }

  // Move the parser's complete request into the next staged slot and reset
  // the parser for what follows. Returns true when nothing after it may be
  // parsed now: a Connection: close request, or an Upgrade request (what
  // follows is not HTTP if the upgrade succeeds).
  bool stageRequest(Connection* c) {
    // A connection gets one slot at first, and the other fifteen the first
    // time a request is staged behind another (it pipelines): one that sends
    // a request at a time - most of them, and every connection that carries
    // a single request - never constructs and destroys the rest.
    if (c->rq->staged.empty()) c->rq->staged.resize(1);
    // An empty ring starts over at its first slot: a connection that sends
    // one request at a time then uses the same slot for every one of them,
    // where walking the ring spread its header and path strings over sixteen
    // sets of buffers, each cold by the time its turn came round again.
    if (c->stagedCount == 0) c->stagedHead = 0;
    else if (c->rq->staged.size() < kMaxStaged) growStaged(c);
    StagedRequest& sr = c->rq->staged[(c->stagedHead + c->stagedCount) % kMaxStaged];
    c->stagedCount++;
    const bool upgrade = c->rq->parser.hasUpgrade();
    sr.expectContinue = !c->sentContinue && c->rq->parser.expectContinue();
    sr.reqId = nextReqId();
    sr.method = c->rq->parser.method;
    // Swap, not copy (see surfaceRequest): the slot's previous buffers become
    // the parser's scratch for the next request.
    swapField(sr.methodStr, c->rq->parser.methodStr);
    sr.path.swap(c->rq->parser.path);
    swapField(sr.query, c->rq->parser.query);
    sr.headers.swap(c->rq->parser.headers);
    swapField(sr.body, c->rq->parser.body);
    sr.isHead = (sr.method == Method::HEAD);
    sr.reqKeepAlive = c->rq->parser.keepAlive;
    sr.reqHttp11 = c->rq->parser.minorVersion >= 1;
    sr.upgrade = upgrade;
    sr.routeMissGen = c->rq->routeMissGen;  // a staged request is never an engine-answered one
    c->rq->parser.reset();
    return !sr.reqKeepAlive || upgrade;
  }

  // The whole ring, for a connection that has started to pipeline. Its one
  // slot keeps its place (index 0, where an empty ring starts), so the ring
  // arithmetic needs no change; no reference to a slot is held across a call
  // to stageRequest.
  MORO_NOINLINE void growStaged(Connection* c) { c->rq->staged.resize(kMaxStaged); }

  // The head staged slot becomes the active request: fields swapped in, id
  // registered, static routes answered right here (which, inside a corked
  // batch, completes it synchronously and activates the next slot in turn).
  void activateStaged(Connection* c) {
    StagedRequest& sr = c->rq->staged[c->stagedHead];
    c->stagedHead = (c->stagedHead + 1) % kMaxStaged;
    c->stagedCount--;
    c->reqId = sr.reqId;
    c->rq->method = sr.method;
    swapField(c->rq->methodStr, sr.methodStr);
    c->rq->path.swap(sr.path);
    swapField(c->rq->query, sr.query);
    c->rq->headers.swap(sr.headers);
    swapField(c->rq->body, sr.body);
    c->rq->jsBody.reset();
    c->rq->jsLent.reset();
    c->isHead = sr.isHead;
    c->reqKeepAlive = sr.reqKeepAlive;
    c->reqHttp11 = sr.reqHttp11;
    c->active = true;
    c->requestTicks = 0;
    // The id was assigned when the request was staged, and a staged id is in
    // no registry, so nextReqId() does not know to skip it: once the 32-bit
    // counter has gone round (2^32 requests on this thread while the slot
    // waited behind a response that was held or not read), the same number
    // can belong to a request that is live now. Registering it here would
    // hand that request's id to this connection, and the response its
    // handler gives would be written here. The live request keeps the id;
    // this one is activated again under a new one.
    if (!reqMap_->insertNew(c->reqId, c)) {
      activateUnderNewId(c);
      return;
    }
    if (sr.expectContinue && !c->sentContinue) {
      // Same interim the sequential loop sends from handleParse (a client
      // that shipped the body with the head still gets it; Node does too).
      c->sentContinue = true;
      std::string cont = "HTTP/1.1 100 Continue\r\n\r\n";
      writeOut(c, std::move(cont), /*terminal=*/false);
    }
    // Looked up when its request line was parsed (the route hook) and not
    // matched, with the tables unchanged since: not looked up again.
    if (hasEngineRoutes() && sr.routeMissGen != routeGen_ && tryStaticRoute(c)) return;
    if (sr.upgrade && wsAutoUpgrade_) autoUpgrade(c);
  }

  // activateStaged found the slot's id bound to another request. The slot is
  // put back at the head of the ring exactly as it was (every swap
  // activateStaged made is made again, which undoes it), given an id that is
  // free now, and activated a second time. Only ever reached once the id
  // counter has wrapped, so it stays out of line.
  MORO_NOINLINE void activateUnderNewId(Connection* c) {
    c->stagedHead = (c->stagedHead + kMaxStaged - 1) % kMaxStaged;
    c->stagedCount++;
    StagedRequest& sr = c->rq->staged[c->stagedHead];
    c->rq->methodStr.swap(sr.methodStr);
    c->rq->path.swap(sr.path);
    c->rq->query.swap(sr.query);
    c->rq->headers.swap(sr.headers);
    c->rq->body.swap(sr.body);
    c->active = false;
    const uint32_t id = nextReqId();
    sr.reqId = id;
    activateStaged(c);
    // JS's loop over this batch was given the old id as this slot's
    // descriptor. If the request is still for a handler (no engine route or
    // upgrade took it), the loop is told its batch is over, as when the
    // connection closes under it, and dispatchBatch delivers the slot in a
    // call of its own, with the id it has now.
    if (c->active && c->reqId == id && batchLoopConn_ == c) {
      if (batchControl_) *batchControl_ = UINT32_MAX;
      c->undelivered = true;
    }
  }

  // wsAutoUpgrade: the engine's own answer to a request that carries an
  // Upgrade header. True when the request is finished with here: the
  // WebSocket is open, or the handshake asked for a protocol version this
  // server does not speak and was answered 426 naming the one it does
  // (RFC 6455 §4.2.2 item 4, §4.4; the Upgrade field is RFC 9110 §15.5.22's
  // requirement for a 426). False leaves the request for JS, as any request
  // that is not a WebSocket handshake.
  bool autoUpgrade(Connection* c) {
    bool unsupportedVersion = false;
    if (upgradeToWebSocket(c, &unsupportedVersion) != 0) return true;
    if (!unsupportedVersion) return false;
    static const std::string kUpgradeRequired =
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n";
    respond(c, 426, kUpgradeRequired, -1, nullptr, 0);
    return true;
  }

  // The finished request's body buffer goes back to the loop's pool (see
  // HttpParser::bodyPool), most recently used last, which is the one the next
  // body is collected into. A buffer too large to be worth keeping is freed,
  // as a large body's always was; one JS took with getBody is JS's and is not
  // here to give, and neither is one lent with getBodyLent.
  static constexpr size_t kBodyPoolSize = 8;
  static constexpr size_t kBodyPoolKeep = 64 * 1024;
  void recycleBody(Connection* c) { recycleBodyBuffer(c->rq->body); }
  void recycleBodyBuffer(std::string& b) {
    if (b.capacity() < HttpParser::kOwnBodyCapacity) return;
    b.clear();
    if (b.capacity() <= kBodyPoolKeep && bodyPool_.size() < kBodyPoolSize) {
      bodyPool_.emplace_back();
      bodyPool_.back().swap(b);
    } else {
      std::string().swap(b);
    }
  }

  uint32_t nextReqId() {
    // Skip ids still bound to live requests: the uint32 counter wraps after
    // 2^32 requests (~12h at 100k rps) and a collision with a still-open
    // long-lived request (e.g. an SSE stream) would silently rebind it.
    const FlatReqMap& reqMap = *reqMap_;
    uint32_t id;
    do {
      id = ++*reqCounter_;
#if defined(MORO_ENGINE_TEST_FAULTS)
      if (testIdPeriod() != 0 && id >= testIdPeriod()) id = *reqCounter_ = 0;
#endif
    } while (id == 0 || reqMap.contains(id));
    return id;
  }

  // Per-request response state, reset between requests on a keep-alive
  // connection (the parser is handled by the caller: the sequential loop
  // resets it here, the batched loop at staging time).
  void resetResponseState(Connection* c) {
    c->responseStarted = false;
    c->responseEnded = false;
    c->chunkedResponse = false;
    c->bodylessStatus = false;
    c->declaredLen = -1;
    c->bodyBytesSent = 0;
    c->sentContinue = false;
    c->wantDrain = false;
    c->abortNotified = false;
  }

  // Dispatch parsed input, corking synchronous pipelined responses into one batched write (uWS-style): while complete requests are buffered and each handler responds before returning, responses accumulate in corkBuf and hit the socket as a single write when the input drains. Re-entrancy-safe by construction: request N+1 is surfaced HERE, below cb_.onRequest in the stack, only after handler N has returned - never from inside a respond()/end() crossing. Async handlers, upgrades, errors, and Connection: close all exit the loop and preserve their existing paths.
  void dispatchBatchSequential(Connection* c, ParseStatus st) {
    c->corked = true;
    c->batchClose = false;
    for (;;) {
      handleParse(c, st);
      if (c->closing || c->isWebSocket || c->batchClose) break;
      if (c->active) break;  // handler went async; respond() completes later
      if (st != ParseStatus::Complete) break;  // NeedMore: await more bytes
      if (holdForOutput(c)) break;  // answered into a queue the peer is not draining; resumeHeld goes on
      // Response corked and completed synchronously - surface the next buffered pipelined request (completeCorkedResponse already reset the parser; reads cannot interleave while this loop runs).
      if (!c->rq->pending.empty()) {
        std::string p;
        p.swap(c->rq->pending);
        st = c->rq->parser.parse(p.data(), p.size());
      } else if (c->rq->parser.midRequest()) {
        st = c->rq->parser.parse(nullptr, 0);
      } else {
        break;  // nothing buffered: the next request comes with the next read
      }
#if defined(__linux__)
      // Over TLS the answer just given may be held (tlsHold). It does not wait
      // for the handler of another request that came with it.
      if (st == ParseStatus::Complete) heldFirst(c);
#endif
    }
    c->corked = false;
    if (!c->closing) flushTail(c);
    if (c->batchClose && !c->closing) closeOnceFlushed(c);
  }

  // ---- HTTP/2 ----
  //
  // http2.h is the protocol; this is where it meets the rest of the server.
  // A request arriving on an HTTP/2 stream is put on a Connection of its own
  // (h2Parent set) and from there on is a request like any other: the same
  // registry, the same accessors, the same respond()/writeHead()/write()/
  // end(), whose first act on such a Connection is to come here instead of
  // framing HTTP/1. What is different is all below: how the bytes are framed,
  // and that many requests are in flight on one socket at once.

 public:
  // The request at slot `k` of the batch call in progress (the binding reads
  // their ids, methods and paths; an HTTP/1 batch reads Connection::staged).
  const Connection* h2BatchAt(uint32_t k) const { return h2Batch_[h2BatchBase_ + k]; }

 private:
  static constexpr size_t kH2FreeMax = 1024;

  // Which protocol a connection speaks, decided once: ALPN on TLS, the
  // client preface on cleartext ("prior knowledge", RFC 9113 3.3). Returns
  // true for HTTP/1 - the caller goes on with the same bytes - and false when
  // HTTP/2 consumed them or the preface is not complete yet.
  bool h2Decide(Connection* c, const char* data, size_t len) {
    if (!limits_.http2.enabled) {
      c->proto = 1;
      return true;
    }
    if (c->tls) {
      if (!c->tls->alpnIsH2()) {
        c->proto = 1;
        return true;
      }
      h2Start(c);
      h2Feed(c, data, len);
      return false;
    }
    // Cleartext. The preface is 24 bytes that no HTTP/1 request begins with
    // ("PRI * HTTP/2.0"); it usually arrives whole, and `pending` - unused
    // until a request is in flight - holds a partial one.
    const std::string_view magic = h2::kPreface;
    const size_t have = c->rq->pending.size();
    const size_t cmp = std::min(len, magic.size() - have);
    if (memcmp(data, magic.data() + have, cmp) != 0) {
      c->proto = 1;
      // Not HTTP/2. Whether it is HTTP/1 is for its first request line to
      // say (handleParse): the parser is told that this line is the
      // connection's first, and holds that until the request is complete.
      c->rq->parser.expectFirstLine();
      if (have == 0) return true;
      // What looked like the start of a preface was not: it is HTTP/1 input.
      std::string all;
      all.swap(c->rq->pending);
      all.append(data, len);
      dispatchPlaintext(c, all.data(), all.size());
      return false;
    }
    if (have + cmp < magic.size()) {
      c->rq->pending.append(data, len);
      return false;
    }
    h2Start(c);
    if (have != 0) {
      std::string all;
      all.swap(c->rq->pending);
      all.append(data, len);
      h2Feed(c, all.data(), all.size());
    } else {
      h2Feed(c, data, len);
    }
    return false;
  }

  void h2Start(Connection* c) {
    const Http2Options& o = limits_.http2;
    h2::Settings s;
    if (o.maxConcurrentStreams) s.maxConcurrentStreams = o.maxConcurrentStreams;
    if (o.initialWindowSize) s.initialWindowSize = std::min<uint32_t>(o.initialWindowSize, h2::kMaxWindow);
    if (o.maxFrameSize)
      s.maxFrameSize = std::max<uint32_t>(h2::kMinFrameSize, std::min<uint32_t>(o.maxFrameSize, h2::kMaxFrameSizeLimit));
    if (o.headerTableSize) s.headerTableSize = o.headerTableSize;
    s.maxHeaderListSize = o.maxHeaderListSize
                              ? o.maxHeaderListSize
                              : static_cast<uint32_t>(std::min<size_t>(limits_.maxHeadSize, 0x7fffffffu));
    s.connectionWindow = std::max<uint32_t>(s.connectionWindow, s.initialWindowSize);
    s.maxBodySize = limits_.maxBodySize;
    s.maxHeaders = limits_.maxHeaders;
    s.maxUriSize = limits_.maxUriSize;
    s.allowNonAsciiTarget = limits_.allowNonAsciiTarget;
    h2::Host host;
    host.user = c;
    host.dispatch = [](void* user, h2::Stream& st) {
      Connection* conn = static_cast<Connection*>(user);
      conn->server->h2OnRequest(conn, st);
    };
    host.aborted = [](void* user, void* held) {
      Connection* conn = static_cast<Connection*>(user);
      conn->server->h2OnAborted(static_cast<Connection*>(held));
    };
    host.writable = [](void* user, void* held) {
      Connection* conn = static_cast<Connection*>(user);
      conn->server->h2OnWritable(static_cast<Connection*>(held));
    };
    if (limits_.grpcMaxMessage != 0) {
      s.grpcMaxMessage = limits_.grpcMaxMessage;
      host.streams = [](void* user, const h2::Stream& st) {
        return static_cast<Connection*>(user)->server->takesStream(st.path);
      };
      host.readable = [](void* user, void* held) {
        static_cast<Connection*>(user)->server->callReadable(static_cast<Connection*>(held));
      };
    }
    c->proto = 2;
    c->h2 = new h2::Session(s, host);
    c->h2->start(uv_now(loop_));
  }

  // Bytes for an HTTP/2 connection. Requests completed by them are handed to
  // JS in batches, and every frame the session and the handlers produced
  // meanwhile goes out in one write afterwards - the cork of the HTTP/1
  // batch, for free: nothing is written while the read is being processed.
  //
  // Flow control does not bound what a connection is answered with: a peer
  // may open its windows as wide as the protocol allows and then not read
  // the socket, and every response it asks for is then complete - its stream
  // closed, room for the next - the moment it is framed. So the rule of the
  // HTTP/1 dispatch loops applies here too (outputBacklogged): once the
  // bytes waiting on the peer reach the write high-water mark, nothing more
  // it sent is acted on - the session stops at the frame it is on (h2Throttle
  // inside a read, here after one), what arrives meanwhile is kept, and
  // resumeHeld goes on when the queue has drained below the mark. Memory per
  // connection stays at the mark plus the responses of one batch, plus the
  // input kept.
  void h2Feed(Connection* c, const char* data, size_t len) {
    if (c->closing) return;
    if (c->h2->feeding()) [[unlikely]] {
      // A handler of this connection turns the loop, called from inside feed()
      // below: the session keeps the bytes until it is through with that read.
      // (No more of them than a connection may have waiting: see below.)
      if (c->h2->inputHeld() + len > maxPending_ + c->h2->settings().connectionWindow) doClose(c);
      else c->h2->feed(data, len, uv_now(loop_));
      return;
    }
    if (c->pendingWrites > 0 && (c->outHeld || holdForOutput(c))) {
      // Kept, not acted on. A client that keeps to flow control can have at
      // most one connection window of DATA on its way, on top of the
      // allowance every connection has for input it is not being read for
      // (maxPendingBytes); more than that into a connection whose answers
      // are not being read is a flood, and is cut off as on HTTP/1.
      c->h2->pause();
      if (c->h2->inputHeld() + len > maxPending_ + c->h2->settings().connectionWindow) {
        doClose(c);
        return;
      }
      c->h2->feed(data, len, uv_now(loop_));
      return;
    }
    for (;;) {
      c->h2Feeding = true;
      c->h2->feed(data, len, uv_now(loop_));
      h2DispatchBatch(c);
      if (!readable_.empty()) [[unlikely]] tellReadable();
      c->h2Feeding = false;
      if (c->closing) return;
      h2Flush(c);
      if (c->closing) return;
      if (c->h2->dead()) {  // a connection error: the GOAWAY is on its way, then close
        if (c->pendingWrites == 0) closeAfterResponse(c);
        else c->closeAfterFlush = true;
        return;
      }
      if (outputBacklogged(c)) {  // the peer is not reading: resumeHeld goes on
        c->h2->pause();
        c->outHeld = true;
        return;
      }
      if (!c->h2->paused()) return;
      // Stopped part-way through the read, and the socket took everything
      // that was written: go on with the rest of it.
      c->h2->resume();
      data = "";
      len = 0;
    }
  }

  // After a request was answered inside a read: stop the session at this
  // frame when what this read has been answered with so far, on top of what
  // the socket still holds, has reached the write high-water mark.
  void h2Throttle(Connection* c) {
    if (c->h2->out().size() + (c->pendingWrites > 0 ? tPendingBytes(c) : 0) >= limits_.writeHighWaterMark)
      c->h2->pause();
  }

  // Put the session's frames on the wire.
  void h2Flush(Connection* c) {
    std::string& out = c->h2->out();
    if (out.empty()) return;
    if (!c->closing) writeOutView(c, out, /*terminal=*/false);
    out.clear();
    if (out.capacity() > 262144) out.shrink_to_fit();
    if (limits_.responseBackpressureLimit && !c->closing &&
        tPendingBytes(c) > limits_.responseBackpressureLimit) {
      doClose(c);
    }
  }

  // What a sweep has to do for an HTTP/2 connection: ask its client for a sign
  // of life, or tell it to go (Http2Options), or let the next of its requests
  // go on (Turns), or give up a call that does not (expire). (A client can be gone without a word - a phone out of
  // reach, a laptop shut - and TCP tells a server that is waiting for it
  // nothing: the calls such a client holds open would be held for good. One
  // that holds none is not asked, where the idle timeout ends the connection:
  // its answer would keep it.) What there is to do is done behind the pass
  // over the connections (h2Attend): a write that fails closes the connection,
  // and a request that is given up is somebody's.
  enum class Tend : uint8_t { No, Attend, Close };
  Tend h2Tend(Connection* c) {
    const Http2Options& o = limits_.http2;
    h2::Session& session = *c->h2;
    // (`unfinished` of a call that is held: a message that began, and may not
    // go on beginning for ever.)
    Tend what = session.waitsForTurn() || (limits_.requestTimeoutMs != 0 && session.held() != 0 && session.unfinished() != 0)
                    ? Tend::Attend
                    : Tend::No;
    if ((o.pingIntervalMs | o.maxConnectionAgeMs) == 0) return what;
    const uint64_t now = uv_now(loop_);
    if (o.pingIntervalMs != 0) {
      if (session.pinged() != 0 && session.heardAt() < session.pinged()) {
        if (now - session.pinged() >= o.pingTimeoutMs) return Tend::Close;
      } else if (now - session.heardAt() >= o.pingIntervalMs && c->pendingWrites == 0 &&
                 (session.streamCount() != 0 || limits_.idleTimeoutMs == 0)) {
        // (Behind bytes it has not taken, a client that is slow to take them
        // would not get to the question: they have a deadline of their own.)
        session.ping(now);
        what = Tend::Attend;
      }
    }
    if (o.maxConnectionAgeMs != 0) {
      const uint64_t age = now - session.begunAt();
      if (age < o.maxConnectionAgeMs) return what;
      if (!session.goawaySent()) {
        session.goaway();
        return Tend::Attend;  // (what it was sent is to reach it: the next sweep closes it)
      }
      if (session.streamCount() == 0 && c->pendingWrites == 0) {
        c->ageOver = true;
        return Tend::Attend;
      }
      if (o.maxConnectionAgeGraceMs != 0 && age - o.maxConnectionAgeMs >= o.maxConnectionAgeGraceMs) return Tend::Close;
    }
    return what;
  }
  void h2Attend(Connection* c) {
    if (conns_.find(c) == conns_.end() || c->closing) return;  // (closed by what one before it brought about)
    c->h2->turn(uv_now(loop_));
    if (!c->closing && limits_.requestTimeoutMs != 0) c->h2->expire(uv_now(loop_), limits_.requestTimeoutMs);
    if (c->closing) return;
    h2Flush(c);
    if (c->closing) return;
    // Over, and with nothing left to finish: the way a connection ends whose
    // last response has been given. The client may be sending still, if only a
    // window update for that response, and closed outright would lose what it
    // has not read of it.
    if (c->ageOver && c->pendingWrites == 0) closeAfterResponse(c);
  }

  // After a response call made outside a read (a handler answering later).
  void h2Written(Connection* p) {
    if (!p->h2Feeding && !p->closing) h2Flush(p);
    // A response the peer's windows are holding back, or one of them gone
    // out: counted here, where no read will end to count it.
    if (!p->closing && p->h2->moved()) noteHeld(p);
  }

  Connection* h2Acquire() {
    Connection* sc;
    if (!h2Free_.empty()) {
      sc = h2Free_.back();
      h2Free_.pop_back();
    } else {
      sc = new Connection();
    }
    sc->server = this;
    if (sc->rq == nullptr) takeRq(sc);
    return sc;
  }

  // The request a stream of connection `c` has assembled, on a Connection of
  // its own (HTTP/2 and HTTP/3 alike).
  MORO_ALWAYS_INLINE Connection* streamRequest(Connection* c, RequestHead& st) {
    Connection* sc = h2Acquire();
    sc->h2Parent = c;
    sc->proto = c->proto;
    sc->rq->method = st.method;
    // Swapped, as a staged HTTP/1 request is: the stream gets this
    // Connection's previous buffers for the next request it assembles.
    sc->rq->methodStr.swap(st.methodStr);
    sc->rq->path.swap(st.path);
    sc->rq->query.swap(st.query);
    sc->rq->headers.swap(st.headers);
    sc->rq->body.swap(st.body);
    st.headerCount = 0;
    sc->isHead = (sc->rq->method == Method::HEAD);
    sc->reqKeepAlive = true;
    sc->reqHttp11 = true;
    sc->requestTicks = 0;
    sc->reqId = nextReqId();
    sc->active = true;
    globalRequests().insert(sc->reqId, sc);
    return sc;
  }

  // A complete request on stream `st` of connection `c` (from the session,
  // inside its feed).
  void h2OnRequest(Connection* c, h2::Stream& st) {
    if (c->closing) return;
    Connection* sc = streamRequest(c, st);
    sc->h2s = &st;
    c->h2->hold(st, sc);
    if (st.call) [[unlikely]] isCall(sc, st);

    if (hasEngineRoutes() && tryStaticRoute(sc)) {
      h2Throttle(c);
      return;
    }
    // (JavaScript on the stack: a handler turns the loop. h2Batch_ is the batch
    // it is in, maybe, so what comes in meanwhile is handed over one by one.)
    if (!batchOn_ || calls_ != 0) {
      if (cb_.onRequest) {
        const Calling js(this);
        cb_.onRequest(cb_.user, sc);
      }
      h2Throttle(c);
      return;
    }
    h2Batch_.push_back(sc);
    if (h2Batch_.size() >= kMaxStaged) {
      h2DispatchBatch(c);
      h2Throttle(c);
    }
  }

  // Hand the gathered requests to JS: one call for up to kMaxStaged of them.
  // JS answers slot after slot and reads the control cell between them, which
  // h2Done advances when the slot it names completes synchronously; a handler
  // that goes asynchronous leaves the cell where it was and JS returns. On
  // HTTP/1 the rest of the batch then waits for that response. Here nothing
  // has to wait - streams are independent - so the rest is simply delivered
  // in another call.
  void h2DispatchBatch(Connection* c) {
    if (h2InBatchCall_) return;  // a handler of the batch turns the loop: it is not this read's
    size_t pos = 0;
    h2BatchParent_ = c;
    while (pos < h2Batch_.size() && !c->closing) {
      const uint32_t count = static_cast<uint32_t>(h2Batch_.size() - pos);
      h2BatchBase_ = pos;
      if (++h2BatchGen_ == 0) h2BatchGen_ = 1;
      for (uint32_t k = 0; k < count; k++) {
        h2Batch_[pos + k]->h2Gen = h2BatchGen_;
        h2Batch_[pos + k]->batchPos = k;
      }
      if (batchControl_) *batchControl_ = 0;
      h2InBatchCall_ = true;
      h2LoopOpen_ = true;
      inside_ = false;
      {
        const Calling js(this);
        cb_.onRequestBatch(cb_.user, h2Batch_[pos], count);
      }
      h2InBatchCall_ = false;
      h2LoopOpen_ = false;
      // Where JS stopped: the slot whose handler did not finish, or the count.
      const uint32_t at = batchControl_ ? *batchControl_ : count;
      pos += at >= count ? count : at + 1;
      if (inside_ && pos < h2Batch_.size()) [[unlikely]] h2DropOver(pos);
    }
    h2Batch_.clear();
    h2BatchBase_ = 0;
    h2BatchParent_ = nullptr;
  }
  // What a batch call has left for the next one, without the requests that are
  // over by now: a handler has turned the loop, and their client has taken them
  // back meanwhile. (Their objects may be other requests already.)
  MORO_NOINLINE void h2DropOver(size_t from) {
    const auto over = [this](const Connection* sc) { return sc->h2Gen != h2BatchGen_; };
    h2Batch_.erase(std::remove_if(h2Batch_.begin() + static_cast<std::ptrdiff_t>(from), h2Batch_.end(), over),
                   h2Batch_.end());
  }

  // The handler's last word on `sc` is about to be sent: its stream is no
  // longer held for it (and must not be touched through `sc` again).
  void h2Detach(Connection* sc) {
#if defined(MORO_HTTP3)
    if (sc->proto == 3) return h3Detach(sc);
#endif
    if (sc->h2s != nullptr && sc->h2Parent != nullptr && sc->h2Parent->h2 != nullptr)
      sc->h2Parent->h2->release(*sc->h2s);
    sc->h2s = nullptr;
  }

  // The request on `sc` is finished from the handler's side: off the
  // registry, its buffers released, the Connection ready for another request.
  // The stream, if it still has bytes to send, lives on in the session.
  void h2Done(Connection* sc) {
    Connection* p = sc->h2Parent;
    globalRequests().erase(sc->reqId);
    // h2LoopOpen_: once JS has left its loop the cell stays where the loop
    // stopped, so the slots after it are delivered by the next call instead
    // of being counted as handled.
    if (h2InBatchCall_ && h2LoopOpen_ && batchControl_ && sc->h2Gen == h2BatchGen_ &&
        *batchControl_ == sc->batchPos) {
      *batchControl_ = sc->batchPos + 1;  // the next slot, or the count when it was the last
    }
    sc->active = false;
    sc->rq->jsBody.reset();
    sc->rq->jsLent.reset();
    recycleBody(sc);
#if defined(MORO_HTTP3)
    if (sc->h3 != nullptr) h3Detach(sc);
#endif
    if (sc->h2s != nullptr && p != nullptr && p->h2 != nullptr) p->h2->release(*sc->h2s);
    if (sc->wantDrain) h2ForgetWaiter(sc->reqId);
    sc->reqId = 0;
    sc->h2Parent = nullptr;
    sc->h2s = nullptr;
    sc->h2Gen = 0;
    sc->proto = 0;
    sc->isHead = false;
    sc->responseStarted = false;
    sc->responseEnded = false;
    sc->bodylessStatus = false;
    sc->declaredLen = -1;
    sc->bodyBytesSent = 0;
    sc->wantDrain = false;
    sc->abortNotified = false;
    sc->call = sc->streamed = sc->opened = sc->readableDue = false;
    sc->rq->methodStr.clear();
    sc->rq->path.clear();
    sc->rq->query.clear();
    // Reused when there is room, deleted at the next sweep otherwise - never
    // here, where a caller further up the stack may still be reading it.
    (h2Free_.size() < kH2FreeMax ? h2Free_ : h2Dead_).push_back(sc);
  }

  void h2Reap() {
    if (calls_ != 0) return;  // one of them may be what a call on the stack is about
    for (Connection* sc : h2Dead_) delete sc;
    h2Dead_.clear();
  }

  // The peer reset the stream of a request a handler holds (or its
  // connection is going away): JS is told once, unless it never heard of the
  // request - one still waiting in the batch is simply dropped.
  void h2OnAborted(Connection* sc) {
    if (!sc->active) return;  // (never: it is finished, and may be another client's by now)
    sc->h2s = nullptr;  // the stream is gone; nothing more can be sent on it
    sc->h3 = nullptr;
    for (size_t i = h2BatchBase_; i < h2Batch_.size(); i++) {
      if (h2Batch_[i] != sc) continue;
      if (h2InBatchCall_ && sc->h2Gen == h2BatchGen_) break;  // already handed to JS
      h2Batch_.erase(h2Batch_.begin() + static_cast<std::ptrdiff_t>(i));
      sc->abortNotified = true;
      break;
    }
    // The request is released before JS is told. On a later loop turn (the
    // default) the order makes no difference. Delivered in place
    // (MORO_ENGINE_NOTIFY=sync) it does: the callback, and the continuations
    // the microtask checkpoint behind it runs, must find the request gone as
    // they do in the default mode. Told first, a handler woken by onAborted
    // saw isAborted() false and a write() that reported backpressure, and
    // waited for an onWritable that could never come.
    const bool tell = sc->active && !sc->abortNotified;
    const uint32_t reqId = sc->reqId;
    h2Done(sc);
    if (tell) queueNotify(reqId, kNotifyAborted);
  }

  void h2OnWritable(Connection* sc) {
    if (!sc->wantDrain || !sc->active) return;
    sc->wantDrain = false;
    h2ForgetWaiter(sc->reqId);
    queueNotify(sc->reqId, kNotifyWritable);
  }

  // The connection's socket drained: every request on it that was told to
  // wait may write again.
  void h2Drained(Connection* p) {
    // Taken off the list before the first is told: told in place
    // (MORO_ENGINE_NOTIFY=sync), one that writes and has to wait again is a
    // new entry, for the next time.
    std::vector<uint32_t> waited;
    for (size_t i = 0; i < h2Waiters_.size();) {
      if (h2Waiters_[i].second != p) {
        i++;
        continue;
      }
      waited.push_back(h2Waiters_[i].first);
      h2Waiters_[i] = h2Waiters_.back();
      h2Waiters_.pop_back();
    }
    for (const uint32_t reqId : waited) {
      Connection* sc = lookup(reqId);
      if (sc != nullptr && sc->h2Parent == p && sc->wantDrain) {
        sc->wantDrain = false;
        queueNotify(reqId, kNotifyWritable);
      }
    }
  }

  void h2ForgetWaiter(uint32_t reqId) {
    for (size_t i = 0; i < h2Waiters_.size(); i++) {
      if (h2Waiters_[i].first == reqId) {
        h2Waiters_[i] = h2Waiters_.back();
        h2Waiters_.pop_back();
        return;
      }
    }
  }

  // The frames an HTTP/2 connection is closed with (see doClose).
  void h2Goodbye(Connection* p) {
    if (p->h2->dead()) return;  // a connection error already said GOAWAY
    p->h2->shutdown();
    h2Flush(p);
  }

  // The connection is closing while the batch call in progress is its own
  // (a handler closed the server, or the connection went over a limit): the
  // slots JS's loop has not reached must never reach a handler. Their
  // requests are about to be released (h2Teardown), and the descriptors JS
  // holds would name requests that no longer exist. They were never handed
  // over, so they get no onAborted either; the loop is told its batch is
  // over. The slot the cell names stays as it is - its handler may be the
  // one running - and is told once, like any request a handler holds.
  void h2CutBatch() {
    if (!batchControl_) return;
    const uint32_t count = static_cast<uint32_t>(h2Batch_.size() - h2BatchBase_);
    const uint32_t at = *batchControl_;
    for (uint32_t k = at < count ? at + 1 : count; k < count; k++) {
      Connection* sc = h2Batch_[h2BatchBase_ + k];
      if (sc->h2Gen == h2BatchGen_ && sc->active) sc->abortNotified = true;
    }
    if (h2LoopOpen_) {
      *batchControl_ = count;
      h2LoopOpen_ = false;  // the cell is final for this call
    }
  }

  // The connection is closing: every request in flight on it is over.
  void h2Teardown(Connection* p) {
    streamsTeardown(p, *p->h2);
    p->h2->abandon();
  }
  template <typename Session>
  void streamsTeardown(Connection* p, const Session& session) {
    if (h2InBatchCall_ && h2BatchParent_ == p) h2CutBatch();
    std::vector<Connection*> held;
    session.forEachHeld([&held](void* user) { held.push_back(static_cast<Connection*>(user)); });
    // (Each is checked again when its turn comes: told in place, a handler
    // may answer another of these requests from inside onAborted, and that
    // one is then finished and must not be finished a second time.)
    for (Connection* sc : held) {
      if (sc->h2Parent == p && sc->active) h2OnAborted(sc);
    }
    for (size_t i = 0; i < h2Waiters_.size();) {
      if (h2Waiters_[i].second == p) {
        h2Waiters_[i] = h2Waiters_.back();
        h2Waiters_.pop_back();
      } else {
        i++;
      }
    }
  }

  // Half of the key h2Book_ hashes headers with. (Were there no randomness to
  // be had, the time the process began is what is left.)
  static uint64_t secret() {
    uint64_t k = text::kKeySeed;
    RAND_bytes(reinterpret_cast<uint8_t*>(&k), sizeof(k));
    return k;
  }

  // The header block of a response: the status and the application's headers
  // (from the template's cache when there is one), then the Date field.
  // `headersBlock` is the HTTP/1 form the binding builds - "Name: value\r\n"
  // lines - so one representation serves both protocols; names are lowercased
  // here, and the headers that describe an HTTP/1 connection are dropped.
  // What the client has been told before goes as its place in the client's
  // table (hpack_encoder.h).
  // `bare`: the answer of a gRPC call, which has the fields it is given and no
  // others. A client hands all of them to its application as metadata, and
  // gRPC's own servers send neither a Date nor anything else of their own.
  void h2Head(h2::Session& session, std::string& out, int status, const std::string& headersBlock,
              const ResponseTemplate* tpl, bool bare) {
    h2::Encoder& enc = session.encoder();
    enc.begin(out);
    if (bare) [[unlikely]] {
      if (enc.on()) {
        enc.status(out, status);
        h2PutFields(enc, out, headersBlock, tpl);
      } else {
        h2::encodeStatus(out, status);
        h2FieldsSpelledOut(out, headersBlock);
      }
      return;
    }
    const std::string& line = dateLine();  // "Date: <29 bytes>\r\n", and Alt-Svc behind it
    // That there is HTTP/3, with the connection's first responses: a client
    // remembers it for as long as it says (RFC 7838 3.1), and one field more
    // to go through in each of the thousands that may follow tells it nothing.
    // The first few and not the first alone, because it is remembered for the
    // origin of the request, and one connection can carry requests for several.
    const bool advertise = h2AltSvc_.id != 0 && session.advertised < kAltSvcResponses;
    if (advertise) session.advertised++;
    if (!enc.on()) [[unlikely]] return h2HeadSpelledOut(out, status, headersBlock, line, advertise);
    enc.status(out, status);
    h2PutFields(enc, out, headersBlock, tpl);
    if (h2DateAt_ != dateCachedAt_ || h2Date_.id == 0) {
      h2Date_ = h2Book_.passing("date", std::string_view(line).substr(6, 29));
      h2DateAt_ = dateCachedAt_;
    }
    enc.putPassing(out, h2Date_, "date", std::string_view(line).substr(6, 29));
    if (advertise) enc.put(out, h2AltSvc_);
  }

  // The fields of a header block, or those of the template it came from.
  MORO_ALWAYS_INLINE void h2PutFields(h2::Encoder& enc, std::string& out, const std::string& headersBlock,
                                      const ResponseTemplate* tpl) {
    if (tpl != nullptr) {
      if (!tpl->h2Made) h2MakeFields(*tpl, headersBlock);
      for (const h2::Field& f : tpl->h2Fields) enc.put(out, f);
      return;
    }
    eachHeaderLine(headersBlock, [&](std::string_view name, std::string_view value) {
      if (name == "set-cookie") h2::encodeField(out, name, value, /*sensitive=*/true);
      else enc.putSeen(out, h2Book_, name, value);
    });
  }

  // The header block that ends a response (RFC 9113 8.1). Where some of the
  // body is still waiting on the client it has to wait too, and other blocks
  // go out before it: it is then made of fields spelled out, which mean the
  // same whenever they are read.
  void h2Trailers(h2::Session& session, const h2::Stream& st, std::string& out, const std::string& headersBlock,
                  const ResponseTemplate* tpl) {
    h2::Encoder& enc = session.encoder();
    const bool waits = h2::Session::waits(st);
    if (!waits) enc.begin(out);
    if (!waits && enc.on()) [[likely]] return h2PutFields(enc, out, headersBlock, tpl);
    h2FieldsSpelledOut(out, headersBlock);
  }
  static void h2FieldsSpelledOut(std::string& out, const std::string& headersBlock) {
    eachHeaderLine(headersBlock, [&](std::string_view name, std::string_view value) {
      h2::encodeField(out, name, value, /*sensitive=*/name == "set-cookie");
    });
  }

  MORO_NOINLINE void h2MakeFields(const ResponseTemplate& tpl, const std::string& headersBlock) {
    tpl.h2Made = true;
    eachHeaderLine(headersBlock, [&](std::string_view name, std::string_view value) {
      tpl.h2Fields.push_back(h2Book_.lasting(name, value));
    });
  }

  // The same for a client that keeps no table, or a smaller one than is worth
  // using.
  MORO_NOINLINE void h2HeadSpelledOut(std::string& out, int status, const std::string& headersBlock,
                                      const std::string& line, bool advertise) {
    h2::encodeStatus(out, status);
    h2FieldsSpelledOut(out, headersBlock);
    h2::encodeField(out, "date", std::string_view(line).substr(6, 29));
    if (advertise) h2::encodeField(out, "alt-svc", std::string_view(altSvcLine_).substr(9, altSvcLine_.size() - 11));
  }

  // The lines of a header block as fields of HTTP/2 or HTTP/3: put(name,
  // value) for each, the name lowercased, without the ones that describe an
  // HTTP/1 connection and without Content-Length (which the engine adds).
  template <typename Put>
  static MORO_ALWAYS_INLINE void eachHeaderLine(const std::string& headersBlock, Put&& put) {
    char lower[128];
    size_t pos = 0;
    const size_t n = headersBlock.size();
    while (pos < n) {
      size_t eol = headersBlock.find("\r\n", pos);
      if (eol == std::string::npos) eol = n;
      const size_t colon = headersBlock.find(':', pos);
      if (colon != std::string::npos && colon < eol && colon > pos) {
        const size_t nameLen = colon - pos;
        std::string_view value = trimOWS(std::string_view(headersBlock).substr(colon + 1, eol - colon - 1));
        std::string big;
        char* name = lower;
        if (nameLen > sizeof(lower)) {
          big.resize(nameLen);
          name = &big[0];
        }
        for (size_t i = 0; i < nameLen; i++) {
          const char ch = headersBlock[pos + i];
          name[i] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + 32) : ch;
        }
        const std::string_view lname(name, nameLen);
        if (!isConnectionSpecific(lname) && lname != "content-length") put(lname, value);
      }
      pos = eol + 2;
    }
  }

  // ---- responses on a stream of their own: HTTP/2 and HTTP/3 ----
  //
  // What a response is - which statuses have no body, what a declared length
  // means, what becomes of a handler that ends short of it - is HTTP's, and
  // the same on both. What differs is how a head and a piece of body are
  // written and what "full" means, and that is a Wire.

  struct Http2Wire {
    using Stream = h2::Stream;
    static MORO_ALWAYS_INLINE Stream* stream(const Connection* sc) { return sc->h2s; }
    static MORO_ALWAYS_INLINE void head(Server* s, Connection* p, std::string& block, int status,
                                        const std::string& headersBlock, const ResponseTemplate* tpl, bool bare) {
      s->h2Head(*p->h2, block, status, headersBlock, tpl, bare);
    }
    static MORO_ALWAYS_INLINE void length(Connection* p, std::string& block, uint64_t n, std::string_view digits) {
      h2::Encoder& enc = p->h2->encoder();
      if (enc.on()) [[likely]] enc.length(block, n, digits);
      else h2::encodeField(block, "content-length", digits);
    }
    // A whole response: HEADERS, then the body as DATA.
    static MORO_ALWAYS_INLINE void whole(Connection* p, Stream& st, const std::string& block, const char* body, size_t len) {
      p->h2->sendHeaders(st, block, len == 0);
      if (len != 0) p->h2->sendData(st, body, len, /*endStream=*/true);
    }
    static MORO_ALWAYS_INLINE void headOnly(Connection* p, Stream& st, const std::string& block) {
      p->h2->sendHeaders(st, block, /*endStream=*/false);
    }
    static MORO_ALWAYS_INLINE void last(Connection* p, Stream& st, const char* data, size_t len) {
      p->h2->sendData(st, data, len, /*endStream=*/true);
    }
    // Cut off after `len` more bytes: what closing the connection says on
    // HTTP/1.
    static MORO_ALWAYS_INLINE void cut(Connection* p, Stream& st, const char* data, size_t len) {
      if (len) p->h2->sendData(st, data, len, /*endStream=*/false);
      p->h2->reset(st, h2::kInternalError);
    }
    // The header block that ends it, and the end.
    static MORO_ALWAYS_INLINE void trailers(Server* s, Connection* p, Stream& st, std::string& block,
                                            const std::string& headersBlock, const ResponseTemplate* tpl) {
      s->h2Trailers(*p->h2, st, block, headersBlock, tpl);
    }
    static MORO_ALWAYS_INLINE void ended(Connection* p, Stream& st, const std::string& block) {
      p->h2->sendTrailers(st, block);
    }
    // The end, and that this is all there will be of it.
    static void reset(Connection* p, Stream& st, uint32_t code) { p->h2->reset(st, code); }
    static MORO_ALWAYS_INLINE void written(Server* s, Connection* p) { s->h2Written(p); }
    // A piece of body. False: the handler is to wait for onWritable. Two
    // things can be full: the stream's flow-control window (the session tells
    // us when it opens) and the socket (completeWrite does).
    static MORO_ALWAYS_INLINE bool piece(Server* s, Connection* p, Connection* sc, Stream& st, const char* data, size_t len) {
      return settled(s, p, sc, st, p->h2->sendData(st, data, len, /*endStream=*/false));
    }
    // The same for a message of a call.
    static MORO_ALWAYS_INLINE size_t message(Connection* p, Stream& st, bool compressed, const char* data, size_t len) {
      return p->h2->sendMessage(st, compressed, data, len);
    }
    static MORO_ALWAYS_INLINE bool settled(Server* s, Connection* p, Connection* sc, Stream& st, size_t heldBack) {
      // (Inside a read everything goes out behind it, in one piece. A handler
      // that has more to write than a socket may have waiting would never hear
      // of that.)
      if (p->h2Feeding && p->h2->out().size() >= s->limits_.writeHighWaterMark) [[unlikely]] s->h2Flush(p);
      s->h2Written(p);
      if (p->closing) return false;
      if (heldBack >= s->limits_.writeHighWaterMark) {
        sc->wantDrain = true;
        st.wantDrain = true;
        return false;
      }
      if (s->tPendingBytes(p) >= s->limits_.writeHighWaterMark) {
        sc->wantDrain = true;
        p->wantDrain = true;
        s->h2Waiters_.emplace_back(sc->reqId, p);
        return false;
      }
      return true;
    }
  };

#if defined(MORO_HTTP3)
  struct Http3Wire {
    using Stream = h3::Stream;
    static MORO_ALWAYS_INLINE Stream* stream(const Connection* sc) { return static_cast<h3::Stream*>(sc->h3); }
    static MORO_ALWAYS_INLINE void head(Server* s, Connection*, std::string& block, int status,
                                        const std::string& headersBlock, const ResponseTemplate* tpl, bool bare) {
      s->h3Head(block, status, headersBlock, tpl, bare);
    }
    static MORO_ALWAYS_INLINE void length(Connection*, std::string& block, uint64_t, std::string_view digits) {
      qpack::encodeField(block, "content-length", digits);
    }
    static MORO_ALWAYS_INLINE void whole(Connection* p, Stream& st, const std::string& block, const char* body, size_t len) {
      h3Session(p)->respond(st, block, body, len);
    }
    static MORO_ALWAYS_INLINE void headOnly(Connection* p, Stream& st, const std::string& block) {
      h3Session(p)->sendHeaders(st, block, /*end=*/false);
    }
    static MORO_ALWAYS_INLINE void last(Connection* p, Stream& st, const char* data, size_t len) {
      h3Session(p)->sendData(st, data, len, /*end=*/true);
    }
    static MORO_ALWAYS_INLINE void cut(Connection* p, Stream& st, const char*, size_t) {
      // (The bytes that go with it on the others would be dropped here: a
      // reset stream gives up what has not been acknowledged.)
      h3Session(p)->reset(st, h3::kInternalError);
    }
    static MORO_ALWAYS_INLINE void trailers(Server* s, Connection*, Stream&, std::string& block,
                                            const std::string& headersBlock, const ResponseTemplate* tpl) {
      s->h3Trailers(block, headersBlock, tpl);
    }
    static MORO_ALWAYS_INLINE void ended(Connection* p, Stream& st, const std::string& block) {
      h3Session(p)->sendHeaders(st, block, /*end=*/true);
    }
    // (The codes are HTTP/2's, RFC 9113 7: these three are the ones with a
    // name of their own in RFC 9114 8.1.)
    static void reset(Connection* p, Stream& st, uint32_t code) {
      h3Session(p)->reset(st, code == h2::kCancel          ? h3::kRequestCancelled
                              : code == h2::kNoError       ? h3::kNoError
                              : code == h2::kRefusedStream ? h3::kRequestRejected
                                                           : h3::kInternalError);
    }
    static MORO_ALWAYS_INLINE void written(Server* s, Connection* p) { s->h3Written(p); }
    // The one thing that can be full is what QUIC has not been able to send:
    // the stream's and the connection's windows, and congestion control.
    static MORO_ALWAYS_INLINE bool piece(Server* s, Connection* p, Connection* sc, Stream& st, const char* data, size_t len) {
      return settled(s, p, sc, st, h3Session(p)->sendData(st, data, len, /*end=*/false));
    }
    static MORO_ALWAYS_INLINE uint64_t message(Connection* p, Stream& st, bool compressed, const char* data, size_t len) {
      return h3Session(p)->sendMessage(st, compressed, data, len);
    }
    static MORO_ALWAYS_INLINE bool settled(Server* s, Connection* p, Connection* sc, Stream& st, uint64_t waiting) {
      s->h3Written(p);
      if (p->closing) return false;
      if (waiting < s->limits_.writeHighWaterMark) return true;
      sc->wantDrain = true;
      st.wantDrain = true;
      return false;
    }
  };
  static MORO_ALWAYS_INLINE bool isHttp3(const Connection* c) { return c->proto == 3; }
#else
  using Http3Wire = Http2Wire;  // (no request of this binary is one)
  static constexpr bool isHttp3(const Connection*) { return false; }
#endif

  template <typename Wire>
  static MORO_ALWAYS_INLINE void streamLength(Connection* p, std::string& block, unsigned long long v) {
    char buf[20];
    char* w = buf + sizeof(buf);
    const unsigned long long n = v;
    do {
      *--w = static_cast<char>('0' + (v % 10));
      v /= 10;
    } while (v != 0);
    Wire::length(p, block, n, std::string_view(w, static_cast<size_t>(buf + sizeof(buf) - w)));
  }

  // respond() on a stream.
  template <typename Wire>
  void streamRespond(Connection* sc, int status, const std::string& headersBlock, long long customCL,
                     const char* body, size_t bodyLen, const ResponseTemplate* tpl) {
    Connection* p = sc->h2Parent;
    auto* st = Wire::stream(sc);
    if (st == nullptr || p->closing) {
      h2Done(sc);
      return;
    }
    // After writeHead() the head is out: a second one would be a malformed
    // response, so this one only finishes the body.
    if (sc->responseStarted) {
      streamEnd<Wire>(sc, body, bodyLen);
      return;
    }
    const bool bodyless = isBodyless(status);
    if (bodyless || status == 205) bodyLen = 0;
    std::string& block = h2Block_;
    block.clear();
    Wire::head(this, p, block, status, headersBlock, tpl, sc->call);
    // Content-Length exactly as the HTTP/1 path declares it (appendResponseHead).
    if (!bodyless) {
      streamLength<Wire>(p, block, (sc->isHead && customCL >= 0 && status != 205)
                                    ? static_cast<unsigned long long>(customCL)
                                    : static_cast<unsigned long long>(bodyLen));
    } else if (customCL >= 0 && status == 304) {
      streamLength<Wire>(p, block, static_cast<unsigned long long>(customCL));
    }
    if (sc->isHead) bodyLen = 0;
    // The stream is let go of first - once its last byte is out it no longer
    // exists - and the request's own buffers last: `body` may be one of
    // them (a lent body sent straight back).
    h2Detach(sc);
    Wire::whole(p, *st, block, body, bodyLen);
    h2Done(sc);
    Wire::written(this, p);
  }

  template <typename Wire>
  void streamWriteHead(Connection* sc, int status, const std::string& headersBlock, long long customCL,
                       const ResponseTemplate* tpl) {
    Connection* p = sc->h2Parent;
    auto* st = Wire::stream(sc);
    sc->responseStarted = true;
    sc->bodylessStatus = isBodyless(status);
    sc->bodyBytesSent = 0;
    if (status == 205) customCL = 0;  // no content (see writeHead)
    sc->declaredLen = sc->bodylessStatus ? 0 : customCL;
    if (st == nullptr || p->closing) return;
    std::string& block = h2Block_;
    block.clear();
    Wire::head(this, p, block, status, headersBlock, tpl, sc->call);
    // A length on a 304 only, among the statuses without a body (see writeHead).
    if (customCL >= 0 && (!sc->bodylessStatus || status == 304)) {
      streamLength<Wire>(p, block, static_cast<unsigned long long>(customCL));
    }
    Wire::headOnly(p, *st, block);
    Wire::written(this, p);
  }

  template <typename Wire>
  bool streamWrite(Connection* sc, const char* data, size_t len) {
    if (!sc->responseStarted) streamWriteHead<Wire>(sc, 200, std::string(), -1, nullptr);
    Connection* p = sc->h2Parent;
    auto* st = Wire::stream(sc);
    if (st == nullptr || p->closing) return false;
    if (sc->isHead || sc->bodylessStatus || len == 0) return true;
    if (sc->declaredLen >= 0) {  // never past a declared Content-Length (that makes the response malformed)
      const unsigned long long declared = static_cast<unsigned long long>(sc->declaredLen);
      if (sc->bodyBytesSent >= declared) return true;
      if (sc->bodyBytesSent + len > declared) len = static_cast<size_t>(declared - sc->bodyBytesSent);
    }
    sc->bodyBytesSent += len;
    return Wire::piece(this, p, sc, *st, data, len);
  }

  template <typename Wire>
  void streamEnd(Connection* sc, const char* data, size_t len) {
    Connection* p = sc->h2Parent;
    auto* st = Wire::stream(sc);
    if (st == nullptr || p->closing) {
      h2Done(sc);
      return;
    }
    if (!sc->responseStarted) {  // end() without writeHead(): a 200 with this as the whole body
      std::string& block = h2Block_;
      block.clear();
      Wire::head(this, p, block, 200, std::string(), nullptr, sc->call);
      if (sc->isHead) len = 0;
      streamLength<Wire>(p, block, len);
      h2Detach(sc);
      Wire::whole(p, *st, block, data, len);
      h2Done(sc);
      Wire::written(this, p);
      return;
    }
    if (sc->isHead || sc->bodylessStatus) {
      len = 0;
    } else if (sc->declaredLen >= 0) {
      const unsigned long long declared = static_cast<unsigned long long>(sc->declaredLen);
      if (sc->bodyBytesSent >= declared) len = 0;
      else if (sc->bodyBytesSent + len > declared) len = static_cast<size_t>(declared - sc->bodyBytesSent);
    }
    const bool shortOfDeclared =
        !sc->isHead && !sc->bodylessStatus && sc->declaredLen >= 0 &&
        sc->bodyBytesSent + len < static_cast<unsigned long long>(sc->declaredLen);
    h2Detach(sc);
    // Fewer bytes than the Content-Length promised: the response is malformed
    // if it ends normally, so it is cut off instead.
    if (shortOfDeclared) Wire::cut(p, *st, data, len);
    else Wire::last(p, *st, data, len);
    h2Done(sc);
    Wire::written(this, p);
  }

  // ---- gRPC (grpc.h) ----
  //
  // A call is a request on a stream like any other, and is answered by the
  // same calls. What is particular to it: its limit is on a message, not on a
  // body; a method whose messages the application wants as they come is
  // handed over with its head (setGrpcStreaming), and the client is given its
  // window back as the application takes them; and what is sent has the five
  // bytes in front of each message, and ends in trailers.

 public:
  // Whether calls of the method at `path` are handed over when their head is
  // in; "*" for those of every method that is not named. (Of a method nobody
  // has, a client can be waiting for the answer before it ends its side.)
  void setGrpcStreaming(const std::string& path, bool streamed) {
    lastCall_.clear();
    if (path == "*") {
      streamsUnnamed_ = streamed;
      return;
    }
    if (bool* known = streamedCalls_.find(path)) *known = streamed;
    else streamedCalls_.insert(path, streamed);
  }

  // What a call has sent that the application has not had: complete messages,
  // each with its prefix. `ended`: there will be no more. `tooLong`: the next
  // one is of that length, which is more than is taken, and there will be no
  // more either. `truncated`: it ended in the middle of one. `gone`: the client
  // has given the call up, and the application is about to be told.
  struct CallInput {
    std::string* messages;  // to be emptied by the caller
    bool ended;
    uint32_t tooLong = 0;
    bool truncated = false;
    bool gone = false;
    uint32_t age = 0;       // (openCall) how long ago its head came, in milliseconds
  };
  // The first look at it, and every one after that.
  CallInput openCall(Connection* sc) {
    if (sc->streamed || sc->opened) {
      sc->opened = true;
      const uint32_t age = callAge(sc);
      CallInput in = readCall(sc);
      in.age = age;
      return in;
    }
    // One that was handed over when all of it was there: its body is the
    // message, unless the client ended in the middle of it, or sent more.
    sc->opened = true;
    std::string& body = sc->rq->body;
    CallInput in{&body, true};
    in.age = callAge(sc);
    size_t whole = 0;
    grpc::advance(body, whole, limits_.grpcMaxMessage, in.tooLong);
    in.truncated = in.tooLong == 0 && whole != body.size();
    body.resize(whole);
    return in;
  }
  // (The deadline a client gives is counted from there, and a message can take
  // a while behind it.)
  uint32_t callAge(Connection* sc) {
    uint64_t now = uv_now(loop_), since = now;
#if defined(MORO_HTTP3)
    if (isHttp3(sc)) {
      now = since = quic::clockNs() / 1000000;
      if (const h3::Stream* st = Http3Wire::stream(sc); st != nullptr) since = st->since;
    } else
#endif
    if (const h2::Stream* st = Http2Wire::stream(sc); st != nullptr) since = st->since;
    return now > since ? static_cast<uint32_t>(std::min<uint64_t>(now - since, UINT32_MAX)) : 0;
  }
  CallInput readCall(Connection* sc) {
    std::string& got = sc->rq->body;
    CallInput in{&got, true};
    if (!sc->streamed && !sc->opened) return openCall(sc);
    got.clear();
    if (!sc->streamed) return in;  // (it has had it)
#if defined(MORO_HTTP3)
    if (isHttp3(sc)) {
      h3::Stream* st = Http3Wire::stream(sc);
      if (st == nullptr || st->abortDue) {
        in.gone = true;
        return in;
      }
      h3Session(sc->h2Parent)->take(*st, got);
      in.ended = h3::Session::drained(*st);
      in.tooLong = st->tooLong;
      in.truncated = h3::Session::truncated(*st);
      Http3Wire::written(this, sc->h2Parent);
      return in;
    }
#endif
    h2::Stream* st = Http2Wire::stream(sc);
    if (st == nullptr) {
      in.gone = true;
      return in;
    }
    Connection* p = sc->h2Parent;
    p->h2->take(*st, got);
    in.ended = h2::Session::drained(*st);
    in.tooLong = st->tooLong;
    in.truncated = h2::Session::truncated(*st);
    Http2Wire::written(this, p);
    return in;
  }

  // The whole answer of a call that has one message: the head of template
  // `headId` unless it has been sent, the message, and the fields of template
  // `trailersId`.
  void respondMessage(Connection* c, uint32_t headId, bool compressed, const char* data, size_t len, uint32_t trailersId) {
    if (!c || c->closing || c->responseEnded) return;
    const ResponseTemplate* head = templates_.get(headId);
    const ResponseTemplate* trailers = templates_.get(trailersId);
    if ((head == nullptr && !c->responseStarted) || trailers == nullptr) return respond(c, 500, emptyHeaders(), -1, nullptr, 0);
    if (!c->call) {  // (no call, and over HTTP/1.1 there is none: the same bytes, by the rules of any response)
      const uint32_t id = c->reqId;
      if (!c->responseStarted) writeHead(c, head->status, head->headers, -1, head);
      if (lookup(id) == c && !c->closing) writeMessage(c, compressed, data, len);
      if (lookup(id) == c && !c->closing) endWithTrailers(c, nullptr, 0, trailers->headers, trailers);
      return;
    }
    if (isHttp3(c)) streamRespondMessage<Http3Wire>(c, head, compressed, data, len, trailers);
    else streamRespondMessage<Http2Wire>(c, head, compressed, data, len, trailers);
  }

  // One message of a call. As write().
  bool writeMessage(Connection* c, bool compressed, const char* data, size_t len) {
    if (!c || c->responseEnded || c->closing) return false;
    if (!c->call) {
      // Both of them, whether or not there is room for more behind the first.
      char prefix[grpc::kPrefix];
      grpc::putPrefix(prefix, compressed, static_cast<uint32_t>(len));
      const uint32_t id = c->reqId;
      const bool room = write(c, prefix, sizeof(prefix));
      if (len == 0) return room;
      return lookup(id) == c && !c->closing && write(c, data, len);
    }
    return isHttp3(c) ? streamWriteMessage<Http3Wire>(c, compressed, data, len)
                      : streamWriteMessage<Http2Wire>(c, compressed, data, len);
  }

  // The end of a response, with fields behind its body (RFC 9110 6.5), after
  // `len` more bytes of that. Where nothing of the response has been sent, and
  // nothing is given here, the fields are its head and its end at once: a 200
  // that has no body, which is how a call that failed is answered
  // (Trailers-Only). HTTP/1.1 has a place for them behind a chunked body only;
  // behind any other they are left out.
  void endWithTrailers(Connection* c, const char* data, size_t len, const std::string& headersBlock,
                       const ResponseTemplate* tpl = nullptr) {
    if (!c || c->responseEnded || c->closing) return;
    if (c->h2Parent) {
      if (isHttp3(c)) streamEndWithTrailers<Http3Wire>(c, data, len, headersBlock, tpl);
      else streamEndWithTrailers<Http2Wire>(c, data, len, headersBlock, tpl);
      return;
    }
    if (!c->responseStarted && len == 0) return respond(c, tpl != nullptr ? tpl->status : 200, headersBlock, -1, nullptr, 0);
    if (len != 0) {
      write(c, data, len);
      if (c->closing) return;
    }
    if (!c->chunkedResponse || c->isHead || c->bodylessStatus) return end(c, nullptr, 0);
    std::string& out = c->rq->scratch;
    out.assign("0\r\n");
    out += headersBlock;
    out += "\r\n";
    c->responseEnded = true;
    writeOutView(c, out, /*terminal=*/true);
    releaseScratch(c);
  }

  // Gives a request up: the client is told that no answer is coming, or no
  // more of the one it has begun to get. `code` is one of HTTP/2's (RFC 9113
  // 7). The application hears nothing more of it.
  void resetRequest(Connection* c, uint32_t code) {
    if (!c || c->closing || c->responseEnded) return;  // (complete: it is on its way)
    if (c->h2Parent == nullptr) {
      // HTTP/1.1 has no word for it: the connection ends where the response
      // is, behind what was answered before it. (As it does behind a response
      // that is shorter than it said, end().)
      c->reqKeepAlive = false;
      c->responseStarted = c->responseEnded = true;
      writeOutView(c, std::string_view(), /*terminal=*/true);
      return;
    }
    if (isHttp3(c)) streamReset<Http3Wire>(c, code);
    else streamReset<Http2Wire>(c, code);
  }

 private:
  // (Calls of one method come in runs: the last one's answer is kept.)
  bool takesStream(const std::string& path) {
    if (path == lastCall_ && !path.empty()) return lastStreamed_;
    const bool* known = streamedCalls_.find(path);
    lastStreamed_ = known != nullptr ? *known : streamsUnnamed_;
    if (path.size() <= 256) lastCall_ = path;
    return lastStreamed_;
  }

  // `sc` is a call that has just been given its request.
  template <typename Stream>
  void isCall(Connection* sc, Stream& st) {
    sc->rq->method = Method::CALL;
    sc->call = true;
    if (!st.streamed) return;
    sc->streamed = true;
    sc->rq->body.swap(st.body);  // what comes of it is taken from the stream (readCall)
    sc->rq->body.clear();        // (and this is another request's)
  }

  // From the session, inside a read: told when the read has been gone through,
  // once, and not at all while the application has yet to look at the call.
  void callReadable(Connection* sc) {
    if (!sc->active || !sc->opened || sc->readableDue) return;
    sc->readableDue = true;
    readable_.push_back(sc->reqId);
  }
  MORO_NOINLINE void tellReadable() {
    // (A handler can bring about another read, whose calls are then told from
    // there; and it can end any of these.)
    for (size_t i = 0; i < readable_.size(); i++) {
      Connection* sc = lookup(readable_[i]);
      if (sc == nullptr || !sc->readableDue) continue;
      sc->readableDue = false;
      if (cb_.onReadable) {
        const Calling js(this);
        cb_.onReadable(cb_.user, sc->reqId);
      }
    }
    readable_.clear();
  }

  template <typename Wire>
  void streamRespondMessage(Connection* sc, const ResponseTemplate* head, bool compressed, const char* data, size_t len,
                            const ResponseTemplate* trailers) {
    Connection* p = sc->h2Parent;
    auto* st = Wire::stream(sc);
    if (st == nullptr || p->closing) {
      h2Done(sc);
      return;
    }
    std::string& block = h2Block_;
    if (!sc->responseStarted) {
      block.clear();
      Wire::head(this, p, block, head->status, head->headers, head, sc->call);
      Wire::headOnly(p, *st, block);
    }
    Wire::message(p, *st, compressed, data, len);
    block.clear();
    Wire::trailers(this, p, *st, block, trailers->headers, trailers);
    h2Detach(sc);
    Wire::ended(p, *st, block);
    h2Done(sc);
    Wire::written(this, p);
  }

  template <typename Wire>
  bool streamWriteMessage(Connection* sc, bool compressed, const char* data, size_t len) {
    if (!sc->responseStarted) streamWriteHead<Wire>(sc, 200, std::string(), -1, nullptr);
    Connection* p = sc->h2Parent;
    auto* st = Wire::stream(sc);
    if (st == nullptr || p->closing) return false;
    sc->bodyBytesSent += grpc::kPrefix + len;  // (should its head have declared a length)
    return Wire::settled(this, p, sc, *st, Wire::message(p, *st, compressed, data, len));
  }

  template <typename Wire>
  void streamEndWithTrailers(Connection* sc, const char* data, size_t len, const std::string& headersBlock,
                             const ResponseTemplate* tpl) {
    Connection* p = sc->h2Parent;
    auto* st = Wire::stream(sc);
    if (st == nullptr || p->closing) {
      h2Done(sc);
      return;
    }
    if (len != 0) {
      streamWrite<Wire>(sc, data, len);
      if (p->closing || !sc->active) return;  // (the client is gone, and the request with it)
    }
    // A response that has no body has no trailers, and one that is short of the
    // length it declared is cut off: end() knows both.
    const bool shortOfDeclared = sc->declaredLen >= 0 && sc->bodyBytesSent < static_cast<unsigned long long>(sc->declaredLen);
    if (sc->responseStarted && (sc->isHead || sc->bodylessStatus || shortOfDeclared)) return streamEnd<Wire>(sc, nullptr, 0);
    std::string& block = h2Block_;
    block.clear();
    if (!sc->responseStarted) Wire::head(this, p, block, tpl != nullptr ? tpl->status : 200, headersBlock, tpl, sc->call);
    else Wire::trailers(this, p, *st, block, headersBlock, tpl);
    h2Detach(sc);
    Wire::ended(p, *st, block);
    h2Done(sc);
    Wire::written(this, p);
  }

  template <typename Wire>
  void streamReset(Connection* sc, uint32_t code) {
    Connection* p = sc->h2Parent;
    auto* st = Wire::stream(sc);
    h2Detach(sc);
    if (st != nullptr && !p->closing) Wire::reset(p, *st, code);
    h2Done(sc);
    if (st != nullptr && !p->closing) Wire::written(this, p);
  }

  std::string peerText_;             // callPeer's, for a connection that does not keep it
  StringMap<bool> streamedCalls_;    // the methods that were named: whether their calls are handed over with their head
  bool streamsUnnamed_ = false;      // ...and those of the others
  std::string lastCall_;             // takesStream's
  bool lastStreamed_ = false;
  std::vector<uint32_t> readable_;   // calls to be told of what a read has brought (tellReadable)

  // Connections of clients that speak HTTP/3.
  size_t quicConnections() const {
#if defined(MORO_HTTP3)
    return h3_ != nullptr ? h3_->connections().size() : 0;
#else
    return 0;
#endif
  }

#if defined(MORO_HTTP3)
  // ---- HTTP/3 ----
  //
  // quic.h is the transport and http3.h the protocol on it; this is where
  // they meet the rest of the server, and it is the HTTP/2 section over again
  // with less in it: a request is put on a Connection of its own, handed to
  // JS in batches and answered by the same calls. There is no socket to write
  // to and none to be full. The endpoint takes what the session has to send
  // when a read has been dealt with, and before the loop waits otherwise.
  //
  // Each QUIC connection has a Connection that stands for it (`front` below):
  // it is what its requests have for an h2Parent, and what the buffer budget
  // counts. It has no transport state, is in none of the lists of sockets,
  // and nothing that is about a socket is ever asked of it.

  static quic::Conn* h3Conn(const Connection* c) { return static_cast<quic::Conn*>(c->h3); }
  static h3::Session* h3Session(const Connection* c) { return h3Conn(c)->session.get(); }

  // Starts the UDP side of a server that is now listening on TCP, on the port
  // listen() took for it (h3_, claimed).
  static constexpr size_t kUdpBuffer = 4u << 20;
  int h3Listen(int port) {
    const Http3Options& o = limits_.http3;
    quic::Options q;
    h3::Settings& s = q.http;
    s.maxHeaderListSize = o.maxHeaderListSize ? o.maxHeaderListSize
                                              : static_cast<uint32_t>(std::min<size_t>(limits_.maxHeadSize, 0x3fffffffu));
    s.maxBodySize = limits_.maxBodySize;
    s.maxHeaders = limits_.maxHeaders;
    s.maxUriSize = limits_.maxUriSize;
    s.allowNonAsciiTarget = limits_.allowNonAsciiTarget;
    s.grpcMaxMessage = limits_.grpcMaxMessage;
    if (o.qpackMaxTableCapacity >= 0) s.qpackMaxTableCapacity = static_cast<uint32_t>(o.qpackMaxTableCapacity);
    if (o.connectionWindowSize) s.connectionWindow = o.connectionWindowSize;
    if (o.initialWindowSize) s.streamWindow = o.initialWindowSize;
    s.connectionWindow = std::max<uint64_t>(s.connectionWindow, s.streamWindow);
    if (o.maxConcurrentStreams) q.maxConcurrentStreams = o.maxConcurrentStreams;
    if (o.retryThreshold >= 0) q.retryFrom = static_cast<uint32_t>(std::min<int64_t>(o.retryThreshold, UINT32_MAX));
    // (Clients that may not be there never have more than a quarter of the
    // connections there may be.)
    if (limits_.maxConnections != 0) {
      q.retryFrom = std::min(q.retryFrom, static_cast<uint32_t>(std::clamp<uint64_t>(limits_.maxConnections / 4, 1, UINT32_MAX)));
    }
    q.congestion = o.congestion == Http3Options::Bbr    ? NGTCP2_CC_ALGO_BBR
                   : o.congestion == Http3Options::Reno ? NGTCP2_CC_ALGO_RENO
                                                        : NGTCP2_CC_ALGO_CUBIC;
    // (Below responseBackpressureLimit in any case: a client that is over that
    // is closed when it is given more, and must not be over it because the
    // server gave it more.)
    h3Mark_ = limits_.writeHighWaterMark;
    if (limits_.responseBackpressureLimit != 0) h3Mark_ = std::min(h3Mark_, limits_.responseBackpressureLimit);
    q.idleTimeoutMs = limits_.idleTimeoutMs;
    q.memory = processMemory();
    // The budget for receiving a request is the budget for a handshake too,
    // as it is for TLS over TCP; a handshake that is going to finish does so
    // in far less than ten seconds.
    if (limits_.requestTimeoutMs != 0) q.handshakeTimeoutMs = std::min<uint64_t>(q.handshakeTimeoutMs, limits_.requestTimeoutMs);

    quic::Endpoint::Host host;
    host.user = this;
    host.admit = [](void* u) {
      const Server* s = static_cast<Server*>(u);
      return !s->closeRequested_ && (s->limits_.maxConnections == 0 || s->openConnections() < s->limits_.maxConnections);
    };
    host.open = [](void* u, quic::Conn* c) { return static_cast<Server*>(u)->h3Open(c); };
    host.delivered = [](void* u, quic::Conn* c) { static_cast<Server*>(u)->h3Delivered(static_cast<Connection*>(c->front)); };
    host.settled = [](void* u, quic::Conn* c) { static_cast<Server*>(u)->h3Settled(static_cast<Connection*>(c->front)); };
    host.close = [](void* u, quic::Conn* c) { static_cast<Server*>(u)->h3Close(static_cast<Connection*>(c->front)); };
    // (stopListening() was called and the last client is gone: the port is
    // given up, as a TCP listener's is at once.)
    host.idle = [](void* u) { static_cast<Server*>(u)->h3_->close(); };
    host.closed = [](void* u) {
      Server* s = static_cast<Server*>(u);
      delete s->h3_;
      s->h3_ = nullptr;
      s->liveHandles_--;
      s->checkFullyClosed();
    };
    const int r = h3_->listen(loop_, q, std::move(h3Tls_), host);
    if (!h3_->isOpen()) {  // nothing was left behind
      delete h3_;
      h3_ = nullptr;
      return r;
    }
    liveHandles_++;  // the endpoint, whatever handles it has
    if (r != 0) {
      h3_->close();
      return r;
    }
    if (o.altSvc) {
      altSvcLine_ = "Alt-Svc: ";
      if (o.altSvcValue.empty()) altSvcLine_ += "h3=\":" + std::to_string(port) + "\"; ma=86400";
      else altSvcLine_ += o.altSvcValue;
      h2AltSvc_ = h2Book_.lasting("alt-svc", std::string_view(altSvcLine_).substr(9));
      altSvcLine_ += "\r\n";
      dateCache_.clear();  // made anew, with the line behind it
    }
    return 0;
  }

  // A QUIC connection begins.
  h3::Host h3Open(quic::Conn* c) {
    Connection* front = new Connection();
    front->server = this;
    front->proto = 3;
    front->h3 = c;
    c->front = front;
    mem_->quic++;
    h3::Host host;
    host.user = front;
    host.dispatch = [](void* user, h3::Stream& st) {
      Connection* front = static_cast<Connection*>(user);
      front->server->h3OnRequest(front, st);
    };
    host.aborted = [](void* user, void* held) {
      static_cast<Connection*>(user)->server->h2OnAborted(static_cast<Connection*>(held));
    };
    host.writable = [](void* user, void* held) {
      static_cast<Connection*>(user)->server->h2OnWritable(static_cast<Connection*>(held));
    };
    // A client is not answered further ahead than it can be sent to: past the
    // write high-water mark its next requests wait (as on HTTP/2, where the
    // socket's queue says so), as far as their priorities allow (h3::Hold). A
    // hundred images asked for at once are otherwise a hundred images in
    // memory for as long as the client takes for them. On a thread that is
    // over its buffer budget none is answered further ahead than its client
    // has taken what it was sent (outputBacklogged on the others).
    host.waits = [](void* user) {
      Connection* front = static_cast<Connection*>(user);
      Server* s = front->server;
      const h3::Session& session = *h3Session(front);
      if (s->mem_->held > s->mem_->limit && session.owed() > s->heldFree()) return h3::Hold::All;
      return session.sendable() >= s->h3Mark_ ? h3::Hold::Behind : h3::Hold::No;
    };
    if (limits_.grpcMaxMessage != 0) {
      host.streams = [](void* user, const h3::Stream& st) {
        return static_cast<Connection*>(user)->server->takesStream(st.path);
      };
      host.readable = [](void* user, void* held) {
        static_cast<Connection*>(user)->server->callReadable(static_cast<Connection*>(held));
      };
    }
    return host;
  }

  void h3OnRequest(Connection* front, h3::Stream& st) {
    if (front->closing) return;
    Connection* sc = streamRequest(front, st);
    sc->h3 = &st;
    h3Session(front)->hold(st, sc);
    if (st.call) [[unlikely]] isCall(sc, st);
    if (hasEngineRoutes() && tryStaticRoute(sc)) return;
    if (!batchOn_ || calls_ != 0) {  // (see h2OnRequest)
      if (cb_.onRequest) {
        const Calling js(this);
        cb_.onRequest(cb_.user, sc);
      }
      return;
    }
    h2Batch_.push_back(sc);
    if (h2Batch_.size() >= kMaxStaged) h2DispatchBatch(front);
  }

  // The session has handed over everything a read brought.
  void h3Delivered(Connection* front) {
    if (!h2Batch_.empty()) h2DispatchBatch(front);
    if (!readable_.empty()) [[unlikely]] tellReadable();
  }
  // The connection has sent what it could.
  void h3Settled(Connection* front) {
    quic::Conn* q = h3Conn(front);
    if (q->overLimit) {
      q->overLimit = false;
      if (q->leftBehind > limits_.responseBackpressureLimit) return h3_->shut(q, h3::kExcessiveLoad);
    }
    if (h3Holds(front)) account(front);
  }
  // Whether there is anything about the connection for the budget to count.
  // (A small request that was answered at once has left nothing behind but
  // its answer.)
  bool h3Holds(const Connection* front) const { return front->held != 0 || h3Memory(front) > kHeldFree; }
  static size_t h3Memory(const Connection* front) { return h3Session(front)->memory() + h3Conn(front)->reorder.bytes(); }

  void h3Detach(Connection* sc) {
    if (sc->h3 != nullptr && sc->h2Parent != nullptr && sc->h2Parent->h3 != nullptr) {
      h3Session(sc->h2Parent)->release(*static_cast<h3::Stream*>(sc->h3));
    }
    sc->h3 = nullptr;
  }

  // After a response call.
  void h3Written(Connection* front) {
    if (front->closing) return;
    quic::Conn* q = h3Conn(front);
    // responseBackpressureLimit is about a client that does not take what it
    // was sent: one that had more than that waiting when last there was a
    // chance to send, and is given more. (Not about the size of one answer: no
    // kernel takes the first part of it here before it is looked at.) It is
    // closed when this answer and the ones given with it have had theirs, not
    // from inside the handler's call.
    if (limits_.responseBackpressureLimit != 0 && q->leftBehind > limits_.responseBackpressureLimit) q->overLimit = true;
    h3_->wrote(q);
    if (h3Holds(front)) noteHeld(front);
  }

  // The connection is over; its session still knows which requests are held.
  void h3Close(Connection* front) {
    if (front->closing) return;
    front->closing = true;
    if (front->held != 0) release(front);
    mem_->quic--;
    pressSeen_.erase(front);
    streamsTeardown(front, *h3Session(front));
    // (The session may be in the middle of handing things over: none of them
    // is a request of ours any more.)
    h3Session(front)->forgetHeld();
    front->h3 = nullptr;
    h2Dead_.push_back(front);  // deleted at the next sweep: a caller up the stack may still be reading it
  }

  // The header section of a response, as h2Head makes the header block of an
  // HTTP/2 one. What is used again - a template's section, the Date of the
  // second - is Huffman-coded, which is paid for once; the rest is not.
  void h3Head(std::string& out, int status, const std::string& headersBlock, const ResponseTemplate* tpl, bool bare) {
    qpack::encodePrefix(out);
    if (tpl != nullptr) {
      if (tpl->h3Block.empty()) h3EncodeHead</*Huffman=*/true>(tpl->h3Block, status, headersBlock);
      out.append(tpl->h3Block);
    } else {
      h3EncodeHead</*Huffman=*/false>(out, status, headersBlock);
    }
    if (bare) return;  // (h2Head)
    const std::string& line = dateLine();
    if (h3DateAt_ != dateCachedAt_ || h3Date_.empty()) {
      h3Date_.clear();
      qpack::encodeField(h3Date_, "date", std::string_view(line).substr(6, 29), /*sensitive=*/false, /*huffman=*/true);
      h3DateAt_ = dateCachedAt_;
    }
    out.append(h3Date_);
  }
  // The field section that ends one (as h2Trailers; nothing overtakes anything
  // on a stream of its own, so there is only one way to make it).
  void h3Trailers(std::string& out, const std::string& headersBlock, const ResponseTemplate* tpl) {
    qpack::encodePrefix(out);
    if (tpl == nullptr) return h3EncodeFields</*Huffman=*/false>(out, headersBlock);
    if (tpl->h3Fields.empty()) h3EncodeFields</*Huffman=*/true>(tpl->h3Fields, headersBlock);
    out.append(tpl->h3Fields);
  }
  template <bool Huffman>
  static void h3EncodeHead(std::string& out, int status, const std::string& headersBlock) {
    qpack::encodeStatus(out, status);
    h3EncodeFields<Huffman>(out, headersBlock);
  }
  template <bool Huffman>
  static void h3EncodeFields(std::string& out, const std::string& headersBlock) {
    eachHeaderLine(headersBlock, [&out](std::string_view name, std::string_view value) {
      qpack::encodeField(out, name, value, /*sensitive=*/name == "set-cookie", Huffman);
    });
  }

  // The sweep's look at the QUIC connections: what each of them holds, for
  // the buffer budget, and whether its client still takes what it asked for.
  // (That it says anything at all is QUIC's own business: the idle timeout is
  // a transport parameter, and the endpoint's deadlines see to it.) Returns
  // what they hold; the ones to be closed are noted for h3CloseGone().
  size_t h3Sweep(uint32_t respLimit, bool pressed) {
    h3_->sweep();
    size_t sum = 0;
    const uint64_t now = quic::clockNs() / 1000000;
    for (quic::Conn* q : h3_->connections()) {
      Connection* c = static_cast<Connection*>(q->front);
      h3::Session& session = *q->session;
      if (limits_.requestTimeoutMs && session.expire(now, limits_.requestTimeoutMs)) h3_->wrote(q);
      // (Before anything below is done with it: a connection that is closed
      // takes out what is counted for it, so it has to be in the sum. One that
      // was left out had its bytes taken out twice, and a count below zero is
      // a thread that is over its budget for good.)
      c->held = heldBy(c);
      c->counted = c->held != 0;
      sum += c->held;
      if (session.error() != 0) {  // (its client does not end the streams it was told to)
        h3Gone_.push_back({c, session.error()});
        continue;
      }
      if (session.waitsForTurn()) {
        session.turn(now);
        h3_->wrote(q);
      }
      // Requests kept back because the thread was short of memory: what ended
      // that may have been another connection, and nothing of this one's.
      if (session.mayGoOn()) h3_->wrote(q);
      // Told to go (stopListening) and with nothing left to wait for.
      if (session.goawaySent() && session.requests() == 0) {
        if (++q->doneTicks >= 2) h3Gone_.push_back({c, h3::kNoError});
      } else {
        q->doneTicks = 0;
      }
      // Progress is the client acknowledging some of what it is owed.
      const bool owes = session.owed() != 0;
      const bool moved = session.taken() != q->seenTaken;
      q->seenTaken = session.taken();
      if (!owes || moved) {
        q->stuckTicks = 0;
      } else if (limits_.responseTimeoutMs && ++q->stuckTicks >= respLimit) {
        h3Gone_.push_back({c, h3::kExcessiveLoad});
        continue;
      }
      // The buffer budget's stall rule (onSweep), for a connection that has
      // neither taken nor sent anything.
      if (moved || session.received() != q->seenReceived) q->stallTicks = 0;
      else if (q->stallTicks != 255) q->stallTicks++;
      q->seenReceived = session.received();
      if (pressed && q->stallTicks >= 2 && arriving(c) + session.owed() > kHeldStale &&
          (owes || session.held() == 0 || session.unfinished() > kHeldStale)) {
        mem_->evicted++;
        h3Gone_.push_back({c, h3::kExcessiveLoad});
      }
    }
    return sum;
  }
  void h3CloseGone() {
    std::vector<H3Gone> gone;
    gone.swap(h3Gone_);
    for (const H3Gone& g : gone) {
      if (!g.conn->closing) h3_->shut(h3Conn(g.conn), g.code);
    }
  }
#endif

  // ---- read path ----

  static void onConnection(uv_stream_t* serverHandle, int status) {
    if (status != 0) return;
    Server* s = static_cast<Server*>(serverHandle->data);
    if (s->closeRequested_) return;  // no new work once shutting down
    Connection* c = new Connection();
    c->server = s;
    c->handle.data = c;
    uv_tcp_init(s->loop_, &c->handle);
    s->liveHandles_++;  // balanced by onCloseFree's decrement
    if (uv_accept(serverHandle, reinterpret_cast<uv_stream_t*>(&c->handle)) != 0) {
      uv_close(reinterpret_cast<uv_handle_t*>(&c->handle), onCloseFree);
      return;
    }
    // Connection-flood defense: over the cap, accept then immediately close (libuv gives no way to refuse the accept itself).
    if (s->tcpFull()) {
      uv_close(reinterpret_cast<uv_handle_t*>(&c->handle), onCloseFree);
      return;
    }
#if defined(_WIN32)
    uv_tcp_nodelay(&c->handle, 1);  // POSIX inherits it from the listener (listen())
#endif
    s->attachConnection(c);
    uv_read_start(reinterpret_cast<uv_stream_t*>(&c->handle), onAlloc, onRead);
  }

#if defined(__linux__)
  // ---- the libuv transport's listener (Linux) ----
  // The connections are libuv streams; the listener is not. libuv's own
  // makes one accept call per readiness report and, when that fails for want
  // of a descriptor and the spare one it keeps for the occasion is gone
  // (another thread took it while it was lent out), returns without a word:
  // the connection stays queued, the listener is reported again on the next
  // loop turn, and the next - a loop that never sleeps for as long as the
  // process stays at its limit. Nothing in its API stops a listener short of
  // closing it. So on Linux the socket is opened, bound and watched here (a
  // poll handle), accept is called here, and each accepted descriptor is
  // handed to a libuv stream: the options libuv sets (SO_REUSEADDR,
  // dual-stack on an IPv6 address), and the same pause at the limit as the
  // epoll and io_uring transports. (Elsewhere the listener is libuv's: the
  // macOS kernel drops a connection whose accept fails for want of a
  // descriptor, so nothing stays queued to be reported again.)
  int uvListen(const sockaddr_storage& addr) {
    const socklen_t len = addr.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    int fd = ::socket(addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (addr.ss_family == AF_INET6) {
      int off = 0;
      setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
    }
    if (limits_.reusePort) setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));  // inherited by every accepted socket
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), len) < 0 || ::listen(fd, limits_.backlog) < 0) {
      int e = -errno;
      ::close(fd);
      return e;
    }
    uvListenPoll_.data = this;
    int r = uv_poll_init(loop_, &uvListenPoll_, fd);
    if (r != 0) {
      ::close(fd);
      return r;
    }
    uvListenFd_ = fd;
    liveHandles_++;  // balanced in onUvListenPollClosed
    // The descriptor that is given up for a moment to turn a waiting peer
    // away at the limit (uvOnListener). Without one - the process is at its
    // limit already - accepting pauses instead.
    uvSpareFd_ = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    uv_poll_start(&uvListenPoll_, UV_READABLE, onUvListenPoll);
    return 0;
  }

  static void onUvListenPoll(uv_poll_t* h, int, int) {
    static_cast<Server*>(h->data)->uvOnListener();
  }

  // One accept per readiness report, as libuv's listener makes: a connection
  // still waiting is reported again on the next loop turn. (Never called
  // once the listener is closed: its watcher is closed with it.)
  void uvOnListener() {
    int fd = ::accept4(uvListenFd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
      if (errno == EMFILE || errno == ENFILE) {
        // Out of descriptors: the spare one is given up for as long as it
        // takes to accept one waiting connection and close it, so that its
        // peer sees a close instead of a hang.
        if (uvSpareFd_ >= 0) {
          ::close(uvSpareFd_);
          int d = ::accept4(uvListenFd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (d >= 0) ::close(d);
          uvSpareFd_ = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        }
        // Without the spare (something else in the process took the
        // descriptor while it was lent out, or there never was one) the
        // connection can be neither accepted nor dropped, and the listener
        // would report it on every loop turn. It is left alone until a
        // descriptor may be free again (resumeAccept).
        if (uvSpareFd_ < 0) pauseAccept();
      } else if (errno == ENOBUFS || errno == ENOMEM) {
        pauseAccept();  // the same: the connection stays queued, and so would the event
      }
      return;  // EAGAIN, a connection that went away, or an error: nothing to accept right now
    }
    // Connection-flood defense: over the cap, accept then close at once.
    if (tcpFull()) {
      ::close(fd);
      return;
    }
    uint8_t brings = 0;
    if (mem_->conns >= mem_->roomy && freshRefuse(fd, &brings)) [[unlikely]] {
      ::close(fd);
      return;
    }
    uvTakeFd(fd, brings);
  }

  // The socket is closed here and now, as libuv closes a listener of its
  // own: the port is free the moment close() or stopListening() returns.
  // libuv has let go of the descriptor once uv_close() has returned.
  void uvCloseListener() {
    if (uvListenFd_ < 0) return;
    uv_close(reinterpret_cast<uv_handle_t*>(&uvListenPoll_), onUvListenPollClosed);
    ::close(uvListenFd_);
    uvListenFd_ = -1;
    if (uvSpareFd_ >= 0) ::close(uvSpareFd_);
    uvSpareFd_ = -1;
  }
  static void onUvListenPollClosed(uv_handle_t* h) {
    Server* s = static_cast<Server*>(h->data);
    s->liveHandles_--;
    s->checkFullyClosed();  // may delete s
  }

  void uvPauseAccept() { uv_poll_stop(&uvListenPoll_); }
  void uvResumeAccept() {
    if (uvListenFd_ < 0 || listenerClosed_ || closeRequested_) return;
    if (uvSpareFd_ < 0) uvSpareFd_ = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    uv_poll_start(&uvListenPoll_, UV_READABLE, onUvListenPoll);
  }
  int uvListenFd_ = -1;
  int uvSpareFd_ = -1;
  uv_poll_t uvListenPoll_{};
#endif

  // ---- request state (ReqState) ----
  // A connection holds one from its first bytes until it comes to rest:
  // nothing of a request left on it in either direction. The pool is this
  // server's and small: a thread serves one read at a time, so the states in
  // use at once are the requests handlers are holding and the responses
  // still being written, and a state that comes back is the next one out,
  // warm. What a pooled state still holds of its last request is what a
  // connection held of its own last request before: buffers, emptied or
  // overwritten before they are read. A burst of requests held at once
  // (handlers that answer later) can leave up to kRqPoolMax behind; the
  // sweep brings the pool back to kRqPoolKeep.
  static constexpr size_t kRqPoolMax = 256;
  static constexpr size_t kRqPoolKeep = 32;
  // What a state may hold and still be kept for another request
  // (ReqState::retained): the buffers of ordinary requests several times
  // over - a cork buffer and a response buffer at their 16 KiB marks, the
  // parser's input buffer at its 64 KiB one - and not the megabytes a peer
  // can grow the path, query and header storage to (each up to maxHeadSize,
  // eighteen times over once the staging ring is in use). A state over it is
  // freed instead of pooled: at once when it comes to rest behind a head
  // past HttpParser::kLeanHead (restLarge), at the sweep otherwise
  // (trimRqPool), which measures every pooled state.
  static constexpr size_t kRqKeepBytes = 128 * 1024;
  MORO_ALWAYS_INLINE void wake(Connection* c) {
    if (c->rq != nullptr) return;
    takeRq(c);
    if (c->resting) {
      c->resting = false;
      resting_--;
    }
  }
  void takeRq(Connection* c) {
    ReqState* rq;
    if (!rqPool_.empty()) {
      rq = rqPool_.back();
      rqPool_.pop_back();
    } else {
      rq = new ReqState();
      rq->parser = HttpParser(limits_);
      rq->parser.routeHook = &Server::routeHook;
      rq->parser.bodyPool = &bodyPool_;
    }
    rq->parser.routeHookUser = c;
    c->rq = rq;
  }
  // At rest: a connection between requests, with nothing received and
  // unparsed, nothing staged, nothing being built or written, and no
  // request a handler still holds. That includes one that has sent nothing
  // yet, or only its TLS handshake (what an undecided connection has sent of
  // an HTTP/2 preface is in `pending`, which keeps it awake). WebSockets and
  // HTTP/2 never are (their handshake request and their frames live in the
  // state).
  MORO_ALWAYS_INLINE bool atRest(const Connection* c) const {
    return quiet(c) && c->rq->parser.idle() && emptied(c->rq);
  }
  // atRest() in its three parts: the connection's own state ...
  // `uncounted`: ... and nothing counted for it in the buffer budget, asked
  // with the same load as "nothing staged".
  static MORO_ALWAYS_INLINE uint64_t stagedOrCounted(const Connection* c) {
    static_assert(offsetof(Connection, counted) == offsetof(Connection, stagedCount) + sizeof(uint32_t) &&
                      offsetof(Connection, stagedCount) % 8 == 0,
                  "counted lies directly behind stagedCount, the pair on an 8-byte boundary");
    uint64_t both;
    std::memcpy(&both, reinterpret_cast<const unsigned char*>(c) + offsetof(Connection, stagedCount), sizeof both);
    return both;
  }
  MORO_ALWAYS_INLINE bool quiet(const Connection* c, bool uncounted = false) const {
    if (c->active || c->pendingWrites != 0 || c->proto == 2) return false;
    if (uncounted ? stagedOrCounted(c) != 0 : c->stagedCount != 0) return false;
    // (inputClosed first: the connection that has given its last response
    // and waits for its peer's FIN comes by here on every request of a
    // client that does not keep its connections.)
    if (c->inputClosed || c->closing || c->isWebSocket || c->corked || c->aheadComplete || c->undelivered ||
        c->responseStarted || c->lingering || c->outHeld || c->closeAfterFlush ||
        c->batchClose || c->h2 != nullptr || c->h2Parent != nullptr) {
      return false;
    }
    return true;
  }
  // ... the parser (idle(), which rest() asks as idleLean()), and the rest
  // of the request state.
  static MORO_ALWAYS_INLINE bool emptied(const ReqState* rq) {
    return rq->pending.empty() && rq->corkBuf.empty() && !rq->jsBody && !rq->jsLent;
  }
  // A response completed outside a read of its connection (a handler that
  // answered later, a write the socket finished later) and left it at rest.
  // The frames above this one may still read the state, so it is given back
  // at the next point with none of them on the stack: the start of the next
  // read on this server, or the sweep.
  void queueRest(Connection* c) {
    if (c == reading_ || c->restQueued || c->rq == nullptr || !atRest(c)) return;
    c->restQueued = true;
    restQueue_.push_back(c);
  }
  MORO_NOINLINE void drainRest() {
    std::vector<Connection*> queued;
    queued.swap(restQueue_);
    for (Connection* c : queued) {
      c->restQueued = false;
      rest(c);
    }
    queued.clear();
    if (restQueue_.empty()) restQueue_.swap(queued);  // keep the capacity
  }
  // Called where a connection may have come to rest and nothing further up
  // the stack reads its request state: the end of a read, and the sweep.
  // True when this call left it at rest (it then holds nothing, and has
  // nothing counted).
  // (JavaScript on the stack: a handler turns the loop, and what is further up
  // may be this connection's - it had answered, and the next request has come.
  // The state is given back by the next read or the sweep.)
  MORO_ALWAYS_INLINE bool rest(Connection* c) {
    ReqState* rq = c->rq;
    if (rq == nullptr || calls_ != 0) return false;
    // Quiet, and nothing counted for it in the buffer budget: one test more
    // would be two instructions on every request, so "counted" rides on the
    // word that says nothing is staged, and a connection that has a count
    // takes the way round (restCounted).
    if (!quiet(c, /*uncounted=*/true)) return c->counted != 0 && restCounted(c);
    // The parser idle, and no head past HttpParser::kLeanHead parsed into
    // this state since it was last measured: one comparison (idleLean). When
    // it fails for the second reason the state is measured before it is
    // kept (restLarge).
    if (!rq->parser.idleLean()) {
      return rq->parser.largeHead() && restLarge(c);
    }
    if (!emptied(rq)) return false;
    c->rq = nullptr;
    c->resting = true;
    resting_++;
    rq->fastStatic = nullptr;
    rq->fastParam = nullptr;
    rq->fastSeg = nullptr;
    rq->fastSegLen = 0;
    rq->routeMissGen = 0;
    if (rqPool_.size() < kRqPoolMax) rqPool_.push_back(rq);
    else delete rq;
    return true;
  }
  // rest() for a state a large head went through. The connection comes to
  // rest as any other; the state goes back to the pool only if what it
  // holds is within kRqKeepBytes, and is freed otherwise - the buffers that
  // head grew go with it, where a pooled state would keep them for as long
  // as the server runs. (The next request takes another state from the
  // pool, or a new one.)
  // rest() for a connection the buffer budget has a count for: when it is
  // at rest but for that, the count is given back first (a connection at
  // rest holds nothing), and it comes to rest as any other.
  MORO_NOINLINE bool restCounted(Connection* c) {
    if (!atRest(c)) return false;
    release(c);
    return rest(c);
  }
  MORO_NOINLINE bool restLarge(Connection* c) {
    ReqState* rq = c->rq;
    if (!rq->parser.idle() || !emptied(rq)) return false;  // not at rest yet; looked at again when it is
    c->rq = nullptr;
    c->resting = true;
    resting_++;
    if (rq->retainedAtMost() > kRqKeepBytes || rqPool_.size() >= kRqPoolMax) {
      delete rq;
      return true;
    }
    rq->parser.clearLargeHead();
    rq->fastStatic = nullptr;
    rq->fastParam = nullptr;
    rq->fastSeg = nullptr;
    rq->fastSegLen = 0;
    rq->routeMissGen = 0;
    rqPool_.push_back(rq);
    return true;
  }
  // The sweep's look at the pool. Every pooled state is measured, and one
  // holding more than kRqKeepBytes is freed: heads within kLeanHead leave no
  // mark, but eighteen sets of buffers can each grow to a few kilobytes
  // under them. Then the pool is brought back to kRqPoolKeep, and the states
  // that go are the ones holding the most, so that what a burst leaves
  // behind is the leanest of what it used. The order of the ones kept does
  // not change (the next state out is still the one used last).
  void trimRqPool() {
    if (rqPool_.empty()) return;
    std::vector<size_t> held;  // what each state that stays holds
    held.reserve(rqPool_.size());
    size_t kept = 0;
    for (ReqState* rq : rqPool_) {
      const size_t n = rq->retained();
      if (n > kRqKeepBytes) {
        delete rq;
        continue;
      }
      rqPool_[kept++] = rq;
      held.push_back(n);
    }
    rqPool_.resize(kept);
    if (kept <= kRqPoolKeep) return;
    // The kRqPoolKeep smallest stay: `cut` is the largest size among them.
    std::vector<size_t> sorted(held);
    std::nth_element(sorted.begin(), sorted.begin() + (kRqPoolKeep - 1), sorted.end());
    const size_t cut = sorted[kRqPoolKeep - 1];
    size_t atCut = 0;  // how many states of exactly that size stay
    for (size_t i = 0; i < kRqPoolKeep; i++) atCut += sorted[i] == cut;
    size_t out = 0;
    for (size_t i = 0; i < kept; i++) {
      ReqState* rq = rqPool_[i];
      bool stays = held[i] < cut;
      if (held[i] == cut && atCut > 0) {
        atCut--;
        stays = true;
      }
      if (stays) rqPool_[out++] = rq;
      else delete rq;
    }
    rqPool_.resize(out);
  }
  // The same bound for the request objects HTTP/2 keeps for reuse (h2Free_):
  // each holds a state whose path, query and field storage the last stream
  // it carried may have grown.
  void h2TrimFree() {
    if (calls_ != 0) return;  // (see h2Reap)
    size_t kept = 0;
    for (Connection* sc : h2Free_) {
      if (sc->rq != nullptr && sc->rq->retained() > kRqKeepBytes) delete sc;
      else h2Free_[kept++] = sc;
    }
    h2Free_.resize(kept);
  }

  // ---- Buffer budget ----
  //
  // Every limit a connection is held to - maxHeadSize, maxBodySize,
  // maxPendingBytes, wsMaxMessageSize, the write high-water mark, an HTTP/2
  // session's maxBuffered - is a limit on that one connection, and a server
  // accepts as many connections as it has descriptors for. Ten thousand
  // peers that each send most of a 10 MiB body, or each ask for a large
  // response and read none of it, stay within every one of those limits and
  // have the process hold a hundred gigabytes. So what all the connections
  // of a thread hold together is counted too (BufferBudget, one per thread),
  // against the thread's share of a budget for the process: an eighth of the
  // memory the process may use unless memoryBudget says otherwise, divided
  // by the threads that have a server listening, and never less than the
  // largest single message a server of the thread accepts (a request that
  // was accepted before the budget existed is still accepted on an idle
  // thread, whatever the limits it was configured with).
  //
  // Counted for a connection (heldBy): the request it is still receiving -
  // the parser's input buffer and the body, input kept behind a response in
  // flight, a WebSocket message being reassembled, an HTTP/2 session's
  // bodies in flight, unfinished header block and kept input - and the
  // response bytes its peer has not taken: the transport's write queue, and
  // what HTTP/2 flow control holds back. By capacity, which is what is
  // allocated. The count is brought up to date where a connection's read
  // ends (account), where a write is queued or completes (noteHeld), where
  // the connection comes to rest or closes (release), and for every
  // connection at each sweep, which also makes the thread's total exact
  // again.
  //
  // What becomes of a connection is decided by what it has sent and what it
  // is owed, each by content (arriving, owed) - not by the capacity a buffer
  // keeps from an earlier request. When the thread is over its share:
  //  - A connection whose read has just ended, with more than kHeldFree of
  //    requests still arriving, is closed (shed) when the thread is over its
  //    share even without the response bytes that connection is owed: with
  //    503 when it is an HTTP/1 request with nothing in front of the answer,
  //    with 1013 when it is a WebSocket message being reassembled, with
  //    GOAWAY on HTTP/2. A request that fits in kHeldFree is never refused
  //    for the budget, so the small requests of a busy server - and the
  //    health check that asks whether it is alive - are served while it is
  //    full.
  //  - Response bytes close nothing where they are queued. Nothing says, at
  //    that moment, whether the peer is reading: a response of any size to a
  //    peer that takes it is delivered, as it was before there was a budget.
  //  - At the sweep, with less than an eighth of the share left, the
  //    connections that hold more than kHeldStale (requests arriving, or
  //    responses not taken) and have moved nothing in either direction for a
  //    whole sweep interval are closed (evicted), unless a handler holds
  //    their request and nothing is queued for them: a peer that fills the
  //    budget and then stops - sends most of a body and no more, asks for
  //    responses and reads none, opens no window - would otherwise keep it
  //    full until one of the timeouts, five minutes by default, and every
  //    connection that needs room in that time would be the one closed.
  //    Moving is a read, a write that completed, a write queue that shrank
  //    or an HTTP/2 window that opened, with or without responseTimeoutMs.
  //
  // The budget closes a connection in two places only, both on a clean
  // stack: where its own read has ended (account), and after the sweep's
  // pass. Never from a write, a write completion or a handler's call, and
  // never before or during the dispatch of the bytes a read brought.
  //
  // Nothing is paused and nothing waits for room. A connection asked to wait
  // holds its descriptor and whatever the kernel has buffered for it, and
  // when every holder is waiting none of them completes; the budget is a
  // bound on memory, and what does not fit is told so at once.
  static constexpr size_t kHeldFree = 16 * 1024;
  static constexpr size_t kHeldStale = 4 * 1024;
  // What a connection may have waiting of responses it has not taken, on a
  // thread over its share, before no more of its requests are answered
  // (outputBacklogged) and before it is one the press clock looks at
  // (onPress): kHeldFree, 16 KiB. That is a sum over connections like every
  // per-connection limit - 32,768 connections with 16 KiB each are 512 MiB
  // that no budget has agreed to - so on a thread with more connections than
  // half its share has 16 KiB for, each one's part of that half is the
  // figure, and 4 KiB at the least. It makes a connection wait sooner and
  // refuses nothing: what a connection may send before it can be refused
  // (account) stays kHeldFree whatever the crowd, since a request head of
  // ten kilobytes is an ordinary one. (Asked only while a thread is over its
  // share: a division on that path, nothing on any other.)
  static constexpr size_t kHeldLeast = 4 * 1024;
  size_t heldFree() const {
    const BufferBudget& m = *mem_;
    const size_t conns = size_t{m.conns} + m.quic;
    if (conns == 0) return kHeldFree;
    const size_t each = m.limit / conns / 2;
    return each >= kHeldFree ? kHeldFree : (each > kHeldLeast ? each : kHeldLeast);
  }
  // The automatic budget: this fraction of the memory the process may use.
  // It bounds the engine's own buffers, and those are not all a buffered
  // byte costs: a body handed to a handler is copied for JS, the allocator
  // keeps what it was given, and every socket the loop has not got to holds
  // a receive buffer in the kernel, which has a bound of its own ("Socket
  // budget", below). A quarter left a 4 GiB container at up to 3.1 GiB under
  // floods of 32,768 connections, with a worst case past its limit; an
  // eighth leaves room for what is not counted.
  static constexpr size_t kBudgetShare = 8;

  // The memory the process may use: its cgroup's limit when there is one
  // below the machine's memory, the machine's otherwise. 0 when neither is
  // known (no budget is derived from that).
  static size_t processMemory() {
    static const size_t bytes = [] {
      const uint64_t total = uv_get_total_memory();
      const uint64_t bound = uv_get_constrained_memory();
      uint64_t m = bound != 0 && (total == 0 || bound < total) ? bound : total;
      if (m > SIZE_MAX) m = SIZE_MAX;
      return static_cast<size_t>(m);
    }();
    return bytes;
  }
  // Threads of the process with a server listening.
  static std::atomic<uint32_t>& budgetThreads() {
    static std::atomic<uint32_t> n{0};
    return n;
  }
  void joinBudget() {
    if (budgetJoined_) return;
    budgetJoined_ = true;
    BufferBudget& m = *mem_;
    if (m.servers++ == 0) budgetThreads().fetch_add(1, std::memory_order_relaxed);
    if (limits_.memoryBudget > m.asked) m.asked = limits_.memoryBudget;
    const size_t body = std::max(limits_.maxBodySize, limits_.grpcMaxMessage);
    size_t one = limits_.maxHeadSize + body;
    if (one < body) one = SIZE_MAX;
    if (limits_.wsMaxMessageSize > one) one = limits_.wsMaxMessageSize;
    if (one > m.floor) m.floor = one;
    rebudget();
  }
  void leaveBudget() {
    if (!budgetJoined_) return;
    budgetJoined_ = false;
    BufferBudget& m = *mem_;
    if (--m.servers != 0) return;
    budgetThreads().fetch_sub(1, std::memory_order_relaxed);
    // The thread's last server: the next one sets the figures afresh.
    m.asked = 0;
    m.floor = 0;
    m.limit = SIZE_MAX;
    m.sockets = SIZE_MAX;
    m.roomy = UINT32_MAX;
  }
  // The thread's share, from the figures as they are now: the other threads
  // of a cluster start one after another, and each sweep looks again.
  void rebudget() {
    BufferBudget& m = *mem_;
    const size_t all = m.asked != 0 ? m.asked : processMemory() / kBudgetShare;
    if (all == SIZE_MAX || all == 0) {
      m.limit = SIZE_MAX;
      m.sockets = SIZE_MAX;
      m.roomy = UINT32_MAX;
      return;
    }
    uint32_t threads = budgetThreads().load(std::memory_order_relaxed);
    if (threads == 0) threads = 1;
    const size_t share = all / threads;
    m.limit = share > m.floor ? share : m.floor;
#if defined(__linux__)
    // The socket budget is kSocketFactor times the buffer budget, divided the
    // same way; `roomy` is the connections that fit in it with the receive
    // buffer the system gives a socket.
    m.sockets = share > SIZE_MAX / kSocketFactor ? SIZE_MAX : share * kSocketFactor;
    const size_t fit = m.sockets / systemRcvBuf();
    m.roomy = fit > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(fit);
#endif
  }

  // ---- Unread responses, far over the budget -------------------------------
  //
  // Response bytes close nothing where they are queued (account), and the
  // sweep closes a connection that holds them without moving - two sweeps
  // on, which is seconds at the default timeouts, and not at all while the
  // peer keeps sending: a read counts as moving there. That is right for a
  // thread that is a little short. It is not a bound: a request of a hundred
  // bytes can ask for a megabyte, peers that ask and never read (or open no
  // HTTP/2 window) are answered into memory at the rate the handlers
  // produce, and 32,768 of them had a 4 GiB container at 3.5 GiB of held
  // responses within ten seconds, where the share of its two threads was
  // 0.5 GiB together.
  //
  // So while a thread holds kPressAt times its share, a clock of kPressMs
  // looks at every connection that is owed more than kHeldFree and asks one
  // thing of it: has its peer taken anything since the last look. Taken is a
  // write that completed, an engine queue plus kernel send queue that is
  // smaller than it was (tKernelUnsent: what the peer has acknowledged), or
  // held-back HTTP/2 bytes that went out because a window opened. What the
  // peer sends is not asked, and on a connection with responses behind a
  // window, neither is a completed write: its HEADERS and its PING answers
  // complete whether or not it ever opens one. A connection that has taken
  // nothing for two looks running is closed, the one owed most first, until
  // the thread is back within its share; then the clock stops.
  //
  // A peer that is reading - at any speed that acknowledges a segment in
  // half a second - is never among them, and below kPressAt times the share
  // nothing of this runs: the sweep's rule is the only one there, as before.
  static constexpr size_t kPressAt = 2;
  static constexpr uint64_t kPressMs = 250;
  struct PressSeen {
    size_t out = 0;      // engine queue + kernel send queue at the last look
    uint64_t sent = 0;   // h2::Session::heldSent at the last look
    uint8_t looks = 0;   // looks running at which nothing had been taken
  };
  void pressStart() {
    if (pressOn_ || !pressInit_ || closeRequested_) return;
    pressOn_ = true;
    uv_timer_start(&pressTimer_, onPress, kPressMs, kPressMs);
  }
  static void onPress(uv_timer_t* timer) {
    Server* s = static_cast<Server*>(timer->data);
    BufferBudget& mem = *s->mem_;
    if (mem.held <= mem.limit || s->closeRequested_) {
      s->pressOn_ = false;
      s->pressSeen_.clear();
      uv_timer_stop(timer);
      return;
    }
    std::unordered_map<Connection*, PressSeen> seen;
    std::vector<std::pair<size_t, Connection*>> stuck;
    const size_t free = s->heldFree();
    for (Connection* c : s->conns_) {
      const bool wrote = c->outMoved;
      c->outMoved = false;
      if (c->closing) continue;
      const size_t owes = s->owed(c);
      if (owes <= free) continue;
      PressSeen now;
      if (c->pendingWrites > 0) {
        const int64_t unsent = s->tKernelUnsent(c);
        now.out = s->tPendingBytes(c) + (unsent > 0 ? static_cast<size_t>(unsent) : 0);
      }
      const bool behindWindow = c->h2 != nullptr && c->h2->anyBlocked();
      if (c->h2 != nullptr) now.sent = c->h2->heldSent();
      const auto was = s->pressSeen_.find(c);
      const bool taken = was == s->pressSeen_.end() || now.sent != was->second.sent ||
                         now.out < was->second.out || (wrote && !behindWindow);
      if (!taken) {
        now.looks = static_cast<uint8_t>(was->second.looks + 1);
        if (now.looks >= 2) stuck.emplace_back(owes, c);
      }
      seen.emplace(c, now);
    }
#if defined(MORO_HTTP3)
    if (s->h3_ != nullptr) {
      // The same of QUIC connections, where taken is acknowledged.
      for (quic::Conn* q : s->h3_->connections()) {
        Connection* c = static_cast<Connection*>(q->front);
        const size_t owes = static_cast<size_t>(q->session->owed());
        if (owes <= free) continue;
        PressSeen now;
        now.sent = q->session->taken();
        const auto was = s->pressSeen_.find(c);
        if (was != s->pressSeen_.end() && was->second.sent == now.sent) {
          now.looks = static_cast<uint8_t>(was->second.looks + 1);
          if (now.looks >= 2) stuck.emplace_back(owes, c);
        }
        seen.emplace(c, now);
      }
    }
#endif
    s->pressSeen_.swap(seen);
    if (stuck.empty()) return;
    std::sort(stuck.begin(), stuck.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    for (const auto& [owes, c] : stuck) {
      if (mem.held <= mem.limit || s->closeRequested_) break;
      // Closing one runs application code (onAborted, a WebSocket's close),
      // which may have closed others of the list.
#if defined(MORO_HTTP3)
      // (One of QUIC's that is closed is still there to look at until the
      // next sweep.)
      if (c->proto == 3) {
        if (c->closing) continue;
        mem.evicted++;
        s->h3_->shut(h3Conn(c), h3::kExcessiveLoad);
        continue;
      }
#endif
      if (s->conns_.find(c) == s->conns_.end() || c->closing) continue;
      mem.evicted++;
      if (c->isWebSocket) s->wsGone(c);
      s->doClose(c);
    }
  }

  // Some of what a connection brought has been read (or the connection has
  // gone: SIZE_MAX). See "What a connection brings".
  MORO_NOINLINE void freshTaken(Connection* c, size_t n) {
    size_t k = n >= size_t{255} * 1024 ? 255 : (n + 1023) / 1024;
    if (k > c->freshKiB) k = c->freshKiB;
    c->freshKiB = static_cast<uint8_t>(c->freshKiB - k);
    const size_t bytes = k * 1024;
    mem_->fresh -= bytes < mem_->fresh ? bytes : mem_->fresh;
  }

  // ---- Socket budget ------------------------------------------------------
  //
  // What the buffer budget counts is what the engine has read. What it has
  // not read yet is in the kernel: every connection has a receive buffer
  // there, 128 KiB to begin with at Linux defaults, the peer decides how full
  // it is, and the memory is charged to the process's cgroup like its own.
  // A server reads a socket when its turn comes, so peers that send faster
  // than it reads keep those buffers full, and it is the number of
  // connections, not anything they are allowed to send, that decides how
  // much that is: 32,768 of them hold 4 GiB. Measured that way in a 4 GiB
  // container, 2.9 GiB of a 3.5 GiB peak was socket memory while the engine
  // and the runtime together held 0.5 GiB - and the kernel does not refuse
  // the next packet when the cgroup is full, it kills the process at its
  // next page fault.
  //
  // So the receive buffers of a thread's connections have a budget too: twice
  // its buffer budget (a quarter of the process's memory by default,
  // divided among the threads like the other). While the connections a
  // thread has fit in it with the system's buffer each, nothing is done and
  // no socket option is set: the kernel sizes each buffer itself, as it does
  // for any server. Past that, each connection's buffer is set (SO_RCVBUF)
  // to its part of the budget, the largest power of two that fits and never
  // below 16 KiB: at accept for a new connection, and for the ones already
  // open when the part has halved (at the accept that halved it) or at the
  // sweep. A buffer made smaller keeps what is in it; the peer is told of a
  // smaller window and sends less.
  //
  // What that costs is the speed of a body larger than the buffer, on a
  // crowded thread, from a peer whose segments are larger than the buffer -
  // which is a peer on the loopback interface (segments of 64 KiB) and no
  // other: a sender does not split a segment to fit a window, it waits for
  // its probe timer, and the body arrives a buffer at a time, five times a
  // second (1 MiB through 32 KiB buffers in 6.7 s, measured; at once through
  // 64 KiB or the system's own). Requests that fit the buffer, and peers on
  // a network (segments of 1.5 KiB), are served as before.
  //
  // A socket whose buffer has been set is no longer sized by the kernel, so
  // when the thread has room again its buffer is raised again at the sweep -
  // one step short of what fits, so that a count moving about a boundary
  // does not set every socket at every sweep - and with no crowd at all to
  // 128 KiB, where it stays for the rest of the connection.
  //
  // Linux only: it is where the memory is charged, and what SO_RCVBUF means
  // differs elsewhere. memoryBudget: Infinity turns this off with the rest.
  static constexpr size_t kSocketFactor = 2;
  static constexpr uint8_t kRcvExpMin = 14;   // 16 KiB
  static constexpr uint8_t kRcvExpOpen = 17;  // 128 KiB: the most a buffer is set to
#if defined(__linux__)
  // The receive buffer the system gives a TCP socket (tcp_rmem's middle
  // figure; the network namespace's own inside a container).
  static size_t systemRcvBuf() {
    static const size_t bytes = [] {
      size_t v = 131072;
      if (FILE* f = ::fopen("/proc/sys/net/ipv4/tcp_rmem", "re")) {
        unsigned long lo = 0, def = 0;
        if (::fscanf(f, "%lu %lu", &lo, &def) == 2 && def >= 4096) v = def;
        ::fclose(f);
      }
      return v;
    }();
    return bytes;
  }
  // The receive buffer a connection of the thread may have as it stands, as
  // a power of two; 0 while the system's own fits.
  static uint8_t rcvTarget(const BufferBudget& m) {
    if (m.conns <= m.roomy) return 0;
    const size_t each = m.sockets / m.conns;
    uint8_t e = kRcvExpMin;
    while (e < kRcvExpOpen && (size_t{2} << e) <= each) e++;
    return e;
  }
  int socketFd(Connection* c) {
    if (kind_ == TransportKind::Uring) return c->ring.fd;
    if (kind_ == TransportKind::Epoll) return c->ep.fd;
    uv_os_fd_t ofd;
    return uv_fileno(reinterpret_cast<uv_handle_t*>(&c->handle), &ofd) == 0 ? static_cast<int>(ofd) : -1;
  }
  void setRcv(Connection* c, uint8_t e) {
    const int fd = socketFd(c);
    if (fd < 0) return;
    const int half = static_cast<int>((size_t{1} << e) / 2);  // the kernel doubles what it is given
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &half, sizeof(half));
    c->rcvExp = e;
    mem_->resized++;
  }
  // Every connection of this server whose buffer is larger than 2^e, or the
  // system's own, is given 2^e.
  MORO_NOINLINE void fitSockets(uint8_t e) {
    rcvExp_ = e;
    for (Connection* c : conns_) {
      if (c->closing || (c->rcvExp != 0 && c->rcvExp <= e)) continue;
      setRcv(c, e);
    }
  }
  // The sweep's look at one socket whose buffer is not what the thread's
  // connections may have now (2^now; 0 with no crowd): made smaller when it
  // is larger than that or the system's own, raised when two steps of room
  // have opened - with no crowd, back to kRcvExpOpen.
  MORO_NOINLINE void refit(Connection* c, uint8_t now) {
    if (c->rcvExp == 0 || (now != 0 && c->rcvExp > now)) {
      setRcv(c, now);  // now != 0 here: rcvExp == 0 == now does not reach this
      return;
    }
    const uint8_t room = now == 0 ? kRcvExpOpen + 1 : now;
    if (c->rcvExp + 2 <= room) setRcv(c, room - 1);
  }
  // ---- What a connection brings ----
  //
  // A buffer set at accept bounds what arrives afterwards. What arrived
  // before is already there: a connection is established by the kernel, and
  // its peer can fill its receive buffer - the listener's, 128 KiB - while
  // it waits to be accepted. None of that is charged to the process until
  // accept() returns the socket, and then all of it is, at once. Accepting
  // is the cheapest thing a server does, so a loop with no time to read
  // still accepts a thousand connections a turn: 32,768 of them that had
  // each sent a 200 KB request were 3.5 GiB of socket memory within two
  // seconds on a server held to half a core, with 21,477 accepted, nothing
  // of theirs read yet, and the engine and the runtime at 0.4 GiB.
  //
  // So on a thread that is crowded (or, on epoll, behind), the engine asks an
  // accepted socket what it has waiting (FIONREAD) and counts it against the
  // thread until it has been read (BufferBudget::fresh, Connection::freshKiB).
  // A connection that brings more than kHeldFree when that count has reached
  // a quarter of the thread's socket budget is closed there and then - with
  // its bytes unread, which is a reset, and the one way the kernel gives the
  // memory back at once. One that brings kHeldFree or less is never refused
  // here, like a request of that size anywhere else: a health check gets in
  // through any flood. A thread that is neither crowded nor behind asks
  // nothing: no system call is added to an ordinary accept.
  static constexpr size_t kFreshPart = 4;
  MORO_NOINLINE bool freshRefuse(int fd, uint8_t* kib) {
    BufferBudget& m = *mem_;
    if (m.sockets == SIZE_MAX) return false;
    int n = 0;
    if (::ioctl(fd, FIONREAD, &n) != 0 || n <= static_cast<int>(kHeldFree)) return false;
    const size_t bytes = static_cast<size_t>(n);
    if (m.fresh + bytes > m.sockets / kFreshPart) {
      m.refused++;
      return true;
    }
    const size_t k = (bytes + 1023) / 1024;
    *kib = k > 255 ? 255 : static_cast<uint8_t>(k);
    return false;
  }
  // A connection accepted on a thread with more of them than fit.
  MORO_NOINLINE void crowded(Connection* c) {
    const uint8_t e = rcvTarget(*mem_);
    if (e == 0) return;
    if (rcvExp_ == 0 || e < rcvExp_) {
      fitSockets(e);  // c is among them
      return;
    }
    setRcv(c, e);
  }
#endif

  // What `c` holds in buffers for its peer (see above). A handful of loads:
  // capacities, which is what is allocated, not sizes.
  size_t heldBy(Connection* c) {
#if defined(MORO_HTTP3)
    if (c->proto == 3) return h3Memory(c);
#endif
    size_t n = c->pendingWrites > 0 ? tOutputHeld(c) : 0;
    if (c->h2 != nullptr) return n + c->h2->memory();
    if (c->isWebSocket) return n + (c->wsParser != nullptr ? c->wsParser->memory() : 0);
    const ReqState* rq = c->rq;
    if (rq == nullptr) return n;
    const auto heap = &HttpParser::heapOf;
    n += rq->parser.memory() + heap(rq->pending) + heap(rq->body) + heap(rq->corkBuf);
    if (c->stagedCount != 0) {
      for (const StagedRequest& sr : rq->staged) n += heap(sr.body);
    }
    return n;
  }
  // The two parts of that which decide what becomes of the connection, each
  // by what is in it, not by the storage around it. A buffer keeps the
  // capacity an earlier request grew it to - a pooled request state the
  // parser's input buffer and a body buffer, a WebSocket its reassembly
  // buffer - and counted by capacity a request of two kilobytes was refused
  // for the sixty its state had held before, and an idle WebSocket closed for
  // a message it had long delivered.
  //
  // arriving(): what the peer has sent of requests that no handler has been
  // given yet - the request being received, input kept behind a response in
  // flight, requests staged behind the active one, a WebSocket message being
  // reassembled, an HTTP/2 session's bodies in flight, header block and kept
  // input.
  size_t arriving(const Connection* c) const {
#if defined(MORO_HTTP3)
    if (c->proto == 3) return h3Session(c)->arriving() + h3Conn(c)->reorder.bytes();
#endif
    if (c->h2 != nullptr) return c->h2->arriving();
    if (c->isWebSocket) return c->wsParser != nullptr ? c->wsParser->arriving() : 0;
    const ReqState* rq = c->rq;
    if (rq == nullptr) return 0;
    size_t n = rq->parser.arriving() + rq->pending.size();
    if (c->stagedCount != 0) {
      for (const StagedRequest& sr : rq->staged) n += sr.body.size();
    }
    return n;
  }
  // owed(): the response bytes the peer has not taken - the transport's
  // write queue, and what HTTP/2 flow control holds back.
  size_t owed(Connection* c) {
#if defined(MORO_HTTP3)
    if (c->proto == 3) return static_cast<size_t>(h3Session(c)->owed());
#endif
    size_t n = c->pendingWrites > 0 ? tOutputHeld(c) : 0;
    if (c->h2 != nullptr) n += c->h2->heldBytes();
    return n;
  }
  // Brings the count for `c` up to date.
  void charge(Connection* c) {
    if (c->h2 != nullptr) c->h2->counted();
    const size_t now = c->closing ? 0 : heldBy(c);
    const size_t was = c->held;
    mem_->held += now - was;
    heldSum_ += now - was;
    c->held = now;
    c->counted = now != 0;
    if (mem_->held > mem_->limit && !pressOn_ && mem_->held / kPressAt > mem_->limit) [[unlikely]] pressStart();
  }
  // Where a connection's read ends, on a clean stack: a connection whose
  // requests still arriving do not fit is the one that goes. That is decided
  // by its request side alone:
  //  - What it has sent and no handler has yet (arriving) is within
  //    kHeldFree: never refused, however full the thread is.
  //  - The thread is over its share without counting the response bytes this
  //    connection is owed: refused. Counting them, a response larger than
  //    the share would have its own connection closed for the next request
  //    pipelined behind it.
  // Response bytes are never a reason to close here, whatever their size:
  // when they are queued nothing says whether the peer is reading them, and
  // a response to a peer that is reading must arrive as it did before there
  // was a budget. They are counted, they are what makes a thread short, and
  // the connection that is owed them and takes none goes at the sweep (the
  // stall rule, onSweep).
  // Not a request a handler has just been given, with nothing queued for its
  // peer: what it holds is the application's now, about to be answered and
  // released, and closing it would throw that work away to free memory the
  // answer frees anyway.
  MORO_NOINLINE void account(Connection* c) {
    charge(c);
    if (mem_->held <= mem_->limit || c->closing) return;
    if (c->active && c->pendingWrites == 0 && c->h2 == nullptr && !c->isWebSocket) return;
    if (arriving(c) <= kHeldFree) return;
    const size_t mine = owed(c);
    if (mem_->held - (mine < c->held ? mine : c->held) <= mem_->limit) return;
    shed(c);
  }
  // The same count from anywhere - inside a write the application is making,
  // a write that completed. Nothing is decided here: what grows in a write
  // is response bytes.
  MORO_NOINLINE void noteHeld(Connection* c) { charge(c); }
  // The connection holds nothing any more (it came to rest, or is closing).
  MORO_NOINLINE void release(Connection* c) {
    mem_->held -= c->held;
    heldSum_ -= c->held;
    c->held = 0;
    c->counted = 0;
  }
  // The end of a read, for the budget, of a connection the read did not
  // leave at rest. (One it did has nothing counted - rest() released it -
  // and costs nothing here: that is every request answered within its
  // read.) Counting a connection is a walk over its buffers, and most reads
  // that end with a connection awake have changed nothing in them: a request
  // without a body that a handler will answer later, a last response gone
  // out and the peer's FIN awaited, an HTTP/2 frame acted on where it was
  // read. So the walk is taken only when there is something for it to find:
  //  - HTTP/1 (holdsHttp1): bytes the peer has sent that are still with the
  //    engine - a request partly received or pipelined behind another, a
  //    body, staged requests - or bytes queued for it, or a count from
  //    before that may no longer be true. A connection whose input is over
  //    has only the last two.
  //  - HTTP/2: the session says when one of the figures its count is made of
  //    has moved since it was last counted (h2::Session::moved).
  //  - A WebSocket, and a connection with no request state: as before, when
  //    it has a state or a count.
  // What this leaves uncounted until the sweep counts everything is the
  // capacity a request state brought with it from the pool: storage the
  // engine keeps, bounded there (kRqKeepBytes), and nothing a peer has put
  // in it.
  MORO_ALWAYS_INLINE bool holdsHttp1(const Connection* c, const ReqState* rq) const {
    if (c->inputClosed) return c->held != 0;
    return c->held != 0 || c->pendingWrites != 0 || c->stagedCount != 0 || !rq->body.empty() ||
           !rq->pending.empty() || !rq->parser.idle();
  }
  MORO_ALWAYS_INLINE void settleHttp1(Connection* c) {
    const ReqState* rq = c->rq;
    if (rq == nullptr) {
      if (c->held != 0) [[unlikely]] account(c);
      return;
    }
    if (holdsHttp1(c, rq)) [[unlikely]] account(c);
  }
  MORO_ALWAYS_INLINE void settleHeld(Connection* c) {
    if (c->h2 != nullptr) {
      if (c->h2->moved()) [[unlikely]] account(c);
      return;
    }
    if (c->isWebSocket) {
      if (c->rq != nullptr || c->held != 0) account(c);
      return;
    }
    settleHttp1(c);
  }

  // Close `c` for what it holds (clean stack only). An HTTP/1 request still
  // arriving, with no response of this connection in front of the answer, is
  // told 503 and its buffers go at once: the connection then lingers as
  // after any error response, holding nothing. Everything else has either a
  // protocol's own way of saying it (1013, GOAWAY) or nobody reading.
  void shed(Connection* c) {
    if (c->closing) return;
    mem_->shed++;
#if defined(MORO_HTTP3)
    if (c->proto == 3) return h3_->shut(h3Conn(c), h3::kExcessiveLoad);
#endif
    if (c->isWebSocket) {
      if (c->wsClosing || (c->pendingWrites > 0 && tOutputHeld(c) > kHeldFree)) {
        wsGone(c);
        abortConnection(c);
        return;
      }
      if (c->wsParser != nullptr) c->wsParser->abandon();
      wsClose(c, 1013, "", 0);
      charge(c);
      return;
    }
    const bool answerable =
        c->h2 == nullptr && c->h2Parent == nullptr && c->proto == 1 && c->rq != nullptr && !c->active &&
        !c->responseStarted && c->pendingWrites == 0 && c->stagedCount == 0 && !c->aheadComplete &&
        !c->undelivered && !c->corked && !c->inputClosed && (c->tls == nullptr || c->tls->handshakeDone());
    if (!answerable) {
      doClose(c);
      return;
    }
    sendErrorAndClose(c, 503);
    if (c->closing || c->rq == nullptr) return;
    c->rq->parser.abandon();
    std::string().swap(c->rq->pending);
    charge(c);
  }

  // Transport-neutral tail of accepting a connection: protocol state, TLS
  // session, registry. The caller then starts reads its own way.
  void attachConnection(Connection* c) {
    // No request state yet: the first bytes take it (wake).
    if (tlsEnabled_) c->tls = new TlsSession(tlsCtx_.ctx());
    conns_.insert(c);
    c->resting = true;
    resting_++;
    mem_->conns++;
#if defined(__linux__)
    if (mem_->conns > mem_->roomy) [[unlikely]] crowded(c);
#endif
  }

  static void onAlloc(uv_handle_t* handle, size_t suggested, uv_buf_t* buf) {
#if defined(_WIN32)
    // IOCP holds the buffer in an outstanding overlapped read, so it must be
    // per-connection. new[] not std::string::resize: resize value-initializes,
    // and the memset made all 64 KiB resident for every connection.
    Connection* c = static_cast<Connection*>(handle->data);
    if (c->readBufSize < suggested) {
      c->readBuf.reset(new char[suggested]);
      c->readBufSize = suggested;
    }
    buf->base = c->readBuf.get();
    buf->len = static_cast<unsigned>(c->readBufSize);
#else
    // One receive buffer per loop thread, shared by every connection. Safe on
    // POSIX: libuv calls alloc_cb immediately before the synchronous read and
    // the bytes are fully consumed before the next alloc - the parser/pending
    // copy what they keep, and the WS parser's in-place unmasking finishes
    // inside the same read callback (see dispatchPlaintext). Uninitialized on
    // purpose: only pages the kernel actually fills become resident, and the
    // O(connections) x 64 KiB zero-filled footprint collapses to O(1).
    Server* s = static_cast<Connection*>(handle->data)->server;
    if (s->readBufSize_ < suggested) {
      // No buffer yet - or the last read was a full one (onRead), which
      // shows here as a buffer of no size: nothing is added to the path of
      // an ordinary read. One read per stream per loop turn: libuv reads a
      // stream again at once whenever a read filled its buffer, up to 32
      // times - two megabytes of one peer's input, each small frame of it a
      // call into the application, with every timer and every other
      // connection waiting behind it. So that second request is declined (no
      // buffer; libuv reports UV_ENOBUFS to onRead and leaves the stream as
      // it is): the bytes stay in the socket and are reported again on the
      // next turn, which is how the epoll transport reads.
      if (s->uvDeclined_) {
        const bool again = s->uvDeclined_ == static_cast<Connection*>(handle->data);
        s->uvDeclined_ = nullptr;
        s->readBufSize_ = s->uvReadBufKept_;
        if (again) {
          buf->base = nullptr;
          buf->len = 0;
          return;
        }
      }
      if (s->readBufSize_ < suggested) {
        s->readBuf_.reset(new char[suggested]);
        s->readBufSize_ = suggested;
      }
    }
    // (A handler turns the loop: the read that it was called from is not
    // through with the buffer. This one gets its own, and onRead frees it.)
    buf->base = s->calls_ != 0 ? new char[s->readBufSize_] : s->readBuf_.get();
    buf->len = static_cast<unsigned>(s->readBufSize_);
#endif
  }

  // Something was read from `c`: it is counted, once an interval, among the
  // connections that bring this server its work ("Handing connections
  // over"), and on the libuv transport the read is also what finds an
  // interval over (handDue).
  MORO_ALWAYS_INLINE void handMark(Connection* c) {
    if (c->handSeen != handTick_) {
      c->handSeen = handTick_;
      handActive_++;
    }
#if !defined(_WIN32)
    handDue();
#endif
  }

  static void onRead(uv_stream_t* handle, ssize_t nread, const uv_buf_t* buf) {
    Connection* c = static_cast<Connection*>(handle->data);
    Server* s = c->server;
#if !defined(_WIN32)
    const std::unique_ptr<char[]> own(s->calls_ != 0 ? buf->base : nullptr);  // (onAlloc)
    if (own != nullptr) [[unlikely]] s->inside_ = true;
#endif
    if (nread < 0) {
#if !defined(_WIN32)
      if (nread == UV_ENOBUFS) return;  // the read onAlloc declined: nothing was read, nothing is wrong
#endif
      s->onTransportEof(c);
      return;
    }
    if (nread == 0) return;
    if (nread >= static_cast<ssize_t>(kUvReadBound)) {
      s->onFullRead(c, buf->base, static_cast<size_t>(nread));
      return;
    }
    // The protocol is chosen here, where no frame has been set up yet, and
    // each of the plaintext ones is a function of its own: what an HTTP/1
    // request pays on its way in does not depend on the others. (Behind
    // onTransportData they share one function with HTTP/1, and each adds to
    // it - registers to save for the WebSocket and HTTP/2 paths, the frame
    // of the TLS output buffer - by as much as the build's profile makes of
    // them; on this transport nothing else absorbs that.)
    if (c->tls) {
      s->onTransportData(c, buf->base, static_cast<size_t>(nread));
      return;
    }
    if (c->isWebSocket) {
      s->onWebSocketRead(c, buf->base, static_cast<size_t>(nread));
      return;
    }
    s->onPlainRead(c, buf->base, static_cast<size_t>(nread));
  }

  // A plaintext read that is not a WebSocket's: what onTransportData does
  // with it, HTTP/1 first.
  MORO_NOINLINE void onPlainRead(Connection* c, char* base, size_t nread) {
    if (c->inputClosed) return;
    c->idleTicks = 0;
    c->stallTicks = 0;
    handMark(c);
    if (!restQueue_.empty()) drainRest();
    wake(c);
    reading_ = c;
    if (c->proto != 1) {
      // HTTP/2, or a connection whose first bytes have yet to say which
      // (h2Decide) - unless HTTP/2 is off, which settles it here.
      if (c->proto != 0 || limits_.http2.enabled) {
        onOtherProtocol(c, base, nread);
        reading_ = nullptr;
        if (!rest(c)) settleHeld(c);
        return;
      }
      c->proto = 1;
    }
    dispatchHttp1(c, base, nread);
    reading_ = nullptr;
    if (!rest(c)) settleHttp1(c);
  }
  MORO_NOINLINE void onOtherProtocol(Connection* c, char* base, size_t nread) {
    dispatchPlaintext(c, base, nread);
  }
  // ... and a plaintext WebSocket's.
  MORO_NOINLINE void onWebSocketRead(Connection* c, char* base, size_t nread) {
    if (c->inputClosed) return;
    c->idleTicks = 0;
    c->stallTicks = 0;
    feedWebSocket(c, base, nread);
    if (c->rq != nullptr || c->held != 0) account(c);
  }

  // The libuv transport's share of a loop turn for one stream: one read of
  // this size (libuv asks for 64 KiB). libuv follows a read that filled the
  // buffer with another at once, up to 32 times, and there are two ways of
  // not having it:
  //  - POSIX: its request for the next buffer is declined (onAlloc). Nothing
  //    is added to the stream's state; the bytes stay in the socket and are
  //    reported on the next turn.
  //  - Windows: the stream stops reading (uv_read_stop ends libuv's loop over
  //    it and leaves no read queued) and is started again from an idle handle
  //    (onUvResume), so that its next read comes after the loop has been
  //    round to its timers. Declining a buffer there would lean on how
  //    libuv's IOCP code happens to queue its reads; stopping and starting is
  //    its documented interface.
  // The second way works everywhere, and MORO_ENGINE_TEST_UV_READ_RESTART=1
  // (read once; for tests) selects it on POSIX too, so that what Windows runs
  // is run where the suites are.
  static constexpr size_t kUvReadBound = 64 * 1024;
  static bool uvBoundByRestart() {
#if defined(_WIN32)
    return true;
#else
    static const bool on = [] {
      const char* e = std::getenv("MORO_ENGINE_TEST_UV_READ_RESTART");
      return e && *e && *e != '0';
    }();
    return on;
#endif
  }
  MORO_NOINLINE void onFullRead(Connection* c, char* base, size_t nread) {
    if (uvBoundByRestart()) {
      uvStopReading(c);
    } else {
#if !defined(_WIN32)
      if (!uvDeclined_) {
        uvReadBufKept_ = readBufSize_;
        readBufSize_ = 0;
      }
      uvDeclined_ = c;
#endif
    }
    onTransportData(c, base, nread);
  }
#if !defined(_WIN32)
  Connection* uvDeclined_ = nullptr;  // the stream whose next buffer request is declined
  size_t uvReadBufKept_ = 0;          // readBufSize_, which reads 0 meanwhile
#endif

  // Stop the stream for the rest of this turn. Before its bytes are
  // dispatched: whatever the dispatch does to the connection - close it,
  // upgrade it, close the server - finds a stream that is simply not reading.
  void uvStopReading(Connection* c) {
    uv_read_stop(reinterpret_cast<uv_stream_t*>(&c->handle));
    if (closeRequested_) return;  // (being torn down: nothing is started again)
    uvStopped_.push_back(c);
    if (!uvResumeInit_) {
      uvResume_.data = this;
      uv_idle_init(loop_, &uvResume_);
      uvResumeInit_ = true;
      liveHandles_++;  // balanced by onServerHandleClosed (close())
    }
    // An idle handle, active only while a stream is stopped. It has to be
    // one: a loop with an idle handle does not wait in its poll, and with a
    // stream stopped it must not. On Windows libuv runs a read callback from
    // the completions it works through before the poll, as well as after it;
    // a stream stopped there, with a handle of any other kind to start it
    // again, sat behind a poll that waited for the next timer or for some
    // other socket - 64 KiB of a large upload per wake-up. (It is also what
    // keeps the loop alive for that long: a stopped stream holds no
    // reference of its own.)
    if (!uvResumeOn_) {
      uvResumeOn_ = true;
      uv_idle_start(&uvResume_, onUvResume);
    }
  }

  // The idle phase after streams were stopped (the same loop turn on
  // Windows when the read came before the poll, the next turn otherwise):
  // each is started again unless it has been closed meanwhile. A closed
  // connection has left conns_ (doClose) and is not touched, freed or not;
  // an address that has since become a newer connection's names a stream
  // that is reading already (UV_EALREADY). A stream that cannot be started
  // again is ended like one whose read failed: none is left stopped.
  static void onUvResume(uv_idle_t* h) {
    Server* s = static_cast<Server*>(h->data);
    s->uvResumeOn_ = false;
    uv_idle_stop(&s->uvResume_);
    std::vector<Connection*> list;
    list.swap(s->uvStopped_);
    for (Connection* c : list) {
      if (s->conns_.count(c) == 0) continue;
      uv_stream_t* stream = reinterpret_cast<uv_stream_t*>(&c->handle);
      if (uv_is_closing(reinterpret_cast<uv_handle_t*>(stream))) continue;
      const int r = uv_read_start(stream, onAlloc, onRead);
      if (r != 0 && r != UV_EALREADY) s->onTransportEof(c);
    }
  }

  // EOF or a read error on the transport: notify an in-flight request / WS
  // exactly once, then tear the connection down. A request that was awaiting
  // its response is aborted by the teardown itself (doClose), which tells JS
  // once the request has been released; told from here, ahead of it, a
  // notification delivered in place (MORO_ENGINE_NOTIFY=sync) reached a
  // handler whose request still looked alive.
  void onTransportEof(Connection* c) {
    if (c->isWebSocket) wsGone(c);
    abortConnection(c);
  }

  // The peer of a WebSocket is gone without a closing handshake (EOF, a
  // read error, a TLS failure): JS is told once, with 1006 (abnormal
  // closure, §7.1.5). wsClosing is set BEFORE the callback: a wsClose()
  // made from inside it must find the socket already closing and return
  // (set afterwards, it would pass wsClose's guard and fire onWsClose a
  // second time), and wsSend() from inside it must report false. The socket
  // stays registered until the callback has returned, so wsGetHeaders() and
  // the other accessors still answer inside it.
  void wsGone(Connection* c) {
    if (!c->wsClosing) {
      c->wsClosing = true;
      if (cb_.onWsClose) {
        const Calling js(this);
        cb_.onWsClose(cb_.user, c, 1006);
      }
    }
    globalWebSockets().erase(c->wsId);
  }

  // Bytes arrived on the transport (a uv read, or an io_uring recv into a
  // provided buffer). The buffer is consumed before this returns - the
  // parser/pending/TLS/WS layers copy what they keep (see onAlloc).
  void onTransportData(Connection* c, char* base, size_t nread) {
    if (c->freshKiB != 0) [[unlikely]] freshTaken(c, nread);
    if (c->inputClosed) {
#if defined(__linux__)
      if (kind_ == TransportKind::Epoll) epollDiscard(c, nread);
#endif
      return;
    }
    if (!restQueue_.empty()) drainRest();
    wake(c);
    reading_ = c;
    transportData(c, base, nread);
    reading_ = nullptr;
    if (!rest(c)) settleHeld(c);
  }
  MORO_ALWAYS_INLINE void transportData(Connection* c, char* base, size_t nread) {
    Server* s = this;
    // Lingering close: the exchange is over and our FIN is out; whatever the
    // peer still writes (typically a request it sent before seeing the FIN)
    // is read and dropped so the kernel never answers it with a RST. The
    // peer's own FIN (onTransportEof) or kLingerMs ends the connection.
    // The same goes for a connection whose request was rejected, from the
    // moment the error response is written or queued (inputClosed covers
    // both): the parser stopped at the error, and nothing sent behind a
    // rejected request is read.
    if (c->inputClosed) return;
    c->idleTicks = 0;  // activity: reset the idle sweep counter
    c->stallTicks = 0;
    handMark(c);

    if (c->tls) {
      // Ciphertext: pump through the TLS transform; decrypted bytes re-enter the exact plaintext path below via dispatchPlaintext. Outbound ciphertext (handshake flights, key updates, alerts) must go to the wire even when the pump reports failure.
      std::string cipherOut;
      bool ok = c->tls->onCiphertext(
          base, nread,
          [&](const char* d, size_t n) {
            // Handshake output ahead of this plaintext (the session tickets
            // TLS 1.3 sends right after the handshake, when the request rode
            // in with the client's Finished) goes out before the dispatch
            // can answer: records are sequenced, and a response written
            // first would arrive at the peer out of order.
            if (!cipherOut.empty() && !c->closing) {
              std::string flight;
              flight.swap(cipherOut);
              s->tlsAnswer(c, std::move(flight));
            }
            if (c->closing) return;
#if defined(__linux__)
            // What an earlier record of this read was answered with goes
            // before the handlers of this one run.
            s->heldFirst(c);
#endif
            s->dispatchPlaintext(c, d, n);
          },
          cipherOut);
      if (!c->closing && !cipherOut.empty())
        s->tlsAnswer(c, std::move(cipherOut));
      if (!ok && !c->closing) {
        // Fatal TLS error or clean close_notify: same bookkeeping as EOF - notify an in-flight request/WS exactly once, then tear down.
        if (c->isWebSocket) s->wsGone(c);
        s->abortConnection(c);
      }
      return;
    }
    s->dispatchPlaintext(c, base, nread);
  }

  // What the TLS library wrote while reading (handshake flights, and after
  // the handshake its answers to the peer's own records: a KeyUpdate for each
  // KeyUpdate that asks for one, an alert for each renegotiation request it
  // refuses). The peer decides how many of those there are, and a peer that
  // sends them without reading would have every answer queued behind the
  // last, a byte held here for each byte it sends. So what it has left
  // unread of them is bounded: a client that reads never comes near the
  // bound (an answer is a few dozen bytes), and one that does not is closed
  // at it. May tear the connection down.
  static constexpr size_t kTlsAnswerBacklog = 256 * 1024;
  void tlsAnswer(Connection* c, std::string&& out) {
    const bool drained = c->pendingWrites == 0;
    const size_t n = out.size();
    transportWrite(c, std::move(out), /*terminal=*/false);
    if (c->closing || c->pendingWrites == 0) return;
    // With nothing queued before it, what is queued now is the part of this
    // write the socket did not take.
    size_t& queued = c->tls->answerQueued;
    queued = drained ? tPendingBytes(c) : queued + n;
    if (queued > kTlsAnswerBacklog) {
      // The same bookkeeping as a failed read: JS is told once.
      if (c->isWebSocket) wsGone(c);
      abortConnection(c);
    }
  }

  // Plaintext ingestion - identical for direct TCP reads and decrypted TLS records. May tear the connection down (doClose sets c->closing; the Connection object itself stays alive until uv's close callback).
  void dispatchPlaintext(Connection* c, const char* data, size_t len) {
    if (c->proto != 1) {
      if (c->proto == 2) {
        h2Feed(c, data, len);
        return;
      }
      if (!h2Decide(c, data, len)) return;  // HTTP/2 took the bytes, or more are needed to tell
    }
    if (c->isWebSocket) {
      // Zero-copy WS receive: the parser unmasks complete frames IN PLACE in
      // this buffer, so feedWebSocket takes mutable bytes. The const here is
      // only an artifact of this shared signature — both actual sources are
      // mutable storage we own: the loop's shared receive buffer for
      // plaintext reads (onAlloc hands it to uv_read; per-connection on
      // win32) and TlsSession::onCiphertext's local
      // decrypt scratch (a stack buffer) for TLS. Neither is reused until
      // the next uv_read / TLS record, after consume() has returned.
      feedWebSocket(c, const_cast<char*>(data), len);
      return;
    }
    dispatchHttp1(c, data, len);
  }

  // HTTP/1 input: the rest of dispatchPlaintext, and what the libuv
  // transport hands a plaintext HTTP/1 read to directly (onPlainRead).
  // Always inline: it is part of dispatchPlaintext as it was before it had a
  // name of its own. Buffered while a response is in flight ...
  MORO_ALWAYS_INLINE void dispatchHttp1(Connection* c, const char* data, size_t len) {
    // ... or responses already given are waiting on the peer (outHeld, or a
    // queue found over the mark now): the same buffering, until the write
    // queue drains (resumeHeld). outHeld is only ever set while writes are
    // pending, so a connection with nothing queued pays one field read here.
    if (c->active || (c->pendingWrites > 0 && (c->outHeld || holdForOutput(c)))) {
      // A response is in flight; buffer bytes for after it completes. Cap the buffer so a client can't pipeline unbounded requests and exhaust memory while we're busy (the parser enforces per-request limits, but this bounds the not-yet-parsed backlog). A response is already in flight, so we can't inject an error status - hard-close the flood.
      // The cap is on everything received and not yet dispatched: `pending`
      // and the input the parser still holds behind the requests it has
      // handed over. Each time dispatch resumes, `pending` moves into the
      // parser, and one request (or one write queue's worth) is taken out of
      // it; counting `pending` alone let a peer add another maxPendingBytes
      // per response for as long as it liked.
      if (c->rq->pending.size() + c->rq->parser.leftover().size() + len > maxPending_) {
        doClose(c);
        return;
      }
      c->rq->pending.append(data, len);
      return;
    }
    // Nothing queued on the connection in either direction and the parser
    // idle: the fast lane (parsed in place, an engine route answered from
    // its cache) or, failing that, the same dispatch as below with the
    // parse it already did.
    if (!c->tls && !c->closing && c->stagedCount == 0 && !c->aheadComplete &&
        c->pendingWrites == 0 && c->rq->corkBuf.empty() && c->rq->parser.idle() && hasEngineRoutes()) {
      fastLane(c, data, len);
      return;
    }
    ParseStatus st = c->rq->parser.parse(data, len);
    dispatchBatch(c, st);
  }

  // `data` is mutable: the parser's zero-copy fast path unmasks complete
  // single-frame messages in place and the onWsMessage payload may be a view
  // into it. That view stays valid across everything the JS callback can do
  // (wsSend/wsClose/doClose write to other buffers; nothing re-enters a read)
  // because reads are sequential on the loop: the read buffer is not touched
  // again until the next uv_read/TLS record, after consume() returns.
  void feedWebSocket(Connection* c, char* data, size_t len) {
    if (c->wsClosing || !c->wsParser) return;
    if (calls_ != 0 && !c->wsParser->ready()) [[unlikely]] return wsKeep(c, data, len);
    // The binding, when it asks for it, wraps the whole read in the scopes
    // a JS call needs and calls feedWebSocketFrames from inside.
    if (cb_.onWsRead) {
      {
        const Calling js(this);
        cb_.onWsRead(cb_.user, c, data, len);
      }
      if (!c->rq->pending.empty()) [[unlikely]] wsTakeKept(c);
      return;
    }
    feedWebSocketFrames(c, data, len);
  }
  // A message handler turns the event loop, and its own client has sent more
  // meanwhile, behind frames of the read that it was called from. Kept for when
  // those have been delivered. (As much as a connection may have waiting, and
  // one message: a client that sends more than that is cut off.)
  MORO_NOINLINE void wsKeep(Connection* c, const char* data, size_t len) {
    if (c->rq->pending.size() + len > maxPending_ + limits_.wsMaxMessageSize) return doClose(c);
    c->rq->pending.append(data, len);
  }
  MORO_NOINLINE void wsTakeKept(Connection* c) {
    while (!c->closing && !c->wsClosing && !c->rq->pending.empty()) {
      std::string more;
      more.swap(c->rq->pending);
      const Calling js(this);
      cb_.onWsRead(cb_.user, c, more.data(), more.size());
    }
    c->rq->pending.clear();
  }

  // The frames of one read, each delivered through the callbacks. Called
  // from feedWebSocket, or from the binding's onWsRead (see ServerCallbacks),
  // which is why it is public.
  //
  // Messages handed over together. Entering JavaScript for a message costs
  // more than all else that is done for a short one, so the short messages of
  // a read are kept (onWsMessage's `keep`) and handed over in one call
  // (onWsFlush). Nobody can tell: what is kept is due before anything else of
  // the read happens that the application or the peer could notice - a Pong,
  // a Close, a message that is not kept, the failure of the connection - and
  // when the read is through, so every callback and every byte written comes
  // in the order it would have come in one by one. The callee calls the
  // application once for each and stops where the connection is closed
  // (which it learns from onWsClose), as the check below does for one that is
  // delivered by itself. A message with nothing behind it in the read is
  // delivered where it is.
 public:
  // At most so many messages are kept, none of them longer than this: for a
  // longer one the call is no part of the cost worth saving, and what is kept
  // is memory that nothing can release before its turn has come.
  static constexpr uint32_t kWsKeep = 64;
  static constexpr size_t kWsKeepBytes = 4096;
  void feedWebSocketFrames(Connection* c, char* data, size_t len) {
    if (c->wsClosing || !c->wsParser) return;
    // Corked for the whole read: every reply this buffer provokes - the echo
    // of each frame of a pipelined batch, a Pong, a Close - accumulates in
    // corkBuf and leaves in ONE write once consume() returns, where it used
    // to be one send() per frame (sixteen frames in a segment, sixteen
    // syscalls). The replies keep their order; the Close frame of a batch
    // sets batchClose through completeCorkedResponse exactly as a
    // Connection: close response does inside an HTTP batch, and the tail
    // below closes the socket once the flush is out. Nested inside an HTTP
    // dispatch loop (frames that arrived with the upgrade request, fed from
    // upgradeToWebSocket) the enclosing loop's own tail flushes and closes.
    const bool outerCorked = c->corked;
    if (!outerCorked) {
      c->corked = true;
      c->batchClose = false;
    }
    // Set when an inbound message fails inflate/UTF-8 (RFC 7692/6455): the parser itself succeeds, so surface the close code out-of-band.
    uint16_t pmdFail = 0;
    uint32_t kept = 0;
    const auto handOver = [&] {
      if (kept == 0) return;
      const Connection* const outer = wsHanding_;  // a handler may bring about the read of another socket
      if (kept > 1) {
        wsHanding_ = c;
        c->wsParser->handing(true);
      }
      kept = 0;
      cb_.onWsFlush(cb_.user, c);
      wsHanding_ = outer;
      c->wsParser->handing(false);
    };
    const auto deliver = [&](const char* message, size_t n, bool isBinary) {
      const bool keep = cb_.onWsFlush != nullptr && n <= kWsKeepBytes && (kept != 0 || c->wsParser->moreInRead());
      if (!keep && kept != 0) {
        handOver();
        if (c->wsClosing || c->closing) return;  // by a handler: this one is not delivered (see below)
      }
      cb_.onWsMessage(cb_.user, c, message, n, isBinary, keep);
      if (keep && ++kept == kWsKeep) handOver();
    };
    bool ok = c->wsParser->consume(
        reinterpret_cast<uint8_t*>(data), len,
        [&](std::string_view payload, bool isBinary, bool compressed) {
          // Stop delivering once the connection is closing: JS may call
          // wsClose() from inside onWsMessage (which sets wsClosing, fires
          // onWsClose, and erases the wsId), yet consume() keeps handing us the
          // remaining complete frames already in this read buffer - delivering
          // them would fire onWsMessage on a closed/gone socket. The control
          // path already guards Ping this way; mirror it here.
          // The same once a message of this read has failed to inflate: the
          // connection is about to be failed for it (below), and the frames
          // behind it in the buffer are not delivered.
          if (c->wsClosing || c->closing || pmdFail) return;
          if (compressed && c->pmd) {
            // Inflate (hard output cap = zip-bomb defense), then UTF-8-validate text post-inflate (the parser skipped it for compressed frames).
            std::string inflated;
            if (!c->pmd->inflateMessage(payload, inflated)) {
              // §7.4.1: 1009 for a message too big to process (past the
              // decompressed cap), 1007 for data that is not consistent with
              // the type of the message - here, bytes that are not a deflate
              // stream.
              pmdFail = c->pmd->inflateOverCap() ? 1009 : 1007;
              return;
            }
            // The validator the parser runs over uncompressed text (ASCII by
            // the word), not the byte-at-a-time check kept for close reasons.
            if (!isBinary) {
              Utf8Validator utf8;
              if (!utf8.accept(inflated) || !utf8.complete()) {
                pmdFail = 1007;  // invalid UTF-8 after inflate
                return;
              }
            }
            if (cb_.onWsMessage) deliver(inflated.data(), inflated.size(), isBinary);
            return;
          }
          if (cb_.onWsMessage) deliver(payload.data(), payload.size(), isBinary);
        },
        [&](WsOpcode op, std::string_view payload) {
          if (op != WsOpcode::Pong) handOver();
          switch (op) {
            case WsOpcode::Ping: {
              if (c->wsClosing) break;
              // Respond with Pong echoing the payload (§5.5.2/§5.5.3)
              std::string out;
              encodeFrame(out, WsOpcode::Pong, payload);
              writeOut(c, std::move(out), /*terminal=*/false);
              // Bound the outgoing queue: a peer flooding Pings while never reading our Pongs would otherwise grow libuv's write buffer without limit (OOM). Shed it, same as wsSend's backpressure cap.
              size_t q = tPendingBytes(c) + c->rq->corkBuf.size() + tlsGatheredBytes(c);
              if (limits_.wsBackpressureLimit && q > limits_.wsBackpressureLimit)
                wsClose(c, 1013, "", 0);
              break;
            }
            case WsOpcode::Pong:
              break;  // unsolicited pong allowed (§5.5.3)
            case WsOpcode::Close: {
              // Fire onWsClose + echo exactly once (guard against two Close frames arriving in a single read).
              if (!c->wsClosing) {
                c->wsClosing = true;
                uint16_t code = parseCloseCode(payload);
                if (cb_.onWsClose) cb_.onWsClose(cb_.user, c, code);
                std::string out;
                encodeFrame(out, WsOpcode::Close, payload);  // echo (§5.5.1)
                c->reqKeepAlive = false;
                globalWebSockets().erase(c->wsId);
                writeOut(c, std::move(out), /*terminal=*/true);
              }
              break;
            }
            default:
              break;
          }
        },
        [&](std::string& message, bool isBinary, bool compressed) {
          // A binary message that was buffered here, in memory the parser
          // would release once it is delivered (capacity over its 16 KiB
          // watermark): the application is given that memory instead of a
          // copy of it. Not when much of it is unused (a message grown
          // fragment by fragment): that would stay allocated behind the
          // bytes for as long as the application keeps them.
          if (!isBinary || compressed || !cb_.onWsBinaryOwned || message.capacity() <= kWsTakeMessage ||
              message.capacity() - message.size() > message.size() / 8) {
            return false;
          }
          handOver();
          if (c->wsClosing || c->closing || pmdFail) return true;  // not delivered (see above)
          cb_.onWsBinaryOwned(cb_.user, c, message);
          return true;
        });
    handOver();
    if (!ok) {
      // Protocol failure: fail the connection WITH a Close frame first (§7.1.7 SHOULD) carrying the parser's failure code - 1009 for an oversized message, 1007 for invalid UTF-8, 1002 otherwise. wsClose sets wsClosing, fires onWsClose once, erases the ws registry entry, and terminal-writes the Close frame - the flush-then-close machinery (finishResponse -> !reqKeepAlive -> closeAfterResponse) ends the TCP connection once it drains. The parser's failed latch plus the wsClosing early-return above stop any already-buffered bytes from being re-fed. If wsClosing was already set (violation raced a close handshake in flight) this is a no-op and the pending terminal write finishes the job.
      wsClose(c, c->wsParser->failCode(), "", 0);
    } else if (pmdFail && !c->wsClosing) {
      // Inflate/UTF-8 failure on a compressed message: close with the RFC 7692/6455 code (1009 too big, 1007 not a deflate stream or bad UTF-8) via the same flush-then-close machinery as a parser failure.
      wsClose(c, pmdFail, "", 0);
    }
    if (outerCorked) return;  // the enclosing dispatch loop flushes and closes
    c->corked = false;
    if (c->closing) return;   // torn down mid-batch: whatever was corked is moot
    flushTail(c);
    if (c->batchClose && !c->closing) {
      if (c->pendingWrites == 0) closeAfterResponse(c);
      else c->closeAfterFlush = true;
    }
  }

 private:
  void handleParse(Connection* c, ParseStatus st) {
    if (c->closing) return;

    // An engine-answered route on a complete request: framed straight from
    // the parser, ahead of the Expect scan (a 100 may be omitted once the
    // body has been received, RFC 9110 §10.1.1).
    if (st == ParseStatus::Complete && !c->active && !c->tls && hasEngineRoutes() &&
        answerFromParser(c))
      return;
    if (st == ParseStatus::Complete && c->rq->parser.light()) {
      // The route hook said "engine route" when this request's line was
      // parsed, so its headers were never stored, and the route is no longer
      // there: the application took it out of the tables before the rest of
      // the head arrived. Fail loudly, never hand JS a request without its
      // headers.
      sendErrorAndClose(c, 500);
      return;
    }

    // Answer Expect: 100-continue before the (already fully-buffered) body - the parser reads the whole body before Complete, so on NeedMore with the head parsed we know a body is pending.
    if (!c->sentContinue && c->rq->parser.headParsed()) {
      if (c->rq->parser.expectContinue()) {
        c->sentContinue = true;
        std::string cont = "HTTP/1.1 100 Continue\r\n\r\n";
        writeOut(c, std::move(cont), /*terminal=*/false);
      }
    }

    switch (st) {
      case ParseStatus::NeedMore:
        return;
      case ParseStatus::Error:
        // The first bytes of a cleartext connection to a server that speaks
        // HTTP/2 as well, and they are neither the HTTP/2 preface nor an
        // HTTP/1 request line: there is no protocol to answer in, and an
        // HTTP/1 error would reach an HTTP/2 client as a malformed frame.
        // The connection is ended with no reply (RFC 9113 §3.4 for the one
        // peer, RFC 9112 §2.2 for the other).
        //
        // Only the first line: a connection that has had a request parsed
        // has spoken HTTP/1 and is answered in it, whoever answered that
        // request. (Asked of the parser, which h2Decide told that the line
        // is the first and which forgets it with the first complete request.
        // What the connection has been answered with does not say: a request
        // answered by an engine route takes no request id, and its response
        // may still be in the cork buffer, which doClose would drop.)
        if (limits_.http2.enabled && !c->tls && c->rq->parser.firstLineNotHttp()) {
          doClose(c);
          return;
        }
        sendErrorAndClose(c, c->rq->parser.errorStatus);
        return;
      case ParseStatus::Complete:
        surfaceRequest(c);
        return;
    }
  }

  void surfaceRequest(Connection* c) {
    snapshotRequest(c);

    // Static route: answered right here with the SAME respond() the binding
    // calls, so framing, HEAD handling, corking and keep-alive are identical -
    // the only thing skipped is the trip through JS.
    // Not looked up again when the route hook found no engine route at the
    // request line and the tables have not changed since.
    if (hasEngineRoutes() && c->rq->routeMissGen != routeGen_ && tryStaticRoute(c)) return;
    // The engine's own upgrade (wsAutoUpgrade): a valid WebSocket handshake
    // is answered here and onWsOpen fired; the request never reaches JS. So
    // is one whose only fault is its protocol version (426). Any other
    // request with an Upgrade header is surfaced as usual.
    if (wsAutoUpgrade_ && c->rq->parser.hasUpgrade() && autoUpgrade(c)) return;
    if (cb_.onRequest) {
      const Calling js(this);
      cb_.onRequest(cb_.user, c);
    }
  }
  // The parser's complete request becomes the active one.
  MORO_ALWAYS_INLINE void snapshotRequest(Connection* c) {
    // Snapshot the request so the reqId stays valid across async responses. Skip ids still bound to live requests: the uint32 counter wraps after 2^32 requests (~12h at 100k rps) and a collision with a still-open long-lived request (e.g. an SSE stream) would silently rebind it.
    c->reqId = nextReqId();
    c->rq->method = c->rq->parser.method;
    // Swap, don't copy: the parser is reset before its next request anyway (reset() clears every swapped-in field, keeping its heap capacity), so the previous snapshot's buffers become the parser's scratch for the NEXT request - snapshots are allocation-free on a warm connection.
    swapField(c->rq->methodStr, c->rq->parser.methodStr);
    c->rq->path.swap(c->rq->parser.path);
    swapField(c->rq->query, c->rq->parser.query);
    c->rq->headers.swap(c->rq->parser.headers);
    swapField(c->rq->body, c->rq->parser.body);
    c->rq->jsBody.reset();
    c->rq->jsLent.reset();
    c->isHead = (c->rq->method == Method::HEAD);
    c->reqKeepAlive = c->rq->parser.keepAlive;
    c->reqHttp11 = c->rq->parser.minorVersion >= 1;
    c->active = true;
    c->requestTicks = 0;  // the request-receive budget is per request
    reqMap_->insert(c->reqId, c);
  }

  bool tryStaticRoute(Connection* c) {
    const int32_t m = static_cast<int32_t>(c->rq->method);
    auto it = staticRoutes_.find(c->rq->path);
    if (it != staticRoutes_.end()) {
      for (const StaticRoute& r : it->second) {
        if (r.method != m) continue;
        respond(c, r.tpl.status, r.tpl.headers, r.tpl.customCL, r.body.data(), r.body.size(),
                c->h2Parent != nullptr ? &r.tpl : nullptr);
        return true;
      }
    }
    return tryParamRoute(c, m);
  }

  // The parameter table is a handful of entries scanned linearly; the body
  // points into the request's own path (the Connection's or the parser's),
  // which the response builder copies out before returning, so nothing is
  // allocated per request.
  const ParamRoute* findParamRoute(const std::string& p, int32_t m, const char*& seg,
                                   size_t& len) const {
    for (const ParamRoute& r : paramRoutes_) {
      if (r.method != m) continue;
      const size_t fixed = r.prefix.size() + r.suffix.size();
      if (p.size() <= fixed) continue;
      if (p.compare(0, r.prefix.size(), r.prefix) != 0) continue;
      if (!r.suffix.empty() && p.compare(p.size() - r.suffix.size(), r.suffix.size(), r.suffix) != 0) continue;
      seg = p.data() + r.prefix.size();
      len = p.size() - fixed;
      if (std::memchr(seg, '/', len) != nullptr) continue;
      return &r;
    }
    return nullptr;
  }

  bool tryParamRoute(Connection* c, int32_t m) {
    if (paramRoutes_.empty()) return false;
    const char* seg = nullptr;
    size_t len = 0;
    const ParamRoute* r = findParamRoute(c->rq->path, m, seg, len);
    if (!r) return false;
    respond(c, r->tpl.status, r->tpl.headers, r->tpl.customCL, seg, len, c->h2Parent != nullptr ? &r->tpl : nullptr);
    return true;
  }

  // Engine-answered route straight from the parser. A static or parameter
  // route needs only the method and the path, so when nothing is queued
  // ahead of this request (no staged slot, no active request - the response
  // order is the request order) the reply is framed right here into the cork
  // buffer: no request id, no registry insert/erase, no snapshot swap, no
  // header scan. Both dispatch loops run corked, and the plaintext frame
  // goes to corkBuf as respond()'s corked path would; TLS keeps the regular
  // path (its frame must be encrypted first). Returns false for anything
  // that is not an engine route, and the caller stages/surfaces it as before.
  // Match an engine route for (method, path); on a hit the reply's template
  // and body land in the Connection's fast* fields.
  bool matchEngineRoute(Connection* c, Method method, const std::string& path) {
    const int32_t m = static_cast<int32_t>(method);
    c->rq->fastStatic = nullptr;
    c->rq->fastParam = nullptr;
    auto it = staticRoutes_.find(path);
    if (it != staticRoutes_.end()) {
      for (StaticRoute& r : it->second) {
        if (r.method != m) continue;
        c->rq->fastStatic = &r;
        return true;
      }
    }
    if (paramRoutes_.empty()) return false;
    const char* seg = nullptr;
    size_t len = 0;
    const ParamRoute* r = findParamRoute(path, m, seg, len);
    if (!r) return false;
    c->rq->fastParam = const_cast<ParamRoute*>(r);
    c->rq->fastSeg = seg;
    c->rq->fastSegLen = len;
    return true;
  }

  // The parser's route hook (HttpParser::routeHook), asked once per request
  // right after its request line: will this request be answered inside the
  // engine? Only when nothing is queued ahead of it on the connection (the
  // reply must go out in request order), the connection is plaintext (the
  // corked frame is written as-is), and the route matches. A yes puts the
  // parser in light mode: headers are scanned, not stored.
  static bool routeHook(void* user, Method method, const std::string& path) {
    Connection* c = static_cast<Connection*>(user);
    Server* s = c->server;
    if (c->active || c->stagedCount > 0 || c->tls || !s->hasEngineRoutes()) {
      c->rq->routeMissGen = 0;
      return false;
    }
    if (s->matchEngineRoute(c, method, path)) return true;
    c->rq->routeMissGen = s->routeGen_;  // no engine route, for as long as the tables stay as they are
    return false;
  }

  bool answerFromParser(Connection* c) {
    HttpParser& p = c->rq->parser;
    // A light request was matched when its request line was parsed, and the
    // fast* fields point into the route tables. That match is used as it is
    // only when the request completed in the same parse call (nothing ran in
    // between). When the rest of the request came in a later read
    // (lightFresh() is false), the application may have changed the tables
    // meanwhile - a route registered, the tables cleared and filled again -
    // and the pointers may be to storage that was moved or freed: the request
    // is matched again, against the tables as they are now.
    //
    // A request the hook found no route for (not light) is not looked up
    // again while the tables are at the generation of that lookup.
    if (!p.lightFresh()) {
      if (!p.light() && c->rq->routeMissGen == routeGen_) return false;
      if (!matchEngineRoute(c, p.method, p.path)) {
        c->rq->routeMissGen = routeGen_;
        return false;
      }
    }
    // The framing inputs appendResponse reads from the Connection.
    c->rq->method = p.method;
    c->isHead = (p.method == Method::HEAD);
    c->reqKeepAlive = p.keepAlive;
    c->reqHttp11 = p.minorVersion >= 1;
    c->requestTicks = 0;
    // The common shape - HTTP/1.1 keep-alive, not HEAD - carries no
    // Connection header and its body, so its frame depends on nothing but
    // the route and the Date line: served from the route's cache, rebuilt
    // only when the Date cache ticks. Every other shape is framed as before.
    const bool plain = c->reqKeepAlive && c->reqHttp11 && !c->isHead;
    std::string& out = c->rq->corkBuf;
    if (plain && plainFrameable(c)) {
      appendPlainFrame(c);
    } else if (StaticRoute* r = c->rq->fastStatic) {
      const bool bodyless = isBodyless(r->tpl.status);
      out.reserve(out.size() + r->body.size() + r->tpl.headers.size() + 128);
      appendResponse(out, c, r->tpl.status, r->tpl.headers, r->tpl.customCL, r->body.data(),
                     isContentless(r->tpl.status) ? 0 : r->body.size(), bodyless);
    } else {
      ParamRoute* pr = c->rq->fastParam;
      const bool bodyless = isBodyless(pr->tpl.status);
      out.reserve(out.size() + c->rq->fastSegLen + pr->tpl.headers.size() + 128);
      appendResponse(out, c, pr->tpl.status, pr->tpl.headers, pr->tpl.customCL, c->rq->fastSeg,
                     isContentless(pr->tpl.status) ? 0 : c->rq->fastSegLen, bodyless);
    }
    // Same per-request bookkeeping completeCorkedResponse does for a
    // surfaced request, minus the registry: nothing was registered.
    resetResponseState(c);
    if (!p.keepAlive) c->batchClose = true;
    p.reset();
    if (c->rq->corkBuf.size() >= limits_.writeHighWaterMark) flushCork(c);
    return true;
  }

  // The common request shape - HTTP/1.1 keep-alive, not HEAD - carries no
  // Connection header and its body, so its frame depends on nothing but the
  // route and the Date line: a static route serves its whole cached frame, a
  // parameter route its cached head up to Content-Length (a bodyless status
  // there is framed the general way).
  bool plainFrameable(Connection* c) const {
    return c->rq->fastStatic != nullptr || !isContentless(c->rq->fastParam->tpl.status);
  }

  void appendPlainFrame(Connection* c) {
    std::string& out = c->rq->corkBuf;
    if (StaticRoute* r = c->rq->fastStatic) {
      dateLine();  // refresh dateCachedAt_
      if (r->frameAt != dateCachedAt_ || r->frame.empty()) {
        r->frame.clear();
        const bool bodyless = isBodyless(r->tpl.status);
        appendResponse(r->frame, c, r->tpl.status, r->tpl.headers, r->tpl.customCL,
                       r->body.data(), isContentless(r->tpl.status) ? 0 : r->body.size(), bodyless);
        r->frameAt = dateCachedAt_;
      }
      out += r->frame;
      return;
    }
    ParamRoute* pr = c->rq->fastParam;
    const std::string& date = dateLine();
    if (pr->headAt != dateCachedAt_ || pr->head.empty()) {
      pr->head.clear();
      appendStatusLine(pr->head, pr->tpl.status);
      pr->head += date;
      pr->head += pr->tpl.headers;
      pr->head += "Content-Length: ";
      pr->headAt = dateCachedAt_;
    }
    out += pr->head;
    appendDecimal(out, c->rq->fastSegLen);
    out += "\r\n\r\n";
    out.append(c->rq->fastSeg, c->rq->fastSegLen);
  }

  // ---- fast lane ----
  // dispatchPlaintext hands a read here when nothing is queued on the
  // connection in either direction (no active or staged request, no bytes
  // waiting to be written, the parser idle). The read is parsed in full -
  // zero-copy, HttpParser::parseDirect, every header validated and the
  // framing ones interpreted - and when it is one complete engine-answered
  // request of the common shape (HTTP/1.1 keep-alive, not HEAD, nothing
  // pipelined behind it) the reply is framed from the route's cache and
  // written, skipping the dispatch machinery. Anything else continues
  // exactly as before, with the parse it did. Every request is parsed and
  // routed; nothing is answered from a previous request's bytes.
  void fastLane(Connection* c, const char* data, size_t len) {
    HttpParser& p = c->rq->parser;
    ParseStatus st = p.parse(data, len);
    if (st == ParseStatus::Complete && p.light() && p.keepAlive && p.minorVersion >= 1 &&
        p.method != Method::HEAD && p.leftover().empty() && plainFrameable(c)) {
      c->rq->method = p.method;
      answerPlain(c);  // fastSeg points into p.path until the reset below
      p.reset();
      return;
    }
    dispatchBatch(c, st);
  }

  // The plain-shape reply for the route in c->rq->fastStatic / c->rq->fastParam:
  // framed from the route cache into corkBuf and written at once - or held
  // with the rest of its batch, like any reply (EpollLoop, "Batches"). (Not
  // with the whole turn: holding all of a readiness round's replies and
  // sending them in one burst was measured in 1.1.10. It wakes the client
  // less often but leaves the server idle until the clients answer the
  // burst, and lost 3-13% throughput at every load.)
  void answerPlain(Connection* c) {
    c->isHead = false;
    c->reqKeepAlive = true;
    c->reqHttp11 = true;
    c->requestTicks = 0;
    appendPlainFrame(c);
    resetResponseState(c);
    flushTail(c);
  }

  static const std::string& emptyHeaders() {
    static const std::string empty;
    return empty;
  }

  // One error response per connection, and nothing is read from it
  // afterwards (inputClosed): the response may sit behind others the peer has
  // not read yet, and until it is flushed the connection is neither closing
  // nor lingering.
  void sendErrorAndClose(Connection* c, int status) {
    if (c->inputClosed) return;
    c->inputClosed = true;
    wake(c);
    c->rq->pending.clear();  // never parsed now
    c->reqKeepAlive = false;
    std::string& out = c->rq->scratch;
    out.clear();
    appendStatusLine(out, status);
    out += dateLine();
    out += "Content-Length: 0\r\nConnection: close\r\n\r\n";
    c->responseStarted = true;
    c->responseEnded = true;
    writeOutView(c, out, /*terminal=*/true);
  }

  // Orderly end of the last HTTP exchange on a connection (Connection: close,
  // HTTP/1.0, or an error response): half-close and linger, never an
  // immediate close(). The FIN normally rode with the response bytes
  // (tTryWriteLast); a last write that went the queued way gets it here once
  // the queue has drained. The socket then stays open, its input discarded,
  // until the peer's FIN (or kLingerMs, onSweep) - RFC 9112 §9.6: a server
  // that closes outright answers a request the peer had already written
  // with a RST, and that RST can discard the response still sitting unread
  // in the peer's buffer. Measured with autocannon (which writes the next
  // request the moment a response completes, before it has seen the FIN):
  // the immediate close reconnected twice per cycle and ran at a quarter of
  // the rate of servers that linger. A TLS connection ends the same way,
  // with its close_notify written ahead of the FIN (tlsGoodbye): what the
  // peer sends while it lingers is dropped as ciphertext, never decrypted.
  //
  // A WebSocket ends the same way once its Close frame is out (RFC 6455
  // §7.1.1: half-close, read until the peer has closed too, then close). The
  // peer of a Close the server started - wsClose(), a protocol failure, a
  // message over the size limit - is usually still sending; closed outright,
  // those bytes are answered with a RST and the Close frame, with the status
  // code that says why, is lost with the peer's receive buffer. What the peer
  // sends meanwhile is read and dropped (onTransportData), frames included:
  // nothing is delivered after the Close. kLingerMs bounds a peer that never
  // closes its side.
  void closeAfterResponse(Connection* c) {
    if (c->closing || c->lingering) return;
    // TLS: close_notify first, then the same FIN and the same wait. (It used
    // to be close_notify and an immediate close(): a peer still sending -
    // the rest of an upload that was answered 413, requests pipelined behind
    // a response that ends the connection - then had those bytes answered
    // with a RST, and lost the response it had not read yet.)
    if (c->tls && !tlsGoodbye(c)) return;
    if (!c->finSent) {
#if defined(__linux__)
      if (kind_ != TransportKind::Uv) {
        // Nothing of ours is queued for this fd (pendingWrites == 0): the FIN
        // can go synchronously. Unless something was held for it and did not
        // all go: then the FIN waits for the queue after all.
        if (!heldFirst(c)) {
          c->closeAfterFlush = true;
          c->inputClosed = true;
          return;
        }
        const int fd = kind_ == TransportKind::Uring ? c->ring.fd : c->ep.fd;
        if (fd < 0 || ::shutdown(fd, SHUT_WR) != 0) {
          doClose(c);
          return;
        }
        c->finSent = true;
      } else
#endif
      {
        if (c->shutdownReq == nullptr) c->shutdownReq = new uv_shutdown_t();
        c->shutdownReq->data = c;
        if (uv_shutdown(c->shutdownReq, reinterpret_cast<uv_stream_t*>(&c->handle), onShutdownDone) != 0) {
          doClose(c);
          return;
        }
        // finSent is set by onShutdownDone; the connection lingers meanwhile.
      }
    }
    c->lingering = true;
    c->inputClosed = true;
    c->lingerTicks = 0;
  }

  // Our close_notify, ahead of the FIN of a lingering close. True when it is
  // out (or there is no session to end: the handshake never finished) and
  // the FIN may follow now. False when the connection was closed instead
  // (the socket refused it), or when the socket took only part of it: the
  // rest is queued, nothing more is read (as for any last write that is
  // still draining, closeOnceFlushed), and completeWrite comes back here
  // once it has gone - under responseTimeoutMs, like every queued byte.
  // What the peer sends from now on is dropped undecrypted (inputClosed is
  // tested before the TLS layer sees a byte), so a closing TLS connection
  // costs what a plaintext one does and is cut at the same kLingerMs.
  bool tlsGoodbye(Connection* c) {
    if (c->tls->closeNotifySent()) return true;
    std::string bye;
    c->tls->shutdown(bye);
    if (bye.empty()) return true;
    const int n = tTryWrite(c, bye.data(), bye.size());
    if (n == static_cast<int>(bye.size())) return true;
    if (n < 0 && n != UV_EAGAIN) {
      doClose(c);  // the peer is gone: nothing to linger for
      return false;
    }
    if (n > 0) bye.erase(0, static_cast<size_t>(n));
    c->closeAfterFlush = true;
    c->inputClosed = true;
    queueWrite(c, std::move(bye), /*terminal=*/false);
    return false;
  }

  static void onShutdownDone(uv_shutdown_t* req, int status) {
    Connection* c = static_cast<Connection*>(req->data);
    // A teardown that raced the shutdown cancels it (UV_ECANCELED) before the
    // close callback frees the Connection, so `c` is still alive here.
    if (c->closing) return;
    if (status == 0) {
      c->finSent = true;
      return;
    }
    c->server->doClose(c);  // peer already gone: nothing left to linger for
  }

  void abortConnection(Connection* c) {
    c->h2Bye = true;  // nobody is there to tell
    // Hard teardown (read error/EOF/write error): drop the socket now. Any in-flight writes reference WriteReq buffers, not the connection body, and their completion callbacks tolerate a closing handle.
    doClose(c);
  }

  void doClose(Connection* c) {
    if (tIsClosing(c)) return;
    // An HTTP/2 client is told what became of its streams before the socket
    // goes (best effort, like the close_notify below): the requests still in
    // flight are reset and GOAWAY names the last stream that was acted on.
    // A bare close would leave it to guess which requests are safe to retry.
    if (c->h2 && !c->closing && !c->h2Bye) {
      c->h2Bye = true;
      h2Goodbye(c);
      if (tIsClosing(c)) return;  // the write failed and closed it from underneath
    }
    // Best-effort close_notify on an established TLS session (truncation detection for the peer). uv_try_write: synchronous, non-blocking, no bookkeeping - if the kernel buffer is full the alert is simply lost, which is exactly the semantics "best effort" means here.
    // Not a second time: a connection that lingered said it before its FIN
    // (closeAfterResponse), and nothing can be written behind that.
    if (c->tls && !c->closing && !c->tls->closeNotifySent()) {
      std::string bye;
      c->tls->shutdown(bye);
      if (!bye.empty()) {
        const int n = tTryWrite(c, bye.data(), bye.size());
#if defined(_WIN32)
        // libuv on Windows writes nothing directly while a write it was given
        // has not been called back, and that takes a turn of the loop even
        // when the system had the bytes at once: the alert behind a last
        // reply was lost each time. Given to libuv as that reply was, it is
        // with the system before the socket is closed.
        if (n == UV_EAGAIN && c->pendingWrites > 0) {
          queueWrite(c, std::move(bye), /*terminal=*/false);
          if (tIsClosing(c)) return;  // (it was refused, and that has closed the connection)
        }
#else
        (void)n;
#endif
      }
    }
    c->closing = true;
    if (tlsGather_.conn == c) tlsGatherDrop();
    if (c->held != 0) release(c);
    if (c->rq) {
      c->rq->jsLent.reset();  // a lent body ends with the connection, whatever state the request was in
      c->rq->parser.stop();
    }
    // Nothing more of this connection reaches a handler, whoever is still
    // holding it further up the stack (the read that brought the bytes, a
    // TLS record loop, a dispatch loop, a write completion). Three things
    // see to that, each enough for the paths it covers: no read of it is
    // taken from here on (every read path, the resume behind a drained
    // queue and the error response stop at inputClosed); its parser accepts
    // nothing more (stop(), above: whatever is parsed for it now is an
    // error, and the answer to an error stops at inputClosed); and the
    // requests staged behind the active one - parsed, given an id,
    // registered nowhere yet - are dropped, with the one the parser had
    // complete. A request activated after this point would be registered
    // under an id that outlives the Connection. (Nothing is freed here: the
    // caller up the stack may be reading the request the parser holds.)
    c->inputClosed = true;
    c->stagedCount = 0;
    c->aheadComplete = false;
    c->undelivered = false;
    // Closed from inside JS's loop over its own batch (a handler closed the
    // server, or the connection went over a limit): the slots still staged
    // die with it, so the loop is told its batch is over and takes no
    // further slot of a connection that is gone.
    if (batchLoopConn_ == c && batchControl_) *batchControl_ = UINT32_MAX;
    if (c->h2) h2Teardown(c);  // every request in flight on it is aborted
    // An HTTP request that was surfaced to a handler and never answered owes JS exactly one onAborted (server shutdown, timeout sweep, write error), or 'close' listeners and their resources (SSE intervals, monitors) leak. closing is already set, so a re-entrant respond() from JS is a no-op.
    // The request is released before JS is told. On a later loop turn (the
    // default) the order makes no difference. Delivered in place
    // (MORO_ENGINE_NOTIFY=sync) it does: the callback, and the continuations
    // the microtask checkpoint behind it runs, must find the request gone as
    // they do in the default mode. Told first, a streaming handler woken by
    // onAborted saw isAborted() false and a write() that reported
    // backpressure, and waited for an onWritable that could never come.
    const uint32_t reqId = c->reqId;
    reqMap_->erase(reqId);
    if (c->active && !c->isWebSocket && !c->abortNotified) {
      c->abortNotified = true;
      queueNotify(reqId, kNotifyAborted);
    }
    if (c->isWebSocket) {
      // A WebSocket torn down without an explicit wsClose (server shutdown, socket error) still owes JS exactly one onWsClose so wrappers/handlers don't leak. wsClosing guards against a double-fire.
      if (!c->wsClosing && cb_.onWsClose) {
        c->wsClosing = true;
        const Calling js(this);
        cb_.onWsClose(cb_.user, c, 1006);  // abnormal closure (§7.1.5)
      }
      globalWebSockets().erase(c->wsId);
    }
    // The callbacks above run application code, which may close the server:
    // that closes every connection, this one included, and it must not be
    // closed a second time here (libuv aborts on a handle closed twice).
    if (tIsClosing(c)) return;
    conns_.erase(c);
    mem_->conns--;
    if (!pressSeen_.empty()) pressSeen_.erase(c);
    if (c->freshKiB != 0) freshTaken(c, SIZE_MAX);
    if (c->resting) {
      c->resting = false;
      resting_--;
    }
    tCloseConn(c);
  }

  static void onCloseFree(uv_handle_t* handle) {
    Connection* c = static_cast<Connection*>(handle->data);
    c->server->freeConnection(c);
  }

  // ---- JavaScript on the stack ----
  //
  // Connections and the Server are freed from the event loop, where nothing of
  // ours is on the stack. JavaScript can break that: an addon that makes an
  // asynchronous call look synchronous turns the loop itself, from inside a
  // handler, and with a client that hangs up meanwhile the loop comes to free
  // the connection that the functions further up are in the middle of. So every
  // call into JavaScript is counted, and what is to be freed while there is one
  // waits until it has returned (freeConnection, checkFullyClosed).
  struct Calling {
    explicit Calling(Server* server) : s(server) { s->calls_++; }
    ~Calling() {
      if (--s->calls_ == 0 && s->late_) [[unlikely]] s->afterCalls();
    }
    Calling(const Calling&) = delete;
    Calling& operator=(const Calling&) = delete;
    Server* const s;
  };
  // They have returned, to functions that go on with what they had: it is
  // freed from the loop again, which a handle that closes brings back to it.
  // (Should that be turned by JavaScript as well, everything waits once more.)
  MORO_NOINLINE void afterCalls() {
    late_ = false;
    uv_prepare_t* h = new uv_prepare_t;
    uv_prepare_init(loop_, h);
    h->data = this;
    liveHandles_++;
    uv_close(reinterpret_cast<uv_handle_t*>(h), [](uv_handle_t* handle) {
      Server* s = static_cast<Server*>(handle->data);
      delete reinterpret_cast<uv_prepare_t*>(handle);
      std::vector<Connection*> list;
      list.swap(s->lateConns_);
      for (Connection* c : list) s->freeConnection(c);
      s->liveHandles_--;
      s->checkFullyClosed();  // may delete s
    });
  }

 public:
  // The environment goes away. If a call is on the stack, it is of those that
  // never return (process.exit()).
  void endCalls() {
    calls_ = 0;
    if (late_) afterCalls();
  }

 private:
  // The connection's transport resources are gone (uv close callback, or the
  // last io_uring CQE referencing it): free it and account the handle.
  void freeConnection(Connection* c) {
    if (calls_ != 0) [[unlikely]] {
      lateConns_.push_back(c);
      late_ = true;
      return;
    }
#if defined(__linux__)
    if (kind_ == TransportKind::Uring) {
      // Writes never issued (or cancelled before issue) are still queued.
      WriteReq* wr = static_cast<WriteReq*>(c->ring.wqHead);
      while (wr) {
        WriteReq* next = wr->next;
        delete wr;
        wr = next;
      }
      c->ring.wqHead = c->ring.wqTail = nullptr;
      delete static_cast<std::string*>(c->ring.held);
      if (uring_) uring_->release();
    } else if (kind_ == TransportKind::Epoll) {
      WriteReq* wr = static_cast<WriteReq*>(c->ep.wqHead);
      while (wr) {
        WriteReq* next = wr->next;
        delete wr;
        wr = next;
      }
      c->ep.wqHead = c->ep.wqTail = nullptr;
    }
#endif
    if (c->restQueued) {
      for (size_t i = 0; i < restQueue_.size(); i++) {
        if (restQueue_[i] == c) {
          restQueue_[i] = restQueue_.back();
          restQueue_.pop_back();
          break;
        }
      }
    }
#if defined(__linux__)
    if (kind_ == TransportKind::Epoll) epoll_->recycle(c);
    else
#endif
      delete c;
    // One fewer live transport handle; may complete a pending server shutdown.
    liveHandles_--;
#if defined(__linux__)
    if (acceptPaused_) resumeAccept();  // its descriptor is free again
#endif
    checkFullyClosed();
  }

  // Close callback for the listener and sweep timer (Server-owned handles).
  static void onServerHandleClosed(uv_handle_t* handle) {
    Server* s = static_cast<Server*>(handle->data);
    s->liveHandles_--;
    s->checkFullyClosed();
  }

  // When a shutdown was requested AND every uv handle has been reaped, the Server is safe to delete. Frees the C++ object and notifies the binding (which then releases its per-server JS handles) - no leak across serve()/close() cycles.
  void checkFullyClosed() {
    if (!closeRequested_ || liveHandles_ > 0) return;
    if (calls_ != 0) [[unlikely]] {
      late_ = true;
      return;
    }
    void (*cb)(void*) = onClosed_;
    void* user = onClosedUser_;
    for (ReqState* rq : rqPool_) delete rq;
    rqPool_.clear();
    h2Reap();
    for (Connection* sc : h2Free_) delete sc;  // request objects kept for reuse
    h2Free_.clear();
    delete this;
    if (cb) cb(user);
  }

  // Periodic sweep enforcing the two receive timeouts and the response-delivery deadline. WebSocket connections are exempt from the receive timeouts (they legitimately idle between messages; RFC 6455 ping/pong or the app's own idle policy governs them), as are connections whose request is surfaced to a handler (response time is the app's business) - but NOT from the delivery deadline below.
  //  - idleTimeoutMs: no bytes at all for the window -> hard close.
  //  - requestTimeoutMs: one request has been arriving for longer than the
  //    budget, however slowly -> 408 + close (slow-drip slowloris defense;
  //    idleTicks alone is defeated by one byte per idle window).
  //  - responseTimeoutMs: queued outbound bytes have made no progress for the
  //    whole budget -> hard close (slow-read defense, see below).
  // The sweep counts passes, and a pass says only that some part of an
  // interval has gone by: the first one after a connection's last byte, or
  // after a request's first, may come a millisecond later. So neither
  // receive timeout acts on the pass that completes its count but on the
  // one after it - the budget has then passed in full, and the timeout comes
  // less than two sweep intervals after it (one, when the budget is a whole
  // number of intervals), never before it. (Acting on the count itself
  // answered 408 as early as half of a short requestTimeoutMs, to a request
  // that was arriving within its budget. The delivery deadline already
  // starts from a pass of its own, the one that records the queue.)
  //
  // And a pass counts against a connection what its peer has done, or not
  // done, since the pass before - which is nothing the sweep can know about a
  // socket that has been waiting for its turn all that time (epoll, a loop
  // that is behind: EpollLoop, "time slice"). What that peer sent is in the
  // socket, unread: it is the server that is late. So such a pass counts no
  // idle time, no request time and no stall against the connection, and no
  // time towards the deadline of an HTTP/2 window (the frame that opens it
  // may be among what is unread). The counts go on from where they were with
  // the first pass after the socket has had its turn, so a peer that always
  // has a byte in the socket is still measured: once per turn it is given.
  // The delivery deadline of the socket itself needs no reading and is not
  // suspended; the queue of a waiting socket is pushed here instead, since
  // nothing else pushes it while it waits.
  static void onSweep(uv_timer_t* timer) {
    Server* s = static_cast<Server*>(timer->data);
    if (s->calls_ != 0) s->inside_ = true;
    const uint32_t idleLimit = static_cast<uint32_t>(
        (s->limits_.idleTimeoutMs + s->sweepMs_ - 1) / s->sweepMs_);
    const uint32_t reqLimit = static_cast<uint32_t>(
        (s->limits_.requestTimeoutMs + s->sweepMs_ - 1) / s->sweepMs_);
    const uint32_t respLimit = static_cast<uint32_t>(
        (s->limits_.responseTimeoutMs + s->sweepMs_ - 1) / s->sweepMs_);
    uint32_t lingerLimit = static_cast<uint32_t>((kLingerMs + s->sweepMs_ - 1) / s->sweepMs_);
    if (lingerLimit == 0) lingerLimit = 1;
    std::vector<Connection*> stale;
    std::vector<Connection*> attend;
    std::vector<Connection*> overdue;
    std::vector<Connection*> stalled;
    std::vector<Connection*> hoarding;
#if defined(__linux__)
    // The loop is behind, and which turn this server's last pass was in.
    bool behind = false;
    uint32_t lastPass = 0;
    if (s->kind_ == TransportKind::Epoll) {
      behind = s->epoll_->behind;
      lastPass = s->sweepTurn_;
      s->sweepTurn_ = s->epoll_->iteration;
    }
#endif
    s->drainRest();
    s->trimRqPool();
    s->h2Reap();
    s->h2TrimFree();
#if defined(__linux__)
    if (s->acceptPaused_) s->resumeAccept();
#endif
    // The buffer budget: the thread's share as the process stands now, and
    // then - in the pass over the connections below - what each of them
    // holds, counted afresh, so that the total is exact once a sweep.
    // `pressed`: less than an eighth of the share is left, and connections
    // that hold memory without moving any of it are closed (see "Buffer
    // budget").
    BufferBudget& mem = *s->mem_;
    s->rebudget();
    s->sweepSeq_++;
    if (mem.held > mem.limit && mem.held / kPressAt > mem.limit) s->pressStart();
#if defined(__linux__)
    // The socket budget: in the pass below, a receive buffer larger than
    // the thread's connections may have now is made smaller, and one that
    // may be larger again is raised ("Socket budget").
    const uint8_t rcvNow = rcvTarget(mem);
    s->rcvExp_ = rcvNow;
#endif
    const bool pressed = mem.held > mem.limit - mem.limit / 8;
    size_t heldSum = 0;
    for (Connection* c : s->conns_) {
      if (c->closing) continue;
#if defined(__linux__)
      const bool waits = behind && s->epoll_->keptWaiting(c, lastPass);
#else
      constexpr bool waits = false;
#endif
      // A connection that came to rest outside a read and has not been seen
      // to since (a response the socket took a while to accept).
      s->rest(c);
      if (c->stallTicks != 255 && !waits) c->stallTicks++;
      if (c->rq != nullptr || c->held != 0 || c->pendingWrites != 0) {
        c->held = s->heldBy(c);
        c->counted = c->held != 0;
        heldSum += c->held;
      }
#if defined(__linux__)
      if (c->rcvExp != rcvNow) [[unlikely]] s->refit(c, rcvNow);
      if (s->kind_ == TransportKind::Uring) s->uringCheckPeer(c);
#endif
      // Lingering close (closeAfterResponse): the peer has our FIN and owes
      // its own; one that never closes is cut at the deadline. Nothing of
      // ours is queued on such a connection, so no other timeout applies.
      if (c->lingering) {
        if (++c->lingerTicks >= lingerLimit) stale.push_back(c);
        continue;
      }
      // Without a response deadline the two blocks below do not run, and
      // they are where the buffer budget's stall count learns that a
      // response is moving: the write queue shrank, an HTTP/2 window opened.
      // The same two questions are asked here in that case, for that count
      // alone - a download that keeps moving is nobody's stall, whatever the
      // deadline option says.
      if (!s->limits_.responseTimeoutMs) {
        if (c->pendingWrites > 0) {
          const size_t q = s->tPendingBytes(c);
          if (q < c->lastWriteQueue) c->stallTicks = 0;
          c->lastWriteQueue = q;
        }
        if (c->h2 != nullptr) {
          const uint64_t sent = c->h2->heldSent();
          if (sent != c->h2LastSent) c->stallTicks = 0;
          c->h2LastSent = sent;
        }
      }
      // Response-delivery deadline (slow-read DoS defense). The `active`
      // exemption below is right for a handler that hasn't answered yet, but
      // once bytes are QUEUED the engine owns them: a peer that stops reading
      // (or pins a zero TCP receive window) would otherwise hold its WriteReq
      // buffers, kernel socket buffers, and fd forever - active never clears
      // because the terminal write never flushes, so BOTH receive timeouts
      // skip it permanently. Progress is measured as the outbound queue
      // SHRINKING between sweeps (plus write completions via onWrite):
      // completion alone is a trap - one large respond() is a single
      // uv_write that only completes when the whole body has drained, so a
      // steadily-reading slow client (weak link, rate-limited download)
      // would be shed mid-transfer despite continuous progress. A stalled /
      // zero-window peer never shrinks the queue and is still shed at the
      // budget. Applies to WebSockets too: a stalled consumer under
      // wsBackpressureLimit that the app stops sending to is otherwise held
      // forever, and a stalled Close-frame flush (closeAfterFlush) likewise.
      // (Known residual, same as nginx's send_timeout semantics: a peer
      // draining a token amount per sweep window resets the budget and can
      // hold its memory - maxConnections / responseBackpressureLimit bound
      // that; see THREAT_MODEL.)
      if (s->limits_.responseTimeoutMs && c->pendingWrites > 0) {
#if defined(__linux__)
        // (A socket waiting for its turn is not watched, so nothing has
        // pushed its queue since: what the peer took shows once it is.)
        if (behind && c->ep.waitSeq != 0) s->epollFlush(c);
#endif
        const size_t q = s->tPendingBytes(c);
        if (q < c->lastWriteQueue) {
          c->writeTicks = 0;  // bytes drained since the last sweep
          c->stallTicks = 0;
        } else if (++c->writeTicks >= respLimit) {
          c->lastWriteQueue = q;
          stalled.push_back(c);
          continue;
        }
        c->lastWriteQueue = q;
      }
      // The same budget for the response bytes an HTTP/2 peer keeps waiting
      // behind its flow-control windows: the socket may be idle while they
      // are, so its queue says nothing about them. Progress is some of them
      // going out (the peer opened a window); writes of anything else - the
      // answer to its PING - are not.
      if (s->limits_.responseTimeoutMs && c->h2 != nullptr) {
        const uint64_t sent = c->h2->heldSent();
        if (sent != c->h2LastSent) c->stallTicks = 0;  // the peer opened a window for some of them
        if (c->h2->heldBytes() == 0 || sent != c->h2LastSent) {
          c->h2HeldTicks = 0;
        } else if (!waits && ++c->h2HeldTicks >= respLimit) {
          stalled.push_back(c);
          continue;
        }
        c->h2LastSent = sent;
      }
      // The last word on whether a response is moving is the kernel's. The
      // engine's write queue shrinks when the socket takes more, and a
      // socket takes in steps - on Linux it is writable again once a third
      // of its send buffer is free, over a megabyte for a buffer that has
      // grown - so a peer that reads a few hundred kilobytes a second can
      // leave the queue as it was for sweep after sweep. What the kernel
      // holds of the connection's output goes down with every acknowledgment
      // of a peer that is reading, and stays where it is for one that is
      // not (its window is shut: a full send buffer is not progress). Asked
      // only here: the thread is short, bytes are queued for this
      // connection and nothing has been seen to move for a sweep - the
      // sweep before the one that would close it, and that one. A system
      // call each, for the few connections in that state.
      if (pressed && c->stallTicks != 0 && c->pendingWrites > 0) {
        const int64_t unsent = s->tKernelUnsent(c);
        if (unsent >= 0) {
          const uint32_t now = unsent > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(unsent);
          if (c->unsentSweep + 1 == s->sweepSeq_ && now < c->unsentSeen) c->stallTicks = 0;
          c->unsentSeen = now;
          c->unsentSweep = s->sweepSeq_;
        }
      }
      // The buffer budget is nearly spent, and this connection holds some of
      // it without having moved a byte in either direction since before the
      // last sweep: its peer is not sending the rest of what it began, or not
      // taking what it asked for. Not while a handler holds its request and
      // nothing is queued for it (how long a handler takes is the
      // application's business) - on HTTP/2, while a handler holds one of
      // its requests and no response is waiting on a window. (That is about
      // what the handler has, or has been told of. A message of a call it holds
      // that has begun to come and is not finished is its peer's to go on with,
      // as the rest of a request is.)
      // What it holds is what it has sent and no handler has yet, and what
      // it is owed and has not taken - not the storage a buffer keeps from
      // an earlier request (an idle WebSocket's reassembly buffer, a pooled
      // request state's), which is counted and is nobody's stall.
      if (pressed && c->stallTicks >= 2 && s->arriving(c) + s->owed(c) > kHeldStale) {
        const bool owed = c->pendingWrites > 0 || (c->h2 != nullptr && c->h2->anyBlocked());
        const bool handled = c->h2 != nullptr ? c->h2->held() > 0 && c->h2->unfinished() <= kHeldStale : c->active;
        if (owed || !handled) {
          hoarding.push_back(c);
          continue;
        }
      }
      if (c->h2 != nullptr && !waits) {
        const Tend what = s->h2Tend(c);
        if (what == Tend::Close) {
          stale.push_back(c);
          continue;
        }
        if (what == Tend::Attend) attend.push_back(c);
      }
      // An HTTP/2 connection is busy while a handler holds one of its
      // requests; streams still waiting for the rest of a request are not
      // work in progress, and the idle timeout covers a peer that stalls them.
      if (c->isWebSocket || c->active || (c->h2 && c->h2->held() > 0)) continue;
      // A response still draining is not an idle connection, whether or not
      // its request is still marked active (a response given inside a batch
      // is complete once framed, with its bytes still queued): the peer is
      // being sent to, and how long that may take is responseTimeoutMs'
      // business, above - which also closes a peer that stops reading. With
      // that budget disabled the idle timeout stays the only bound.
      const bool draining = s->limits_.responseTimeoutMs && c->pendingWrites > 0;
      if (!draining && s->limits_.idleTimeoutMs && !waits && ++c->idleTicks > idleLimit) {
        stale.push_back(c);
        continue;
      }
      // No request budget runs while intake is held for the peer to read
      // (the rest of the request may be sitting in `pending`, unparsed), or
      // once an error response has been queued.
      if (c->outHeld || c->inputClosed) continue;
      if (s->limits_.requestTimeoutMs) {
        // A TLS handshake in progress counts as mid-request: the same requestTimeoutMs budget bounds handshake slow-drip (a stalled or byte-trickled ClientHello) with no extra knob.
        // So does a cleartext connection whose first bytes are a part of the
        // HTTP/2 preface still waiting for the rest.
        const ReqState* rq = c->rq;  // null: at rest, nothing received
        bool mid = (rq && rq->parser.midRequest()) || (c->tls && !c->tls->handshakeDone()) ||
                   (c->proto == 0 && rq && !rq->pending.empty());
        if (!mid)
          c->requestTicks = 0;
        else if (!waits && ++c->requestTicks > reqLimit)
          overdue.push_back(c);
      }
    }
#if defined(MORO_HTTP3)
    if (s->h3_ != nullptr) heldSum += s->h3Sweep(respLimit, pressed);
#endif
    // What this server's connections hold is now exactly what was just
    // counted; the connections closed below take their own counts out.
    mem.held += heldSum - s->heldSum_;
    s->heldSum_ = heldSum;
#if defined(MORO_HTTP3)
    if (s->h3_ != nullptr) s->h3CloseGone();
#endif
    // Mutations deferred: sendErrorAndClose/doClose can erase from conns_ (synchronously on a uv_write failure), which would invalidate the loop.
    for (Connection* c : stale) s->doClose(c);
    for (Connection* c : attend) s->h2Attend(c);
    for (Connection* c : overdue) {
      // No usable channel for a 408 before the handshake finished.
      if (c->tls && !c->tls->handshakeDone()) s->doClose(c);
      else s->sendErrorAndClose(c, 408);
    }
    // The peer isn't reading, so no error response can reach it: hard close.
    for (Connection* c : stalled) s->doClose(c);
    // The same for a connection closed for what it holds; a WebSocket's
    // application is told first, as when its peer goes (1006).
    for (Connection* c : hoarding) {
      if (c->closing) continue;
      mem.evicted++;
      if (c->isWebSocket) s->wsGone(c);
      s->doClose(c);
    }
  }

  // ---- transport seam ----
  // Every place the connection machinery touches the socket goes through one
  // of these; the uv bodies are the original code, the uring bodies live in
  // the block below. A per-server byte, tested in ~10 inline helpers: no
  // virtual dispatch on the hot path, and the uring arm compiles out
  // entirely off Linux.

  static const char*& transportReasonSlot() {
    static const char* reason = "platform";
    return reason;
  }

#if defined(__linux__)
  // Before anything reaches the connection's socket: what is held for it
  // goes first (EpollLoop, "Batches"). False when there was something and the
  // socket did not take all of it: the rest is queued, and what was to follow
  // has to queue behind it. Sends and queues, and does nothing else.
  MORO_ALWAYS_INLINE bool heldFirst(Connection* c) {
    if (kind_ != TransportKind::Epoll || c->ep.heldAt == 0) [[likely]] return true;
    epoll_->sendHeldOf(c);
    return c->ep.pendingBytes == 0;
  }
#endif

  // Synchronous non-blocking write of one buffer: bytes written (>= 0),
  // UV_EAGAIN when the socket would block, or a negative errno.
  int tTryWrite(Connection* c, const char* p, size_t n) {
#if defined(__linux__)
    if (kind_ != TransportKind::Uv) {
      if (!heldFirst(c)) return UV_EAGAIN;
      const int fd = kind_ == TransportKind::Uring ? c->ring.fd : c->ep.fd;
      const ssize_t r = socketSend(fd, p, n, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (r >= 0) return static_cast<int>(r);
      if (errno == EAGAIN || errno == EWOULDBLOCK) return UV_EAGAIN;
      return -errno;
    }
#endif
    uv_buf_t b = uv_buf_init(const_cast<char*>(p), static_cast<unsigned>(n));
    return uv_try_write(reinterpret_cast<uv_stream_t*>(&c->handle), &b, 1);
  }

  // Two buffers in one synchronous non-blocking write, the first possibly
  // empty; `more` holds the segment open for bytes that follow at once
  // (MSG_MORE; ignored where the transport has no such flag). Returns the
  // bytes written across both, UV_EAGAIN, or a negative errno.
  long tTryWrite2(Connection* c, const char* a, size_t an, const char* b, size_t bn, bool more) {
#if defined(__linux__)
    if (kind_ != TransportKind::Uv) {
      if (!heldFirst(c)) return UV_EAGAIN;
      const int fd = kind_ == TransportKind::Uring ? c->ring.fd : c->ep.fd;
      const int flags = MSG_DONTWAIT | MSG_NOSIGNAL | (more ? MSG_MORE : 0);
      ssize_t r;
      if (an == 0) {
        r = ::send(fd, b, bn, flags);
      } else {
        struct iovec iov[2] = {{const_cast<char*>(a), an}, {const_cast<char*>(b), bn}};
        struct msghdr msg {};
        msg.msg_iov = iov;
        msg.msg_iovlen = 2;
        r = ::sendmsg(fd, &msg, flags);
      }
      if (r >= 0) return static_cast<long>(r);
      if (errno == EAGAIN || errno == EWOULDBLOCK) return UV_EAGAIN;
      return -errno;
    }
#endif
    (void)more;
    uv_buf_t bufs[2];
    unsigned nb = 0;
    if (an) bufs[nb++] = uv_buf_init(const_cast<char*>(a), static_cast<unsigned>(an));
    bufs[nb++] = uv_buf_init(const_cast<char*>(b), static_cast<unsigned>(bn));
    return uv_try_write(reinterpret_cast<uv_stream_t*>(&c->handle), bufs, nb);
  }

  // tTryWrite2 with a third buffer behind the second (the bytes that close a
  // chunk behind its data): one synchronous non-blocking write, nothing
  // queued and nothing accounted, as there. Returns the bytes written across
  // all three, UV_EAGAIN, or a negative errno.
  long tTryWrite3(Connection* c, const char* a, size_t an, const char* b, size_t bn,
                  const char* t, size_t tn) {
#if defined(__linux__)
    if (kind_ != TransportKind::Uv) {
      if (!heldFirst(c)) return UV_EAGAIN;
      const int fd = kind_ == TransportKind::Uring ? c->ring.fd : c->ep.fd;
      struct iovec iov[3];
      size_t n = 0;
      if (an) iov[n++] = {const_cast<char*>(a), an};
      iov[n++] = {const_cast<char*>(b), bn};
      iov[n++] = {const_cast<char*>(t), tn};
      struct msghdr msg {};
      msg.msg_iov = iov;
      msg.msg_iovlen = n;
      const ssize_t r = ::sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (r >= 0) return static_cast<long>(r);
      if (errno == EAGAIN || errno == EWOULDBLOCK) return UV_EAGAIN;
      return -errno;
    }
#endif
    uv_buf_t bufs[3];
    unsigned nb = 0;
    if (an) bufs[nb++] = uv_buf_init(const_cast<char*>(a), static_cast<unsigned>(an));
    bufs[nb++] = uv_buf_init(const_cast<char*>(b), static_cast<unsigned>(bn));
    bufs[nb++] = uv_buf_init(const_cast<char*>(t), static_cast<unsigned>(tn));
    return uv_try_write(reinterpret_cast<uv_stream_t*>(&c->handle), bufs, nb);
  }

  // The last bytes of a Connection: close response (and the whole corked
  // batch when its last response closes): put our FIN in the SAME segment as
  // the data. Sent as two segments a few microseconds apart, a fast peer
  // (wrk, oha) reads the response and closes before the FIN lands, becomes
  // the active closer, and holds the TIME_WAIT - on macOS, with no port
  // reuse, a churning client then drains its 16k ephemeral ports and the
  // connection rate collapses (measured on loopback: 20k conn/s over 10 s
  // decaying to 5.8k over 40 s, against 25.7k for servers whose FIN rides
  // with the data). macOS: send(MSG_EOF) does data + FIN in one syscall (a
  // short send applies no EOF, so the queued path stays correct). Linux:
  // send(MSG_MORE) holds the segment and shutdown(SHUT_WR) piggybacks the FIN
  // on it. Same return contract as tTryWrite; TLS connections are excluded
  // (close_notify must precede the FIN: closeAfterResponse writes it, then
  // half-closes).
  int tTryWriteLast(Connection* c, const char* p, size_t n) {
#if defined(__APPLE__) || defined(__linux__)
    int fd = -1;
#if defined(__linux__)
    if (!heldFirst(c)) return UV_EAGAIN;
    if (kind_ == TransportKind::Uring) fd = c->ring.fd;
    else if (kind_ == TransportKind::Epoll) fd = c->ep.fd;
    else
#endif
    {
      uv_os_fd_t ofd;
      if (uv_fileno(reinterpret_cast<uv_handle_t*>(&c->handle), &ofd) == 0) fd = static_cast<int>(ofd);
    }
    if (fd < 0) return tTryWrite(c, p, n);
#if defined(__APPLE__)
    // TCP_NOPUSH holds the bytes (a segment shorter than the MSS is not
    // pushed while it is set); with the option cleared again, shutdown(SHUT_WR)
    // queues the FIN and runs tcp_output, which emits the held data + FIN as
    // ONE segment. Without the hold XNU pushes the data segment first and the
    // FIN follows on its own, and a fast peer still closes first ~5% of the
    // time. Two XNU facts shape the sequence: clearing TCP_NOPUSH does not
    // by itself run tcp_output (the bytes would sit until close()), and a
    // send(MSG_EOF) under TCP_NOPUSH stays held for the same reason - both
    // were masked by the immediate close() this path used to end with; the
    // socket now lingers open (closeAfterResponse).
    int on = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NOPUSH, &on, sizeof(on));
    ssize_t r = ::send(fd, p, n, MSG_DONTWAIT);
    int off = 0;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NOPUSH, &off, sizeof(off));
    if (r == static_cast<ssize_t>(n)) {
      ::shutdown(fd, SHUT_WR);
      c->finSent = true;
    }
    // short send: the remainder goes the queued way, uncorked; its completion
    // sends the FIN (closeAfterResponse).
#else
    // Measured alternative (2026-09-13, Linux container, oha + bombardier,
    // three rotated rounds): sending the data segment first and the FIN as
    // its own segment right behind it - so a fast peer usually closes first
    // and holds the TIME_WAIT - was 15-25% SLOWER on connections per second
    // than this coalesced form (a simultaneous close costs both sides). Keep
    // MSG_MORE + shutdown.
    ssize_t r = ::send(fd, p, n, MSG_MORE | MSG_DONTWAIT | MSG_NOSIGNAL);
    if (r == static_cast<ssize_t>(n)) {
      ::shutdown(fd, SHUT_WR);
      c->finSent = true;
    }
#endif
    if (r >= 0) return static_cast<int>(r);
    if (errno == EAGAIN || errno == EWOULDBLOCK) return UV_EAGAIN;
    return -errno;
#else
    return tTryWrite(c, p, n);
#endif
  }

  // A terminal write that ends the connection, eligible for the coalesced FIN.
  bool lastWrite(Connection* c, bool terminal) const {
    return terminal && !c->reqKeepAlive && !c->tls && !c->isWebSocket;
  }

  // Bytes queued for the socket that the kernel has not accepted yet - the
  // backpressure and slow-read-progress signal at every one of its readers.
  // A write that has failed stays in it until the failure is acted on, on a
  // later pass of the loop: until then it is all that tells a handler which
  // is still writing to stop. The engine's own queues keep such a write, and
  // so does libuv's queue size everywhere but on Windows. There libuv counts
  // only a send the kernel has left pending: one the socket refuses outright
  // (the peer has reset the connection) is never in the size, nor is one it
  // takes at once, though the bytes of both are held until their callbacks.
  // By that size a handler which streams for as long as write() returns true
  // is never told to wait once its client has gone, and every piece it goes
  // on to write is copied and kept; a WebSocket being sent to is in the same
  // position, and the limits on what may be queued for one connection see
  // none of it. So on Windows the size is the engine's own count of the
  // writes whose callback has not run (Connection::uvQueued). It differs
  // from libuv's only by those two kinds of write, and like libuv's it gets
  // smaller exactly when a write completes.
  size_t tPendingBytes(Connection* c) {
#if defined(__linux__)
    if (kind_ == TransportKind::Uring) return c->ring.pendingBytes;
    if (kind_ == TransportKind::Epoll) return c->ep.pendingBytes;
#endif
#if defined(_WIN32)
    return c->uvQueued;
#else
    return uv_stream_get_write_queue_size(reinterpret_cast<uv_stream_t*>(&c->handle));
#endif
  }

  // What the kernel holds of this connection's output: bytes written to the
  // socket that the peer has not acknowledged (Linux SIOCOUTQ, macOS
  // SO_NWRITE; the descriptor is the same under TLS and on every transport).
  // -1 where there is no such count (Windows) or the call fails. A system
  // call: for the sweep's look at a connection it is about to close for
  // moving nothing (onSweep), never on the path of a request.
  int64_t tKernelUnsent(Connection* c) {
#if defined(__linux__) || defined(__APPLE__)
    int fd = -1;
#if defined(__linux__)
    if (kind_ == TransportKind::Uring) fd = c->ring.fd;
    else if (kind_ == TransportKind::Epoll) fd = c->ep.fd;
    else
#endif
    {
      uv_os_fd_t ofd;
      if (uv_fileno(reinterpret_cast<uv_handle_t*>(&c->handle), &ofd) == 0) fd = static_cast<int>(ofd);
    }
    if (fd < 0) return -1;
    int n = 0;
#if defined(__linux__)
    if (::ioctl(fd, SIOCOUTQ, &n) != 0) return -1;
#else
    socklen_t len = sizeof(n);
    if (::getsockopt(fd, SOL_SOCKET, SO_NWRITE, &n, &len) != 0) return -1;
#endif
    return n < 0 ? -1 : n;
#else
    (void)c;
    return -1;
#endif
  }

  // Response bytes handed to the transport and still held for it: what
  // outputBacklogged() measures. On the engine's own transports that is the
  // write queue, which keeps a write that has failed until the failure is
  // acted on. On libuv it is the engine's own count of the writes whose
  // callback has not run - not libuv's queue size, which no longer includes
  // what the socket has taken of a write (and on Windows never includes a
  // write that fails at once), while its bytes are held here until the
  // callback: the responses queued behind a reset would not be counted, and
  // the requests pipelined behind them would all be answered into memory.
  size_t tOutputHeld(Connection* c) {
#if defined(__linux__)
    if (kind_ == TransportKind::Uring) return c->ring.pendingBytes;
    if (kind_ == TransportKind::Epoll) return c->ep.pendingBytes;
#endif
    return uvOutputHeld(c);
  }
  // (Out of line and through a volatile read, so that the compiler treats it
  // as it treated the libuv call it stands in for. A plain load here was
  // fetched ahead of the test that says whether it is wanted at all: five
  // instructions on the path of every request, on every transport.)
  MORO_NOINLINE static size_t uvOutputHeld(const Connection* c) {
    return *static_cast<const volatile size_t*>(&c->uvQueued);
  }

  bool tIsClosing(Connection* c) {
#if defined(__linux__)
    if (kind_ == TransportKind::Uring) return c->ring.state >= 2;
    if (kind_ == TransportKind::Epoll) return c->ep.state >= 2;
#endif
    return uv_is_closing(reinterpret_cast<uv_handle_t*>(&c->handle)) != 0;
  }

  // Begin tearing the socket down; freeConnection runs once the transport is
  // done with it (uv close callback / last CQE).
  void tCloseConn(Connection* c) {
#if defined(__linux__)
    if (kind_ == TransportKind::Uring) {
      uringCloseConn(c);
      return;
    }
    if (kind_ == TransportKind::Epoll) {
      // Nothing stays held for a connection that is going. (Its socket is open
      // until the close callback, so the batch's end would still reach it;
      // this way no write that is held names a connection that is closed.)
      heldFirst(c);
      epollCloseConn(c);
      return;
    }
#endif
    uv_read_stop(reinterpret_cast<uv_stream_t*>(&c->handle));
    uv_close(reinterpret_cast<uv_handle_t*>(&c->handle), onCloseFree);
  }

  bool tPeerName(Connection* c, struct sockaddr_storage* addr, int* len) {
#if defined(__linux__)
    if (kind_ != TransportKind::Uv) {
      const int fd = kind_ == TransportKind::Uring ? c->ring.fd : c->ep.fd;
      socklen_t sl = static_cast<socklen_t>(*len);
      if (::getpeername(fd, reinterpret_cast<sockaddr*>(addr), &sl) != 0) return false;
      *len = static_cast<int>(sl);
      return true;
    }
#endif
    return uv_tcp_getpeername(&c->handle, reinterpret_cast<sockaddr*>(addr), len) == 0;
  }

  bool tBoundName(struct sockaddr_storage* addr, int* len) {
#if defined(__linux__)
    if (kind_ != TransportKind::Uv && listenFd_ >= 0) {
      socklen_t sl = static_cast<socklen_t>(*len);
      if (::getsockname(listenFd_, reinterpret_cast<sockaddr*>(addr), &sl) != 0) return false;
      *len = static_cast<int>(sl);
      return true;
    }
    if (uvListenFd_ >= 0) {
      socklen_t sl = static_cast<socklen_t>(*len);
      if (::getsockname(uvListenFd_, reinterpret_cast<sockaddr*>(addr), &sl) != 0) return false;
      *len = static_cast<int>(sl);
      return true;
    }
#endif
    return uv_tcp_getsockname(&tcp_, reinterpret_cast<sockaddr*>(addr), len) == 0;
  }

  // The uring listener (the uv listener handle is closed by the caller).

#if !defined(_WIN32)
  // ---- Handing connections over (src/handoff.h says why) ----
  //
  // A server that listens with reusePort, without TLS, joins the group of
  // its address, whatever its transport (not on Windows, which has no
  // reusePort). From then on it says,
  // every kHandMs of its loop's turns, how many of its connections something
  // was read from in that time and how much of the time its loop was not
  // waiting. A server that finds itself busy, with more such connections
  // than the group's servers have on average by a quarter and one, gives the
  // excess to the servers that are idle and have fewer than the average:
  // each its share of what they lack, and each giver its share of what is
  // given, worked out from the same figures on every thread, so that two
  // busy servers giving in the same instant fill the idle ones once and not
  // twice.
  //
  // Only a connection at rest is given (handMovable): its descriptor is all
  // there is of it. The giver takes it off its books as a close would and
  // lets go of the socket without closing the connection (epollHandOff,
  // uringHandOff, uvHandOff: each transport has its own way), the descriptor goes into
  // the taker's inbox, and the taker's loop accepts it as it accepts any
  // other. Unread bytes wait in the socket meanwhile and are reported to the
  // taker. A taker that stopped taking in between leaves the connection with
  // the giver.
  //
  // What it does not do: a thread that is busy with one connection keeps it
  // (a connection is not divided); connections under TLS, HTTP/2 and
  // WebSocket connections stay where they were accepted (their state is
  // more than a descriptor); nothing moves from a thread that is not busy,
  // however unevenly its connections lie, since nothing is waiting there;
  // and nothing moves to a thread that is busy, however few connections it
  // has, since its time is taken.
  static constexpr uint64_t kHandIntervalMs = 100;  // an interval (EpollLoop::kHandMs is the same)
  static constexpr uint32_t kHandBusy = 768;      // of 1024: a loop this busy may give
  static constexpr uint32_t kHandIdle = 512;      // ...and one no busier than this may take
  static constexpr uint64_t kHandStaleMs = 350;   // a member that has said nothing for this long has had no turns
  static constexpr uint8_t kHandRest = 2;         // intervals a giver waits to see what its giving did

  void handJoin() {
    if (handOpen_ || !limits_.reusePort || !limits_.handoff || tlsEnabled_ || !handoff::allowed()) return;
    sockaddr_storage bound{};
    int len = sizeof(bound);
    if (!tBoundName(&bound, &len) || len <= 0) return;
    auto me = std::make_shared<handoff::Member>();
    me->wake.data = this;
    if (uv_async_init(loop_, &me->wake, onHandWake) != 0) return;
    // Like the notification handle: descriptors can only arrive while this
    // server has a listener, which keeps the loop alive on its own.
    uv_unref(reinterpret_cast<uv_handle_t*>(&me->wake));
    liveHandles_++;  // balanced in onHandWakeClosed
    me->open = true;
#if defined(__linux__)
    me->takesRead = kind_ == TransportKind::Uring;
#endif
    hand_ = me;
    handKey_.assign(reinterpret_cast<const char*>(&bound), static_cast<size_t>(len));
    handGroup_ = handoff::join(handKey_, me);
    handOpen_ = true;
    uv_loop_configure(loop_, UV_METRICS_IDLE_TIME);
#if defined(__linux__)
    if (kind_ == TransportKind::Epoll) {
      epoll_->handOn = true;  // its intervals end with the loop's turns (EpollLoop::finishTurn)
      return;
    }
    if (kind_ == TransportKind::Uring) {
      uring_->handOn = true;  // ...and the ring's with its reaps (UringLoop::reap)
      return;
    }
#endif
    // The libuv transport has no turn of its own to end: a read that finds
    // the interval over arms this handle, which runs before the loop's next
    // poll (handDue, onHandPrepare). Before the poll and not after it: a
    // response written to a stream is complete when its write callback has
    // run, which is at the start of the next iteration, so after a poll
    // every connection that was just answered still has a write to its name
    // and none of the busy ones is at rest.
    handCheck_.data = this;
    uv_prepare_init(loop_, &handCheck_);
    uv_unref(reinterpret_cast<uv_handle_t*>(&handCheck_));
    liveHandles_++;  // balanced by onServerHandleClosed (handLeave)
    handCheckInit_ = true;
    handNext_ = uv_now(loop_) + kHandIntervalMs;
    handUv_ = true;
  }

  // With the listener: nothing more is taken, what was on its way in is
  // taken now (or closed, with a server that is closing), and nothing more
  // is given.
  void handLeave() {
    if (!handOpen_) return;
    handOpen_ = false;
    handUv_ = false;
    handoff::leave(handKey_, handGroup_, hand_);
    handGroup_.reset();
    std::vector<handoff::Parcel> late;
    {
      std::lock_guard<std::mutex> hold(hand_->lock);
      hand_->open = false;
      late.swap(hand_->inbox);
    }
    handAdopt(late);
    uv_close(reinterpret_cast<uv_handle_t*>(&hand_->wake), onHandWakeClosed);
    if (handCheckInit_) {
      handCheckInit_ = false;
      handCheckOn_ = false;
      uv_prepare_stop(&handCheck_);
      uv_close(reinterpret_cast<uv_handle_t*>(&handCheck_), onServerHandleClosed);
    }
  }
  static void onHandWakeClosed(uv_handle_t* h) {
    Server* s = static_cast<Server*>(h->data);
    s->hand_.reset();  // (givers that still hold it find it shut)
    s->liveHandles_--;
    s->checkFullyClosed();  // may delete s
  }

  static void onHandWake(uv_async_t* h) {
    Server* s = static_cast<Server*>(h->data);
    if (!s->hand_) return;
    std::vector<handoff::Parcel> parcels;
    {
      std::lock_guard<std::mutex> hold(s->hand_->lock);
      parcels.swap(s->hand_->inbox);
    }
    s->handAdopt(parcels);
  }
  void handAdopt(std::vector<handoff::Parcel>& parcels) {
    for (handoff::Parcel& p : parcels) {
      if (closeRequested_) {
        ::close(p.fd);
        continue;
      }
      handIn_++;
      handTake(p);
    }
  }
  // A descriptor becomes a connection of this server, as an accepted one
  // does.
  void handTake(handoff::Parcel& p) {
#if defined(__linux__)
    if (kind_ == TransportKind::Uring) {
      if (uring_->dead) ::close(p.fd);  // (between the ring's death and the move to epoll: nothing can read it)
      else if (p.read.empty()) uringAcceptFd(p.fd, 0);
      else uringTakeRead(p);
      return;
    }
    if (!p.read.empty()) {  // (posted before the ring died, which every connection of this thread went with)
      ::close(p.fd);
      return;
    }
    if (kind_ == TransportKind::Epoll) {
      epollAcceptFd(p.fd, 0);
      return;
    }
#endif
    uvTakeFd(p.fd, 0);
  }

  // The libuv transport: called for every read while this server is in a
  // group, and arms the handle when the interval is over.
  MORO_ALWAYS_INLINE void handDue() {
    if (handUv_ && uv_now(loop_) >= handNext_ && !handCheckOn_) [[unlikely]] {
      handCheckOn_ = true;
      uv_prepare_start(&handCheck_, onHandPrepare);
    }
  }
  static void onHandPrepare(uv_prepare_t* h) {
    Server* s = static_cast<Server*>(h->data);
    s->handCheckOn_ = false;
    uv_prepare_stop(&s->handCheck_);
    const uint64_t now = uv_hrtime();
    const uint64_t idle = uv_metrics_idle_time(s->loop_);
    uint32_t busy = 0;  // (the first interval has no beginning to measure from)
    if (s->handAt_ != 0 && now > s->handAt_) {
      const uint64_t span = now - s->handAt_;
      const uint64_t waited = idle - s->handIdle_;
      busy = waited >= span ? 0 : static_cast<uint32_t>((span - waited) * 1024 / span);
    }
    s->handAt_ = now;
    s->handIdle_ = idle;
    s->handNext_ = uv_now(s->loop_) + kHandIntervalMs;
    s->handInterval(now / 1000000, busy, true);
  }

  // The end of one of this server's intervals (EpollLoop::handInterval,
  // onHandPrepare).
  void handInterval(uint64_t nowMs, uint32_t busy, bool clean) {
    if (!handOpen_) return;
    const uint32_t active = handActive_;
    const uint16_t interval = handTick_;
    handActive_ = 0;
    if (++handTick_ == 0) handTick_ = 1;
    handoff::Member& me = *hand_;
    uint32_t room = UINT32_MAX;
    if (limits_.maxConnections) {
      const size_t taken = tcpTaken();
      room = taken < limits_.maxConnections ? static_cast<uint32_t>(limits_.maxConnections - taken) : 0;
    }
    me.active.store(active, std::memory_order_relaxed);
    me.busy.store(busy, std::memory_order_relaxed);
    me.room.store(room, std::memory_order_relaxed);
    me.stamp.store(nowMs, std::memory_order_relaxed);
    if (handRest_ != 0) {
      handRest_--;
      return;
    }
    if (!clean || busy < kHandBusy || active < 2) return;
    // Connections that came to rest in a write's completion are waiting to
    // have their request state taken back (queueRest); nothing of theirs is
    // on the stack at the end of an interval.
    if (!restQueue_.empty()) drainRest();
    handGive(nowMs, active, interval);
  }

  // More than the average by a quarter and one: what a server must have to
  // give, so that servers with about as much as each other leave each other
  // alone, and so that one connection is never passed around.
  static bool handAbove(double active, double mean) { return active > mean * 1.25 + 1.0; }

  MORO_NOINLINE void handGive(uint64_t nowMs, uint32_t active, uint16_t interval) {
    std::vector<std::shared_ptr<handoff::Member>> all;
    {
      std::lock_guard<std::mutex> hold(handGroup_->lock);
      all = handGroup_->members;
    }
    const size_t n = all.size();
    if (n < 2) return;
    // What each member last said. One that has said nothing lately has had
    // no turns: it is idle and has nothing.
    struct Said {
      uint32_t active, busy, room;
    };
    std::vector<Said> said(n);
    uint64_t total = 0;
    for (size_t i = 0; i < n; i++) {
      handoff::Member& m = *all[i];
      if (&m == hand_.get()) {
        said[i] = {active, 1024, 0};
      } else {
        const uint64_t at = m.stamp.load(std::memory_order_relaxed);
        const bool lately = at != 0 && nowMs - at <= kHandStaleMs;
        said[i] = {lately ? m.active.load(std::memory_order_relaxed) : 0,
                   lately ? m.busy.load(std::memory_order_relaxed) : 0, m.room.load(std::memory_order_relaxed)};
      }
      total += said[i].active;
    }
    const double mean = static_cast<double>(total) / static_cast<double>(n);
    if (!handAbove(active, mean)) return;
    // What the givers have over the average, this one among them, and what
    // the takers lack of it.
    const double mine = active - mean;
    double over = mine;
    double lacking = 0;
    struct Taker {
      size_t member;
      double lacks;
    };
    std::vector<Taker> takers;
    for (size_t i = 0; i < n; i++) {
      if (all[i].get() == hand_.get()) continue;
      const Said& s = said[i];
      if (s.busy >= kHandBusy && handAbove(s.active, mean)) {
        over += s.active - mean;
      } else if (s.busy <= kHandIdle && s.active < mean && s.room != 0) {
        const double lacks = std::min(mean - s.active, static_cast<double>(s.room));
        takers.push_back({i, lacks});
        lacking += lacks;
      }
    }
    if (takers.empty() || lacking <= 0) return;
    const size_t count = static_cast<size_t>(std::min(mine, lacking * mine / over));
    if (count == 0) return;
    // The connections: the ones that brought work in the interval that just
    // ended, and can go as they are.
    std::vector<Connection*> going;
    going.reserve(count);
    for (Connection* c : conns_) {
      if (c->handSeen != interval || !handMovable(c)) continue;
      going.push_back(c);
      if (going.size() == count) break;
    }
    if (going.empty()) return;
    // Dealt out by what each taker lacks, the fractions carried from one
    // taker to the next.
    const double each = static_cast<double>(going.size()) / lacking;
    double due = 0;
    size_t next = 0;
    for (const Taker& t : takers) {
      due += t.lacks * each;
      const size_t upto = std::min(going.size(), static_cast<size_t>(due + 0.5));
      for (; next < upto; next++) handOff(going[next], all[t.member]);
    }
    handRest_ = kHandRest;
  }

  // At rest, plain HTTP/1 and nothing of it anywhere but in its descriptor:
  // no request state, nothing counted in the buffer budget, nothing queued
  // to write or written and not yet completed, no close under way, and not
  // the connection a read or a batch further up the stack is working on.
  bool handMovable(const Connection* c) const {
    if (c->rq != nullptr || !c->resting || c->restQueued || c->tls != nullptr || c->held != 0 || c->counted != 0 ||
        !quiet(c) || c->finSent || c->shutdownReq != nullptr || c == reading_ || c == batchLoopConn_) {
      return false;
    }
#if defined(__linux__)
    if (kind_ == TransportKind::Epoll) {
      return c->ep.state == 1 && !c->ep.wantOut && !c->ep.eofSeen && !c->ep.inFlush && !c->ep.completionPending &&
             !c->ep.writeError && c->ep.wqHead == nullptr && c->ep.pendingBytes == 0 && c->ep.recvFlags == 0 &&
             c->ep.heldAt == 0;
    }
    if (kind_ == TransportKind::Uring) {
      // Reading through its multishot receive, which is in flight and not
      // being called back, and nothing of a send anywhere.
      return c->ring.state == 1 && c->ring.recvArmed && !c->ring.recvCancel && !c->ring.sendInflight &&
             !c->ring.eofSeen && c->ring.wqHead == nullptr && c->ring.pendingBytes == 0 && c->ring.held == nullptr &&
             !c->ring.heldEof && !uring_->dead;
    }
#endif
    return c->uvQueued == 0 && uv_is_closing(reinterpret_cast<const uv_handle_t*>(&c->handle)) == 0;
  }

  void handOff(Connection* c, const std::shared_ptr<handoff::Member>& to) {
#if defined(__linux__)
    if (kind_ == TransportKind::Epoll) {
      epollHandOff(c, to);
      return;
    }
    if (kind_ == TransportKind::Uring) {
      uringHandOff(c, to);
      return;
    }
#endif
    uvHandOff(c, to);
  }

  // What doClose does for a connection at rest, short of the transport's
  // close: it leaves this server's books.
  void handUnbook(Connection* c) {
    c->closing = true;
    c->inputClosed = true;
    conns_.erase(c);
    mem_->conns--;
    if (!pressSeen_.empty()) pressSeen_.erase(c);
#if defined(__linux__)
    if (c->freshKiB != 0) freshTaken(c, SIZE_MAX);
#endif
    c->resting = false;
    resting_--;
  }

#if defined(__linux__)
  // The epoll transport: the watcher is stopped, and the descriptor goes on at
  // the end of the turn, where a closed connection's is closed (EpollLoop,
  // "Closed connections").
  void epollHandOff(Connection* c, const std::shared_ptr<handoff::Member>& to) {
    handUnbook(c);
    // A receive buffer this thread had made smaller for its own crowd is
    // the system's size again: the taker fits it to its own, if it must.
    if (c->rcvExp != 0) {
      const int half = static_cast<int>(systemRcvBuf() / 2);  // the kernel doubles what it is given
      ::setsockopt(c->ep.fd, SOL_SOCKET, SO_RCVBUF, &half, sizeof(half));
    }
    handGoing_.emplace(c, to);
    handOut_++;
    c->ep.state = 2;
    c->ep.moving = true;
    epoll_->forget(c);
    uv_poll_stop(&c->ep.poll);
    epoll_->bury(c);
  }
  void epollMoved(Connection* c) {
    const int fd = c->ep.fd;
    c->ep.fd = -1;
    std::shared_ptr<handoff::Member> to;
    auto it = handGoing_.find(c);
    if (it != handGoing_.end()) {
      to = std::move(it->second);
      handGoing_.erase(it);
    }
    if (!to || !handoff::post(*to, fd)) {
      // The taker has stopped taking since. The connection stays here,
      // unless this server is closing as well.
      handOut_--;
      if (closeRequested_) ::close(fd);
      else epollAcceptFd(fd, 0);
    }
    freeConnection(c);  // may delete the Server (checkFullyClosed)
  }
#endif

#if defined(__linux__)
  // The io_uring transport: a receive is in flight on the connection, and
  // the kernel may complete it at any moment until it has been called back.
  // So the connection is first taken from its receive the way a paced one is
  // (state 0: what the receive completes from here on is set aside,
  // uringSetAside) - only it is not put on the loop's list, so nothing reads
  // its socket either - and the receive is cancelled. When the last
  // completion that names it is in (uringHandDone, from uringFreeIfDone), the
  // descriptor and what was set aside are all there is of it, and both go.
  // (A connection for which something had been set aside used to stay. On a
  // busy thread that is nearly every one of them where the kernel posts its
  // completions at our system calls and not when it is asked to, as on a ring
  // in the coop-taskrun mode: the next request is there before the cancel is.
  // Such a thread kept its work while the others had none.)
  void uringHandOff(Connection* c, const std::shared_ptr<handoff::Member>& to) {
    c->ring.state = 0;
    uringCancelRecv(c);
    if (!c->ring.recvCancel) {
      c->ring.state = 1;  // no submission entry to cancel with: it stays as it was
      return;
    }
    handGoing_.emplace(c, to);
  }
  // True when `c` was freed.
  MORO_NOINLINE bool uringHandDone(Connection* c) {
    if (c->ring.inflight != 0 || c->ring.recvArmed || c->ring.recvCancel) return false;  // completions still due
    auto it = handGoing_.find(c);
    if (it == handGoing_.end()) return false;  // paced in the ordinary way
    std::shared_ptr<handoff::Member> to = std::move(it->second);
    handGoing_.erase(it);
    std::string* const read = static_cast<std::string*>(c->ring.held);
    if ((read == nullptr || read->size() <= kRecvPassBytes) && !c->ring.heldEof && !c->ring.eofSeen && !c->closing &&
        !closeRequested_ && c->rq == nullptr && c->resting && handoff::post(*to, c->ring.fd, read)) {
      handUnbook(c);
      handOut_++;
      c->ring.fd = -1;  // the taker's now: nothing here closes it
      c->ring.state = 3;
      freeConnection(c);
      return true;
    }
    // Its peer has ended it, or sent more than a read's worth, or the taker
    // has stopped taking: served here, on the loop's list.
    uring_->pace(c);
    return false;
  }
#endif

  // The libuv transport: a stream cannot be made to let go of its socket,
  // but closing a descriptor closes a connection only when it was the last
  // one that named it. The taker is given a second descriptor of the same
  // socket, and the stream is closed with the first.
  void uvHandOff(Connection* c, const std::shared_ptr<handoff::Member>& to) {
    uv_os_fd_t own;
    if (uv_fileno(reinterpret_cast<const uv_handle_t*>(&c->handle), &own) != 0) return;
    const int fd = ::fcntl(static_cast<int>(own), F_DUPFD_CLOEXEC, 0);
    if (fd < 0) return;  // (out of descriptors: the connection stays)
    if (!handoff::post(*to, fd)) {
      ::close(fd);  // the taker stopped taking: nothing has changed here
      return;
    }
#if defined(__linux__)
    // (A receive buffer made smaller for this thread's crowd goes back to
    // the system's size, as on epoll; the socket is the one both name.)
    if (c->rcvExp != 0) {
      const int half = static_cast<int>(systemRcvBuf() / 2);
      ::setsockopt(static_cast<int>(own), SOL_SOCKET, SO_RCVBUF, &half, sizeof(half));
    }
#endif
    handUnbook(c);
    handOut_++;
    uv_read_stop(reinterpret_cast<uv_stream_t*>(&c->handle));
    uv_close(reinterpret_cast<uv_handle_t*>(&c->handle), onCloseFree);
  }
  // An accepted (or handed-over) descriptor becomes a libuv stream of this
  // server's.
  void uvTakeFd(int fd, uint8_t brings) {
    Connection* c = new Connection();
    c->server = this;
    c->freshKiB = brings;
    mem_->fresh += size_t{brings} * 1024;
    c->handle.data = c;
    uv_tcp_init(loop_, &c->handle);
    liveHandles_++;  // balanced by onCloseFree's decrement
    if (uv_tcp_open(&c->handle, fd) != 0) {
      ::close(fd);
      uv_close(reinterpret_cast<uv_handle_t*>(&c->handle), onCloseFree);
      return;
    }
    attachConnection(c);
    uv_read_start(reinterpret_cast<uv_stream_t*>(&c->handle), onAlloc, onRead);
  }

  std::shared_ptr<handoff::Member> hand_;       // this server's place in its group; null outside one
  std::shared_ptr<handoff::Group> handGroup_;
  std::string handKey_;                         // the address the group is of, as getsockname gave it
  bool handOpen_ = false;                       // in the group, giving and taking
  bool handUv_ = false;                         // ...on the libuv transport (handDue)
  bool handCheckInit_ = false;                  // handCheck_ made, to be closed with the listener
  bool handCheckOn_ = false;                    // ...and armed for this iteration
  uint8_t handRest_ = 0;                        // intervals left of a giver's wait
  uv_prepare_t handCheck_;                      // the libuv transport's end of an interval
  uint64_t handNext_ = 0;                       // when its interval ends (uv_now)
  uint64_t handAt_ = 0;                         // where the clock and the loop's idle time stood when it began
  uint64_t handIdle_ = 0;
  std::unordered_map<Connection*, std::shared_ptr<handoff::Member>> handGoing_;  // given, their watcher closing (epoll) or their receive being called back (io_uring): who they are for
#endif  // !_WIN32

  void tCloseListener() {
#if !defined(_WIN32)
    handLeave();
#endif
#if defined(__linux__)
    if (kind_ == TransportKind::Uring) uringCloseListener();
    if (kind_ == TransportKind::Epoll) epollCloseListener();
    if (kind_ == TransportKind::Uv) uvCloseListener();
#endif
  }

#if defined(__linux__)
  // ---- io_uring arm ----
  // One ring per loop thread (UringLoop), shared by every uring Server on
  // it. The Server owns its listening fd and its connections' fds; the
  // kernel owns the receive buffers (provided-buffer ring) and hands one to
  // us per completed recv. Lifetime rule: a Connection is freed only when
  // state == 3 (its CLOSE completed) AND inflight == 0 (every SQE that named
  // it has completed), so no CQE can ever refer to freed memory.

 public:
  // Public: the binding registers UringLoop::shutdownForThread as the
  // per-thread environment cleanup hook.
  // The thread's event loops, kept in its ThreadState (thread_state.h), not
  // in thread_locals of their own: UringLoop::slot and EpollLoop::slot hand
  // out these fields.
  struct UringLoop;
  struct EpollLoop;
  struct LoopSlots {
    UringLoop* uring = nullptr;
    EpollLoop* epoll = nullptr;
  };
  static LoopSlots& loopSlots() {
    ThreadState& t = threadState();
    if (t.loopSlots == nullptr) {
      t.loopSlots = new LoopSlots();
      t.freeLoopSlots = [](void* p) { delete static_cast<LoopSlots*>(p); };
    }
    return *static_cast<LoopSlots*>(t.loopSlots);
  }

  struct UringLoop {
    uring::Ring<uring::LinuxSys> ring;
    uring::BufRing<uring::LinuxSys> bufs;
    uv_loop_t* loop = nullptr;
    uv_poll_t poll;
    uv_prepare_t prepare;
    uv_idle_t undertaker;  // runs bury() from the loop for a dead ring (see die), retire() for an unused one
    int refs = 0;         // listening servers + live connections (ref/unref the poll handle)
    bool pollRef = false;
    bool dead = false;    // io_uring_enter started failing: no new uring work
    bool buried = false;  // ... and everything that lived on the ring has been released (bury)
    bool retired = false; // unused and given back (retire): only its handles are still closing
    UringLoop* older = nullptr;  // the ring this one took over from, while that one's handles are closing
    uint8_t inReap = 0;   // 1 inside reap(); 2 once this pass has been given its number (passNo)
    uint32_t passNo = 0;  // numbers the passes in which receive completions were counted (Server::uringCount)
    // Connections that are closed and not freed yet: waiting for their
    // cancel/close completions, or - on a dead ring - for bury(). Intrusive,
    // through UringConn::closingPrev/closingNext.
    Connection* closing = nullptr;
    int closedHandles = 0;
    int efd = -1;         // DEFER_TASKRUN: the registered eventfd the poll handle waits on
    bool woke = false;    // the eventfd fired since the last reap round
    std::vector<Connection*> rearm;  // multishot recvs to re-issue after a reap round
    std::unordered_set<Server*> servers;
    int emfileFd = -1;
    // Receive pacing: the connections that went over the bound in one pass
    // (Server::uringCount). The idle handle serves each of them once per
    // loop turn (onPacer) and keeps the loop turning while there are any.
    std::vector<Connection*> paced;
    std::vector<Connection*> pacedTurn;  // onPacer's working copy, kept for its storage
    // "Handing connections over": as on the epoll loop (EpollLoop::handOn).
    bool handOn = false;
    uint64_t handNext = 0;
    uint64_t handAt = 0;
    uint64_t handIdle = 0;
    uv_idle_t pacer;
    bool pacerOn = false;

    static UringLoop*& slot() { return loopSlots().uring; }

    static UringLoop* get(uv_loop_t* loop) {
      UringLoop*& s = slot();
      if (s && !s->retired) return s->dead ? nullptr : s;
      auto* u = new UringLoop();
      u->loop = loop;
      const uring::RingMode& mode = Server::uringModeSlot();
      if (u->ring.open(uring::kSqEntries, mode.setupFlags, uring::kCqEntries) < 0) {
        delete u;
        return nullptr;
      }
      if (u->bufs.init(u->ring, uring::kBufGroup, uring::kBufCount, uring::kBufSize) < 0) {
        u->ring.close();
        delete u;
        return nullptr;
      }
      // DEFER_TASKRUN posts nothing to the ring fd: the loop waits on a
      // registered eventfd the kernel signals when local task work is queued.
      int waitFd = u->ring.fd();
      if (mode.eventfd) {
        u->efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (u->efd < 0 || u->ring.registerEventfd(u->efd) < 0) {
          if (u->efd >= 0) ::close(u->efd);
          u->bufs.destroy(u->ring);
          u->ring.close();
          delete u;
          return nullptr;
        }
        waitFd = u->efd;
      }
      u->poll.data = u;
      if (uv_poll_init(loop, &u->poll, waitFd) != 0) {
        if (u->efd >= 0) ::close(u->efd);
        u->bufs.destroy(u->ring);
        u->ring.close();
        delete u;
        return nullptr;
      }
      u->prepare.data = u;
      uv_prepare_init(loop, &u->prepare);
      u->undertaker.data = u;
      uv_idle_init(loop, &u->undertaker);
      u->pacer.data = u;
      uv_idle_init(loop, &u->pacer);
      uv_prepare_start(&u->prepare, onPrepare);
      uv_unref(reinterpret_cast<uv_handle_t*>(&u->prepare));
      uv_poll_start(&u->poll, UV_READABLE, onReadable);
      uv_unref(reinterpret_cast<uv_handle_t*>(&u->poll));
      u->emfileFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
      u->older = s;  // a ring given back whose handles are still closing, if any (retire)
      s = u;
      return u;
    }

    // The poll handle keeps the process alive exactly when a listener or a
    // connection exists - libuv's active-handle rule, reproduced.
    void addRef() {
      if (++refs == 1 && !pollRef) {
        uv_ref(reinterpret_cast<uv_handle_t*>(&poll));
        pollRef = true;
      }
    }
    void release() {
      if (--refs == 0) {
        if (pollRef) {
          uv_unref(reinterpret_cast<uv_handle_t*>(&poll));
          pollRef = false;
        }
        retireIfUnused();
      }
    }

    // No listener and no connection is left on this ring: the loop gives it
    // back (retire), from the idle handle - this may be running inside a
    // reap - unless a listener has arrived by then. A dead ring is kept: it
    // is what tells later servers on this thread to use the epoll transport.
    void retireIfUnused() {
      if (refs == 0 && !dead && !retired) uv_idle_start(&undertaker, onUndertaker);
    }

    // The ring, its eventfd and the spare descriptor are closed here and
    // now, so that a process that has closed its last server holds nothing
    // of the transport's; the next listen() on this thread sets up a new
    // ring (get). libuv has let go of the descriptors once uv_close() has
    // returned; the object goes with the last of its handles, and stays
    // reachable until then - as the thread's ring, or through `older` of the
    // one that has taken its place - for shutdownForThread to wait for.
    void retire() {
      retired = true;
      uv_close(reinterpret_cast<uv_handle_t*>(&poll), onRetiredHandleClosed);
      uv_close(reinterpret_cast<uv_handle_t*>(&prepare), onRetiredHandleClosed);
      uv_close(reinterpret_cast<uv_handle_t*>(&undertaker), onRetiredHandleClosed);
      uv_close(reinterpret_cast<uv_handle_t*>(&pacer), onRetiredHandleClosed);
      if (emfileFd >= 0) ::close(emfileFd);
      if (efd >= 0) ::close(efd);
      bufs.destroy(ring);
      ring.close();
    }
    static void onRetiredHandleClosed(uv_handle_t* h) {
      UringLoop* u = static_cast<UringLoop*>(h->data);
      if (++u->closedHandles < 4) return;
      UringLoop*& s = slot();
      if (s == u) {
        s = u->older;
      } else {
        for (UringLoop* p = s; p; p = p->older) {
          if (p->older == u) {
            p->older = u->older;
            break;
          }
        }
      }
      delete u;
    }

    void linkClosing(Connection* c) {
      c->ring.closingPrev = nullptr;
      c->ring.closingNext = closing;
      if (closing) closing->ring.closingPrev = c;
      closing = c;
      c->ring.closingLinked = true;
    }
    void unlinkClosing(Connection* c) {
      if (!c->ring.closingLinked) return;
      Connection* prev = static_cast<Connection*>(c->ring.closingPrev);
      Connection* next = static_cast<Connection*>(c->ring.closingNext);
      if (prev) prev->ring.closingNext = next;
      else closing = next;
      if (next) next->ring.closingPrev = prev;
      c->ring.closingLinked = false;
    }

    // io_uring_enter. The sanitizer build has a fault point here, switched
    // on by a test: a ring that refuses every enter from then on.
    int enter(unsigned minComplete, uint32_t flags) {
#if defined(MORO_ENGINE_TEST_FAULTS)
      if (std::getenv("MORO_ENGINE_TEST_FAIL_URING_ENTER")) return -ENXIO;
#endif
      return ring.enter(minComplete, flags);
    }

    // Next SQE; the submission ring is flushed inline when full, so an SQE is
    // never dropped. nullptr only once the ring is dead.
    uring::abi::io_uring_sqe* sqe() {
      if (dead) return nullptr;
      uring::abi::io_uring_sqe* s = ring.sqe();
      if (s) return s;
      if (!flush()) return nullptr;
      return ring.sqe();
    }

    // Submit pending SQEs (no wait). False once the ring is dead.
    bool flush() {
      if (dead) return false;
      if (ring.pending() == 0) return true;
      int r = enter(0, 0);
      if (r < 0 && r != -EINTR && r != -EAGAIN && r != -EBUSY) {
        die();
        return false;
      }
      return true;
    }

    // The ring no longer takes submissions. From here on no SQE is handed
    // out and nothing is entered or reaped. What lived on the ring is
    // released by bury(), which closes and frees every connection and so
    // needs a stack that holds none - and this may be running inside a write
    // the application is making (an SQE was wanted and the queue was full),
    // or inside the dispatch of a completion. So the loop does it, from an
    // idle handle: started here, it runs before the loop can block again.
    MORO_NOINLINE void die() {
      if (dead) return;
      dead = true;
      std::fprintf(stderr, "[morojs-engine] io_uring_enter failed; aborting io_uring connections on this thread\n");
      uv_idle_start(&undertaker, onUndertaker);
    }

    static void onUndertaker(uv_idle_t* h) {
      UringLoop* u = static_cast<UringLoop*>(h->data);
      if (!u->dead) {
        uv_idle_stop(&u->undertaker);
        if (u->refs == 0) u->retire();  // (see retireIfUnused)
        return;
      }
      u->bury();
      u->freeClosing();  // also what was closed after the burial (uringCloseDead)
      uv_idle_stop(&u->undertaker);
    }

    // Release everything that lived on a dead ring. No completion will be
    // reaped again, so nothing here may wait for one.
    MORO_NOINLINE void bury() {
      if (buried) return;
      buried = true;
      rearm.clear();
      uv_prepare_stop(&prepare);  // it reads the ring, which is about to go
      // A CLOSE the kernel never took has not closed its descriptor.
      ring.forEachUnsubmitted([](const uring::abi::io_uring_sqe& s) {
        if (s.opcode == uring::abi::IORING_OP_CLOSE && s.fd >= 0) ::close(s.fd);
      });
      // Every live connection goes through the normal abort path (callbacks
      // fire once); none is freed while that runs application code.
      std::vector<Server*> srvs(servers.begin(), servers.end());
      for (Server* s : srvs) s->uringAbortAll();
      // A connection accepted by a completion that was never reaped has no
      // owner.
      ring.forEachCqe([](const uring::abi::io_uring_cqe& c) {
        if (uring::tagOf(c.user_data) == uring::kTagAccept && c.res >= 0) ::close(c.res);
      });
      // The kernel still holds every operation that was in flight: armed
      // receives and accepts, a send waiting for its socket. Closing the
      // ring cancels them, and only then are the buffers they point into
      // freed, with the connections that were already waiting for
      // completions when the ring died.
      uv_poll_stop(&poll);
      bufs.destroy(ring);
      ring.close();
      freeClosing();
      // Servers that were listening carry on, on the epoll transport.
      for (Server* s : srvs) s->uringRingDied();
    }

    void freeClosing() {
      while (closing) {
        Connection* c = closing;
        c->ring.state = 3;
        c->ring.inflight = 0;
        c->server->uringFreeIfDone(c);
      }
    }

    void pace(Connection* c) {
      paced.push_back(c);
      if (!pacerOn) {
        pacerOn = true;
        uv_idle_start(&pacer, onPacer);
      }
    }
    void unpace(Connection* c) {
      auto it = std::find(paced.begin(), paced.end(), c);
      if (it != paced.end()) paced.erase(it);
      if (paced.empty() && pacerOn) {
        pacerOn = false;
        uv_idle_stop(&pacer);
      }
    }
    // One service per paced connection per loop turn. Serving runs
    // application code, which may close any connection (uringCloseConn takes
    // it off `paced`); none is freed while this runs - that takes a reap or
    // the undertaker - so the copy holds no dead pointer.
    static void onPacer(uv_idle_t* h) {
      UringLoop* u = static_cast<UringLoop*>(h->data);
      u->pacedTurn.assign(u->paced.begin(), u->paced.end());
      for (Connection* c : u->pacedTurn) {
        if (c->ring.state == 0) c->server->uringServePaced(c);
      }
      u->pacedTurn.clear();
    }

    static void onPrepare(uv_prepare_t* h) {
      UringLoop* u = static_cast<UringLoop*>(h->data);
      // Never block with work the kernel is holding for us: deferred task
      // work (DEFER_TASKRUN runs it only inside our own enter, and a wake is
      // a hint, not a contract) or completions already posted. One flag read
      // per loop turn; the reap it triggers is the same one a wake runs.
      if (u->ring.taskWorkPending() || u->ring.cqReady()) {
        u->reap();
        return;
      }
      // Anything queued outside a reap round (sweep-timer closes, async JS
      // responses that took the queued path) goes to the kernel before the
      // loop blocks.
      if (u->ring.pending()) u->flush();
    }

    static void onReadable(uv_poll_t* h, int status, int) {
      UringLoop* u = static_cast<UringLoop*>(h->data);
      if (status < 0) return;
      if (u->efd >= 0) {
        // Clear the counter; the wake itself says local task work
        // (DEFER_TASKRUN) or a completion is waiting for our enter.
        uint64_t n;
        if (::read(u->efd, &n, sizeof(n)) < 0) { /* the wake was the signal; the counter value is irrelevant */ }
        u->woke = true;
      }
      u->reap();
    }

    // Bounded reap: run deferred task work + submit in ONE enter, dispatch
    // every completion, re-arm starved multishot recvs, repeat while the
    // dispatch produced new SQEs - at most 8 rounds so timers and JS never
    // starve behind a busy ring.
    void reap() {
      if (inReap || dead) return;
      inReap = 1;
      for (int round = 0; round < 8 && !dead; round++) {
        if (woke || ring.pending() || ring.taskWorkPending() || ring.cqOverflowed()) {
          woke = false;
          int r = enter(0, uring::abi::IORING_ENTER_GETEVENTS);
          if (r < 0 && r != -EINTR && r != -EAGAIN && r != -EBUSY) {
            die();
            break;
          }
        }
        unsigned n = ring.forEachCqeBatch([this](const uring::abi::io_uring_cqe& c, uint32_t batch) { dispatch(c, batch); });
        rearmStarved();
        if (n == 0 && ring.pending() == 0) break;
      }
      if (!dead && ring.pending()) flush();
      inReap = 0;
      if (handOn && !dead && uv_now(loop) >= handNext) [[unlikely]] handInterval();
    }
    // The end of an interval of "Handing connections over", found at the end
    // of a reap (EpollLoop::handInterval is the same, at the end of a turn).
    MORO_NOINLINE void handInterval() {
      const uint64_t now = uv_hrtime();
      const uint64_t idle = uv_metrics_idle_time(loop);
      uint32_t busy = 0;
      if (handAt != 0 && now > handAt) {
        const uint64_t span = now - handAt;
        const uint64_t waited = idle - handIdle;
        busy = waited >= span ? 0 : static_cast<uint32_t>((span - waited) * 1024 / span);
      }
      handAt = now;
      handIdle = idle;
      handNext = uv_now(loop) + 100;
      for (Server* s : servers) s->handInterval(now / 1000000, busy, true);
      if (!dead && ring.pending()) flush();  // (the cancels of what is being given)
    }

    void rearmStarved() {
      if (rearm.empty()) return;
      std::vector<Connection*> list;
      list.swap(rearm);
      for (Connection* c : list) {
        if (c->ring.state < 2 && !c->ring.recvArmed) c->server->uringArmRecv(c);
      }
    }

    void dispatch(const uring::abi::io_uring_cqe& cqe, uint32_t batch) {
      const uring::Tag t = uring::tagOf(cqe.user_data);
      void* p = uring::ptrOf(cqe.user_data);
      switch (t) {
        case uring::kTagRecv: {
          Connection* c = static_cast<Connection*>(p);
          // The first completion a connection has in a batch is dispatched
          // as it is; any further one is counted first (uringCount).
          if (c->ring.seen != batch) c->ring.seen = batch;
          else c->server->uringCount(c, cqe.res, batch);
          c->server->onRecvCqe(c, cqe);
          c->server->uringFreeIfDone(c);
          break;
        }
        case uring::kTagSend: {
          WriteReq* wr = static_cast<WriteReq*>(p);
          Connection* c = wr->conn;
          c->server->onSendCqe(wr, cqe.res);
          c->server->uringFreeIfDone(c);
          break;
        }
        case uring::kTagCancel: {
          Connection* c = static_cast<Connection*>(p);
          c->ring.inflight--;
          c->ring.recvCancel = false;
          c->server->uringFreeIfDone(c);
          break;
        }
        case uring::kTagClose: {
          Connection* c = static_cast<Connection*>(p);
          c->ring.inflight--;
          c->ring.state = 3;
          c->server->uringFreeIfDone(c);
          break;
        }
        case uring::kTagAccept:
          static_cast<Server*>(p)->onAcceptCqe(cqe.res, uring::hasMore(cqe));
          break;
        case uring::kTagListenerCancel:
        case uring::kTagListenerClose:
          static_cast<Server*>(p)->onListenerCqe(t == uring::kTagListenerClose);
          break;
        default:
          break;
      }
    }

    // Environment teardown for this thread (registered by the binding when
    // the first uring server is created; runs AFTER every server's own
    // cleanup hook, so their cancel/close completions were reaped first).
    static void shutdownForThread() {
      // A ring given back a moment ago still has handles closing.
      if (UringLoop* r = slot()) {
        uv_loop_t* l = r->loop;
        while (slot() && (slot()->retired || slot()->older)) uv_run(l, UV_RUN_ONCE);
      }
      UringLoop*& s = slot();
      if (!s) return;
      UringLoop* u = s;
      s = nullptr;
      if (u->dead) {
        u->bury();
        u->freeClosing();
      }
      uv_close(reinterpret_cast<uv_handle_t*>(&u->poll), onHandleClosed);
      uv_close(reinterpret_cast<uv_handle_t*>(&u->prepare), onHandleClosed);
      uv_close(reinterpret_cast<uv_handle_t*>(&u->undertaker), onHandleClosed);
      uv_close(reinterpret_cast<uv_handle_t*>(&u->pacer), onHandleClosed);
      while (u->closedHandles < 4) uv_run(u->loop, UV_RUN_ONCE);
      if (u->emfileFd >= 0) ::close(u->emfileFd);
      if (u->efd >= 0) ::close(u->efd);  // the ring's registration dies with the ring
      u->bufs.destroy(u->ring);
      u->ring.close();
      delete u;
    }
    static void onHandleClosed(uv_handle_t* h) {
      static_cast<UringLoop*>(h->data)->closedHandles++;
    }
  };

 private:
  int uringListen(const sockaddr_storage& addr) {
    const socklen_t len = addr.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    int fd = ::socket(addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int on = 1;
    // Mirror uv__tcp_bind: SO_REUSEADDR always, dual-stack for AF_INET6,
    // SO_REUSEPORT when asked for.
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (addr.ss_family == AF_INET6) {
      int off = 0;
      setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
    }
    if (limits_.reusePort) setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
    // TCP_NODELAY on the listener is inherited by every accepted socket
    // (Linux clones the listener's tcp_sock, nonagle included; verified by
    // test/uring-unit.cpp), which saves the per-accept setsockopt the uv arm
    // pays through uv_tcp_nodelay.
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), len) < 0) {
      int e = -errno;
      ::close(fd);
      return e;
    }
    if (::listen(fd, limits_.backlog) < 0) {
      int e = -errno;
      ::close(fd);
      return e;
    }
    listenFd_ = fd;
    liveHandles_++;  // balanced when the listener's CLOSE completes
    uring_->addRef();
    uring_->servers.insert(this);
    uringArmAccept();
    return 0;
  }

  void uringArmAccept() {
    uring::abi::io_uring_sqe* s = uring_->sqe();
    if (!s) return;
    uring::prepAccept(s, listenFd_, SOCK_NONBLOCK | SOCK_CLOEXEC, /*multishot=*/true);
    s->user_data = uring::tag(this, uring::kTagAccept);
    listenerInflight_++;
    listenerArmed_ = true;
  }

  void onAcceptCqe(int res, bool more) {
    if (!more) {
      listenerArmed_ = false;
      listenerInflight_--;
    }
    if (res >= 0) {
      const int fd = res;
      if (closeRequested_ || listenerClosed_) {
        ::close(fd);
      } else if (tcpFull()) {
        // Connection-flood defense: accept then close, as the uv arm does.
        ::close(fd);
      } else {
        uint8_t brings = 0;
        if (mem_->conns >= mem_->roomy && freshRefuse(fd, &brings)) [[unlikely]] ::close(fd);
        else uringAcceptFd(fd, brings);
      }
    } else if (res == -EMFILE || res == -ENFILE) {
      // Out of descriptors: libuv's emfile trick - momentarily free the
      // reserve fd, accept + drop the pending connection (so the peer sees a
      // close instead of a hang), reopen the reserve.
      // Every connection that is waiting goes, not just the one this
      // completion was about: the next accept is armed later (below), and
      // none of them should hang until then.
      if (uring_->emfileFd >= 0 && listenFd_ >= 0) {
        ::close(uring_->emfileFd);
        for (int i = 0; i < 1024; i++) {
          int fd = ::accept4(listenFd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (fd < 0) break;
          ::close(fd);
        }
        uring_->emfileFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
      }
      // An accept armed now would fail again at once, with or without a
      // connection waiting: the kernel reserves the descriptor before it
      // looks at the queue. Re-arming on the spot is a loop that never
      // sleeps for as long as the process stays at its limit, so the next
      // accept is armed when a descriptor may be free again (resumeAccept).
      pauseAccept();
    } else if (res == -ENOBUFS || res == -ENOMEM) {
      pauseAccept();
    }
    // -ECANCELED (listener closing) and other errors fall through: re-arm
    // only while still listening.
    if (!more && !listenerArmed_ && !acceptPaused_ && !listenerClosed_ && !closeRequested_ && listenFd_ >= 0) uringArmAccept();
    uringListenerDoneCheck();
  }

  void uringAcceptFd(int fd, uint8_t brings) { uringArmRecv(uringConnection(fd, brings)); }
  Connection* uringConnection(int fd, uint8_t brings) {
    Connection* c = new Connection();
    c->server = this;
    c->freshKiB = brings;
    mem_->fresh += size_t{brings} * 1024;
    c->ring.fd = fd;
    c->ring.state = 1;
    // TCP_NODELAY: inherited from the listener (see uringListen).
    liveHandles_++;  // balanced by freeConnection
    uring_->addRef();
    attachConnection(c);
    return c;
  }
  // A connection that another thread had begun to read when it handed it over
  // (uringHandDone). Paced from the start: what was read is served on the
  // loop's next turn, then what the socket has, and then it is read as any
  // other.
  MORO_NOINLINE void uringTakeRead(handoff::Parcel& p) {
    Connection* c = uringConnection(p.fd, 0);
    c->ring.state = 0;
    c->ring.held = new std::string(std::move(p.read));
    uring_->pace(c);
  }

  void uringArmRecv(Connection* c) {
    if (c->ring.recvArmed || c->ring.state != 1) return;
    uring::abi::io_uring_sqe* s = uring_->sqe();
    if (!s) return;
    uring::prepRecv(s, c->ring.fd, uring::kBufGroup, /*multishot=*/true);
    s->user_data = uring::tag(c, uring::kTagRecv);
    c->ring.recvArmed = true;
    c->ring.inflight++;
  }

  void onRecvCqe(Connection* c, const uring::abi::io_uring_cqe& cqe) {
    const bool more = uring::hasMore(cqe);
    const bool hasBuf = uring::hasBuffer(cqe);
    const uint16_t bid = uring::bufferId(cqe);
    if (!more) {
      c->ring.recvArmed = false;
      c->ring.inflight--;
    }
    if (c->ring.state != 1) {
      uringSetAside(c, cqe.res, hasBuf, bid);  // closing: dropped; paced: held for its turn
      return;
    }
    if (cqe.res == -ENOBUFS) {
      // Burst exhausted the provided buffers between reaps; every buffer is
      // recycled by the end of this round, so re-arm then.
      if (!more) uring_->rearm.push_back(c);
      return;
    }
    if (cqe.res == -ECANCELED) return;
    if (cqe.res <= 0) {
      if (hasBuf) uring_->bufs.recycle(bid);
      if (!c->ring.eofSeen) {
        c->ring.eofSeen = true;
        onTransportEof(c);
      }
      return;
    }
    // Data: parse straight out of the kernel's buffer, then hand it back.
    char* p = reinterpret_cast<char*>(uring_->bufs.at(bid));
    onTransportData(c, p, static_cast<size_t>(cqe.res));
    uring_->bufs.recycle(bid);
    if (!more && c->ring.state < 2) uring_->rearm.push_back(c);
  }

  // ---- receive pacing ----
  // A multishot receive completes once per buffer for as long as its socket
  // has bytes, and a reap dispatches every completion it finds: a peer that
  // sends without pause had megabytes of its input - each small frame of it
  // a call into the application - served in one pass, with every timer and
  // every other connection waiting behind it. So what one connection is
  // served in one pass is bounded, as it is on the epoll transport (one
  // read, of this size, per socket per loop turn). The connection that goes
  // over the bound is paced: its multishot receive is cancelled, the
  // completions already posted for it are copied aside in order, and from
  // then on the loop reads its socket itself, one buffer per turn
  // (uringServePaced), until a read finds it empty and the multishot receive
  // takes over again.
  //
  // Counting starts with a connection's second completion in one batch of a
  // reap, which an ordinary exchange never has: its requests arrive one
  // completion at a time. The first of each batch is taken as a full buffer.
  static constexpr uint32_t kRecvPassBytes = 64 * 1024;

  MORO_NOINLINE void uringCount(Connection* c, int res, uint32_t batch) {
    if (c->ring.state != 1 || res <= 0) return;
    // The pass is numbered when something is first counted in it: a reap
    // that has no second completion for anybody pays nothing for this.
    if (uring_->inReap == 1) {
      uring_->inReap = 2;
      uring_->passNo++;
    }
    const uint32_t pass = uring_->passNo;
    if (c->ring.counted != pass) {
      c->ring.counted = pass;
      c->ring.countedIn = ~batch;
      c->ring.passBytes = 0;
    }
    if (c->ring.countedIn != batch) {
      c->ring.countedIn = batch;
      c->ring.passBytes += uring::kBufSize;
    }
    c->ring.passBytes += static_cast<uint32_t>(res);
    if (c->ring.passBytes > kRecvPassBytes) uringPace(c);  // this completion is the first one held
  }

  void uringPace(Connection* c) {
    c->ring.state = 0;
    uring_->pace(c);
    uringCancelRecv(c);
  }

  // Back to the multishot receive.
  void uringUnpace(Connection* c) {
    c->ring.state = 1;
    uring_->unpace(c);
  }

  void uringCancelRecv(Connection* c) {
    if (!c->ring.recvArmed || c->ring.recvCancel) return;
    uring::abi::io_uring_sqe* s = uring_->sqe();
    if (!s) return;
    uring::prepCancelUserData(s, uring::tag(c, uring::kTagRecv));
    s->user_data = uring::tag(c, uring::kTagCancel);
    c->ring.recvCancel = true;
    c->ring.inflight++;
  }

  // A receive completion for a connection that is not being read through
  // its multishot receive. Closing: nothing of it is wanted. Paced: its
  // bytes wait for their turn behind the ones already held, and an EOF or
  // an error behind those. (Never while uringServePaced is dispatching the
  // held bytes: completions are reaped from the loop, not from inside it.)
  MORO_NOINLINE void uringSetAside(Connection* c, int res, bool hasBuf, uint16_t bid) {
    if (c->ring.state == 0) {
      if (res > 0) {
        if (!c->ring.held) c->ring.held = new std::string();
        static_cast<std::string*>(c->ring.held)->append(reinterpret_cast<const char*>(uring_->bufs.at(bid)), static_cast<size_t>(res));
      } else if (res != -ECANCELED && res != -ENOBUFS) {
        c->ring.heldEof = true;
      }
    }
    if (hasBuf) uring_->bufs.recycle(bid);
  }

  // A paced connection's turn (UringLoop::onPacer): the next buffer's worth
  // of what is held for it, or - once that is gone and its multishot receive
  // has ended - one read of its socket. May run application code and may
  // close the connection.
  void uringServePaced(Connection* c) {
    if (std::string* held = static_cast<std::string*>(c->ring.held)) {
      if (c->ring.heldOff < held->size()) {
        const size_t n = std::min<size_t>(held->size() - c->ring.heldOff, kRecvPassBytes);
        char* p = &(*held)[c->ring.heldOff];
        c->ring.heldOff += n;
        onTransportData(c, p, n);  // (the bytes stay where they are until a later turn, or freeConnection)
        return;
      }
      delete held;
      c->ring.held = nullptr;
      c->ring.heldOff = 0;
    }
    if (c->ring.heldEof) {
      uringUnpace(c);
      c->ring.heldEof = false;
      if (!c->ring.eofSeen) {
        c->ring.eofSeen = true;
        onTransportEof(c);
      }
      return;
    }
    if (c->ring.recvArmed) {
      // Its last completion (the cancel's) has not been reaped: the kernel
      // may still be reading for it, and two readers would take the bytes
      // out of order.
      uringCancelRecv(c);
      return;
    }
    if (!readBuf_) {
      readBuf_.reset(new char[kRecvPassBytes]);
      readBufSize_ = kRecvPassBytes;
    }
    std::unique_ptr<char[]> own(calls_ != 0 ? new char[readBufSize_] : nullptr);  // (see epollReadInside)
    if (own != nullptr) inside_ = true;
    char* const into = own != nullptr ? own.get() : readBuf_.get();
    const ssize_t n = ::recv(c->ring.fd, into, readBufSize_, MSG_DONTWAIT);
    if (n > 0) {
      onTransportData(c, into, static_cast<size_t>(n));
      // A short read emptied the socket: the burst is over.
      if (static_cast<size_t>(n) < readBufSize_ && c->ring.state == 0) {
        uringUnpace(c);
        uringArmRecv(c);
      }
      return;
    }
    if (n < 0 && errno == EINTR) return;
    uringUnpace(c);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      uringArmRecv(c);
      return;
    }
    if (!c->ring.eofSeen) {
      c->ring.eofSeen = true;
      onTransportEof(c);
    }
  }

  // A reset that reaches the socket together with the last bytes before it
  // is not reported by a multishot receive on a DEFER_TASKRUN ring: the two
  // wake-ups are one by the time the receive runs, it takes the bytes, finds
  // the socket empty and goes back to waiting for a wake-up that has already
  // happened. The connection would stay open, a WebSocket for good. So the
  // sweep asks each socket that has received anything since it was last
  // asked whether it has an error pending or has been hung up, and one that
  // has is paced: the loop's own read finds what the receive did not.
  void uringCheckPeer(Connection* c) {
    if (c->ring.seen == c->ring.probed || c->ring.state != 1) return;
    c->ring.probed = c->ring.seen;
    struct pollfd p {};
    p.fd = c->ring.fd;
    if (::poll(&p, 1, 0) == 1 && (p.revents & (POLLERR | POLLHUP))) uringPace(c);
  }

  void uringQueueWrite(Connection* c, WriteReq* wr) {
    wr->next = nullptr;
    if (c->ring.wqTail) static_cast<WriteReq*>(c->ring.wqTail)->next = wr;
    else c->ring.wqHead = wr;
    c->ring.wqTail = wr;
    c->ring.pendingBytes += wr->data.size();
    if (!c->ring.sendInflight) uringIssueSend(c);
  }

  // Exactly one SEND in flight per connection (two poll-armed sends on one
  // socket complete in unspecified order): the head WriteReq, from its
  // `sent` offset, at most kMaxWriteChunk per SQE (len is u32).
  void uringIssueSend(Connection* c) {
    WriteReq* wr = static_cast<WriteReq*>(c->ring.wqHead);
    if (!wr || c->ring.sendInflight || c->ring.state >= 2) return;
    uring::abi::io_uring_sqe* s = uring_->sqe();
    if (!s) return;
    const size_t remaining = wr->data.size() - wr->sent;
    if (remaining == 0) {
      // An empty terminal write: complete it on a clean stack via a NOP.
      uring::prepNop(s);
    } else {
      const size_t len = remaining > kMaxWriteChunk ? kMaxWriteChunk : remaining;
      uring::prepSend(s, c->ring.fd, wr->data.data() + wr->sent, static_cast<uint32_t>(len), MSG_NOSIGNAL);
    }
    s->user_data = uring::tag(wr, uring::kTagSend);
    c->ring.sendInflight = true;
    c->ring.inflight++;
  }

  void uringPopWrite(Connection* c, WriteReq* wr) {
    // wr is always the head (one in flight, FIFO).
    c->ring.wqHead = wr->next;
    if (!c->ring.wqHead) c->ring.wqTail = nullptr;
    const size_t remaining = wr->data.size() - wr->sent;
    c->ring.pendingBytes -= remaining < c->ring.pendingBytes ? remaining : c->ring.pendingBytes;
    delete wr;
    c->pendingWrites--;
  }

  void onSendCqe(WriteReq* wr, int res) {
    Connection* c = wr->conn;
    c->ring.inflight--;
    c->ring.sendInflight = false;
    if (res < 0) {
      const bool closing = c->ring.state >= 2 || res == -ECANCELED;
      uringPopWrite(c, wr);
      if (!closing) completeWrite(c, false, res);  // -> abortConnection
      return;
    }
    wr->sent += static_cast<size_t>(res);
    c->ring.pendingBytes -= static_cast<size_t>(res) < c->ring.pendingBytes ? static_cast<size_t>(res) : c->ring.pendingBytes;
    if (wr->sent < wr->data.size()) {
      // Partial (no MSG_WAITALL): the sweep sees progress via pendingBytes;
      // continue this request from the new offset.
      uringIssueSend(c);
      return;
    }
    const bool terminal = wr->terminal;
    c->ring.wqHead = wr->next;
    if (!c->ring.wqHead) c->ring.wqTail = nullptr;
    delete wr;
    c->pendingWrites--;
    completeWrite(c, terminal, 0);
    if (c->ring.state < 2 && c->ring.wqHead) uringIssueSend(c);
  }

  // shutdown(SHUT_WR) NOW, then cancel(fd) + close(fd) through the ring.
  // The FIN has to be on the wire right behind the response, as it is with
  // libuv's synchronous close(): a close that goes through the ring only
  // releases the socket once the cancelled recv's completion has run, a
  // task-work step later, and on a Connection: close exchange a fast peer
  // closes first in that window, inherits TIME_WAIT, and a churn-shaped load
  // (one connection per request) throttles itself on ephemeral-port reuse
  // (measured: 24k conn/s with the client holding 28k TIME_WAITs vs 100k
  // with the server closing first). IORING_OP_SHUTDOWN cannot do this: the
  // kernel refuses to issue it non-blocking and punts it to an io-wq worker,
  // so it lands AFTER the inline cancel/close (measured: 586 conn/s). One
  // shutdown(2) syscall per close is the price - still 2-3 syscalls per
  // connection against libuv's 7-8. ASYNC_CANCEL then resolves the recv and
  // CLOSE drops the descriptor, batched with the round's other SQEs; unread
  // inbound data still turns the close into an RST for the peer, as with
  // close().
  void uringCloseConn(Connection* c) {
    if (c->ring.state >= 2) return;
    if (!handGoing_.empty()) handGoing_.erase(c);  // (closed while its receive was being called back: it goes nowhere)
    if (c->ring.state == 0) uring_->unpace(c);
    c->ring.state = 2;
    uring_->linkClosing(c);
    if (uring_->dead) {
      uringCloseDead(c);
      return;
    }
    if (!c->finSent) ::shutdown(c->ring.fd, SHUT_WR);  // FIN now (unless it rode with the response); errors (peer already gone) are irrelevant
    uring::abi::io_uring_sqe* s = uring_->sqe();
    if (s) {
      uring::prepCancelFd(s, c->ring.fd);
      s->user_data = uring::tag(c, uring::kTagCancel);
      c->ring.inflight++;
    }
    s = uring_->sqe();
    if (s) {
      uring::prepClose(s, c->ring.fd);
      s->user_data = uring::tag(c, uring::kTagClose);
      c->ring.inflight++;
      c->ring.fd = -1;
    } else {
      uringCloseDead(c);  // the ring died under this very call
    }
  }

  // Close a connection whose ring is dead: no completion will report it
  // closed. The socket is shut down before its descriptor is closed: an
  // operation the kernel still holds for it keeps the socket itself open
  // until the ring is gone, and has to find nothing left to do - the peer
  // gets its FIN now, and a send whose turn came would otherwise read a
  // buffer that is about to be freed. The Connection is not freed here (the
  // caller is using it, as on every other transport): the loop does that
  // (UringLoop::onUndertaker).
  void uringCloseDead(Connection* c) {
    if (c->ring.fd >= 0) {
      ::shutdown(c->ring.fd, SHUT_RDWR);
      ::close(c->ring.fd);
    }
    c->ring.fd = -1;
    uv_idle_start(&uring_->undertaker, UringLoop::onUndertaker);
  }

  void uringFreeIfDone(Connection* c) {
    if (c->ring.state == 0 && !handGoing_.empty()) [[unlikely]] {
      if (uringHandDone(c)) return;
    }
    if (c->ring.state == 3 && c->ring.inflight == 0) {
      uring_->unlinkClosing(c);
      freeConnection(c);
    }
  }

  void uringCloseListener() {
    if (listenFd_ < 0 || listenerClosing_) return;
    listenerClosing_ = true;
    uring::abi::io_uring_sqe* s = uring_->sqe();
    if (s) {
      uring::prepCancelFd(s, listenFd_);
      s->user_data = uring::tag(this, uring::kTagListenerCancel);
      listenerInflight_++;
    }
    s = uring_->sqe();
    if (s) {
      uring::prepClose(s, listenFd_);
      s->user_data = uring::tag(this, uring::kTagListenerClose);
      listenerInflight_++;
    } else {
      ::close(listenFd_);
    }
    listenFd_ = -1;
    uringListenerDoneCheck();
  }

  void onListenerCqe(bool isClose) {
    (void)isClose;
    listenerInflight_--;
    uringListenerDoneCheck();
  }

  void uringListenerDoneCheck() {
    if (!listenerClosing_ || listenerReaped_ || listenerInflight_ != 0) return;
    listenerReaped_ = true;
    uring_->servers.erase(this);
    uring_->release();
    liveHandles_--;
    checkFullyClosed();  // may delete this
  }

  // The ring died underneath us (UringLoop::bury). First every connection
  // is torn down through the normal abort path (callbacks fire once) ...
  void uringAbortAll() {
    std::vector<Connection*> live(conns_.begin(), conns_.end());
    for (Connection* c : live) abortConnection(c);
  }

  // ... then, with those freed, the listener: a server that is still
  // listening keeps its socket and carries on on the epoll transport; one
  // that was closing is done with its listener, whose completions will not
  // come.
  void uringRingDied() {
    if (listenerReaped_) return;
    if (listenFd_ >= 0 && !listenerClosing_ && !listenerClosed_ && !closeRequested_ &&
        uringListenerToEpoll())
      return;
    if (listenFd_ >= 0) ::close(listenFd_);
    listenFd_ = -1;
    listenerClosing_ = true;
    listenerInflight_ = 0;
    uringListenerDoneCheck();
  }

  // The listening socket - bound, with whatever is waiting in its queue -
  // moves to the epoll transport, and with it the server: every connection
  // from here on is an epoll connection. None of the io_uring kind is left
  // at this point (bury freed them), which is what lets kind_ change. The
  // listener's count in liveHandles_ carries over (onListenPollClosed).
  bool uringListenerToEpoll() {
    EpollLoop* ep = EpollLoop::get(loop_);
    listenPoll_.data = this;
    if (!ep || uv_poll_init(loop_, &listenPoll_, listenFd_) != 0) return false;
    uring_->servers.erase(this);
    uring_->release();
    listenerInflight_ = 0;
    listenerArmed_ = false;
    if (acceptPaused_) resumeAccept();  // (arms nothing: the ring is dead)
    kind_ = TransportKind::Epoll;
    epoll_ = ep;
    if (hand_) {
      std::lock_guard<std::mutex> hold(hand_->lock);
      hand_->takesRead = false;
    }
    if (ep->emfileFd < 0) ep->emfileFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    ep->servers.insert(this);
    if (handOpen_) ep->handOn = true;  // its intervals end with the epoll loop's turns from here on
    uv_poll_start(&listenPoll_, UV_READABLE, onListenPoll);
    return true;
  }

  // accept() failed for want of a descriptor or of memory, and trying again
  // at once would fail the same way. Accepting stops (the epoll or libuv
  // listener is no longer watched; no io_uring accept is armed) and starts again from
  // the sweep, or as soon as one of this server's own connections has given
  // its descriptor back (freeConnection). The sweep timer holds the loop
  // meanwhile, as the watched listener did.
  void pauseAccept() {
    if (acceptPaused_) return;
    acceptPaused_ = true;
    if (kind_ == TransportKind::Epoll) uv_poll_stop(&listenPoll_);
    if (kind_ == TransportKind::Uv) uvPauseAccept();
    if (sweepActive_) uv_ref(reinterpret_cast<uv_handle_t*>(&sweepTimer_));
  }
  void resumeAccept() {
    acceptPaused_ = false;
    if (sweepActive_) uv_unref(reinterpret_cast<uv_handle_t*>(&sweepTimer_));
    if (kind_ == TransportKind::Uv) {
      uvResumeAccept();
      return;
    }
    if (listenFd_ < 0 || listenerClosed_ || closeRequested_) return;
    if (kind_ == TransportKind::Epoll) {
      if (epoll_->emfileFd < 0) epoll_->emfileFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
      uv_poll_start(&listenPoll_, UV_READABLE, onListenPoll);
    } else if (kind_ == TransportKind::Uring) {
      if (uring_->emfileFd < 0) uring_->emfileFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
      if (!listenerArmed_) uringArmAccept();
    }
  }
  bool acceptPaused_ = false;

  int listenFd_ = -1;
  uint32_t listenerInflight_ = 0;
  bool listenerArmed_ = false;
  bool listenerClosing_ = false;
  bool listenerReaped_ = false;
  UringLoop* uring_ = nullptr;

  // ---------------------------------------------------------------------
  // epoll transport: plain non-blocking sockets, each watched by a libuv
  // poll handle on the loop's own epoll (the integration uWebSockets.js
  // uses), so one epoll_wait per loop iteration delivers every event. Per
  // connection there is the socket and its watcher and nothing else: recv
  // into the server's receive buffer, send straight from the frame, writable
  // interest only while a write is backpressured. It removes libuv's per-stream machinery
  // (alloc/read callbacks, write requests, handle close) from the hot path;
  // the protocol layers above (onTransportData, transportWrite, the cork,
  // TLS, WebSocket, the sweep) are the same ones the uv and io_uring
  // transports drive.
  //
  // Two things only ever happen on a clean stack, never inside the call that
  // caused them:
  //   - completing a queued write (completeWrite -> finishResponse -> the
  //     next pipelined request -> JS) runs from a uv_check on the next loop
  //     turn. libuv defers uv_write callbacks the same way; running them
  //     inside respond() would re-enter JS from a V8 fast call. Bytes are
  //     still pushed to the socket immediately.
  //   - freeing a closed Connection runs from its poll handle's close
  //     callback: freeConnection may `delete this` (a fully closed Server),
  //     which must not happen on a Server method's stack.
 public:
  // Per-thread state of the epoll transport. Every listening and accepted
  // socket is a libuv poll handle on this loop, so libuv's own epoll_wait -
  // one per loop iteration - delivers every readiness event, and the engine
  // makes the accept, receive and send calls itself on plain non-blocking
  // sockets. (1.1.10 kept a private epoll fd behind one poll handle and
  // drained it with a second epoll_wait per iteration; with few events per
  // iteration that second call was measurable.) What is shared across the
  // servers on a thread lives here: the check handle that runs write
  // completions on a clean stack (a write issued from a V8 fast call must
  // not re-enter JS synchronously), the EMFILE spare descriptor, the set of
  // listening servers.
  struct EpollLoop {
    uv_loop_t* loop = nullptr;
    uv_check_t check;
    bool checkActive = false;
    bool checkClosed = false;
    // Active while sockets wait for a later turn ("time slice"): they are
    // off the poll set meanwhile, so nothing would wake the loop for them. A
    // loop with an idle handle does not wait in its poll, and the handle's
    // callback sees to it that the turn ends in settle() (onSpin).
    uv_idle_t spin;
    bool spinActive = false;
    bool spinClosed = false;
    int emfileFd = -1;
    // "Handing connections over": a server of this loop is in a group, when
    // the interval being counted ends (uv_now), and where the clock and the
    // loop's idle time stood when it began.
    bool handOn = false;
    uint64_t handNext = 0;
    uint64_t handAt = 0;
    uint64_t handIdle = 0;
    std::vector<Connection*> completions;  // fully-sent queued writes to complete
    std::vector<Connection*> ready;  // sockets the poll phase reported this turn, each once; served by settle()
    std::vector<Connection*> readySpare;  // empty; the storage a turn's service hands to `ready` for the next turn
    unsigned groups = 1;       // peer-CPU groups seen so far (max peerCpu + 2, -1 being a group)
    unsigned turn = 0;         // turns put in order; the group that goes first rotates with it

    // Which order serves a turn. 'grouped', the default, sorts the turn's
    // sockets by peer CPU (orderTurnList below); 'arrival' serves them as the kernel
    // reported them; 'auto' measures both and keeps whichever the current
    // peers answer faster. A probe is four windows of 200 ms, grouped and
    // arrival alternating, the first 50 ms of each not counted while the
    // peers settle into the order. A probe whose two windows of one order
    // disagree by more than 30% saw the load change and is repeated. Leaving
    // the grouped order takes two consecutive probes that agree (one noisy
    // probe never moves a loop off its default); returning to it takes one.
    // The winner by more than 8% over its two windows then serves for a stay
    // that grows with the margin: 1 s for a near tie, 4 s at a 5% margin,
    // 16 s at 20% or more, and doubles each time the same order wins again,
    // up to 64 s; a confident, repeated decision is kept, an uncertain one is
    // soon re-examined. Stays end on boundaries of the monotonic clock, so
    // the loops of one host (cluster workers, worker threads) probe in step
    // and never measure each other's probes. The stay also ends when the
    // peers change: the live rate (one-second windows) moves 25% away from
    // what the probe measured, in either direction, or the loop accepts more
    // new connections in a second than a quarter of the sockets it has been
    // serving per turn. MORO_ENGINE_SERVE_ORDER=grouped|arrival|auto selects
    // the order (grouped unless set); MORO_ENGINE_SERVE_DEBUG=1 logs the
    // decisions.
    enum class Order : uint8_t { Grouped, Arrival };
    bool autoOrder = false;
    bool debug = false;
    Order order = Order::Grouped;
    uint64_t winStart = 0;     // uv_hrtime() at the start of the current window
    size_t winServed = 0;      // sockets served in it (after the settle time)
    uint8_t phase = 0;         // 0..3: probe windows (G, A, G, A); 4: serving the winner
    double sumGrouped = 0, sumArrival = 0;
    double winGrouped[2] = {0, 0}, winArrival[2] = {0, 0};  // the probe's four windows
    double winnerRate = 0;     // the winner's probe rate
    Order lastWinner = Order::Grouped;
    unsigned repeats = 0;      // consecutive probes won by the same order
    bool arrivalPending = false;  // arrival won the last probe; it needs a second one to take over
    Order before = Order::Grouped;  // the order in effect when the running probe began
    uint64_t subStart = 0;     // live-rate sub-window while serving the winner
    size_t subServed = 0;
    size_t subAccepts = 0;     // connections accepted in the sub-window
    size_t subPeak = 0;        // largest turn in the sub-window (a proxy for the live connection count)
    void noteAccept() {
      subAccepts++;
      dbgAccepts++;
    }
    static constexpr uint64_t kSettleNs = 50ull * 1000 * 1000;
    static constexpr uint64_t kProbeNs = 200ull * 1000 * 1000;
    static constexpr uint64_t kExploitNs = 4000ull * 1000 * 1000;
    uint64_t exploitNs = kExploitNs;  // this stay's length: kExploitNs x (margin / 5%), 0.25x..4x
    static constexpr uint64_t kSubNs = 1000ull * 1000 * 1000;
    EpollLoop() {
      const char* e = getenv("MORO_ENGINE_SERVE_ORDER");
      if (e && strcmp(e, "arrival") == 0) order = Order::Arrival;
      else if (e && strcmp(e, "auto") == 0) autoOrder = true;
      if (!batchingAllowed()) batches.turnOff();
      const char* d = getenv("MORO_ENGINE_SERVE_DEBUG");
      debug = d && *d && *d != '0';
      if (debug) fastTurn = 0;
    }
    static Order probeOrder(uint8_t ph) { return (ph & 1u) ? Order::Arrival : Order::Grouped; }
    void startProbe(uint64_t now) {
      before = order;
      phase = 0; order = Order::Grouped; winStart = now; winServed = 0; sumGrouped = sumArrival = 0;
    }
    MORO_ALWAYS_INLINE void tune(size_t served) {
      if (autoOrder) tuneAuto(served);
    }
    MORO_NOINLINE void tuneAuto(size_t served) {
      const uint64_t now = uv_hrtime();
      if (winStart == 0) { startProbe(now); return; }
      const uint64_t elapsed = now - winStart;
      if (phase == 4) {
        subServed += served;
        if (served > subPeak) subPeak = served;
        // The stay ends at the next multiple of its length on the monotonic
        // clock (never sooner than half its length), so co-located loops
        // with the same stay probe together.
        bool reprobe = elapsed >= exploitNs / 2 && (now / exploitNs) != (winStart / exploitNs);
        if (!reprobe && now - subStart >= kSubNs) {
          const double live = static_cast<double>(subServed) * 1e9 / static_cast<double>(now - subStart);
          if (live < winnerRate * 0.75 || live > winnerRate * 1.25) {
            reprobe = true;
            if (debug) fprintf(stderr, "[serve] live %.0f/s vs %.0f/s: re-probe\n", live, winnerRate);
          } else if (subAccepts * 4 > subPeak && subAccepts >= 8) {
            reprobe = true;
            if (debug) fprintf(stderr, "[serve] %zu new connections against turns of %zu: re-probe\n", subAccepts, subPeak);
          }
          subStart = now; subServed = 0; subAccepts = 0; subPeak = 0;
        }
        if (reprobe) startProbe(now);
        return;
      }
      if (elapsed >= kSettleNs) winServed += served;
      if (elapsed < kProbeNs) return;
      const double rate = static_cast<double>(winServed) * 1e9 / static_cast<double>(elapsed - kSettleNs);
      if (probeOrder(phase) == Order::Grouped) { sumGrouped += rate; winGrouped[phase / 2] = rate; }
      else { sumArrival += rate; winArrival[phase / 2] = rate; }
      if (debug) fprintf(stderr, "[serve] probe %u %s %.0f/s\n", phase, probeOrder(phase) == Order::Grouped ? "grouped" : "arrival", rate);
      phase++;
      winStart = now; winServed = 0;
      if (phase < 4) { order = probeOrder(phase); return; }
      // The load changed during the probe (an order's two windows disagree by
      // more than 30%): nothing can be concluded from it. Probe again.
      const auto steady = [](const double* w) {
        const double hi = std::max(w[0], w[1]), lo = std::min(w[0], w[1]);
        return hi <= 0 || lo >= hi * 0.7;
      };
      if (!steady(winGrouped) || !steady(winArrival)) {
        if (debug) fprintf(stderr, "[serve] probe unsteady (grouped %.0f/%.0f, arrival %.0f/%.0f): again\n", winGrouped[0], winGrouped[1], winArrival[0], winArrival[1]);
        startProbe(now);
        return;
      }
      // Grouped unless arrival is clearly better over both of its windows,
      // and, when the loop is still on grouped, better in two probes in a row.
      Order winner = sumArrival > sumGrouped * 1.08 ? Order::Arrival : Order::Grouped;
      if (winner == Order::Arrival && before == Order::Grouped && !arrivalPending) {
        arrivalPending = true;
        order = Order::Grouped;
        winnerRate = sumGrouped / 2.0;
        exploitNs = kExploitNs / 4;  // a short stay: the confirming probe follows soon
        subStart = now; subServed = 0; subAccepts = 0; subPeak = 0;
        if (debug) fprintf(stderr, "[serve] arrival ahead (grouped %.0f/s, arrival %.0f/s): confirming\n", sumGrouped / 2, sumArrival / 2);
        return;
      }
      arrivalPending = false;
      order = winner;
      winnerRate = (winner == Order::Arrival ? sumArrival : sumGrouped) / 2.0;
      subAccepts = 0; subPeak = 0;
      const double hi = std::max(sumArrival, sumGrouped), lo = std::min(sumArrival, sumGrouped);
      const double margin = hi > 0 ? (hi - lo) / hi : 0.0;  // 0.1 = 10%
      const double stretch = std::min(4.0, std::max(0.25, margin / 0.05));
      repeats = winner == lastWinner ? std::min(repeats + 1, 4u) : 0;
      lastWinner = winner;
      exploitNs = static_cast<uint64_t>(static_cast<double>(kExploitNs) * stretch) << repeats;
      if (exploitNs > 64000ull * 1000 * 1000) exploitNs = 64000ull * 1000 * 1000;
      subStart = now; subServed = 0;
      if (debug) fprintf(stderr, "[serve] winner %s (grouped %.0f/s, arrival %.0f/s)\n", winner == Order::Grouped ? "grouped" : "arrival", sumGrouped / 2, sumArrival / 2);
    }
    std::unordered_set<Server*> servers;

    static EpollLoop*& slot() { return loopSlots().epoll; }

    static EpollLoop* get(uv_loop_t* loop) {
      EpollLoop*& s = slot();
      if (s) return s;
      auto* u = new EpollLoop();
      u->loop = loop;
      u->check.data = u;
      uv_check_init(loop, &u->check);
      uv_unref(reinterpret_cast<uv_handle_t*>(&u->check));
      u->spin.data = u;
      uv_idle_init(loop, &u->spin);
      uv_unref(reinterpret_cast<uv_handle_t*>(&u->spin));
      u->heldPrepare.data = u;
      uv_prepare_init(loop, &u->heldPrepare);
      uv_unref(reinterpret_cast<uv_handle_t*>(&u->heldPrepare));
      u->emfileFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
      s = u;
      return u;
    }

    void armCheck() {
      if (!checkActive) {
        checkActive = true;
        uv_check_start(&check, onCheck);
      }
    }
    void deferCompletion(Connection* c) {
      completions.push_back(c);
      armCheck();
    }
    void dropCompletion(Connection* c) {
      auto it = std::find(completions.begin(), completions.end(), c);
      if (it != completions.end()) completions.erase(it);
    }
    // One service per socket per loop turn. The watchers are level-triggered
    // and the poll phase only records what it is told, so a socket reported
    // once is reported again by every further epoll_wait of the same turn -
    // and libuv waits again, up to 48 times, whenever a wait fills its event
    // buffer. A loop with more ready sockets than that buffer holds used to
    // queue each of them once per wait and recv() it that many times, all but
    // the first for EAGAIN: a dozen wasted system calls per request at 4096
    // connections on one loop, and the kernel re-polling a thousand sockets
    // per wait to say so.
    //
    // So the turn's sockets are served as soon as a full buffer's worth has
    // been recorded, which is exactly when libuv is about to wait again: the
    // next wait then reports only what is new. And a socket already served in
    // this turn is not queued a second time, whatever reports it: its report
    // is either stale or about bytes that arrived since, and level-triggered
    // readiness repeats the second kind at the next turn. Repeated reports of
    // a socket still waiting for its service are OR-ed into its one entry.
    static constexpr size_t kPollBatch = 1024;  // libuv's epoll event buffer (uv__io_poll)
    uint32_t iteration = 1;  // the loop turn being served; advanced by settle()
    // False when it is one of those: `events` are not remembered.
    bool deferReady(Connection* c, int events) {
      // The check is armed for every report, the set-aside ones included: the
      // turn then always ends in settle(), which advances `iteration`, so a
      // socket is never left waiting on a turn that does not end.
      armCheck();
      if (c->ep.servedTurn == iteration) return false;
      c->ep.readyEvents |= events;
      if (c->ep.readyQueued) return true;
      c->ep.readyQueued = true;
      ready.push_back(c);
      if (ready.size() >= kPollBatch) [[unlikely]] {
        const unsigned n = turnedInside(pollAt, reinterpret_cast<uintptr_t>(__builtin_frame_address(0))) ? 2 : 1;
        turns += n;
        serveSliced();
        turns -= n;
      }
      return true;
    }
    // The turn's events for a queued socket, taken as it is served: the entry
    // is spent and the socket is done for this turn.
    int takeReady(Connection* c) const {
      const int events = c->ep.readyEvents;
      c->ep.readyEvents = 0;
      c->ep.readyQueued = false;
      c->ep.servedTurn = iteration;
      return events;
    }
    static void onCheck(uv_check_t* h) {
      EpollLoop* u = static_cast<EpollLoop*>(h->data);
      const unsigned n = u->turnedInside(u->checkAt, reinterpret_cast<uintptr_t>(__builtin_frame_address(0))) ? 2 : 1;
      u->turns += n;
      u->settle();
      u->turns -= n;
    }

    // Service order. The poll phase only records which sockets are readable;
    // they are served here, in the check phase of the same loop turn, grouped
    // by the CPU their peer's packets arrive on (SO_INCOMING_CPU: the peer
    // thread's CPU over loopback, the receive queue's CPU behind a NIC) and by
    // socket number within a group. The kernel reports readiness in an order
    // that says nothing about who is on the other end; a peer that drives many
    // connections from one event loop - a proxy, a connection pool, a load
    // generator - then gets its replies back to back and is woken once per
    // group instead of once per reply. That wake-up is paid on this side, in
    // send(), so the grouping is cheaper for both ends. Every socket reported
    // in a turn is served in that turn; which group goes first rotates from
    // turn to turn, so no peer is always the last to be answered.
    //
    // serveAll() is the whole of it for a turn of fewer than kSliceCheck
    // sockets on a loop that has none waiting (settle): no clock, no queue,
    // nothing of the time slice below. Every other turn goes through
    // serveSliced().
    MORO_ALWAYS_INLINE void takeTurnList(std::vector<Connection*>& list) {
      // The turn's list is taken, and `ready` is left with the storage the
      // previous turn's list gave back: swapped against a fresh vector, it
      // was grown again from nothing on every turn, a handful of allocations
      // each. The list stays the caller's own, so nothing a handler does can
      // touch it while it is being walked.
      list.swap(readySpare);
      list.swap(ready);
    }
    // (A turn of one socket has no order to be put in, and does not go
    // through the sort to be told so.)
    MORO_ALWAYS_INLINE void orderTurnList(std::vector<Connection*>& list) {
      tune(list.size());
      if (order == Order::Grouped && list.size() > 1) groupTurnList(list);
    }
    MORO_NOINLINE void groupTurnList(std::vector<Connection*>& list) {
      const unsigned n = groups, rot = turn++ % n;
      const auto key = [n, rot](const Connection* c) { return (static_cast<unsigned>(c->ep.peerCpu + 1) + rot) % n; };
      std::sort(list.begin(), list.end(), [&key](const Connection* a, const Connection* b) {
        const unsigned ka = key(a), kb = key(b);
        if (ka != kb) return ka < kb;
        return a->ep.fd < b->ep.fd;
      });
    }
    MORO_ALWAYS_INLINE void returnTurnList(std::vector<Connection*>& list) {
      // A burst's worth of capacity is not kept on an idle loop.
      list.clear();
      if (list.capacity() <= 4 * kPollBatch && list.capacity() > readySpare.capacity()) readySpare.swap(list);
    }
    MORO_ALWAYS_INLINE void serveAll() {
      std::vector<Connection*> list;
      takeTurnList(list);
      orderTurnList(list);
      if (const size_t part = batchPart(list.size())) {
        serveBatches(list, part, UINT64_MAX);
        returnTurnList(list);
        return;
      }
      const size_t n = list.size();
      for (size_t i = 0; i < n;) {
        Connection* c = list[i];
        if (shares(c, n - i)) {
          i = serveShared(list, i, n, /*batched=*/false);
          continue;
        }
        i++;
        const int events = takeReady(c);
        if (c->ep.state < 2) c->server->epollOnConn(c, events);
      }
      returnTurnList(list);
    }
    // The same with the turn's slice (see "time slice"): the clock is read
    // once every kSliceCheck sockets, and what the slice does not reach waits
    // for the turns to come. On a loop that is behind already, nothing is
    // served from here: what the poll phase reported goes behind the sockets
    // that wait - behind the ones that have just arrived if it was not
    // served in the last turn, behind all the others if it was.
    MORO_NOINLINE void serveSliced() {
      if (ready.empty()) return;
      std::vector<Connection*> list;
      takeTurnList(list);
      const size_t n = list.size();
      size_t i = 0;
      if (behind) {
        const uint32_t last = iteration == 1 ? UINT32_MAX : iteration - 1;  // the turn before this one (0 is no turn)
        for (; i < n; i++) {
          Connection* c = list[i];
          if (c->ep.state < 2) {
            const bool again = c->ep.servedTurn == last;
            park(again ? backlog : arrivals, c, !again);
          } else {
            c->ep.readyEvents = 0;
            c->ep.readyQueued = false;
          }
        }
      } else {
        orderTurnList(list);
        if (sliceTurn != iteration) beginSlice();
        if (const size_t part = batchPart(n)) {
          i = serveBatches(list, part, sliceEnd);
        } else {
          while (i < n) {
            if ((i & (kSliceCheck - 1)) == kSliceCheck - 1 && sliceOver(sliceEnd)) break;
            Connection* c = list[i];
            if (shares(c, n - i)) {
              // Up to the next look at the clock.
              const size_t look = (i | (kSliceCheck - 1)) + ((i & (kSliceCheck - 1)) == kSliceCheck - 1 ? kSliceCheck : 0);
              i = serveShared(list, i, look < n ? look : n, /*batched=*/false);
              continue;
            }
            i++;
            const int events = takeReady(c);
            if (c->ep.state < 2) c->server->epollServe(c, events);
          }
        }
        if (i < n) {
          sliceCut = true;
          behind = true;
          fastTurn = 0;
          for (; i < n; i++) {
            Connection* c = list[i];
            if (c->ep.state < 2) {
              park(backlog, c, false);
            } else {
              c->ep.readyEvents = 0;
              c->ep.readyQueued = false;
            }
          }
        }
      }
      returnTurnList(list);
    }

    // ---- Batches ----
    //
    // The sockets of a turn are served in batches when there are enough of
    // them: what each is answered with is held, and sent when the batch is
    // done (src/turn_batch.h says why, how large a batch is and how long
    // anything may be held).
    //
    // What is held is what a dispatch ends with (Server::flushTail): the
    // corked output of the connection being served, once the handlers of what
    // was read from it have returned; over TLS, the reply that would have been
    // sent by itself (Server::tlsHold). It is one write a connection at a
    // time, small (HeldWrites::kLargest), with nothing queued ahead of it and
    // the connection going on after it. Everything else is sent as it is
    // written, as it is on a turn without batches: what a handler writes to
    // other connections - a message to every WebSocket of a room, the answer
    // to a request that was waiting for this one - and what it streams over
    // TLS, none of which a handler that goes on working may keep waiting.
    //
    // A write that is held has been written, as far as everything above the
    // transport can tell, exactly as if the socket had taken it: the response
    // is complete, the connection may come to rest, its next request may be
    // read. What the socket then does not take is queued, and what it refuses
    // the queue finds out, on a clean stack, which is where a refused write
    // has always been acted on. One rule keeps that true: whatever else is
    // done with a socket, what is held for it goes first (Server::heldFirst,
    // in every write, ahead of the queue, the FIN and the close). That only
    // ever sends or queues bytes: no connection is closed and no application
    // code runs in it, so a write that starts with it still has the buffer it
    // was given when it goes on.
    //
    // Nothing is held outside serveBatches(), so nothing is left behind when
    // it returns. It can be left early in two ways that leave the process
    // able to do something about it, and what is held goes then. A process
    // that ends inside a handler (process.exit, an error nothing catches)
    // sends it on its way out (flushForThread, which the binding registers
    // with node::AtExit). And a handler that turns the event loop itself - an
    // addon that makes an asynchronous call look synchronous does - may be
    // waiting for something that waits for one of those responses: they go
    // before such a loop polls (onHeldPrepare). A process that is killed, or
    // aborts, takes them with it: the responses of the sockets served just
    // before, one batch at the most.
    //
    // MORO_ENGINE_TURN_BATCH=0 serves every turn a socket at a time. So does
    // a host where reading the clock costs a system call or more: it is read
    // once a socket here (batchingAllowed).
    TurnBatches batches;
    HeldWrites<Connection> writes;
    Connection* serving = nullptr;  // the socket of a batch that is being served
    bool sending = false;           // sendHeld() is on the stack: nothing is held meanwhile
    bool batching = false;          // serveBatches() is on the stack
    uv_prepare_t heldPrepare;       // active while it is
    bool heldPrepareClosed = false;
    uint64_t batchCount = 0;        // batches served (probe)
    uint64_t batchHeld = 0;         // writes that were held in them
    uint64_t batchEarly = 0;        // times what was held went before its batch was done: its time was up

    static bool batchingAllowed() {
      static const bool on = [] {
        const char* e = getenv("MORO_ENGINE_TURN_BATCH");
        if (e && (e[0] == '0' || e[0] == 'n' || e[0] == 'N' || e[0] == 'f' || e[0] == 'F')) return false;
        // Some twenty nanoseconds where the C library reads the clock by
        // itself. The least of a few looks: one may have been interrupted.
        uint64_t least = UINT64_MAX;
        for (int i = 0; i < 16; i++) {
          const uint64_t a = uv_hrtime();
          const uint64_t b = uv_hrtime();
          if (b - a < least) least = b - a;
        }
        return least < 250;
      }();
      return on;
    }

    // How many sockets each batch of a turn with `ready` of them takes; 0: the
    // turn is served a socket at a time.
    MORO_ALWAYS_INLINE size_t batchPart(size_t ready) {
#if defined(MORO_ENGINE_TEST_FAULTS)
      // Test builds only: with MORO_ENGINE_TEST_BATCH_ALL=1 in the environment
      // every turn is, a single socket's included and whatever the account
      // says. Most tests have a connection or two, and would run with nothing
      // ever held.
      static const bool all = [] {
        const char* e = std::getenv("MORO_ENGINE_TEST_BATCH_ALL");
        return e && *e && *e != '0' && batchingAllowed();
      }();
      if (all) return ready < 2 * TurnBatches::kMost ? (ready + 1) / 2 : TurnBatches::kMost;
#endif
      return batches.part(ready);
    }

    // Serves the turn's list in batches of `part` sockets, until all are
    // served or the turn's slice is over (`until`, in milliseconds of
    // uv_hrtime; looked at after each batch). Returns how many were served.
    MORO_NOINLINE size_t serveBatches(const std::vector<Connection*>& list, size_t part, uint64_t until) {
      const size_t n = list.size();
      size_t i = 0;
      const bool outer = !batching;  // (not one inside a loop that a handler turns)
      batching = true;
      if (outer) uv_prepare_start(&heldPrepare, onHeldPrepare);
      while (i < n) {
        const size_t end = n - i < part ? n : i + part;
        batches.begin(n, uv_hrtime());
        batchCount++;
        while (i < end) {
          Connection* c = list[i];
          if (shares(c, end - i)) {
            i = serveShared(list, i, end, /*batched=*/true);
            continue;
          }
          i++;
          const int events = takeReady(c);
          if (c->ep.state >= 2) continue;
          const bool own = waitsForItself(c);
          const size_t before = writes.waiting();
          serving = c;
          c->server->epollServe(c, events);
          serving = nullptr;
          countServed(before, own);
        }
        sendHeld();
        if (batches.at() / 1000000 >= until) break;
      }
      batching = !outer;
      if (outer) uv_prepare_stop(&heldPrepare);
      return i;
    }

    // What its handlers do after they have answered, the response of `c` itself
    // waits for too when it is one that a turn without batches would have sent
    // by then: over TLS as it is given, to a WebSocket before the
    // continuations of its handlers run.
    static bool waitsForItself(const Connection* c) { return c->tls != nullptr || c->isWebSocket; }
    // A socket of the batch has been served; `before` writes were held when
    // that began. What is held goes if its time is up.
    MORO_ALWAYS_INLINE void countServed(size_t before, bool own) {
      const size_t held = writes.waiting();
      const bool due = batches.served(uv_hrtime(), before + (own && held > before ? 1 : 0), held);
      if (due) batchEarly++;
      if (due || !writes.roomy()) {
        sendHeld();
        batches.resume(uv_hrtime());
      }
    }

    // ---- Shared calls ----
    //
    // Calling JavaScript costs as much as a short handler takes. Node wraps
    // every call from outside: an object for the call to run on, the async
    // context, a look at what process.nextTick and the promises have queued
    // when it returns; and V8 has a way in and out of its own. A turn that has
    // several sockets to serve pays that for each of them.
    //
    // In a shared call it is paid once. JavaScript is entered for the first of
    // the sockets that has something for it, and a loop there - the package's,
    // not the application's (packages/engine/index.js, "shared calls") - does
    // that and asks for the next: nextShared() ends the service of the socket
    // JS is done with, serves the following ones up to where JavaScript would
    // be called for one of them, and says what there is to do. The order of
    // everything is what it is without: a socket is read when the one before
    // it is through, its response goes out, or is held, before the next one is
    // read, and the clock is looked at between the two (serveBatches).
    //
    // The application cannot tell. Between two handlers the loop does what
    // the end of one call and the beginning of another do: the async context
    // is what it is at the beginning of a call, and what nextTick and the
    // promises have queued runs - Node's own function for that, which its
    // timers use in the same way between two callbacks. One thing is shared
    // that was not: the object the call runs on, async_hooks' execution
    // resource. AsyncLocalStorage keeps nothing on it where calls are shared
    // (Node.js 24 and later); a tool that follows requests with an init hook of
    // its own might, so as soon as there is one no call is shared any more.
    //
    // A shared call takes what is ordinary: HTTP/1 in the clear, one complete
    // request in a read and nothing else, and reads of a WebSocket that are
    // whole messages, all of them short (WsParser::wholeMessages). What takes no
    // JavaScript is served in passing: a part of a request, a route the engine
    // answers, a client between requests that hangs up. Everything else -
    // several requests, an upgrade, a control frame, the end of a WebSocket,
    // TLS, HTTP/2 - is served as it always was:
    // nextShared() says that there is nothing more, JS returns, and
    // serveShared() goes on with it from where it stands. So nothing that
    // nextShared() does calls JavaScript, or allocates in its heap: optimised
    // code calls it directly (fast_api.h).
    //
    // MORO_ENGINE_SHARED=0 turns it off (the package does not ask for it then).
    struct SharedCall {
      const std::vector<Connection*>& list;
      size_t at;       // the next socket of it
      const size_t end;
      Server* const server;  // whose sockets these are: the callbacks are the server's
      const bool batched;    // from serveBatches(): what a socket is answered with is held
      SharedCall(const std::vector<Connection*>& l, size_t i, size_t e, Server* s, bool b)
          : list(l), at(i), end(e), server(s), batched(b) {}

      Connection* c = nullptr;  // in JS's hands: its service is not over
      size_t before = 0;        // writes that were held when that began
      bool own = false;         // (waitsForItself)
      bool uncounted = false;   // it's over, and countServed() has not been told yet
      // One whose read is not for JS's loop, and how far its service is.
      enum class Left : uint8_t { None, Ended, Read, Parsed, Over };
      Left how = Left::None;
      Connection* left = nullptr;
      ssize_t n = 0;       // what recv() said
      int error = 0;
      int events = 0;
      ParseStatus st = ParseStatus::NeedMore;
      // The messages of `c`. (Not initialised: most calls have none.)
      uint32_t count = 0;
      SharedPiece pieces[kWsKeep];
      void leave(Connection* conn, Left h) {
        left = conn;
        how = h;
      }
    };
    SharedCall* shared = nullptr;  // the innermost one on the stack
    // The turns that are being served: more than one when a handler turns the
    // loop itself. What is served inside it is served one call each: Node runs
    // nothing that has been queued while a callback further up has not returned,
    // and a shared call would.
    unsigned turns = 0;
    // A callback that is none of ours may do the same - a timer that waits for
    // an answer that way - and counts as one more. It shows on the stack: Node's
    // turns of the loop are served from one place there, the highest there is
    // with no JavaScript above it, and those from further down.
    uintptr_t checkAt = 0;  // that place, for the check phase (onCheck)
    uintptr_t pollAt = 0;   // ... and for the poll phase (deferReady)
    MORO_ALWAYS_INLINE bool turnedInside(uintptr_t& own, uintptr_t here) {
      return here != own && !ownTurn(own, here);
    }
    MORO_NOINLINE bool ownTurn(uintptr_t& own, uintptr_t here) {
      if (here < own || ready.empty()) return false;  // (stacks grow down on every target)
      const ServerCallbacks& cb = ready.front()->server->cb_;
      if (cb.insideJs == nullptr || cb.insideJs(cb.user)) return false;
      own = here;
      return true;
    }
    uint64_t sharedCalls = 0;
    uint64_t sharedServed = 0;

    // The fewest sockets left to serve that are worth one.
#if defined(MORO_ENGINE_TEST_FAULTS)
    // Test builds only: with MORO_ENGINE_TEST_SHARE_ALL=1 in the environment a
    // single one is, so that every test runs through here.
    const size_t kShareLeast = [] {
      const char* e = std::getenv("MORO_ENGINE_TEST_SHARE_ALL");
      return e && *e && *e != '0' ? size_t{1} : size_t{2};
    }();
#else
    static constexpr size_t kShareLeast = 2;
#endif

    // Whether the read `c` is up for may be served in a shared call, as far as
    // that can be told before it is read.
    MORO_ALWAYS_INLINE bool sharable(const Connection* c) const {
      if (c->ep.state != 1) return false;  // (one that has gone has no server either: limbo)
      const Server* s = c->server;
      if (!s->sharing_ || c->tls != nullptr || c->inputClosed || c->pendingWrites != 0 ||
          (c->ep.readyEvents & ~(UV_READABLE | UV_DISCONNECT)) != 0) {
        return false;
      }
      if (c->isWebSocket) return !c->wsClosing && c->wsParser != nullptr && s->cb_.onWsFlush != nullptr;
      return (c->proto == 1 || (c->proto == 0 && !s->limits_.http2.enabled)) && !c->active && c->stagedCount == 0 &&
             !c->aheadComplete && (c->rq == nullptr || emptied(c->rq));
    }

    // Whether a shared call is to begin with `c`, with `rest` sockets left to
    // serve.
    MORO_ALWAYS_INLINE bool shares(const Connection* c, size_t rest) const {
      return rest >= kShareLeast && turns == 1 && sharable(c) && c->server->cb_.mayShare(c->server->cb_.user);
    }

    // Serves the sockets of `r`, one after another, until one of them has
    // something for JavaScript: says what. kShareNone: there are no more, or
    // the next one is not for a shared call.
    uint32_t advanceShared(SharedCall& r) {
      Server* const s = r.server;
      while (r.at < r.end) {
        Connection* c = r.list[r.at];
        if (c->ep.state >= 2) {
          (void)takeReady(c);
          r.at++;
          continue;
        }
        if (c->server != s || !sharable(c)) return kShareNone;
        const int events = takeReady(c);
        r.at++;
        r.before = writes.waiting();
        r.own = c->isWebSocket;
        // The service of a socket, as epollOnConn() begins it.
        const ssize_t n = socketRecv(c->ep.fd, s->readBuf_.get(), s->epollRead_, 0);
        if (n <= 0) {
          const int error = errno;
          if (!c->isWebSocket) {
            // (No request of it is with a handler: nobody is told.)
            s->epollReadEnded(c, events, n, error);
            if (r.batched) countServed(r.before, false);
            continue;
          }
          r.error = error;
          r.n = n;
          r.events = events;
          r.leave(c, SharedCall::Left::Ended);
          return kShareNone;
        }
        if ((++c->ep.reads & 1023u) == 0) s->epollReadPeerCpu(c);
        r.n = n;
        if (c->isWebSocket) {
          r.count = 0;
          SharedPiece* const pieces = r.pieces;
          uint32_t k = 0;
          const uint32_t count = c->wsParser->wholeMessages(
              reinterpret_cast<uint8_t*>(s->readBuf_.get()), static_cast<size_t>(n), kWsKeepBytes, kWsKeep,
              [&](const char* data, size_t len, bool isBinary) {
                pieces[k++] = SharedPiece{data, static_cast<uint32_t>(len), isBinary};
              });
          if (count == 0) {
            r.leave(c, SharedCall::Left::Read);
            return kShareNone;
          }
          r.count = count;
          r.c = c;
          sharedServed++;
          if (count > 1) c->wsParser->handing(true);
          s->shareMessages(c, static_cast<size_t>(n));
          return count == 1 ? kShareMessage : kShareMessages;
        }
        if (r.batched) serving = c;
        const SharedRead what = s->shareRequest(c, static_cast<size_t>(n), r.st);
        serving = nullptr;
        if (what == SharedRead::Done) {
          if (r.batched) countServed(r.before, false);
          continue;
        }
        if (what == SharedRead::Left) {
          r.leave(c, SharedCall::Left::Parsed);
          return kShareNone;
        }
        r.c = c;
        sharedServed++;
        return kShareRequest;
      }
      return kShareNone;
    }

    // JS is done with `r.c`: the rest of its service. False when what then is
    // left may call JavaScript: serveShared() has to do it.
    bool finishShared(SharedCall& r) {
      Connection* const c = r.c;
      Server* const s = r.server;
      if (r.batched) serving = c;
      if (r.own) s->sharedMessagesDone(c);
      else s->sharedRequestDone(c);
      serving = nullptr;
      r.c = nullptr;
      r.uncounted = r.batched;
      if (r.own && (overBudget(s) || !c->rq->pending.empty())) [[unlikely]] {
        // (settleHeld() may close a WebSocket, and that is told to JS. And what
        // its client has sent while a handler of it has turned the loop is
        // delivered to JS.)
        r.leave(c, SharedCall::Left::Over);
        return false;
      }
      return true;
    }
    static bool overBudget(const Server* s) { return s->mem_->held > s->mem_->limit; }

    uint32_t nextShared() {
      if (shared == nullptr) return kShareNone;
      const BetweenItems between(shared->server);
      SharedCall& r = *shared;
      if (r.c != nullptr && !finishShared(r)) return kShareNone;
      if (r.uncounted) {
        r.uncounted = false;
        countServed(r.before, r.own);
      }
      if (r.left != nullptr) return kShareNone;
      return advanceShared(r);
    }
    void sentShared() {
      if (shared == nullptr || shared->c == nullptr || !shared->own) return;
      const BetweenItems between(shared->server);
      (void)finishShared(*shared);
    }
    // JavaScript is on the stack (Calling), but it is the package's loop: no
    // handler is.
    struct BetweenItems {
      explicit BetweenItems(Server* server) : s(server) { s->calls_--; }
      ~BetweenItems() { s->calls_++; }
      BetweenItems(const BetweenItems&) = delete;
      BetweenItems& operator=(const BetweenItems&) = delete;
      Server* const s;
    };

    // Serves sockets of the list from `i` on - which is sharable() - and stops
    // at `end`, or before one that is not for a shared call. Returns where.
    MORO_NOINLINE size_t serveShared(const std::vector<Connection*>& list, size_t i, size_t end, bool batched) {
      Server* const s = list[i]->server;
      SharedCall r(list, i, end, s, batched);
      const uint32_t kind = advanceShared(r);
      if (kind != kShareNone) {
        SharedCall* const outer = shared;  // (a handler that turns the loop is inside another one)
        shared = &r;
        sharedCalls++;
        {
          const Calling js(s);
          s->cb_.onShared(s->cb_.user, kind);
        }
        shared = outer;
      }
      // JS has returned. What it left: the socket that was in its hands when it
      // was stopped (an exception out of a nextTick callback, a thread that
      // ends); one that its thread may have no room for; and one whose read
      // was not for its loop.
      if (r.c != nullptr) (void)finishShared(r);
      Connection* c = r.left;
      if (c != nullptr && c->ep.state >= 2) c = nullptr;  // (it has gone meanwhile: something that ran last has turned the loop)
      if (c != nullptr && r.how == SharedCall::Left::Over) {
        if (!c->rq->pending.empty()) [[unlikely]] s->wsTakeKept(c);
        s->settleHeld(c);
        c = nullptr;
      }
      if (r.uncounted) countServed(r.before, r.own);
      if (c != nullptr) {
        // (No other socket has been read since: what this one brought is
        // where recv() put it.)
        const bool own = waitsForItself(c);
        const size_t before = writes.waiting();
        if (batched) serving = c;
        switch (r.how) {
          case SharedCall::Left::Ended:
            s->epollReadEnded(c, r.events, r.n, r.error);
            break;
          case SharedCall::Left::Read:
            s->onTransportData(c, s->readBuf_.get(), static_cast<size_t>(r.n));
            break;
          case SharedCall::Left::Parsed:
            s->dispatchBatch(c, r.st);
            s->reading_ = nullptr;
            if (!s->rest(c)) s->settleHeld(c);
            break;
          default:
            break;
        }
        serving = nullptr;
        if (batched) countServed(before, own);
      }
      return r.at;
    }

    // Whether a write for `c` can be held now, if it is no larger than
    // kLargest. Not a second one, and not without room for it: a read of
    // hundreds of TLS records ends hundreds of dispatches in one service, each
    // with something to hold once the one before it has gone.
    bool canHold(const Connection* c) {
      if (c->ep.heldAt != 0 || sending) return false;
      if (writes.waiting() == 0) writes.clear();  // all of it has gone: the room is free again
      return writes.roomy();
    }
    // `p`, all that `c` is answered with for now, is held. False when it
    // cannot be, or is more than is worth holding: the caller writes it.
    bool hold(Connection* c, const char* p, size_t n) {
      if (!HeldWrites<Connection>::holds(n) || !canHold(c)) return false;
      c->ep.heldAt = writes.add(c, p, n);
      return c->ep.heldAt != 0;
    }

    // Everything that is held goes, in the order it was given. Never from
    // inside a write: a connection that goes over its limit here is closed,
    // and with notifications delivered in place (MORO_ENGINE_NOTIFY=sync)
    // that runs application code, which may write to connections whose turn
    // has not come (theirs then goes first, like anything held ahead of a
    // write). It is called between sockets, and by a handler that turns the
    // loop or ends the process, which is not in the middle of a write either.
    MORO_NOINLINE void sendHeld() {
      const size_t count = writes.waiting();
      if (count != 0) {
        // (Application code that a close runs from here may answer the request
        // whose handler turned the loop, and that one's connection is being
        // served: its answer is not to join what this goes through.)
        sending = true;
        for (size_t i = 0; i < writes.pieces(); i++) {
          Connection* c = writes.piece(i).to;
          if (c == nullptr) continue;
          sendHeldOf(c);
          const size_t limit = c->server->limits_.responseBackpressureLimit;
          if (limit != 0 && c->ep.pendingBytes > limit && !c->isWebSocket) c->server->doClose(c);
        }
        sending = false;
        batches.sent(count);
      }
      writes.clear();
    }
    // What is held for `c` goes to its socket, and what the socket does not
    // take of it to its queue.
    MORO_NOINLINE void sendHeldOf(Connection* c) {
      const HeldWrites<Connection>::Piece piece = writes.take(c->ep.heldAt);
      c->ep.heldAt = 0;
      batchHeld++;
      const char* p = writes.bytes(piece);
#if defined(MORO_ENGINE_TEST_FAULTS)
      const ssize_t r = ::send(c->ep.fd, p, std::min<size_t>(piece.len, testHeldSend()), MSG_DONTWAIT | MSG_NOSIGNAL);
#else
      const ssize_t r = socketSend(c->ep.fd, p, piece.len, MSG_DONTWAIT | MSG_NOSIGNAL);
#endif
      if (r == static_cast<ssize_t>(piece.len)) return;
      // (To a connection being closed, what its socket takes at once is all
      // that is given.)
      if (c->closing) return;
      const size_t gone = r > 0 ? static_cast<size_t>(r) : 0;
      c->server->queueUnsent(c, std::string(p + gone, piece.len - gone));
    }

#if defined(MORO_ENGINE_TEST_FAULTS)
    // Test builds only: with MORO_ENGINE_TEST_HELD_SEND=N in the environment
    // a socket takes N bytes of a held write and no more, as one whose send
    // buffer is nearly full does.
    static size_t testHeldSend() {
      static const size_t most = [] {
        const char* e = std::getenv("MORO_ENGINE_TEST_HELD_SEND");
        return e && *e ? static_cast<size_t>(std::strtoul(e, nullptr, 10)) : SIZE_MAX;
      }();
      return most;
    }
#endif

    static void onHeldPrepare(uv_prepare_t* h) { static_cast<EpollLoop*>(h->data)->sendHeld(); }
    // The process (or the thread) is ending from inside a handler.
    static void flushForThread() {
      if (EpollLoop* u = loopSlots().epoll) u->sendHeld();
    }

    // ---- Closed connections ----
    //
    // A connection is closed in two steps. Its watcher is stopped where that is
    // decided, and libuv has nothing more to say about it. The descriptor is
    // closed and the Connection taken apart on a clean stack: somebody further
    // up may be reading it, and with the last of them the Server goes as well.
    // libuv has such a place in every turn, the close callbacks at its end, and
    // stays awake to get there; so one handle is closed for all the connections
    // of a turn, and its callback sees to them.
    //
    // The memory and the watcher are kept, for the connections that come next.
    // A client that opens a connection for every few requests has the engine
    // make and unmake one each time, and most of the system calls that took
    // were libuv's, checking a descriptor at uv_poll_init() that accept4() has
    // just made: added to the epoll set to see if that works, taken out again,
    // and made non-blocking, which it is. A watcher that has been stopped is what
    // uv_poll_init() leaves behind, but for the number of the descriptor. It is
    // given the new one. That number is a field of libuv's own, so libuv is asked
    // first, once a thread, whether it is where it looks (uv_fileno); if not,
    // watchers are made and closed as they always were.
    //
    // A handler that turns the loop itself has it come here too. What the
    // functions of the connection's server are in the middle of, the server
    // keeps (Server::Calling). But the lists that a turn is served from may have
    // any connection of the loop: the memory of one that goes while a turn is
    // on the stack stays what it is, a connection that is closed, and is used
    // again when there is none.
    std::vector<Connection*> gone;
    uv_prepare_t bell;     // closed for those in `gone`, not used for anything else
    bool ringing = false;
    std::vector<Connection*> spare;  // as new, each with a watcher that is stopped
    std::vector<Connection*> limbo;  // the same (state 2), or without one (3), and maybe on a list still
    static constexpr size_t kSpareMost = 256;
    size_t unwatching = 0;  // watchers being closed: there were spares enough
    bool ending = false;    // the thread is: nothing is kept any more
    enum class Rebinds : uint8_t { Unknown, Yes, No };
    Rebinds rebinding = Rebinds::Unknown;
    bool reusing = true;    // false once the kernel had no room for another watch (connectionFor)

    // `c` is closed and its watcher stopped: the rest comes at the end of the
    // turn.
    void bury(Connection* c) {
      if (rebinding == Rebinds::Unknown) rebinding = rebinds(&c->ep.poll) ? Rebinds::Yes : Rebinds::No;
      if (rebinding == Rebinds::No) {
        // libuv has to be done with the watcher before its descriptor is closed.
        uv_close(reinterpret_cast<uv_handle_t*>(&c->ep.poll), [](uv_handle_t* h) {
          Connection* conn = static_cast<Connection*>(h->data);
          conn->server->epollBuried(conn);
        });
        return;
      }
      gone.push_back(c);
      if (ringing) return;
      ringing = true;
      uv_prepare_init(loop, &bell);
      bell.data = this;
      uv_close(reinterpret_cast<uv_handle_t*>(&bell), onBell);
    }
    static void onBell(uv_handle_t* h) {
      EpollLoop* u = static_cast<EpollLoop*>(h->data);
      u->ringing = false;  // (one that is closed from here on is for the next time)
      if (u->turns == 0 && !u->limbo.empty()) [[unlikely]] u->endLimbo();
      std::vector<Connection*> list;
      list.swap(u->gone);
      // (The last one first, as libuv calls the handles back that are closed in
      // one turn. That can be told: from which server is gone first.)
      for (size_t i = list.size(); i-- > 0;) list[i]->server->epollBuried(list[i]);  // may delete the Server, with the last one of it
      list.clear();
      if (u->gone.empty() && list.capacity() <= 4 * kPollBatch) u->gone.swap(list);
    }
    // Nothing refers to `c` any more, but maybe a list that a turn is served
    // from.
    void recycle(Connection* c) {
      if (rebinding == Rebinds::No) {
        if (turns == 0) {
          delete c;
          return;
        }
        c->~Connection();
        new (c) Connection();
        c->ep.state = 3;
        limbo.push_back(c);
        return;
      }
      // (All it had goes now, whatever becomes of the memory. The watcher is on
      // libuv's list of handles, by address: it stays where it is.)
      alignas(uv_poll_t) char poll[sizeof(uv_poll_t)];
      std::memcpy(poll, &c->ep.poll, sizeof poll);
      c->~Connection();
      new (c) Connection();
      std::memcpy(static_cast<void*>(&c->ep.poll), poll, sizeof poll);
      // The number of its descriptor is free, and somebody else's next: by the
      // time the watcher is closed, libuv would stop watching that one with it.
      c->ep.poll.io_watcher.fd = -1;
      c->ep.state = 2;
      if (turns != 0) limbo.push_back(c);
      else keep(c);
    }
    void keep(Connection* c) {
      if (reusing && !ending && spare.size() < kSpareMost) spare.push_back(c);
      else unwatch(c);
    }
    void unwatch(Connection* c) {
      struct Closing {
        EpollLoop* loop;
        Connection* c;
      };
      unwatching++;
      c->ep.poll.data = new Closing{this, c};
      uv_close(reinterpret_cast<uv_handle_t*>(&c->ep.poll), [](uv_handle_t* h) {
        const std::unique_ptr<Closing> closing(static_cast<Closing*>(h->data));
        closing->loop->unwatching--;
        delete closing->c;  // (and `h` with it)
      });
    }
    MORO_NOINLINE void endLimbo() {
      std::vector<Connection*> list;
      list.swap(limbo);
      for (Connection* c : list) {
        if (c->ep.state == 3) delete c;
        else keep(c);
      }
    }
    // Whether a stopped watcher can be given another descriptor.
    static bool rebinds(uv_poll_t* poll) {
#if defined(MORO_ENGINE_TEST_FAULTS)
      // Test builds only: MORO_ENGINE_TEST_NO_REBIND=1 has it say no.
      static const bool never = [] {
        const char* e = std::getenv("MORO_ENGINE_TEST_NO_REBIND");
        return e && *e && *e != '0';
      }();
      if (never) return false;
#endif
      uv__io_t& w = poll->io_watcher;
      if (w.events != 0 || w.pevents != 0) return false;
      const int was = w.fd;
      const int other = was + 1;
      w.fd = other;
      uv_os_fd_t said = -1;
      const bool yes = uv_fileno(reinterpret_cast<const uv_handle_t*>(poll), &said) == 0 && said == other;
      w.fd = was;
      return yes;
    }
    // A Connection for `fd`, its watcher ready to be started; null when there
    // is none to be had.
    Connection* connectionFor(int fd) {
      if (!spare.empty()) {
        Connection* c = spare.back();
        spare.pop_back();
        c->ep.poll.io_watcher.fd = fd;
        return c;
      }
      Connection* c = new Connection();
      const int r = uv_poll_init(loop, &c->ep.poll, fd);
      if (r == 0) return c;
      delete c;
      // The kernel has a limit for what a user watches, all processes together,
      // and it is reached. This is where that is found out, and the connection
      // refused; for a watcher that is only given another descriptor libuv finds
      // it out later, takes it for impossible, and ends the process. So from
      // here on there are none.
      if (r == UV_ENOSPC) {
        reusing = false;
        dropSpare();
      }
      return nullptr;
    }
    void dropSpare() {
      for (Connection* c : spare) unwatch(c);
      std::vector<Connection*>().swap(spare);
    }

    // ---- time slice ----
    //
    // A loop turn serves every socket the poll phase reported, and a socket's
    // service is whatever its bytes ask for: one request, or a read buffer
    // full of pipelined ones, or a body whose handler takes milliseconds.
    // With thousands of sockets ready at once that is a turn of seconds, and
    // everything else the loop has to do waits for it to end - the timers,
    // the connections waiting to be accepted, and the request of a client
    // that connected a moment ago to ask whether the server is alive. A
    // flood of requests that each look reasonable then makes the server
    // unreachable without exhausting anything.
    //
    // So a turn has kSliceMs. When it has used them, the sockets not yet
    // served are put on `backlog`, in order, and the turn ends: the loop goes
    // round to its timers and its poll. From then on, and until nothing is
    // waiting any more, the sockets a turn is told about are not served as
    // they come but queued, on one of two queues:
    //  - `arrivals`: a socket that was NOT served in the turn before - a
    //    connection just accepted, or one that has been quiet. They are
    //    served first, within half the slice (all of it when the backlog is
    //    empty), taken from both ends of the queue: the oldest for the first
    //    half of that time, then the newest for the rest of it. From the old
    //    end alone, a client that connects while ten thousand others are
    //    being let in waits for all of them, which is longer than a client
    //    waits; from the new end alone - or from the new end first, when one
    //    service is as long as the time there is - the oldest wait for as
    //    long as newer ones keep coming, which with a new connection every
    //    few milliseconds is for ever.
    //  - `backlog`: a socket that was served in the turn before and is ready
    //    again. Oldest first, for the rest of the slice.
    // Each queue is given one socket a turn whatever the clock says - its
    // oldest - so the head of both always moves, and a socket that waits is
    // served after at most as many turns as there were sockets ahead of it
    // when it was queued. The arrivals are given their newest as well
    // (1.2.7): the time the newest are served in is what is left of a
    // deadline on the wall clock, and there are turns in which nothing is.
    // One service can be as long as the slice; and a process held to a CPU
    // quota is stopped when it has used its part of a period and started
    // again at the next, tens of milliseconds later, with every deadline of
    // the turn behind it. A server at 15% of a CPU with sixteen thousand
    // connections on each of two threads served one arrival a turn from the
    // old end and none from the new one, and a client that connected then
    // waited for the queue ahead of it: half of the requests asking whether
    // it was alive went unanswered for two seconds. With the newest served
    // too, one in twelve did. The new end is the one that goes without when
    // services are long: sockets that each bring a slice's worth of work are
    // then served in the order they came, as a loop without a slice serves
    // them. The busy sockets take turns among themselves (a socket that has
    // been served goes to the end of the backlog), and what a newcomer waits
    // for is the newcomers around it - whose first service is one read - not
    // the work the busy ones have brought.
    //
    // While sockets are waiting, a service reads less than the whole buffer
    // (quantum) and the listener is given more connections per report
    // (Server::kAcceptBatchBehind): both for the same reason, that a round
    // over everything that waits should stay short however much there is.
    //
    // Nothing is dropped and nothing is served less often than the load
    // allows; the order is what changes, and only while a turn does not fit
    // in its slice. A loop whose turns do fit - which is every loop that is
    // keeping up - never reads the clock for it unless a turn serves
    // kSliceCheck sockets or more, and then once per that many; a turn of
    // fewer is served by the code that served it before there was a slice
    // (serveAll), for one compare in settle().
    //
    // A socket on a queue is not watched (park), so the poll phase reports
    // nothing about it until it has had its turn. A connection closed while
    // it waits is taken off (forget): unlike `ready`, the queues outlive the
    // turn, and so would outlive the close callback that frees the
    // Connection.
    static constexpr uint64_t kSliceMs = 50;
    static constexpr size_t kSliceCheck = 32;  // a power of two

    // Sockets waiting for a later turn, oldest first. A slot is emptied when
    // its connection closes; EpollConn::waitSeq finds it.
    struct WaitQueue {
      std::vector<Connection*> slots;
      size_t head = 0;    // the next slot to serve
      uint64_t base = 0;  // waitSeq - 1 of slots[0]
      size_t live = 0;    // connections from `head` on

      // `c` is already marked queued (EpollConn::readyQueued).
      void push(Connection* c, bool isNew) {
        c->ep.waitSeq = base + slots.size() + 1;
        c->ep.waitNew = isNew;
        slots.push_back(c);
        live++;
      }
      void drop(Connection* c) {
        const uint64_t at = c->ep.waitSeq - 1 - base;
        if (at < slots.size() && slots[static_cast<size_t>(at)] == c) {
          slots[static_cast<size_t>(at)] = nullptr;
          live--;
        }
        c->ep.waitSeq = 0;
      }
      Connection* pop() {
        while (head < slots.size()) {
          Connection* c = slots[head++];
          if (c == nullptr) continue;
          live--;
          c->ep.waitSeq = 0;
          return c;
        }
        return nullptr;
      }
      // The newest instead of the oldest.
      Connection* popNewest() {
        while (slots.size() > head) {
          Connection* c = slots.back();
          slots.pop_back();
          if (c == nullptr) continue;
          live--;
          c->ep.waitSeq = 0;
          return c;
        }
        return nullptr;
      }
      // After a turn's pops: an empty queue gives its storage back when a
      // flood grew it, and the served part of a long one is dropped once it
      // is the larger half.
      void tidy() {
        if (head == slots.size()) {
          base += slots.size();
          slots.clear();
          head = 0;
          if (slots.capacity() > 4 * kPollBatch) std::vector<Connection*>().swap(slots);
        } else if (head >= 4 * kPollBatch && head >= slots.size() / 2) {
          slots.erase(slots.begin(), slots.begin() + static_cast<std::ptrdiff_t>(head));
          base += head;
          head = 0;
        }
      }
    };
    WaitQueue arrivals;
    WaitQueue backlog;
    size_t waiting() const { return arrivals.live + backlog.live; }
    // Sockets are waiting, or were when this turn began: what the turn is
    // told about is queued behind them (serveSliced). settleSliced() brings
    // it up to date.
    bool behind = false;
    // The most sockets a turn may have and be served by serveAll(), without
    // a look at the clock or at anything else here: kSliceCheck - 1, and 0 -
    // no turn - while sockets wait (`behind`) or the debug line is on. It is
    // the one thing of the time slice that a turn which fits pays for, in
    // settle(): a load and a compare.
    size_t fastTurn = kSliceCheck - 1;
    uint32_t sliceTurn = 0;            // the turn sliceEnd, sliceHalf and sliceQuarter are for
    uint64_t sliceEnd = 0;             // on the clock of uv_now(), in ms
    uint64_t sliceHalf = 0;
    uint64_t sliceQuarter = 0;
    bool sliceCut = false;             // this turn's slice is used up
    uint64_t sliceCuts = 0;            // turns that were cut (probe)

    // MORO_ENGINE_SERVE_DEBUG=1: a line every quarter of a second while
    // sockets are waiting - how long the longest turn took from one settle()
    // to the next, and what waits.
    uint64_t dbgLast = 0, dbgPrev = 0, dbgWorst = 0, dbgTurns = 0, dbgAccepts = 0;
    uint64_t dbgServe = 0, dbgDone = 0, dbgPoll = 0, dbgEnd = 0;
    void debugTurn() {
      const uint64_t now = uv_hrtime();
      if (dbgPrev != 0 && now - dbgPrev > dbgWorst) dbgWorst = now - dbgPrev;
      dbgPrev = now;
      dbgTurns++;
      if ((!behind && !sliceCut) || now - dbgLast < 250ull * 1000 * 1000) return;
      fprintf(stderr, "[serve] %llu turns, longest %.1f ms (poll %.1f, serve %.1f, completions %.1f); waiting: %zu arrivals, %zu backlog; cut %llu; accepted %llu\n",
              static_cast<unsigned long long>(dbgTurns), static_cast<double>(dbgWorst) / 1e6,
              static_cast<double>(dbgPoll) / 1e6, static_cast<double>(dbgServe) / 1e6, static_cast<double>(dbgDone) / 1e6,
              arrivals.live, backlog.live, static_cast<unsigned long long>(sliceCuts),
              static_cast<unsigned long long>(dbgAccepts));
      dbgLast = now;
      dbgWorst = 0;
      dbgServe = dbgDone = dbgPoll = 0;
      dbgTurns = 0;
      dbgAccepts = 0;
    }
    // libuv reads the clock after every poll, so at the first service of a
    // turn uv_now() is the present to the millisecond, for nothing.
    void beginSlice() {
      sliceTurn = iteration;
      sliceCut = false;
      const uint64_t now = uv_now(loop);
      sliceEnd = now + kSliceMs;
      sliceHalf = now + kSliceMs / 2;
      sliceQuarter = now + kSliceMs / 4;
    }
    static bool sliceOver(uint64_t until) { return uv_hrtime() / 1000000 >= until; }
    // `c` waits for a later turn. Its watcher is stopped until then: left
    // armed, a level-triggered socket with bytes in it is reported again by
    // every poll of every turn, and with ten thousand of them waiting the
    // loop spent as long being told about them as it spent serving. Nothing
    // is missed by not being told: whatever happens to the socket meanwhile -
    // more bytes, the peer closing - is found when its turn comes and it is
    // read. The loop is kept from waiting in its poll for as long as any
    // socket waits (`spin`).
    void park(WaitQueue& q, Connection* c, bool isNew) {
      q.push(c, isNew);
      uv_poll_stop(&c->ep.poll);
      if (!spinActive) {
        spinActive = true;
        uv_idle_start(&spin, onSpin);
      }
    }
    // Every turn while sockets wait ends in settle(), whether or not the
    // poll phase has anything to report: the sockets that wait are not
    // watched, so it may have nothing, and settle() is what serves them (and
    // stops this handle once none is left).
    static void onSpin(uv_idle_t* h) { static_cast<EpollLoop*>(h->data)->armCheck(); }
    void forget(Connection* c) {
      if (c->ep.waitSeq != 0) (c->ep.waitNew ? arrivals : backlog).drop(c);
    }
    // Has `c` been waiting for its turn since the turn `since` (the one a
    // sweep ran in: Server::onSweep), without having been given one? Asked
    // only while the loop is behind.
    bool keptWaiting(const Connection* c, uint32_t since) const {
      if (c->ep.waitSeq == 0) return false;
      return c->ep.servedTurn == 0 || iteration - c->ep.servedTurn > iteration - since;
    }
    // A part of a turn for one end of a queue: its oldest sockets, or its
    // newest, until `until`. `one`: the first of them whatever the clock
    // says.
    void serveWaiting(WaitQueue& q, uint64_t until, bool newest, bool one) {
      for (;;) {
        if (!one && sliceOver(until)) break;
        Connection* c = newest ? q.popNewest() : q.pop();
        if (c == nullptr) break;
        const int events = takeReady(c);
        if (c->ep.state >= 2) continue;
        one = false;
        // Watched again from here on (park stopped it), then served with what
        // had been reported when it was queued.
        uv_poll_start(&c->ep.poll, UV_READABLE | UV_DISCONNECT | (c->ep.wantOut ? UV_WRITABLE : 0), Server::onConnPoll);
        // ... by a read that is shorter the more sockets wait (quantum).
        Server* s = c->server;
        s->epollRead_ = quantum(s->readBufSize_);
        s->epollServe(c, events);
        s->epollRead_ = s->readBufSize_;
      }
    }
    // The arrivals have half the slice when the backlog waits too, and all
    // of it otherwise; their oldest go first, for half of that, and the
    // newest have what is then left of it - one of them at the least, as
    // the oldest has. The backlog has the rest.
    void serveQueues() {
      if (sliceTurn != iteration) beginSlice();
      if (arrivals.live != 0) {
        const bool shared = backlog.live != 0;
        serveWaiting(arrivals, shared ? sliceQuarter : sliceHalf, /*newest=*/false, /*one=*/true);
        if (arrivals.live != 0) serveWaiting(arrivals, shared ? sliceHalf : sliceEnd, /*newest=*/true, /*one=*/true);
        arrivals.tidy();
      }
      if (backlog.live != 0) {
        serveWaiting(backlog, sliceEnd, /*newest=*/false, /*one=*/true);
        backlog.tidy();
      }
      if (waiting() != 0) sliceCut = true;
    }

    // How much one socket's service reads while sockets are waiting: the
    // whole buffer for up to kQuantumFull of them, and proportionally less
    // as they become more, down to kQuantumMin. A service is one read, and
    // what a read holds is what the service costs - 64 KiB of pipelined
    // requests is a thousand of them - so with ten thousand sockets waiting
    // a round over all of them at full buffers is seconds long, and the
    // socket at the end of it waits that long for its first byte to be
    // looked at. Shrinking the read keeps a round at roughly what
    // kQuantumFull full services cost, whatever the number waiting; the
    // bytes not read stay in the socket and are reported at the next turn.
    static constexpr size_t kQuantumFull = 256;
    static constexpr size_t kQuantumMin = 1024;
    size_t quantum(size_t full) const {
      const size_t n = waiting();
      if (n <= kQuantumFull) return full;
      const size_t q = full / n * kQuantumFull;
      return q < kQuantumMin ? (full < kQuantumMin ? full : kQuantumMin) : q;
    }

    // Clean-stack work: serve this turn's readable sockets, then complete
    // fully-sent writes, which may surface further requests and queue more
    // writes - those complete in the next pass. A connection closed along the
    // way is skipped by its state.
    //
    // A turn of 1 to fastTurn sockets is served here as it was before there
    // was a time slice. A turn of more, and every turn while sockets wait,
    // is settleSliced()'s.
    void settle() {
      if (checkActive) {
        checkActive = false;
        uv_check_stop(&check);
      }
      const size_t n = ready.size();
      if (n - 1 < fastTurn) {
        serveAll();
      } else if (n != 0 || fastTurn == 0) {
        settleSliced();
        return;
      }
      finishTurn();
    }
    MORO_ALWAYS_INLINE void finishTurn() {
      if (++iteration == 0) iteration = 1;  // what is reported from here on belongs to the next turn (0 marks a socket never served)
      for (int pass = 0; pass < 64 && !completions.empty(); pass++) {
        std::vector<Connection*> list;
        list.swap(completions);
        for (Connection* c : list) {
          if (c->ep.state < 2) c->server->epollCompleteWrites(c);
        }
      }
      if (!completions.empty() || !ready.empty()) armCheck();
      if (handOn && uv_now(loop) >= handNext) [[unlikely]] handInterval();
    }
    // The end of an interval of "Handing connections over", found at the end
    // of a turn: a loop with nothing to do has no turns, says nothing, and is
    // taken by the others to be idle for as long as it says nothing. How
    // busy the loop was is what libuv measured of its waiting (Node has it
    // measure, for performance.eventLoopUtilization; handJoin asks as well).
    static constexpr uint64_t kHandMs = 100;
    MORO_NOINLINE void handInterval() {
      const uint64_t now = uv_hrtime();
      const uint64_t idle = uv_metrics_idle_time(loop);
      // The first interval has no beginning to measure from: nothing is
      // given on its account.
      uint32_t busy = 0;
      if (handAt != 0 && now > handAt) {
        const uint64_t span = now - handAt;
        const uint64_t waited = idle - handIdle;
        busy = waited >= span ? 0 : static_cast<uint32_t>((span - waited) * 1024 / span);
      }
      handAt = now;
      handIdle = idle;
      handNext = uv_now(loop) + kHandMs;
      // Nothing is given from a turn that is not over (a completion pass that
      // ran out, a socket reported since): the next interval will do.
      const bool clean = completions.empty() && ready.empty();
      for (Server* s : servers) s->handInterval(now / 1000000, busy, clean);
    }
    MORO_NOINLINE void settleSliced() {
      const uint64_t dbg0 = debug ? uv_hrtime() : 0;
      serveSliced();
      if (behind) {
        serveQueues();
        behind = waiting() != 0;
        if (!behind && spinActive) {
          spinActive = false;
          uv_idle_stop(&spin);
        }
      }
      if (sliceCut && sliceTurn == iteration) sliceCuts++;
      fastTurn = behind || debug ? 0 : kSliceCheck - 1;
      const uint64_t dbg1 = debug ? uv_hrtime() : 0;
      finishTurn();
      if (debug) {
        const uint64_t dbg2 = uv_hrtime();
        if (dbg1 - dbg0 > dbgServe) dbgServe = dbg1 - dbg0;
        if (dbg2 - dbg1 > dbgDone) dbgDone = dbg2 - dbg1;
        if (dbgEnd != 0 && dbg0 - dbgEnd > dbgPoll) dbgPoll = dbg0 - dbgEnd;
        dbgEnd = dbg2;
        debugTurn();
      }
    }

    static void shutdownForThread() {
      EpollLoop*& s = slot();
      if (!s) return;
      EpollLoop* u = s;
      s = nullptr;
      u->settle();
      uv_close(reinterpret_cast<uv_handle_t*>(&u->check), onCheckClosed);
      uv_close(reinterpret_cast<uv_handle_t*>(&u->spin), onSpinClosed);
      uv_close(reinterpret_cast<uv_handle_t*>(&u->heldPrepare), onHeldPrepareClosed);
      u->ending = true;
      u->turns = 0;  // (one that is on the stack does not go on)
      u->endLimbo();
      u->dropSpare();
      while (!u->checkClosed || !u->spinClosed || !u->heldPrepareClosed || u->ringing || u->unwatching != 0) {
        uv_run(u->loop, UV_RUN_ONCE);
      }
      if (u->emfileFd >= 0) ::close(u->emfileFd);
      delete u;
    }
    static void onCheckClosed(uv_handle_t* h) {
      static_cast<EpollLoop*>(h->data)->checkClosed = true;
    }
    static void onSpinClosed(uv_handle_t* h) {
      static_cast<EpollLoop*>(h->data)->spinClosed = true;
    }
    static void onHeldPrepareClosed(uv_handle_t* h) {
      static_cast<EpollLoop*>(h->data)->heldPrepareClosed = true;
    }
  };

 private:
  int epollListen(const sockaddr_storage& addr) {
    const socklen_t len = addr.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    int fd = ::socket(addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (addr.ss_family == AF_INET6) {
      int off = 0;
      setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
    }
    if (limits_.reusePort) setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));  // inherited by every accepted socket
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), len) < 0) {
      int e = -errno;
      ::close(fd);
      return e;
    }
    if (::listen(fd, limits_.backlog) < 0) {
      int e = -errno;
      ::close(fd);
      return e;
    }
    listenPoll_.data = this;
    int r = uv_poll_init(loop_, &listenPoll_, fd);
    if (r != 0) {
      ::close(fd);
      return r;
    }
    listenFd_ = fd;
    liveHandles_++;  // balanced in onListenPollClosed
    if (epoll_->emfileFd < 0) epoll_->emfileFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);  // (given back with the last listener)
    epoll_->servers.insert(this);
    uv_poll_start(&listenPoll_, UV_READABLE, onListenPoll);
    return 0;
  }

  static void onListenPoll(uv_poll_t* h, int status, int) {
    if (status < 0) return;
    static_cast<Server*>(h->data)->epollOnListener();
  }

  // Connections accepted per report of the listener: 64, so that a burst of
  // connects takes a fifth of a millisecond out of a turn - and sixteen times
  // that while sockets are waiting for their turn (EpollLoop, "time slice").
  // A loop in that state reports the listener once per turn, and at 64 a
  // turn the connections of a flood are accepted over many seconds: the
  // listen queue stays full meanwhile, and a client that connects then is
  // behind all of it, or is not let in at all.
  static constexpr int kAcceptBatch = 64;
  static constexpr int kAcceptBatchBehind = 1024;
  void epollOnListener() {
    if (listenFd_ < 0) return;
    const int batch = epoll_->behind ? kAcceptBatchBehind : kAcceptBatch;
    for (int i = 0; i < batch; i++) {
      int fd = ::accept4(listenFd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
      if (fd < 0) {
        if (errno == EINTR || errno == ECONNABORTED) continue;
        if (errno == EMFILE || errno == ENFILE) {
          // Out of descriptors: accept and drop one connection so the
          // listener does not stay readable forever (the uv/uring transports
          // do the same through their EMFILE fallbacks).
          if (epoll_->emfileFd >= 0) {
            ::close(epoll_->emfileFd);
            int d = ::accept4(listenFd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (d >= 0) ::close(d);
            epoll_->emfileFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
          }
          // Without the spare (something else in the process took the
          // descriptor while it was lent out) the connection can be neither
          // accepted nor dropped, and the listener would report it on every
          // loop turn: a loop that never sleeps, for as long as the process
          // stays at its limit. The listener is left alone until a
          // descriptor may be free again (resumeAccept).
          if (epoll_->emfileFd < 0) pauseAccept();
        } else if (errno == ENOBUFS || errno == ENOMEM) {
          pauseAccept();  // the same: the connection stays queued, and so would the event
        }
        break;  // EAGAIN or an error: nothing more to accept right now
      }
      if (closeRequested_ || listenerClosed_ || tcpFull()) {
        ::close(fd);
        continue;
      }
      uint8_t brings = 0;
      if ((mem_->conns >= mem_->roomy || epoll_->behind) && freshRefuse(fd, &brings)) [[unlikely]] {
        ::close(fd);  // with what it sent unread: a reset, and the kernel frees it at once
        continue;
      }
      epollAcceptFd(fd, brings);
    }
  }

  void epollAcceptFd(int fd, uint8_t brings) {
    Connection* c = epoll_->connectionFor(fd);
    // (A descriptor libuv has for somebody else is refused: at uv_poll_init(),
    // or here for a watcher that did not go through it.)
    if (c == nullptr || uv_poll_start(&c->ep.poll, UV_READABLE | UV_DISCONNECT, onConnPoll) != 0) {
      if (c != nullptr) epoll_->unwatch(c);
      ::close(fd);
      return;
    }
    c->server = this;
    c->freshKiB = brings;
    mem_->fresh += size_t{brings} * 1024;
    c->ep.fd = fd;
    c->ep.state = 1;
    c->ep.reads = 0;
    c->ep.poll.data = c;
    epollReadPeerCpu(c);
    liveHandles_++;  // balanced by freeConnection (from epollBuried)
    epoll_->noteAccept();
    attachConnection(c);
    if (!readBuf_) {
      readBuf_.reset(new char[65536]);
      readBufSize_ = 65536;
    }
    epollRead_ = readBufSize_;
  }

  // libuv reports a socket error (POLLERR) as a negative status and stops
  // the watcher; a hang-up or half-close arrives as readable / disconnect and
  // recv() then says 0 or the error, which is the EOF path either way.
  //
  // An error does not mean there is nothing to read: what the peer sent
  // before it reset the connection is still in the receive queue, and the
  // kernel hands it over before it reports the reset. So the error is served
  // as a read, like any other input - one buffer per loop turn - and the
  // recv() that finds the queue empty is the one that ends the connection
  // (epollOnConn). The watcher libuv stopped is started again for the turns
  // that takes; the error is reported again on each of them.
  static constexpr int kEpollError = 1 << 8;  // beside the uv_poll_event bits: this service follows an error report
  static constexpr int kDiscardReads = 16;    // buffers taken per turn from a connection nothing is read from (epollDiscard)
  static void onConnPoll(uv_poll_t* h, int status, int events) {
    Connection* c = static_cast<Connection*>(h->data);
    if (c->ep.state >= 2) return;
    if (status < 0) {
      if (c->ep.eofSeen) return;
      events = UV_READABLE | kEpollError;
      // (Most end with the read that this brings about, and are not watched
      // again for it: epollOnConn. One that has had its read for this turn is.)
      if (!c->server->epoll_->deferReady(c, events)) c->server->epollWatch(c);
      return;
    }
    c->server->epoll_->deferReady(c, events);
  }
  void epollWatch(Connection* c) {
    uv_poll_start(&c->ep.poll, UV_READABLE | UV_DISCONNECT | (c->ep.wantOut ? UV_WRITABLE : 0), onConnPoll);
  }

  void epollReadPeerCpu(Connection* c) {
    int cpu = -1;
    socklen_t len = sizeof(cpu);
    if (::getsockopt(c->ep.fd, SOL_SOCKET, SO_INCOMING_CPU, &cpu, &len) != 0 || cpu < -1) cpu = -1;
    c->ep.peerCpu = cpu;
    if (static_cast<unsigned>(cpu + 2) > epoll_->groups) epoll_->groups = static_cast<unsigned>(cpu + 2);
  }

  // One service of a socket. Inlined into the loop that serves a turn
  // (EpollLoop::serveAll), as it was when that loop was its only caller; the
  // turns that go by the clock and the sockets that waited call epollServe.
  MORO_ALWAYS_INLINE void epollOnConn(Connection* c, int events) {
    epollOnEvents(c, events);
    if ((events & kEpollError) && c->ep.state < 2) [[unlikely]] epollWatchAgain(c);
  }
  // libuv stopped watching a socket it reported an error of. If the read did
  // not end the connection, there was something to read ahead of the error: the
  // next turn has the rest.
  MORO_NOINLINE void epollWatchAgain(Connection* c) {
    if (!uv_is_active(reinterpret_cast<uv_handle_t*>(&c->ep.poll))) epollWatch(c);
  }
  MORO_ALWAYS_INLINE void epollOnEvents(Connection* c, int events) {
    if (events & UV_WRITABLE) {
      epollFlush(c);
      // A write that failed ends the connection in this turn's completion
      // pass (epollCompleteWrites); nothing more is read from it.
      if (c->ep.state >= 2 || c->ep.writeError) return;
    }
    if (!(events & (UV_READABLE | UV_DISCONNECT))) return;
    if (calls_ != 0) [[unlikely]] return epollReadInside(c, events);
    epollReadNow(c, events);
  }
  // A handler turns the loop, and the read that it was called from is not
  // through: what that one brought is still in readBuf_, and is gone through
  // when the handler has returned. This read gets a buffer of its own.
  MORO_NOINLINE void epollReadInside(Connection* c, int events) {
    inside_ = true;
    std::unique_ptr<char[]> outer(new char[readBufSize_]);
    outer.swap(readBuf_);
    epollReadNow(c, events);
    outer.swap(readBuf_);
  }
  MORO_ALWAYS_INLINE void epollReadNow(Connection* c, int events) {
    // One buffer per socket per turn (epollRead_: the whole of it, or less
    // while sockets are waiting for their turn - EpollLoop::serveWaiting),
    // copied out or not (recvFlags: epollDiscard).
    const ssize_t n = socketRecv(c->ep.fd, readBuf_.get(), epollRead_, c->ep.recvFlags);
    if (n > 0) {
      if ((++c->ep.reads & 1023u) == 0) epollReadPeerCpu(c);  // the peer may have moved CPU
      // (Before what was read is gone through: a handler may turn the loop, and
      // wants to hear that its client is gone.)
      if (events & kEpollError) [[unlikely]] epollWatchAgain(c);
      // Level-triggered: anything left in the socket raises the next event.
      onTransportData(c, readBuf_.get(), static_cast<size_t>(n));
      return;
    }
    epollReadEnded(c, events, n, errno);
  }
  // A recv() that brought nothing (`n` of 0 or less).
  void epollReadEnded(Connection* c, int events, ssize_t n, int error) {
    // (An error report that recv() has nothing to say about would be
    // reported again on every turn: it ends the connection, as it always did.)
    if (n < 0 && (error == EINTR || ((error == EAGAIN || error == EWOULDBLOCK) && !(events & kEpollError))))
      return;  // a half-close with the receive queue drained: the FIN arrives as recv() == 0 next
    if (!c->ep.eofSeen) {
      c->ep.eofSeen = true;
      onTransportEof(c);
    }
  }
  MORO_NOINLINE void epollServe(Connection* c, int events) { epollOnConn(c, events); }

  // A connection nothing more is read from - it is lingering, or an error
  // response is on its way out - has had a buffer taken out of its socket
  // and dropped (onTransportData). Nothing is done with what its peer still
  // sends, so from here on it is not copied out either: MSG_TRUNC has the
  // kernel discard it, in this connection's every read (recvFlags - which
  // is how a connection that is read from pays nothing for this). And when
  // the buffer came back full there is more, and it is taken now, up to
  // kDiscardReads buffers' worth a turn in all: a peer that keeps sending
  // behind a refusal - the rest of an upload answered 413 or 503 - otherwise
  // keeps a receive buffer full in the kernel for as long as the connection
  // lingers. (An EOF or error behind what was dropped is reported at the
  // next turn.)
  MORO_NOINLINE void epollDiscard(Connection* c, size_t taken) {
    c->ep.recvFlags = MSG_TRUNC;
    if (taken < epollRead_) return;
    for (int i = 1; i < kDiscardReads; i++) {
      const ssize_t n = ::recv(c->ep.fd, readBuf_.get(), readBufSize_, MSG_TRUNC);
      if (n > 0 && c->freshKiB != 0) freshTaken(c, static_cast<size_t>(n));
      if (n <= 0 || static_cast<size_t>(n) < readBufSize_) break;
    }
  }

  void epollQueueWrite(Connection* c, WriteReq* wr) {
    heldFirst(c);  // (it was written before this)
    wr->next = nullptr;
    if (c->ep.wqTail) static_cast<WriteReq*>(c->ep.wqTail)->next = wr;
    else c->ep.wqHead = wr;
    c->ep.wqTail = wr;
    c->ep.pendingBytes += wr->data.size();
    epollFlush(c);
  }

  void epollWantOut(Connection* c, bool on) {
    if (c->ep.wantOut == on || c->ep.state >= 2 || c->ep.fd < 0) return;
    c->ep.wantOut = on;
    // A socket waiting for a later turn is not watched (EpollLoop::park); the
    // interest is taken up when its turn comes and it is watched again.
    if (c->ep.waitSeq != 0) return;
    uv_poll_start(&c->ep.poll, UV_READABLE | UV_DISCONNECT | (on ? UV_WRITABLE : 0), onConnPoll);
  }

  // Push the write queue as far as the socket takes it, in order. Nothing is
  // completed here: a fully-sent WriteReq stays at the head (pendingWrites
  // keeps later writes on the ordered queue) until epollCompleteWrites runs
  // on a clean stack. Nor is the connection torn down here for a hard socket
  // error (the peer reset it): this may be running inside a write the
  // application is making right now, and the teardown of a WebSocket calls
  // onWsClose - inside wsSend() the binding may be reading the payload
  // straight out of the V8 heap, where no JS may run. The error is kept
  // (writeError) and epollCompleteWrites acts on it in the same loop turn,
  // on a clean stack: where the uv and uring transports deliver a failed
  // write. Until then the queue only collects what is written to it.
  // The socket took part of a queued write and no more. The part it took
  // stays allocated with the rest until the whole write has gone, and for a
  // peer that has stopped reading that is for as long as the connection
  // lives: the first buffers of its queue went into the kernel's send
  // buffer, and the write they were the front of sits at the head with a
  // few kilobytes left to send (12 KiB a connection, measured under a flood
  // of pipelined requests nobody read the answers to - as much as the bytes
  // the budget counted for those queues). So when at least half of a write
  // has gone and what is left is small, what is left is kept and the rest
  // given back: one copy of at most 64 KiB, and a write is at most halved
  // each time. A large remainder is left alone - a body being downloaded is
  // not moved every time the socket fills.
  static void epollCompactSent(WriteReq* wr) {
    const size_t left = wr->data.size() - wr->sent;
    if (wr->sent < 4096 || left > 65536 || left > wr->sent) return;
    wr->data.erase(0, wr->sent);
    shrinkToFit(wr->data);
    wr->sent = 0;
  }
  void epollFlush(Connection* c) {
    if (c->ep.state >= 2 || c->ep.inFlush || c->ep.writeError) return;
    c->ep.inFlush = true;
    bool anyDone = false;
    for (WriteReq* wr = static_cast<WriteReq*>(c->ep.wqHead); wr; wr = wr->next) {
      const size_t remaining = wr->data.size() - wr->sent;
      if (remaining == 0) {
        anyDone = true;
        continue;
      }
      const size_t len = remaining > kMaxWriteChunk ? kMaxWriteChunk : remaining;
      ssize_t r = ::send(c->ep.fd, wr->data.data() + wr->sent, len, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
          epollWantOut(c, true);
          break;
        }
        c->ep.writeError = -errno;
        break;
      }
      wr->sent += static_cast<size_t>(r);
      c->ep.pendingBytes -= static_cast<size_t>(r) < c->ep.pendingBytes ? static_cast<size_t>(r) : c->ep.pendingBytes;
      if (wr->sent < wr->data.size()) {
        epollCompactSent(wr);
        epollWantOut(c, true);
        break;
      }
      anyDone = true;
    }
    c->ep.inFlush = false;
    if (c->ep.wantOut && c->ep.pendingBytes == 0) epollWantOut(c, false);
    if ((anyDone || c->ep.writeError) && !c->ep.completionPending) {
      c->ep.completionPending = true;
      epoll_->deferCompletion(c);
    }
  }

  // Clean stack only (EpollLoop::settle): pop every fully-sent WriteReq from
  // the head, in order, and run its completion - a terminal one finishes the
  // response and may surface the next pipelined request. A write that failed
  // (epollFlush) ends the connection instead: the queue is dropped, nothing
  // on it is completed, and the connection is aborted.
  void epollCompleteWrites(Connection* c) {
    c->ep.completionPending = false;
    if (c->ep.writeError) {
      const int e = c->ep.writeError;
      epollDropQueue(c);
      completeWrite(c, false, e);  // -> abortConnection
      return;
    }
    while (WriteReq* wr = static_cast<WriteReq*>(c->ep.wqHead)) {
      if (wr->sent < wr->data.size()) break;
      const bool terminal = wr->terminal;
      c->ep.wqHead = wr->next;
      if (!c->ep.wqHead) c->ep.wqTail = nullptr;
      delete wr;
      c->pendingWrites--;
      completeWrite(c, terminal, 0);
      if (c->ep.state >= 2) return;
    }
  }

  void epollDropQueue(Connection* c) {
    WriteReq* wr = static_cast<WriteReq*>(c->ep.wqHead);
    while (wr) {
      WriteReq* next = wr->next;
      delete wr;
      c->pendingWrites--;
      wr = next;
    }
    c->ep.wqHead = c->ep.wqTail = nullptr;
    c->ep.pendingBytes = 0;
  }

  // The socket is closed once libuv has let go of its watcher, never before:
  // the descriptor number could be reused by the next accept while libuv still
  // had it in its table. That is at the end of the turn, with what else is left
  // of the connection (EpollLoop, "Closed connections").
  void epollCloseConn(Connection* c) {
    if (c->ep.state >= 2) return;
    c->ep.state = 2;
    // A completion still waiting for the check pass is taken back. Queued
    // from the poll phase it is served in the same loop turn, before any
    // close callback frees a Connection; queued after that turn's check pass
    // (a write made from setImmediate) it waits for the next turn, and a
    // connection closed in between is freed first.
    if (c->ep.completionPending) {
      c->ep.completionPending = false;
      epoll_->dropCompletion(c);
    }
    // And a place among the sockets waiting for a later turn, which would
    // outlive the Connection.
    epoll_->forget(c);
    uv_poll_stop(&c->ep.poll);
    epoll_->bury(c);
  }
  // At the end of the turn it was closed in.
  void epollBuried(Connection* c) {
    if (c->ep.moving) {
      epollMoved(c);
      return;
    }
    if (c->ep.fd >= 0) {
      ::close(c->ep.fd);
      c->ep.fd = -1;
    }
    freeConnection(c);  // may delete the Server (checkFullyClosed)
  }

  void epollCloseListener() {
    if (listenFd_ < 0 || listenerClosing_) return;
    listenerClosing_ = true;
    uv_poll_stop(&listenPoll_);
    uv_close(reinterpret_cast<uv_handle_t*>(&listenPoll_), onListenPollClosed);
  }
  static void onListenPollClosed(uv_handle_t* h) {
    Server* s = static_cast<Server*>(h->data);
    if (s->listenFd_ >= 0) {
      ::close(s->listenFd_);
      s->listenFd_ = -1;
    }
    s->epoll_->servers.erase(s);
    // The spare descriptor is for listeners: with the last of them gone it
    // goes back to the process (epollListen opens it again).
    if (s->epoll_->servers.empty() && s->epoll_->emfileFd >= 0) {
      ::close(s->epoll_->emfileFd);
      s->epoll_->emfileFd = -1;
    }
    s->liveHandles_--;
    s->checkFullyClosed();  // may delete s
  }

  EpollLoop* epoll_ = nullptr;
  size_t epollRead_ = 0;    // what one service reads: readBufSize_, less while sockets wait (EpollLoop::quantum)
  uint32_t sweepTurn_ = 0;  // EpollLoop::iteration at this server's last sweep (EpollLoop::keptWaiting)
  uv_poll_t listenPoll_{};
#endif

  // ---- deferred notifications ----
  // onAborted / onWritable are queued here and delivered from onNotifyAsync
  // on a later loop turn. Why: a binding call (respond/write/end) can fail a
  // write or trip responseBackpressureLimit and reach doClose synchronously;
  // delivering onAborted from inside that call re-enters JS in the middle of
  // the very call that failed, and it makes those entry points ineligible
  // for V8 fast API calls (which must never call back into JS). Queued by
  // reqId only: by delivery time the Connection may be gone (closing-phase
  // free), and the binding resolves reqIds through the registry anyway.
  // kNotifyWsShed carries a wsId, not a reqId: a WebSocket that wsSend()
  // found past wsBackpressureLimit, closed with 1013 on this later turn.
  // kNotifyWsGone carries a wsId too: a WebSocket whose send could not be
  // completed (closeForFailedSend), torn down on this later turn - 1006.
  enum : uint8_t { kNotifyAborted = 0, kNotifyWritable = 1, kNotifyWsShed = 2, kNotifyWsGone = 3 };
  struct PendingNotify {
    uint32_t reqId;
    uint8_t kind;
  };

  void queueNotify(uint32_t reqId, uint8_t kind) {
    // Sync mode (diagnostics), or a server whose async handle is already
    // closing (nothing can queue after close() drained, but never drop a
    // notification on the floor): deliver in place.
    if (!notifyDeferred_ || !notifyAsyncLive_) {
      deliverNotify(reqId, kind);
      return;
    }
    notifyQueue_.push_back(PendingNotify{reqId, kind});
    if (!notifyArmed_) {
      notifyArmed_ = true;
      uv_async_send(&notifyAsync_);
    }
  }

  void deliverNotify(uint32_t reqId, uint8_t kind) {
    if (kind == kNotifyWsShed) {
      Connection* c = lookupWs(reqId);
      if (c && !c->wsClosing && !c->closing) wsClose(c, 1013, "", 0);
      return;
    }
    if (kind == kNotifyWsGone) {
      Connection* c = lookupWs(reqId);
      if (c && !c->closing) doClose(c);
      return;
    }
    const Calling js(this);
    if (kind == kNotifyAborted) {
      if (cb_.onAborted) cb_.onAborted(cb_.user, reqId);
    } else {
      if (cb_.onWritable) cb_.onWritable(cb_.user, reqId);
    }
  }

  // Deliver everything queued, in order, including notifications queued by
  // the callbacks themselves. Re-entrancy-safe: a nested drain (a callback
  // that calls close(), which drains) is a no-op and the outer loop picks up
  // whatever it added. The Server cannot be deleted underneath this: deletion
  // happens only from uv close callbacks once liveHandles_ reaches 0, never
  // synchronously inside a callback.
  void drainNotifications() {
    if (notifyDraining_) return;
    notifyDraining_ = true;
    std::vector<PendingNotify> batch;
    while (!notifyQueue_.empty()) {
      batch.clear();
      batch.swap(notifyQueue_);  // batch takes the queue; the queue keeps batch's capacity
      for (const PendingNotify& n : batch) deliverNotify(n.reqId, n.kind);
    }
    notifyDraining_ = false;
  }

  static void onNotifyAsync(uv_async_t* h) {
    Server* s = static_cast<Server*>(h->data);
    s->notifyArmed_ = false;  // re-arm for anything queued during delivery
    s->drainNotifications();
  }

  uv_loop_t* loop_;
  uv_tcp_t tcp_;
  TransportKind kind_ = TransportKind::Uv;
  uv_async_t notifyAsync_;
  bool notifyAsyncLive_ = false;  // handle initialised and not yet closing
  bool notifyArmed_ = false;      // uv_async_send issued, callback pending
  bool notifyDeferred_ = true;
  bool notifyDraining_ = false;
  std::vector<PendingNotify> notifyQueue_;
  TlsContext tlsCtx_;        // valid only when tlsEnabled_
  bool tlsEnabled_ = false;  // set via adoptTls() before listen()
  uv_timer_t sweepTimer_;
  uint64_t sweepMs_ = 4000;  // idle-sweep granularity (set in listen())
  uint32_t sweepSeq_ = 1;    // counts the sweeps (Connection::unsentSweep)
  // Lingering-close deadline: how long a half-closed connection waits for the
  // peer's FIN before it is closed anyway (Apache's lingering_close budget;
  // nginx defaults to 5 s). Loopback peers close within a millisecond; the
  // deadline only ever bounds a peer that never does.
  static constexpr uint64_t kLingerMs = 2000;
  bool sweepActive_ = false;
  std::unordered_set<Connection*> conns_;  // all live connections (for close())
  TemplateStore templates_;
  bool batchOn_ = false;
  bool wsAutoUpgrade_ = false;
  uint32_t* batchControl_ = nullptr;
  uint32_t* batchSlots_ = nullptr;
  // Shared calls: the binding's words for what JS is to do (setShareInfo), and
  // whether this server's calls may be shared.
  uint32_t* shareInfo_ = nullptr;
  bool sharing_ = false;
  // The connection whose HTTP/1 batch JS is looping over right now (null
  // outside onRequestBatch, and from the moment JS returns from it).
  Connection* batchLoopConn_ = nullptr;
  // Keyed by path and looked up with the Connection's own std::string, so the
  // hot path allocates nothing. One or two methods per path in any real app,
  // so the per-path vector is scanned linearly.
  std::unordered_map<std::string, std::vector<StaticRoute>> staticRoutes_;
  std::vector<ParamRoute> paramRoutes_;
  uint32_t routeGen_ = 1;  // see routesChanged()

  // Per-loop scratch that used to be thread_local (see refreshHttpDateLine
  // and onAlloc): a Server is one per loop thread, so members are the same
  // ownership without the TLS indirection on every read and response.
  std::string dateCache_;
  time_t dateCachedAt_ = 0;
  // The calling thread's request registry and id counter, likewise: looked
  // up once here instead of through a TLS descriptor call (two for the map,
  // which carries an initialisation guard) on every id, insert and erase. A
  // Server is created, used and destroyed on one thread.
  FlatReqMap* const reqMap_ = &globalRequests();
  uint32_t* const reqCounter_ = &globalReqCounter();
  // Ciphertext of the TLS response being written (tlsWrite): one buffer per
  // loop, reused across responses, so a TLS reply allocates nothing.
  std::string cipherScratch_;
  // Where wsSend deflates a message (the frame is built from it before the
  // call returns). Capacity over kCipherScratchKeep is released after use.
  std::string deflateScratch_;
  TlsGather tlsGather_;        // the small TLS replies of the batch in progress (tlsCork)
  // The WebSocket of which several messages are with the application right now
  // (feedWebSocketFrames): only for tlsCompany().
  const Connection* wsHanding_ = nullptr;
  uint32_t tlsGatherSeq_ = 0;  // the last ticket given out
  std::vector<std::string> bodyPool_;  // empty strings with capacity; see HttpParser::bodyPool
  std::vector<ReqState*> rqPool_;      // request states of connections at rest; see wake/rest
  size_t resting_ = 0;                 // connections in conns_ that are at rest
  uint16_t handTick_ = 1;              // the interval being counted ("Handing connections over"; never 0)
  uint32_t handActive_ = 0;            // connections something was read from in it
  uint64_t handOut_ = 0;               // connections given to another server of the group
  uint64_t handIn_ = 0;                // ...and taken from one
  std::vector<Connection*> restQueue_; // at rest, their state to be given back; see queueRest
  BufferBudget* const mem_ = &threadState().budget;  // the calling thread's buffer budget
  size_t heldSum_ = 0;                 // Connection::held over this server's connections
  bool budgetJoined_ = false;          // counted in mem_->servers
  uint8_t rcvExp_ = 0;                 // what this server's sockets were last fitted to ("Socket budget"; 0: nothing)
  uv_timer_t pressTimer_;              // "Unread responses, far over the budget"
  bool pressInit_ = false;             // ...made (listen), to be closed with the server
  bool pressOn_ = false;               // ...running
  std::unordered_map<Connection*, PressSeen> pressSeen_;  // what the last look found, per connection owed more than kHeldFree
  Connection* reading_ = nullptr;      // the connection whose read is on the stack
  uint32_t calls_ = 0;                 // calls into JavaScript that have not returned (Calling)
  bool inside_ = false;                // something was read, or the sweep came by, while there was one
  bool late_ = false;                  // ... and something waits for them to
  std::vector<Connection*> lateConns_; // the connections that do

  // HTTP/2 (see the "HTTP/2" section).
  std::vector<Connection*> h2Free_;      // request Connections ready for reuse
  std::vector<Connection*> h2Dead_;      // ...and ones to delete at the next sweep
  std::vector<Connection*> h2Batch_;     // requests gathered during a read, not yet handed to JS
  size_t h2BatchBase_ = 0;               // where the batch call in progress starts in h2Batch_
  uint32_t h2BatchGen_ = 0;              // identifies the latest batch call
  bool h2InBatchCall_ = false;           // onRequestBatch is on the stack for an HTTP/2 batch
  bool h2LoopOpen_ = false;              // ... and JS is still inside its loop over that batch
  Connection* h2BatchParent_ = nullptr;  // the connection h2Batch_ is being dispatched for
  std::vector<std::pair<uint32_t, Connection*>> h2Waiters_;  // (reqId, connection) waiting for the socket to drain
  std::string h2Block_;                  // header block under construction
  h2::FieldBook h2Book_{secret(), secret()};  // what the headers of the responses are to every connection's encoder
  h2::Field h2Date_;                     // the Date field; made anew with the Date cache
  time_t h2DateAt_ = 0;
  // The lines every HTTP/1 response begins its header with: Date and, where
  // there is HTTP/3 beside it, Alt-Svc.
  std::string altSvcLine_;
  h2::Field h2AltSvc_;  // the same as a field of HTTP/2 (h2Head)
  static constexpr uint8_t kAltSvcResponses = 16;
  bool udpRefused_ = false;  // listen() failed on the UDP side
  const std::string& dateLine() {
    if (refreshHttpDateLine(dateCache_, dateCachedAt_)) [[unlikely]] dateCache_ += altSvcLine_;
    return dateCache_;
  }

  // HTTP/3 (see the "HTTP/3" section).
#if defined(MORO_HTTP3)
  quic::Endpoint* h3_ = nullptr;
  size_t h3Mark_ = 0;  // bytes a client has waiting before its next requests do
  TlsContext h3Tls_;                     // until the endpoint has it
  struct H3Gone {
    Connection* conn;
    uint64_t code;
  };
  std::vector<H3Gone> h3Gone_;           // to be closed when the sweep has gone through them all
  std::string h3Date_;                   // as h2Date_
  time_t h3DateAt_ = 0;
#endif
#if !defined(_WIN32)
  // One receive buffer per loop, shared by every connection (see onAlloc).
  std::unique_ptr<char[]> readBuf_;
  size_t readBufSize_ = 0;
#endif
  ServerCallbacks cb_;
  HttpLimits limits_;
  size_t maxPending_ = 0;  // per-connection not-yet-parsed backlog cap
  // The one deflate stream every pmdShared connection sends through
  // (wsDeflate.sharedCompressor). Created lazily at the first eligible
  // upgrade; unique_ptr so checkFullyClosed's `delete this` frees it with
  // the rest of the Server.
  std::unique_ptr<SharedDeflator> sharedDeflator_;
  // Deferred-shutdown bookkeeping: the Server outlives close() until every uv handle it owns (listener + sweep timer + each connection) is reaped.
  int liveHandles_ = 0;
  bool closeRequested_ = false;
  bool listenerClosed_ = false;  // stopListening() already closed the listener
  bool listenUp_ = false;        // listen() succeeded: this server has its listener
  void (*onClosed_)(void*) = nullptr;
  void* onClosedUser_ = nullptr;
  // libuv transport, streams stopped for the rest of a turn (uvStopReading).
  std::vector<Connection*> uvStopped_;
  uv_idle_t uvResume_{};
  bool uvResumeInit_ = false;  // uvResume_ is an open handle (counted in liveHandles_)
  bool uvResumeOn_ = false;    // ... and started

 public:
  ServerCallbacks& callbacks() { return cb_; }
};

#if defined(__linux__)
// From JavaScript, inside a shared call or not: a caller that kept the
// functions finds nothing to do.
inline uint32_t Server::nextShared() {
  EpollLoop* u = EpollLoop::slot();
  return u != nullptr ? u->nextShared() : static_cast<uint32_t>(kShareNone);
}
inline void Server::sentShared() {
  if (EpollLoop* u = EpollLoop::slot()) u->sentShared();
}
inline void Server::dropSpareConnections() {
  if (EpollLoop* u = EpollLoop::slot()) u->dropSpare();
}
inline const Server::SharedPiece* Server::sharedPieces(uint32_t& count) {
  EpollLoop* u = EpollLoop::slot();
  const EpollLoop::SharedCall* r = u != nullptr ? u->shared : nullptr;
  count = r != nullptr && r->c != nullptr && r->own ? r->count : 0;
  return count != 0 ? r->pieces : nullptr;
}
#endif

}  // namespace engine
}  // namespace moro
