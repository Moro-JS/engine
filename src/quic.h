// QUIC (RFC 9000, 9001, 9002) for @morojs/engine: the endpoint HTTP/3 runs on.
//
// The transport itself is ngtcp2's (tools/ngtcp2.mjs says why this is linked
// and not written here): packets, their protection, acknowledgment, loss
// recovery, congestion and flow control, and the state of each connection and
// its streams. ngtcp2 does no I/O and keeps no time. What is here is
// everything it leaves to the server it is part of:
//
//   - the socket (udp_socket.h), and taking what it brings to the connection
//     it belongs to, by connection id (one());
//   - which connections come to be: address validation, the limit, refusals,
//     version negotiation, and which thread takes one (admit(), place());
//   - when each of them has to be looked at again (Deadlines);
//   - when and how much each of them sends (flush());
//   - how one ends, and what is said to a peer that goes on sending to one
//     that has (close(), bury(), stateless resets);
//   - its HTTP/3 session (http3.h), which is given what arrives on streams and
//     asked what to send.
//
// An endpoint belongs to one Server and runs on its loop. ngtcp2 may not be
// called back into from its own callbacks, and the application must not run
// under them: what a read brings is collected by the session, and handed over
// (settle()) once the library's calls have returned.
//
// This file exists only in the binary that carries BoringSSL (MORO_HTTP3).
// No V8 here. Original-code policy applies (CONTRIBUTING.md); ngtcp2's API is
// used as its manual describes it.

#pragma once

#if defined(MORO_HTTP3)

#include <uv.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>

#include <openssl/rand.h>
#include <openssl/siphash.h>

#if !defined(_WIN32)
#include <sys/resource.h>
#endif
#if defined(__linux__)
#include <sys/timerfd.h>
#include <unistd.h>
#endif

#include "http3.h"
#include "quic_group.h"
#include "tls.h"
#include "udp_socket.h"

#define MORO_QUIC_STR2(x) #x
#define MORO_QUIC_STR(x) MORO_QUIC_STR2(x)

namespace moro {
namespace engine {
namespace quic {

// The release tag of the ngtcp2 the binary was built with.
inline const char* libraryVersion() {
#ifdef MORO_NGTCP2_VERSION
  return MORO_QUIC_STR(MORO_NGTCP2_VERSION);
#else
  return NGTCP2_VERSION;
#endif
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

// Nanoseconds of the monotonic clock: the clock ngtcp2 is told the time by,
// and on Linux the one a timerfd is armed on.
inline uint64_t clockNs() { return uv_hrtime(); }

// Calls back at a given time of that clock. A connection's next deadline is
// often less than the millisecond a libuv timer can wait: the pause between
// two bursts of a paced sender on a fast network is a few microseconds, and
// rounding it up to a millisecond would make the timer the speed limit. On
// Linux it is a timerfd, elsewhere a libuv timer (and a millisecond).
class FineTimer {
 public:
  int open(uv_loop_t* loop, void (*fire)(void*), void (*closed)(void*), void* user) {
    fire_ = fire;
    closed_ = closed;
    user_ = user;
#if defined(__linux__)
    fd_ = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (fd_ < 0) return uv_translate_sys_error(errno);
    poll_.data = this;
    int r = uv_poll_init(loop, &poll_, fd_);
    if (r != 0) {
      ::close(fd_);
      fd_ = -1;
      return r;
    }
    open_ = true;
    uv_unref(reinterpret_cast<uv_handle_t*>(&poll_));
    return uv_poll_start(&poll_, UV_READABLE, [](uv_poll_t* h, int, int) {
      FineTimer* t = static_cast<FineTimer*>(h->data);
      uint64_t count;
      if (::read(t->fd_, &count, sizeof(count)) != sizeof(count)) return;
      t->at_ = UINT64_MAX;
      t->fire_(t->user_);
    });
#else
    timer_.data = this;
    uv_timer_init(loop, &timer_);
    open_ = true;
    uv_unref(reinterpret_cast<uv_handle_t*>(&timer_));
    return 0;
#endif
  }
  bool isOpen() const { return open_; }

  // To fire at `at`, or sooner if it is already set to: firing early costs a
  // look at the clock, moving a deadline that keeps being put off costs a
  // system call each time.
  void arm(uint64_t at) {
    if (!open_ || at >= at_) return;
    at_ = at;
#if defined(__linux__)
    itimerspec when{};
    when.it_value.tv_sec = static_cast<time_t>(at / 1000000000u);
    when.it_value.tv_nsec = static_cast<long>(at % 1000000000u);
    if (when.it_value.tv_sec == 0 && when.it_value.tv_nsec == 0) when.it_value.tv_nsec = 1;  // (zero would disarm it)
    ::timerfd_settime(fd_, TFD_TIMER_ABSTIME, &when, nullptr);
#else
    const uint64_t now = clockNs();
    const uint64_t ms = at <= now ? 0 : (at - now + 999999) / 1000000;
    uv_update_time(timer_.loop);
    uv_timer_start(&timer_, [](uv_timer_t* h) {
      FineTimer* t = static_cast<FineTimer*>(h->data);
      t->at_ = UINT64_MAX;
      t->fire_(t->user_);
    }, ms, 0);
#endif
  }

  void close() {
    if (!open_) return;
    open_ = false;
    const auto done = [](uv_handle_t* h) {
      FineTimer* t = static_cast<FineTimer*>(h->data);
#if defined(__linux__)
      ::close(t->fd_);
#endif
      t->closed_(t->user_);
    };
#if defined(__linux__)
    uv_close(reinterpret_cast<uv_handle_t*>(&poll_), done);
#else
    uv_close(reinterpret_cast<uv_handle_t*>(&timer_), done);
#endif
  }

 private:
#if defined(__linux__)
  uv_poll_t poll_;
  int fd_ = -1;
#else
  uv_timer_t timer_;
#endif
  uint64_t at_ = UINT64_MAX;  // when it is set to fire
  bool open_ = false;
  void (*fire_)(void*) = nullptr;
  void (*closed_)(void*) = nullptr;
  void* user_ = nullptr;
};

// ---------------------------------------------------------------------------
// Connection ids
// ---------------------------------------------------------------------------

// The ids this server gives out are kCidLen bytes: two that name the endpoint
// (its slot, quic_group.h) and random ones. The slot is written over with a
// keyed hash of the random bytes, so that two ids of one connection do not
// begin with the same two bytes in front of whoever is watching it move from
// one network to another (RFC 9000 5.1, 9.5).
inline constexpr size_t kCidLen = 16;

struct Cid {
  uint8_t len = 0;
  uint8_t bytes[NGTCP2_MAX_CIDLEN] = {};
  Cid() = default;
  Cid(const uint8_t* p, size_t n) : len(static_cast<uint8_t>(n)) { std::memcpy(bytes, p, n); }
  explicit Cid(const ngtcp2_cid& c) : Cid(c.data, c.datalen) {}
  bool operator==(const Cid& o) const { return len == o.len && std::memcmp(bytes, o.bytes, len) == 0; }
};

// Half of the ids in the table are chosen by clients (the first one of each
// connection), so the hash is keyed: which of them fall together is nothing a
// client can know.
struct CidHash {
  uint64_t key[2] = {};
  size_t operator()(const Cid& c) const { return static_cast<size_t>(SIPHASH_24(key, c.bytes, c.len)); }
};

// ---------------------------------------------------------------------------
// The endpoint
// ---------------------------------------------------------------------------

struct Options {
  h3::Settings http;                        // and the receive windows
  uint32_t maxConcurrentStreams = 256;      // requests at once on a connection
  uint64_t idleTimeoutMs = 0;               // 0: none
  uint64_t handshakeTimeoutMs = 10000;
  uint64_t memory = 0;                      // what the process may use (0: not known)
  size_t maxPayload = NGTCP2_MAX_PMTUD_UDP_PAYLOAD_SIZE;  // the largest datagram path MTU discovery may settle on
  ngtcp2_cc_algo congestion = NGTCP2_CC_ALGO_CUBIC;
  // Handshakes of clients that have not shown that they are at their address,
  // before new ones have to do so first (Retry, RFC 9000 8.1.2): a round trip
  // for them, and nothing kept or computed here for a client that is not
  // there. 0: always.
  uint32_t retryFrom = 256;
};

// What ngtcp2 keeps of a connection's streams that has arrived ahead of what
// comes before it: up to a whole connection window for each connection, and
// nothing the library says anything about. It allocates it in blocks of one
// size, so its allocations are looked at, and those are counted.
class ReorderMeter {
 public:
  ReorderMeter() {
    mem_.user_data = this;
    mem_.malloc = [](size_t n, void* u) { return static_cast<ReorderMeter*>(u)->get(n, false); };
    mem_.calloc = [](size_t n, size_t each, void* u) { return static_cast<ReorderMeter*>(u)->get(n * each, true); };
    mem_.free = [](void* p, void* u) { static_cast<ReorderMeter*>(u)->put(p); };
    mem_.realloc = [](void* p, size_t n, void* u) { return static_cast<ReorderMeter*>(u)->again(p, n); };
  }
  ReorderMeter(const ReorderMeter&) = delete;
  ReorderMeter& operator=(const ReorderMeter&) = delete;
  const ngtcp2_mem* mem() const { return &mem_; }
  size_t bytes() const { return blocks_ * kBlock; }

 private:
  static constexpr size_t kBlock = 8 * 1024;  // (ngtcp2_strm.c; test/quic.test.mjs notices when it changes)
  // In front of each allocation, which keeps the alignment malloc gives it.
  struct alignas(16) Head {
    size_t size;
  };
  void* get(size_t n, bool zero) {
    Head* h = static_cast<Head*>(zero ? std::calloc(1, sizeof(Head) + n) : std::malloc(sizeof(Head) + n));
    if (h == nullptr) return nullptr;
    h->size = n;
    blocks_ += n == kBlock;
    return h + 1;
  }
  void put(void* p) {
    if (p == nullptr) return;
    Head* h = static_cast<Head*>(p) - 1;
    blocks_ -= h->size == kBlock;
    std::free(h);
  }
  void* again(void* p, size_t n) {
    if (p == nullptr) return get(n, false);
    Head* h = static_cast<Head*>(p) - 1;
    const size_t was = h->size;
    h = static_cast<Head*>(std::realloc(h, sizeof(Head) + n));
    if (h == nullptr) return nullptr;
    h->size = n;
    blocks_ += static_cast<size_t>(n == kBlock) - static_cast<size_t>(was == kBlock);
    return h + 1;
  }
  ngtcp2_mem mem_{};
  size_t blocks_ = 0;
};

class Endpoint;

struct Conn {
  ReorderMeter reorder;      // (first: the connection below is freed into it)
  Endpoint* endpoint = nullptr;
  ngtcp2_conn* quic = nullptr;
  SSL* ssl = nullptr;
  ngtcp2_crypto_conn_ref ref{};
  std::unique_ptr<h3::Session> session;
  void* front = nullptr;     // the server's object for the connection
  std::vector<Cid> ids;      // every id that leads here
  uint64_t deadline = UINT64_MAX;  // its place in Deadlines
  size_t deadlineAt = SIZE_MAX;
  uint32_t at = 0;           // its place in Endpoint::conns_
  // Streams of a kind: how many the client has opened and may open in all,
  // and how many have ended since it was last given more.
  struct Allowance {
    uint64_t opened = 0;
    uint64_t given = 0;
    uint32_t ended = 0;
  };
  Allowance requests;
  Allowance others;
  uint64_t begun = 0;        // when
  uint64_t opening = 0;      // bytes sent, up to its first window
  bool touched = false;      // on Endpoint::touched_
  bool dirty = false;        // on Endpoint::dirty_
  bool proven = false;       // the client is at its address
  bool ready = false;        // the handshake is complete
  bool minded = false;       // kept from being idle (Endpoint::mind)
  bool closeSaid = false;    // nothing more is sent (Endpoint::farewell)
  bool over = false;         // closed: freed when the endpoint is next off the stack
  // For the server's sweep: the responses' progress when it last looked, and
  // for how many sweeps there has been none.
  uint64_t leftBehind = 0;   // response bytes that could not be sent when last there was a chance to
  bool overLimit = false;    // ...were too many, and the application has added to them
  uint64_t seenTaken = 0;
  uint64_t seenReceived = 0;
  uint32_t stuckTicks = 0;
  uint32_t stallTicks = 0;
  uint32_t doneTicks = 0;    // sweeps since it was told to go and had nothing left to answer
};

// Connections by when they are next due, the earliest first: a binary heap
// that knows where each connection is in it. Deadlines that are put off - an
// idle timeout is, by every packet - stay where they were and are looked up
// when their old time comes.
class Deadlines {
 public:
  bool empty() const { return heap_.empty(); }
  Conn* first() const { return heap_[0]; }
  void set(Conn* c, uint64_t at) {
    if (c->deadlineAt == SIZE_MAX) {
      c->deadline = at;
      heap_.push_back(c);
      up(heap_.size() - 1);
    } else if (at < c->deadline) {
      c->deadline = at;
      up(c->deadlineAt);
    }
  }
  void remove(Conn* c) {
    const size_t i = c->deadlineAt;
    if (i == SIZE_MAX) return;
    c->deadlineAt = SIZE_MAX;
    Conn* const last = heap_.back();
    heap_.pop_back();
    if (last == c) return;
    place(last, i);
    up(i);
    down(last->deadlineAt);
  }

 private:
  void place(Conn* c, size_t i) {
    heap_[i] = c;
    c->deadlineAt = i;
  }
  void up(size_t i) {
    Conn* const c = heap_[i];
    while (i > 0) {
      const size_t parent = (i - 1) / 2;
      if (heap_[parent]->deadline <= c->deadline) break;
      place(heap_[parent], i);
      i = parent;
    }
    place(c, i);
  }
  void down(size_t i) {
    Conn* const c = heap_[i];
    for (;;) {
      size_t child = 2 * i + 1;
      if (child >= heap_.size()) break;
      if (child + 1 < heap_.size() && heap_[child + 1]->deadline < heap_[child]->deadline) child++;
      if (heap_[child]->deadline >= c->deadline) break;
      place(heap_[child], i);
      i = child;
    }
    place(c, i);
  }
  std::vector<Conn*> heap_;
};

struct Stats {
  uint64_t accepted = 0;    // connections begun
  uint64_t refused = 0;     // ...and turned away
  uint64_t retried = 0;     // made to prove their address first
  uint64_t resets = 0;      // stateless resets sent
  uint64_t placed = 0;      // connections given to another thread
  uint64_t forwarded = 0;   // receives handed to another thread
  uint64_t received = 0;    // datagrams in
  uint64_t sent = 0;        // sends out (each a datagram or a train of them)
};

class Endpoint {
 public:
  struct Host {
    void* user = nullptr;
    // Whether one more connection may be had (maxConnections).
    bool (*admit)(void* user) = nullptr;
    // A connection begins: sets Conn::front and says who its session talks to.
    h3::Host (*open)(void* user, Conn* c) = nullptr;
    // The session has handed over what a read brought (h3::Session::deliver).
    void (*delivered)(void* user, Conn* c) = nullptr;
    // The connection has sent what it could, after a read or because it had
    // been given something to send. What it holds may have changed; it may be
    // closed.
    void (*settled)(void* user, Conn* c) = nullptr;
    // A connection is over for the server. Its session is still there: the
    // requests the server holds on it are to be given up. It is not told of
    // the connection again.
    void (*close)(void* user, Conn* c) = nullptr;
    // stopAccepting() has been called and the last connection is gone. Told
    // with nothing of the endpoint on the stack: it may be closed from here.
    void (*idle)(void* user) = nullptr;
    // close() is complete: the endpoint may be deleted.
    void (*closed)(void* user) = nullptr;
  };

  Endpoint() = default;
  Endpoint(const Endpoint&) = delete;
  Endpoint& operator=(const Endpoint&) = delete;
  ~Endpoint() {
    for (Conn* c : dead_) destroy(c);
  }

  // Takes the port, and does nothing with it yet (UdpSocket::claim). An
  // endpoint that has gone no further than this is deleted like any object.
  int claim(const sockaddr* addr, bool reusePort, size_t buffer) {
    int r = socket_.claim(addr, reusePort, buffer);
    if (r == UV_EADDRINUSE && hurry(addr)) r = socket_.claim(addr, reusePort, buffer);
    return r;
  }

  // Starts serving on the claimed port. 0 or a libuv error; after an error the
  // endpoint is to be closed like any other (close()), unless isOpen() is
  // false.
  int listen(uv_loop_t* loop, const Options& options, TlsContext&& tls, Host host) {
    loop_ = loop;
    options_ = options;
    ceiling_ = ceiling(options.memory);
    tls_ = std::move(tls);
    host_ = host;
    CidHash hash;
    if (!randomBytes(reinterpret_cast<uint8_t*>(hash.key), sizeof(hash.key))) return UV_EINVAL;
    routes_ = Routes(16, hash);

    UdpSocket::Host sock;
    sock.user = this;
    sock.datagrams = [](void* u, const uint8_t* p, size_t n, size_t segment, uint8_t ecn, const UdpAddr& peer, const UdpAddr& local) {
      static_cast<Endpoint*>(u)->onDatagrams(p, n, segment, ecn, peer, local, /*mine=*/false);
    };
    sock.readDone = [](void* u) { static_cast<Endpoint*>(u)->onReadDone(); };
    sock.writable = [](void* u) { static_cast<Endpoint*>(u)->onWritable(); };
    sock.closed = [](void* u) { static_cast<Endpoint*>(u)->handleClosed(); };
    int r = socket_.open(loop, sock);
    if (socket_.isOpen()) handles_++;
    if (r != 0) return r;
    r = timer_.open(loop, [](void* u) { static_cast<Endpoint*>(u)->onTimer(); },
                    [](void* u) { static_cast<Endpoint*>(u)->handleClosed(); }, this);
    if (timer_.isOpen()) handles_++;
    if (r != 0) return r;
    prepare_.data = this;
    uv_prepare_init(loop, &prepare_);
    uv_unref(reinterpret_cast<uv_handle_t*>(&prepare_));
    handles_++;
    prepareInit_ = true;

    // The group of the address: with reusePort there may be other endpoints of
    // it on other threads.
    me_ = std::make_shared<Member>();
    me_->wake.data = this;
    uv_async_init(loop, &me_->wake, [](uv_async_t* h) { static_cast<Endpoint*>(h->data)->onWake(); });
    uv_unref(reinterpret_cast<uv_handle_t*>(&me_->wake));
    handles_++;
    me_->open = true;
    key_.assign(reinterpret_cast<const char*>(&socket_.bound().in6), socket_.bound().len);
    group_ = join(key_, me_, randomBytes);
    if (!group_) return UV_EMFILE;
    std::memcpy(secret_, group_->secret, sizeof(secret_));
    me_->taking.store(true, std::memory_order_release);
    accepting_ = true;
    tx_ = std::make_unique<uint8_t[]>(UdpSocket::kMaxSend);
    return 0;
  }
  bool isOpen() const { return handles_ != 0; }
  int port() const { return socket_.bound().port(); }
  uint16_t portAsBound() const {  // (in network order)
    const UdpAddr& at = socket_.bound();
    return at.v6() ? at.in6.sin6_port : at.in4.sin_port;
  }

  // New certificates, for the connections that begin from now on.
  void updateTls(TlsContext&& tls) { tls_ = std::move(tls); }

  // No new connections; the ones there are told to send no more requests
  // (GOAWAY) and go on until what they have in flight is answered.
  void stopAccepting() {
    if (!accepting_) return;
    accepting_ = false;
    me_->taking.store(false, std::memory_order_release);
    for (Conn* c : conns_) {
      if (c->over || !c->session) continue;
      c->session->goaway();
      wrote(c);
    }
    checkIdle();
  }

  // Ends everything. Every connection is taken from the server before this
  // returns (Host::close). What the server has answered by then is delivered
  // all the same: over TCP it is with the kernel, which goes on sending it
  // when the server is closed, and the last answers of a server that is being
  // shut down would otherwise be lost. So a connection with nothing on its way
  // is closed at once, one with an answer when its client has all of it, and
  // the endpoint's handles with the last of them - after kLingerNs at the
  // most, or at once with `now`, for a thread that is ending. Host::closed
  // follows, always on a later turn.
  void close(bool now = false) {
    if (closing_) return;
    if (!parting_) {
      parting_ = true;
      accepting_ = false;
      if (me_) me_->taking.store(false, std::memory_order_release);
      const std::vector<Conn*> all = conns_;
      for (Conn* c : all) part(c);
    }
    if (!now && !conns_.empty()) {
      if (partBy_ != UINT64_MAX) return;
      partBy_ = clockNs() + kLingerNs;
      timer_.arm(partBy_);
      lingerNext_ = lingering();
      lingering() = this;
      return;
    }
    farewell();
    finish();
  }

  // The last words of a thread or a process that is about to end: everything
  // there is to send goes out, as far as the congestion windows let it and
  // without the pauses between packets, and behind it each connection is
  // closed. Nobody will be there to send any of it again. The server is told
  // nothing, and nothing is freed.
  void farewell() {
    if (closing_) return;
    for (Conn* c : conns_) {
      if (c->closeSaid || c->over) continue;
      // (Later than any pause between two packets is long. No time is told to
      // this connection after this.)
      const uint64_t ts = clockFor(c, clockNs()) + NGTCP2_SECONDS;
      size_t segment = 0;
      for (int i = 0; i < kLastSends && !socket_.blocked(); i++) {
        if (transmit(c, UdpSocket::kMaxSend, ts, &segment) <= 0) break;
      }
      ngtcp2_ccerr none;
      ngtcp2_ccerr_set_application_error(&none, h3::kNoError, nullptr, 0);
      sayClose(c, none, ts);
      c->closeSaid = true;
    }
  }

 private:
  // The server is done with the connection.
  void part(Conn* c) {
    if (c->over || c->front == nullptr) return;
    host_.close(host_.user, c);
    c->front = nullptr;
    c->session->part();
    if (c != settling_) push(c);  // (or it is sent when what is running has returned)
  }
  // Closes it when its client has the answers that were still on their way.
  void partEnd(Conn* c) {
    if (parting_ && !c->over && c->front == nullptr && !c->session->answering()) shut(c, h3::kNoError);
  }

  // The endpoints of this thread that are done but for the last answers of a
  // server that is closed. (A list without a destructor: a thread's own data
  // must not need one here.)
  static Endpoint*& lingering() {
    static thread_local Endpoint* first = nullptr;
    return first;
  }
  // The next server of the thread wants the port one of them is still on: it
  // is given up. True when there was one.
  static bool hurry(const sockaddr* addr) {
    UdpAddr at;
    at.set(addr);
    bool any = false;
    for (Endpoint* e = lingering(); e != nullptr;) {
      Endpoint* const next = e->lingerNext_;
      if (e->port() == at.port()) {
        e->close(/*now=*/true);
        any = true;
      }
      e = next;
    }
    return any;
  }

  void finish() {
    if (closing_) return;
    closing_ = true;  // (first: the last connection to go must not find an endpoint that has just become idle)
    for (Endpoint** e = &lingering(); *e != nullptr; e = &(*e)->lingerNext_) {
      if (*e != this) continue;
      *e = lingerNext_;
      break;
    }
    const std::vector<Conn*> all = conns_;
    for (Conn* c : all) shut(c, h3::kNoError);
    postParcels();  // (other endpoints' datagrams)
    if (group_) {
      me_->taking.store(false, std::memory_order_release);
      leave(key_, group_, me_);
      group_.reset();
    }
    if (me_) {
      me_->gone.store(true, std::memory_order_release);
      {
        std::lock_guard<std::mutex> hold(me_->lock);
        me_->open = false;
        me_->inbox.clear();
        me_->inboxBytes = 0;
      }
      // The member outlives the handle in it: another thread may still hold it.
      auto* keep = new std::shared_ptr<Member>(me_);
      me_->wake.data = new Closing{this, keep};
      uv_close(reinterpret_cast<uv_handle_t*>(&me_->wake), [](uv_handle_t* h) {
        Closing* k = static_cast<Closing*>(h->data);
        Endpoint* e = k->endpoint;
        delete k->member;
        delete k;
        e->handleClosed();
      });
    }
    if (prepareInit_) {
      uv_close(reinterpret_cast<uv_handle_t*>(&prepare_), [](uv_handle_t* h) { static_cast<Endpoint*>(h->data)->handleClosed(); });
    }
    timer_.close();
    socket_.close();
  }

 public:
  // ---- for the server ----

  const std::vector<Conn*>& connections() const { return conns_; }
  // How many of them are handshakes of clients nobody may be behind.
  size_t unprovenConnections() const { return unproven_; }
  const Stats& stats() const { return stats_; }
  size_t pooledStreams() const { return pool_.size(); }
  bool segmentsSends() const { return socket_.segmentsSends(); }

#if defined(MORO_ENGINE_TEST_FAULTS)
  // Test builds only. A datagram as if the socket had brought it, from any
  // port: which endpoint of a group gets it is otherwise the kernel's to say.
  void testDatagram(const uint8_t* p, size_t n, const UdpAddr& peer) {
    onDatagrams(p, n, n, 0, peer, socket_.bound(), /*mine=*/false);
    if (!closing_) onReadDone();
  }
  // Connections as the others of the group count them, and what waits for the
  // socket to have room.
  size_t testCounted() const { return me_ ? me_->conns.load(std::memory_order_relaxed) : 0; }
  size_t testKept() const { return socket_.kept(); }
#endif

  // The session of `c` has been given something to send by the application.
  // It goes out with whatever else this turn of the loop brings, before the
  // loop waits: every response given meanwhile shares its packets.
  void wrote(Conn* c) {
    if (c == settling_ || c->dirty || c->over) return;
    c->dirty = true;
    dirty_.push_back(c);
    armPrepare();
  }

  // Closes a connection with an HTTP/3 error code. The server is told
  // (Host::close) before this returns.
  void shut(Conn* c, uint64_t code) {
    if (c->over) return;
    ngtcp2_ccerr err;
    ngtcp2_ccerr_set_application_error(&err, code, nullptr, 0);
    end(c, &err);
  }

  // The client's address, as the path stands now.
  static UdpAddr peerOf(const Conn* c) {
    UdpAddr a;
    a.set(reinterpret_cast<const sockaddr*>(ngtcp2_conn_get_path2(c->quic)->remote.addr));
    return a;
  }

  // What a connection no longer needs, let go of. Called by the server's
  // sweep.
  void sweep() {
    const uint64_t now = clockNs();
    while (!tombs_.empty() && tombs_.front()->until <= now) dropTomb();
    while (!away_.empty() && away_.front().until <= now) dropAway();
  }

 private:
  struct Closing {
    Endpoint* endpoint;
    std::shared_ptr<Member>* member;
  };

  // A connection that has been closed, for as long as packets sent before the
  // peer knew may still arrive (RFC 9000 10.2): they are answered with the
  // same CONNECTION_CLOSE, less and less often - or not at all when it was
  // the peer that closed.
  struct Tomb {
    std::vector<Cid> ids;
    std::string packet;
    uint64_t until = 0;
    uint32_t seen = 0;
  };
  // A connection attempt that was given to another endpoint: its first id is
  // the client's own and does not say whose it is.
  struct Away {
    Cid id;
    std::shared_ptr<Member> to;
    uint64_t until;
  };
  // Where the packets with a connection id go.
  struct Route {
    Conn* conn = nullptr;
    Tomb* tomb = nullptr;
    const Away* away = nullptr;
  };
  using Routes = std::unordered_map<Cid, Route, CidHash>;

  // ---- what arrives ----

  // `mine`: another endpoint decided that this one is to have it.
  void onDatagrams(const uint8_t* p, size_t size, size_t segment, uint8_t ecn, const UdpAddr& peer, const UdpAddr& local,
                   bool mine, bool placed = false) {
    now_ = clockNs();
    for (size_t off = 0; off < size && !closing_; off += segment) {
      stats_.received++;
      one(p + off, std::min(segment, size - off), ecn, peer, local, mine, placed);
      placed = false;  // (the first of them began the connection, or did not)
    }
    if (!touched_.empty()) armPrepare();
  }

  // One datagram. It may hold several packets, all of one connection.
  void one(const uint8_t* p, size_t n, uint8_t ecn, const UdpAddr& peer, const UdpAddr& local, bool mine, bool placed) {
    const uint8_t* id;
    size_t idLen;
    const bool longHeader = (p[0] & 0x80) != 0;
    if (!longHeader) {
      if (n < 1 + kCidLen) return;
      id = p + 1;
      idLen = kCidLen;
      // Nearly every datagram is of the same connection as the one before.
      if (last_.conn != nullptr && std::memcmp(lastId_.bytes, id, kCidLen) == 0) {
        read(last_.conn, p, n, ecn, peer, local);
        return;
      }
    } else {
      ngtcp2_version_cid vc;
      const int rv = ngtcp2_pkt_decode_version_cid(&vc, p, n, kCidLen);
      if (rv == NGTCP2_ERR_VERSION_NEGOTIATION) return negotiateVersion(vc, n, peer, local);
      if (rv != 0 || vc.version == 0 || vc.dcidlen > NGTCP2_MAX_CIDLEN) return;
      id = vc.dcid;
      idLen = vc.dcidlen;
    }
    const Cid key(id, idLen);
    const auto it = routes_.find(key);
    if (it != routes_.end()) {
      const Route r = it->second;
      if (r.away == nullptr) {
        // (Counted for a connection that does not begin after all.)
        if (placed) me_->conns.fetch_sub(1, std::memory_order_relaxed);
        if (r.conn == nullptr) return answerFromTomb(*r.tomb, peer, local);
        if (idLen == kCidLen) {
          last_ = r;
          lastId_ = key;
        }
        return read(r.conn, p, n, ecn, peer, local);
      }
      // Another endpoint's, unless that one is closed - or has just handed it
      // to this one: a datagram changes hands once. Two endpoints that each
      // remember the other as the owner would pass it back and forth for as
      // long as they remember.
      if (!mine && !r.away->to->gone.load(std::memory_order_acquire)) {
        return forward(r.away->to, p, n, ecn, peer, local, /*placed=*/false);
      }
      routes_.erase(it);
    }
    unknown(key, p, n, longHeader, ecn, peer, local, mine, placed);
  }

  // A packet of no connection there is here.
  void unknown(const Cid& id, const uint8_t* p, size_t n, bool longHeader, uint8_t ecn, const UdpAddr& peer,
               const UdpAddr& local, bool mine, bool placed) {
    // Another thread's, by its id.
    if (!mine && id.len == kCidLen) {
      if (const std::shared_ptr<Member> to = memberOf(slotOf(id.bytes))) {
        return forward(to, p, n, ecn, peer, local, /*placed=*/false);
      }
    }
    ngtcp2_pkt_hd hd;
    if (longHeader && ngtcp2_accept(&hd, p, n) == 0) {
      if (!mine) {
        if (std::shared_ptr<Member> to = place()) {
          // Whatever else the client sends before it has heard from the other
          // endpoint carries the same id.
          if (away_.size() >= kMaxAway) dropAway();
          away_.push_back(Away{id, to, now_ + kAwayNs});
          routes_[id].away = &away_.back();  // (a deque's elements stay where they are)
          stats_.placed++;
          return forward(to, p, n, ecn, peer, local, /*placed=*/true);
        }
      }
      if (Conn* c = admit(hd, n, peer, local)) {
        if (!placed) me_->conns.fetch_add(1, std::memory_order_relaxed);
        read(c, p, n, ecn, peer, local);
        return;
      }
    } else if (!longHeader) {
      resetStateless(id, n, peer, local);
    }
    if (placed) me_->conns.fetch_sub(1, std::memory_order_relaxed);
  }

  void read(Conn* c, const uint8_t* p, size_t n, uint8_t ecn, const UdpAddr& peer, const UdpAddr& local) {
    if (c->over) return;
    ngtcp2_path path{};
    path.local.addr = const_cast<sockaddr*>(&local.sa);
    path.local.addrlen = local.len;
    path.remote.addr = const_cast<sockaddr*>(&peer.sa);
    path.remote.addrlen = peer.len;
    ngtcp2_pkt_info pi{};
    pi.ecn = ecn;
    if (!c->touched) {
      c->touched = true;
      touched_.push_back(c);
    }
    const int rv = ngtcp2_conn_read_pkt(c->quic, &path, &pi, p, n, clockFor(c, now_));
    if (rv != 0) fail(c, rv);
  }

  // The reads of this turn are over: the application is given what they
  // brought, and each connection sends what there is to send.
  void onReadDone() {
    if (settling_ != nullptr) {
      // A handler turns the event loop, called from settle() further down. The
      // connections that were read from meanwhile have their turn when it has
      // returned: in the loop below if it came from there, before the loop
      // waits if not.
      armPrepare();
      return;
    }
    // (By index: the application may do anything, and more may come.)
    for (size_t i = 0; i < touched_.size(); i++) {
      Conn* c = touched_[i];
      c->touched = false;
      if (!c->over) settle(c);
    }
    touched_.clear();
    postParcels();
    reap();
  }

  // Streams that have ended are given back to the client once it has less than
  // half of what it was given to begin with. Saying so takes a packet, and the
  // client acknowledges that with another: for every request by itself they
  // would be as many as the request and its answer are.
  static uint32_t due(Conn::Allowance& a, uint64_t atOnce) {
    if (a.ended == 0 || a.given - a.opened >= (atOnce + 1) / 2) return 0;
    const uint32_t n = a.ended;
    a.given += n;
    a.ended = 0;
    return n;
  }

  void settle(Conn* c) {
    if (const uint32_t n = due(c->requests, options_.maxConcurrentStreams)) ngtcp2_conn_extend_max_streams_bidi(c->quic, n);
    if (const uint32_t n = due(c->others, kOtherStreams)) ngtcp2_conn_extend_max_streams_uni(c->quic, n);
    // Again while requests that waited for the answers before them to leave
    // (h3::Host::waits) find that they have.
    do {
      Conn* const outer = settling_;
      settling_ = c;
      if (c->session->pendingEvents()) {
        c->session->deliver();
        if (c->front != nullptr) host_.delivered(host_.user, c);
      }
      settling_ = outer;
      if (c->over) return;
      c->session->settle();
      if (c->session->error() != 0) return shut(c, c->session->error());
      flush(c);
    } while (!c->over && c->session->mayGoOn());
    sent(c);
  }

  // What was waiting to be sent, outside a read; and then the requests that
  // waited for it.
  void push(Conn* c) {
    flush(c);
    if (!c->over && c->session->mayGoOn()) {
      if (settling_ == nullptr) return settle(c);
      if (!c->touched) {  // (see onReadDone)
        c->touched = true;
        touched_.push_back(c);
      }
      armPrepare();
    }
    sent(c);
  }
  void sent(Conn* c) {
    if (c->over) return;
    if ((c->session->held() != 0) != c->minded) mind(c);
    if (c->front != nullptr) host_.settled(host_.user, c);
    else partEnd(c);
  }
  // How long a handler takes, and how long a call is open and says nothing, is
  // the application's business: a connection with a request that is held is not
  // idle, as on TCP. In QUIC it is what both ends count, so the client is asked
  // for a sign of life in time for either of them; one that is gone does not
  // give any, and the connection ends as an idle one does.
  void mind(Conn* c) {
    c->minded = !c->minded;
    uint64_t idle = options_.idleTimeoutMs != 0 ? options_.idleTimeoutMs * NGTCP2_MILLISECONDS : UINT64_MAX;
    if (const ngtcp2_transport_params* theirs = ngtcp2_conn_get_remote_transport_params(c->quic); theirs != nullptr && theirs->max_idle_timeout != 0) {
      idle = std::min<uint64_t>(idle, theirs->max_idle_timeout);
    }
    if (idle == UINT64_MAX) return;
    ngtcp2_conn_set_keep_alive_timeout(c->quic, c->minded ? std::max<uint64_t>(idle / 2, NGTCP2_MILLISECONDS) : UINT64_MAX);
    schedule(c);
  }

  // ---- connections that begin ----

  // The most connections the process has over QUIC, whatever maxConnections
  // says. What bounds the TCP side of a server that sets no limit is the
  // number of files the process may have open; a connection here has no
  // descriptor, and one client address can have any number. So: that number,
  // and no more than fit into half of the memory the process may use. A client
  // past it is refused, and does with TCP.
  static uint32_t ceiling(uint64_t memory) {
    uint64_t most = kMaxConns;
#if !defined(_WIN32)
    rlimit files;
    if (::getrlimit(RLIMIT_NOFILE, &files) == 0) most = std::min<uint64_t>(most, files.rlim_cur);
#endif
    if (memory != 0) most = std::min<uint64_t>(most, memory / 2 / kRestingBytes);
    return static_cast<uint32_t>(std::max<uint64_t>(most, 1));
  }

  // An Initial packet of a client that has no connection here.
  Conn* admit(const ngtcp2_pkt_hd& hd, size_t n, const UdpAddr& peer, const UdpAddr& local) {
    if (!accepting_ || !host_.admit(host_.user) || hub().conns.load(std::memory_order_relaxed) >= ceiling_) {
      stats_.refused++;
      refuse(hd, NGTCP2_CONNECTION_REFUSED, peer, local);
      return nullptr;
    }
    // A token shows that the client was reachable at its address: just now
    // (Retry), or on an earlier connection.
    ngtcp2_cid original{};
    ngtcp2_token_type proof = NGTCP2_TOKEN_TYPE_UNKNOWN;
    if (hd.tokenlen != 0) {
      const auto* from = &peer.sa;
      if (hd.token[0] == NGTCP2_CRYPTO_TOKEN_MAGIC_RETRY2) {
        if (ngtcp2_crypto_verify_retry_token2(&original, hd.token, hd.tokenlen, secret_, sizeof(secret_), hd.version, from,
                                              peer.len, &hd.dcid, kRetryTokenNs, wallNs()) != 0) {
          // It was meant for this and is not good (RFC 9000 8.1.2).
          refuse(hd, NGTCP2_INVALID_TOKEN, peer, local);
          return nullptr;
        }
        proof = NGTCP2_TOKEN_TYPE_RETRY;
      } else if (hd.token[0] == NGTCP2_CRYPTO_TOKEN_MAGIC_REGULAR &&
                 ngtcp2_crypto_verify_regular_token(hd.token, hd.tokenlen, secret_, sizeof(secret_), from, peer.len,
                                                    kTokenNs, wallNs()) == 0) {
        proof = NGTCP2_TOKEN_TYPE_NEW_TOKEN;
      }
    }
    if (proof == NGTCP2_TOKEN_TYPE_UNKNOWN && suspicious()) {
      retry(hd, n, peer, local);
      return nullptr;
    }
    return begin(hd, proof, original, peer, local);
  }

  // Whether so many handshakes have been begun for clients that may not be
  // there - an Initial packet can carry anybody's address - that the next one
  // has to show that it is. The ones under way count, and for as long as they
  // could have been under way, so do the ones that came to nothing: a client
  // that spoils its own handshake has had it computed all the same. Over all
  // endpoints they may be a quarter of what the process has room for.
  bool suspicious() {
    while (!wasted_.empty() && wasted_.front() <= now_) wasted_.pop_front();
    return unproven_ + wasted_.size() >= options_.retryFrom ||
           hub().unproven.load(std::memory_order_relaxed) >= std::max<uint32_t>(ceiling_ / 4, 1);
  }
  void begunUnproven(Conn* c) {
    c->proven = false;
    unproven_++;
    hub().unproven.fetch_add(1, std::memory_order_relaxed);
  }
  void proven(Conn* c) {
    if (c->proven) return;
    c->proven = true;
    unproven_--;
    hub().unproven.fetch_sub(1, std::memory_order_relaxed);
  }

  Conn* begin(const ngtcp2_pkt_hd& hd, ngtcp2_token_type proof, const ngtcp2_cid& original, const UdpAddr& peer,
              const UdpAddr& local) {
    std::unique_ptr<Conn> c(new Conn());
    c->endpoint = this;
    c->ref.user_data = c.get();
    c->ref.get_conn = [](ngtcp2_crypto_conn_ref* ref) { return static_cast<Conn*>(ref->user_data)->quic; };

    ngtcp2_cid id;
    if (!mint(&id)) return nullptr;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now_;
    settings.cc_algo = options_.congestion;
    settings.max_tx_udp_payload_size = options_.maxPayload;
    settings.handshake_timeout = options_.handshakeTimeoutMs * NGTCP2_MILLISECONDS;
    settings.rand_ctx.native_handle = this;
    // Whatever a read brought is acknowledged when it has been dealt with, in
    // the packet of the answer if there is one. (Left to wait for a second
    // packet to acknowledge, as the library does by itself, the acknowledgment
    // of a request is a packet of its own, sent after its answer. A client that
    // sends a lot has many packets in a read, and gets one for all of them.)
    settings.ack_thresh = 1;
    if (proof != NGTCP2_TOKEN_TYPE_UNKNOWN) {
      settings.token = hd.token;
      settings.tokenlen = hd.tokenlen;
      settings.token_type = proof;
    }
#if defined(MORO_ENGINE_TEST_FAULTS)
    if (std::getenv("MORO_ENGINE_TEST_QUIC_LOG")) {
      settings.log_write = [](void*, char* text, size_t len) { std::fprintf(stderr, "quic %.*s\n", static_cast<int>(len), text); };
    }
#endif

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_data = options_.http.connectionWindow;
    params.initial_max_stream_data_bidi_remote = options_.http.streamWindow;
    params.initial_max_stream_data_uni = 64 * 1024;
    params.initial_max_streams_bidi = options_.maxConcurrentStreams;
    params.initial_max_streams_uni = kOtherStreams;
    params.max_idle_timeout = options_.idleTimeoutMs * NGTCP2_MILLISECONDS;
    params.active_connection_id_limit = 4;
    params.grease_quic_bit = 1;
    params.original_dcid_present = 1;
    params.original_dcid = hd.dcid;
    if (proof == NGTCP2_TOKEN_TYPE_RETRY) {
      params.original_dcid = original;
      params.retry_scid_present = 1;
      params.retry_scid = hd.dcid;
    }
    params.stateless_reset_token_present = 1;
    if (ngtcp2_crypto_generate_stateless_reset_token(params.stateless_reset_token, secret_, sizeof(secret_), &id) != 0) {
      return nullptr;
    }

    ngtcp2_path path{};
    path.local.addr = const_cast<sockaddr*>(&local.sa);
    path.local.addrlen = local.len;
    path.remote.addr = const_cast<sockaddr*>(&peer.sa);
    path.remote.addrlen = peer.len;
    if (ngtcp2_conn_server_new(&c->quic, &hd.scid, &id, &path, hd.version, &callbacks(), &settings, &params,
                               c->reorder.mem(), c.get()) != 0) {
      return nullptr;
    }
    c->ssl = SSL_new(tls_.ctx());
    if (c->ssl == nullptr) {
      ngtcp2_conn_del(c->quic);
      return nullptr;
    }
    SSL_set_app_data(c->ssl, &c->ref);
    SSL_set_accept_state(c->ssl);
    ngtcp2_conn_set_tls_native_handle(c->quic, c->ssl);

    h3::Transport transport;
    transport.user = c.get();
    transport.openUni = [](void* u, h3::Stream* st) {
      int64_t sid = -1;
      return ngtcp2_conn_open_uni_stream(static_cast<Conn*>(u)->quic, &sid, st) == 0 ? sid : int64_t{-1};
    };
    transport.reset = [](void* u, int64_t sid, uint64_t code) {
      ngtcp2_conn_shutdown_stream_write(static_cast<Conn*>(u)->quic, 0, sid, code);
    };
    transport.stop = [](void* u, int64_t sid, uint64_t code) {
      ngtcp2_conn_shutdown_stream_read(static_cast<Conn*>(u)->quic, 0, sid, code);
    };
    transport.creditStream = [](void* u, int64_t sid, uint64_t n) {
      ngtcp2_conn_extend_max_stream_offset(static_cast<Conn*>(u)->quic, sid, n);
    };
    transport.creditConnection = [](void* u, uint64_t n) {
      ngtcp2_conn_extend_max_offset(static_cast<Conn*>(u)->quic, n);
    };
    transport.find = [](void* u, int64_t sid) {
      return static_cast<h3::Stream*>(ngtcp2_conn_get_stream_user_data2(static_cast<Conn*>(u)->quic, sid));
    };
    Conn* conn = c.release();
    conn->at = static_cast<uint32_t>(conns_.size());
    conns_.push_back(conn);
    hub().conns.fetch_add(1, std::memory_order_relaxed);
    conn->begun = now_;
    conn->proven = true;
    if (proof == NGTCP2_TOKEN_TYPE_UNKNOWN) begunUnproven(conn);
    conn->requests.given = params.initial_max_streams_bidi;
    conn->others.given = params.initial_max_streams_uni;
    stats_.accepted++;
    route(conn, Cid(id));
    // The id the client made up for its first packets, until it has learned
    // ours.
    route(conn, Cid(hd.dcid));
    conn->session.reset(new h3::Session(options_.http, host_.open(host_.user, conn), transport, pool_));
    return conn;
  }

  // Which of the group's endpoints is to have a new connection: null for this
  // one, unless another has fewer - by a quarter, once there are enough of
  // them for that to be a connection or more: a connection served by the
  // thread its packets arrive at costs nothing extra, and evenness past that
  // is not worth handing every one of its packets over. An endpoint that has
  // stopped accepting still has its socket, for the connections it has, and
  // the kernel goes on dealing it new clients: those go to any that is.
  std::shared_ptr<Member> place() {
    if (!group_) return nullptr;
    refreshGroup();
    if (peers_.size() < 2) return nullptr;
    for (int attempt = 0; attempt < 4; attempt++) {
      const uint32_t mine = accepting_ ? me_->conns.load(std::memory_order_relaxed) : UINT32_MAX;
      const std::shared_ptr<Member>* best = nullptr;
      uint32_t least = mine;
      const size_t from = me_->slot;
      for (size_t i = 0; i < peers_.size(); i++) {
        const std::shared_ptr<Member>& m = peers_[(from + i) % peers_.size()];
        if (m == me_ || !m->taking.load(std::memory_order_acquire)) continue;
        const uint32_t has = m->conns.load(std::memory_order_relaxed);
        if (has < least) {
          least = has;
          best = &m;
        }
      }
      if (best == nullptr || mine <= least + least / 4) return nullptr;
      // Counted as its own at once, so that another thread that is placing a
      // connection at this moment sees it.
      uint32_t expected = least;
      if ((*best)->conns.compare_exchange_strong(expected, least + 1, std::memory_order_relaxed)) return *best;
    }
    return nullptr;
  }

  void refreshGroup() {
    const uint32_t v = group_->version.load(std::memory_order_acquire);
    if (v == groupSeen_) return;
    std::lock_guard<std::mutex> hold(group_->lock);
    groupSeen_ = group_->version.load(std::memory_order_acquire);
    peers_ = group_->members;
  }
  std::shared_ptr<Member> memberOf(uint16_t slot) {
    if (!group_) return nullptr;
    refreshGroup();
    for (const std::shared_ptr<Member>& m : peers_) {
      if (m->slot == slot && m != me_) return m;
    }
    return nullptr;
  }

  // Datagrams for other endpoints are collected during a read and posted when
  // it ends (postParcels), one wake-up for all of them.
  void forward(const std::shared_ptr<Member>& to, const uint8_t* p, size_t n, uint8_t ecn, const UdpAddr& peer, const UdpAddr& local, bool placed) {
    stats_.forwarded++;
    Outbox* box = nullptr;
    for (Outbox& b : outboxes_) {
      if (b.to == to) box = &b;
    }
    if (box == nullptr) {
      outboxes_.push_back(Outbox{to, {}});
      box = &outboxes_.back();
    }
    // Behind the one before it, when it is the next of the same train.
    if (!placed && !box->parcels.empty()) {
      Parcel& q = box->parcels.back();
      if (q.segment >= n && q.data.size() % q.segment == 0 && q.ecn == ecn && !q.placed && q.peer.len == peer.len &&
          std::memcmp(&q.peer.in6, &peer.in6, peer.len) == 0 && std::memcmp(&q.local.in6, &local.in6, local.len) == 0) {
        q.data.append(reinterpret_cast<const char*>(p), n);
        return;
      }
    }
    Parcel q;
    q.peer = peer;
    q.local = local;
    q.ecn = ecn;
    q.placed = placed;
    q.segment = n;
    q.data.assign(reinterpret_cast<const char*>(p), n);
    box->parcels.push_back(std::move(q));
    armPrepare();
  }
  void postParcels() {
    for (Outbox& b : outboxes_) {
      if (!b.parcels.empty() && !post(*b.to, b.parcels)) {
        for (Parcel& q : b.parcels) {
          if (q.placed) b.to->conns.fetch_sub(1, std::memory_order_relaxed);
        }
      }
    }
    outboxes_.clear();
  }

  void onWake() {
    std::vector<Parcel> in;
    {
      std::lock_guard<std::mutex> hold(me_->lock);
      in.swap(me_->inbox);
      me_->inboxBytes = 0;
    }
    for (const Parcel& q : in) {
      if (closing_) return;
      onDatagrams(reinterpret_cast<const uint8_t*>(q.data.data()), q.data.size(), q.segment, q.ecn, q.peer, q.local,
                  /*mine=*/true, q.placed);
    }
    if (!closing_) onReadDone();
  }

  static bool randomBytes(uint8_t* to, size_t n) { return RAND_bytes(to, n) == 1; }

  // ---- connection ids ----

  bool mint(ngtcp2_cid* id) const {
    id->datalen = kCidLen;
    if (RAND_bytes(id->data, kCidLen) != 1) return false;
    const uint16_t slot = static_cast<uint16_t>(me_->slot ^ slotMask(id->data));
    std::memcpy(id->data, &slot, 2);
    return true;
  }
  uint16_t slotOf(const uint8_t* id) const {
    uint16_t slot;
    std::memcpy(&slot, id, 2);
    return static_cast<uint16_t>(slot ^ slotMask(id));
  }
  // (With one key for every endpoint of the process, or they could not read
  // each other's.)
  static uint16_t slotMask(const uint8_t* id) {
    struct Key {
      uint64_t k[2] = {};
      Key() { RAND_bytes(reinterpret_cast<uint8_t*>(k), sizeof(k)); }
    };
    static const Key key;
    return static_cast<uint16_t>(SIPHASH_24(key.k, id + 2, kCidLen - 2));
  }

  void route(Conn* c, const Cid& id) {
    routes_[id] = Route{c, nullptr, nullptr};
    c->ids.push_back(id);
  }
  void unroute(Conn* c, const Cid& id) {
    routes_.erase(id);
    if (last_.conn == c && lastId_ == id) last_ = Route{};
    for (size_t i = 0; i < c->ids.size(); i++) {
      if (c->ids[i] == id) {
        c->ids[i] = c->ids.back();
        c->ids.pop_back();
        return;
      }
    }
  }

  // ---- what ngtcp2 calls ----

  static Conn* of(void* user) { return static_cast<Conn*>(user); }
  // What a callback into the session returns: the session's own error ends
  // the connection.
  static int verdict(const Conn* c) { return c->session->error() != 0 ? NGTCP2_ERR_CALLBACK_FAILURE : 0; }

  static const ngtcp2_callbacks& callbacks() {
    static const ngtcp2_callbacks table = [] {
      ngtcp2_callbacks cb{};
      // The handshake and packet protection: the library's own glue to
      // BoringSSL.
      cb.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
      cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
      cb.encrypt = ngtcp2_crypto_encrypt_cb;
      cb.decrypt = ngtcp2_crypto_decrypt_cb;
      cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
      cb.update_key = ngtcp2_crypto_update_key_cb;
      cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
      cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
      cb.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
      cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
      cb.rand = [](uint8_t* dest, size_t n, const ngtcp2_rand_ctx*) { RAND_bytes(dest, n); };

      cb.get_new_connection_id2 = [](ngtcp2_conn*, ngtcp2_cid* id, ngtcp2_stateless_reset_token* token, size_t, void* user) {
        Conn* c = of(user);
        Endpoint* e = c->endpoint;
        if (!e->mint(id) || ngtcp2_crypto_generate_stateless_reset_token(token->data, e->secret_, sizeof(e->secret_), id) != 0) {
          return static_cast<int>(NGTCP2_ERR_CALLBACK_FAILURE);
        }
        e->route(c, Cid(*id));
        return 0;
      };
      cb.remove_connection_id = [](ngtcp2_conn*, const ngtcp2_cid* id, void* user) {
        Conn* c = of(user);
        c->endpoint->unroute(c, Cid(*id));
        return 0;
      };

      cb.recv_tx_key = [](ngtcp2_conn*, ngtcp2_encryption_level level, void* user) {
        // Application data can be sent: our settings go with the handshake.
        if (level == NGTCP2_ENCRYPTION_LEVEL_1RTT) of(user)->session->start();
        return 0;
      };
      cb.handshake_completed = [](ngtcp2_conn*, void* user) {
        Conn* c = of(user);
        c->endpoint->established(c);
        // A client has to let its server have these streams (RFC 9114 6.2).
        if (!c->session->start()) {
          c->session->fail(h3::kGeneralProtocolError);
          return static_cast<int>(NGTCP2_ERR_CALLBACK_FAILURE);
        }
        return 0;
      };

      cb.stream_open = [](ngtcp2_conn* q, int64_t id, void* user) {
        Conn* c = of(user);
        const bool request = ngtcp2_is_bidi_stream(id) != 0;
        Conn::Allowance& a = request ? c->requests : c->others;
        a.opened = std::max(a.opened, (static_cast<uint64_t>(id) >> 2) + 1);
        h3::Stream* st = c->session->onOpen(id, !request, c->endpoint->now_ / 1000000);
        ngtcp2_conn_set_stream_user_data(q, id, st);
        return verdict(c);
      };
      cb.recv_stream_data = [](ngtcp2_conn*, uint32_t flags, int64_t, uint64_t, const uint8_t* p, size_t n, void* user, void* stream) {
        Conn* c = of(user);
        if (stream == nullptr) return 0;
        c->session->onData(*static_cast<h3::Stream*>(stream), p, n, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0,
                           c->endpoint->now_ / 1000000);
        return verdict(c);
      };
      cb.stream_reset = [](ngtcp2_conn*, int64_t, uint64_t, uint64_t, void* user, void* stream) {
        Conn* c = of(user);
        if (stream != nullptr) c->session->onReset(*static_cast<h3::Stream*>(stream), c->endpoint->now_ / 1000000);
        return verdict(c);
      };
      cb.recv_stop_sending = [](ngtcp2_conn*, int64_t, uint64_t, void* user, void* stream) {
        Conn* c = of(user);
        if (stream != nullptr) c->session->onStopSending(*static_cast<h3::Stream*>(stream), c->endpoint->now_ / 1000000);
        return verdict(c);
      };
      cb.acked_stream_data_offset = [](ngtcp2_conn*, int64_t, uint64_t, uint64_t n, void* user, void* stream) {
        if (stream != nullptr) of(user)->session->onAcked(*static_cast<h3::Stream*>(stream), n);
        return 0;
      };
      cb.extend_max_stream_data = [](ngtcp2_conn*, int64_t, uint64_t, void* user, void* stream) {
        if (stream != nullptr) of(user)->session->onWindow(*static_cast<h3::Stream*>(stream));
        return 0;
      };
      cb.stream_close2 = [](ngtcp2_conn* q, uint32_t, int64_t id, uint64_t, uint64_t, void* user, void* stream) {
        Conn* c = of(user);
        if (stream != nullptr) c->session->onClosed(*static_cast<h3::Stream*>(stream));
        // Room for another like it (settle()).
        if (!ngtcp2_conn_is_local_stream2(q, id)) (ngtcp2_is_bidi_stream(id) ? c->requests : c->others).ended++;
        return verdict(c);
      };
      return cb;
    }();
    return table;
  }

  void established(Conn* c) {
    if (c->ready) return;
    c->ready = true;
    proven(c);
    // A token for its next connection: its address needs no proving then.
    uint8_t token[NGTCP2_CRYPTO_MAX_REGULAR_TOKENLEN];
    const UdpAddr peer = peerOf(c);
    const ngtcp2_ssize n = ngtcp2_crypto_generate_regular_token(token, secret_, sizeof(secret_), &peer.sa, peer.len, wallNs());
    if (n > 0) ngtcp2_conn_submit_new_token(c->quic, token, static_cast<size_t>(n));
  }

  // ---- what is sent ----

  // One packet: as many of the session's streams as fit in it, in the order
  // the session names them.
  static ngtcp2_ssize writePacket(ngtcp2_conn* q, ngtcp2_path* path, ngtcp2_pkt_info* pi, uint8_t* dest, size_t room,
                                  ngtcp2_tstamp ts, void* user) {
    h3::Session& session = *of(user)->session;
    // A packet with another behind it is filled up, so that both can leave in
    // one send: a train of datagrams has to be of one length. (There is none
    // behind it when the client has shut the windows of what is waiting.)
    const bool another = session.sendable() > room && ngtcp2_conn_get_max_data_left_write_thresh(q) > room;
    const uint32_t more = NGTCP2_WRITE_STREAM_FLAG_MORE | (another ? NGTCP2_WRITE_STREAM_FLAG_PADDING : 0u);
    for (;;) {
      h3::Stream* st = ngtcp2_conn_get_max_data_left_write_thresh(q) != 0 ? session.next() : nullptr;
      h3::Span spans[4];
      size_t count = 0;
      size_t size = 0;
      bool fin = false;
      if (st != nullptr) {
        count = session.peek(*st, spans, 4, room, fin);
        for (size_t i = 0; i < count; i++) size += spans[i].size;
      }
      static_assert(sizeof(h3::Span) == sizeof(ngtcp2_vec), "a span is what ngtcp2 calls a vec");
      ngtcp2_vec vec[4];
      std::memcpy(vec, spans, count * sizeof(ngtcp2_vec));
      ngtcp2_ssize taken = -1;
      const ngtcp2_ssize n = ngtcp2_conn_writev_stream(q, path, pi, dest, room, &taken,
                                                       more | (fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0u),
                                                       st != nullptr ? st->id : -1, vec, count, ts);
      if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
        session.waits(*st);
        continue;
      }
      if (n == NGTCP2_ERR_STREAM_SHUT_WR || n == NGTCP2_ERR_STREAM_NOT_FOUND) {
        session.shut(*st);
        continue;
      }
      if (n < 0 && n != NGTCP2_ERR_WRITE_MORE) return n;
      if (taken >= 0 && st != nullptr) session.wrote(*st, static_cast<uint64_t>(taken), fin && static_cast<size_t>(taken) == size);
      if (n == NGTCP2_ERR_WRITE_MORE) continue;
      return n;  // a packet, or nothing more to say
    }
  }

  // Everything the connection has to send now, as far as its congestion
  // window and its pacing let it.
  void flush(Conn* c) {
    // Pacing is between quanta: that many bytes go in one go, in however many
    // sends (a probe for a larger MTU is a send of its own).
    size_t quantum = 0;
    uint64_t ts = 0;  // the time of the last send
    for (int sends = 0;; sends++) {
      if (socket_.blocked()) {  // goes on when there is room (onWritable)
        if (!c->dirty) {
          c->dirty = true;
          dirty_.push_back(c);
        }
        break;
      }
      if (sends == kMaxSends) {
        // The other connections have their turn first: it goes on when its
        // pacing says so, which is in no time.
        ngtcp2_conn_update_pkt_tx_time(c->quic, ts);
        break;
      }
      const size_t mtu = ngtcp2_conn_get_path_max_tx_udp_payload_size2(c->quic);
      if (quantum < mtu) {
        pace(c, ts);
        quantum = ngtcp2_conn_get_send_quantum2(c->quic);
      }
      ts = clockFor(c, clockNs());
      size_t segment = 0;
      const ngtcp2_ssize n = transmit(c, quantum, ts, &segment);
      if (n < 0) return fail(c, static_cast<int>(n));
      if (n == 0) break;
      quantum -= std::min(quantum, static_cast<size_t>(n));
      if (c->opening < kOpening) c->opening += static_cast<uint64_t>(n);
      // A last packet that is not full is one there was nothing more to put
      // in. (Not during the handshake: there it may only be the last of its
      // encryption level.)
      if (c->ready && (static_cast<size_t>(n) % segment != 0 || segment < mtu) && c->session->sendable() == 0) break;
    }
    pace(c, ts);
    c->leftBehind = c->session->waiting();
    schedule(c);
  }

  // What was sent up to `ts` is to be followed by a pause as long as that much
  // takes at the connection's rate. Not the first window of a connection: it
  // may go in one burst whatever the path is like (RFC 9002 7.7), and with
  // pauses in it a first answer would wait for the small packets a connection
  // begins with, and for the first probe of its MTU.
  void pace(Conn* c, uint64_t ts) {
    if (ts != 0 && c->opening >= kOpening) ngtcp2_conn_update_pkt_tx_time(c->quic, ts);
  }

  // One send: a packet, or a train of packets of one length, `most` bytes at
  // the most. Their size, 0 when there is nothing to send or nothing may be
  // sent yet, or the library's error.
  ngtcp2_ssize transmit(Conn* c, size_t most, uint64_t ts, size_t* segment) {
    ngtcp2_path_storage path;
    ngtcp2_path_storage_zero(&path);
    ngtcp2_pkt_info pi{};
    const size_t mtu = ngtcp2_conn_get_path_max_tx_udp_payload_size2(c->quic);
    const size_t room = std::min({UdpSocket::kMaxSend, UdpSocket::kMaxSegments * mtu, most});
    const ngtcp2_ssize n = ngtcp2_conn_write_aggregate_pkt2(c->quic, &path.path, &pi, tx_.get(), room, segment, writePacket, 0, ts);
    if (n <= 0) return n;
    UdpAddr peer, local;
    peer.set(reinterpret_cast<const sockaddr*>(path.path.remote.addr));
    local.set(reinterpret_cast<const sockaddr*>(path.path.local.addr));
    stats_.sent++;
    socket_.send(peer, local, pi.ecn, tx_.get(), static_cast<size_t>(n), *segment);
    return n;
  }

  void schedule(Conn* c) {
    const uint64_t at = ngtcp2_conn_get_expiry2(c->quic);
    if (at == UINT64_MAX) return;
    deadlines_.set(c, at);
    timer_.arm(deadlines_.first()->deadline);
  }

  void flushDirty() {
    if (dirty_.empty()) return;
    std::vector<Conn*> now;
    now.swap(dirty_);
    for (Conn* c : now) c->dirty = false;
    for (Conn* c : now) {
      if (!c->over) push(c);
    }
  }

  void armPrepare() {
    if (closing_) return;
    uv_prepare_start(&prepare_, [](uv_prepare_t* h) { static_cast<Endpoint*>(h->data)->onPrepare(); });
  }
  // Before the loop waits: what the application answered since the last time,
  // and a read whose end was not reported (libuv does not always say).
  void onPrepare() {
    uv_prepare_stop(&prepare_);
    if (!touched_.empty() || !outboxes_.empty()) onReadDone();
    // And again for what handlers that were called meanwhile have answered on
    // other connections: the loop is about to wait, and would find it when
    // something else wakes it.
    for (int round = 0; !closing_ && !dirty_.empty() && !socket_.blocked(); round++) {
      if (round == kRounds) {
        timer_.arm(clockNs());
        break;
      }
      flushDirty();
    }
    if (closing_) return;
    reap();
    if (idleDue_) {
      idleDue_ = false;
      if (!conns_.empty()) return;
      if (parting_) finish();
      else if (host_.idle) host_.idle(host_.user);
    }
  }
  void onWritable() {
    flushDirty();
    reap();
  }

  void onTimer() {
    now_ = clockNs();
    if (now_ >= partBy_) return close(/*now=*/true);
    // The connections that are due now. What becomes due while they are served
    // has the timer's next turn, or with enough of them there would be no end.
    const uint64_t due = now_;
    while (!deadlines_.empty() && !closing_) {
      Conn* c = deadlines_.first();
      if (c->deadline > due) break;
      deadlines_.remove(c);
      const uint64_t at = ngtcp2_conn_get_expiry2(c->quic);
      if (at > due) {  // put off since
        if (at != UINT64_MAX) deadlines_.set(c, at);
        continue;
      }
      // (The time is taken again for each: one that comes up twice has been
      // told a later one than `due` by what it sent in between.)
      now_ = clockFor(c, clockNs());
      const int rv = ngtcp2_conn_handle_expiry(c->quic, now_);
      if (rv != 0) fail(c, rv);
      else push(c);
    }
    if (closing_) return;
    if (!deadlines_.empty()) timer_.arm(deadlines_.first()->deadline);
    if (partBy_ != UINT64_MAX) timer_.arm(partBy_);
    reap();
  }

  // ---- connections that end ----

  // A call into ngtcp2 for `c` failed.
  void fail(Conn* c, int rv) {
    if (c->over) return;
    ngtcp2_ccerr err;
    ngtcp2_ccerr_default(&err);
    switch (rv) {
      case NGTCP2_ERR_DRAINING:  // the client closed it
      case NGTCP2_ERR_CLOSING:
        return end(c, nullptr);
      case NGTCP2_ERR_IDLE_CLOSE:
      case NGTCP2_ERR_HANDSHAKE_TIMEOUT:
        return end(c, nullptr);  // over without a word (RFC 9000 10.1)
      case NGTCP2_ERR_DROP_CONN:  // the first packet was no good: as if it had not come, so that the next one can be
      case NGTCP2_ERR_RETRY:      // (admit() asks for proof before there is a connection)
        for (const Cid& id : c->ids) routes_.erase(id);
        c->ids.clear();
        return end(c, nullptr);
      case NGTCP2_ERR_CALLBACK_FAILURE:
        if (c->session->error() != 0) {
          ngtcp2_ccerr_set_application_error(&err, c->session->error(), nullptr, 0);
          return end(c, &err);
        }
        break;
      case NGTCP2_ERR_CRYPTO:
        ngtcp2_ccerr_set_tls_alert(&err, ngtcp2_conn_get_tls_alert2(c->quic), nullptr, 0);
        ERR_clear_error();
        return end(c, &err);
      default:
        break;
    }
    ngtcp2_ccerr_set_liberr(&err, rv, nullptr, 0);
    end(c, &err);
  }

  // The connection is over: with CONNECTION_CLOSE when `err` is given, in
  // silence otherwise.
  void end(Conn* c, const ngtcp2_ccerr* err) {
    if (c->over) return;
    c->over = true;
    std::string packet;
    if (err != nullptr && !c->closeSaid) packet = sayClose(c, *err, clockFor(c, clockNs()));
    deadlines_.remove(c);
    if (!c->proven) {
      proven(c);  // (not counted twice)
      const uint64_t until = c->begun + options_.handshakeTimeoutMs * NGTCP2_MILLISECONDS;
      if (until > now_ && wasted_.size() < options_.retryFrom) wasted_.push_back(until);
    }
    hub().conns.fetch_sub(1, std::memory_order_relaxed);
    me_->conns.fetch_sub(1, std::memory_order_relaxed);
    conns_[c->at] = conns_.back();
    conns_[c->at]->at = c->at;
    conns_.pop_back();
    if (last_.conn == c) last_ = Route{};
    bury(c, std::move(packet));
    c->session->abandon();
    if (c->front != nullptr) {
      host_.close(host_.user, c);
      c->front = nullptr;
    }
    dead_.push_back(c);
    checkIdle();
  }
  // CONNECTION_CLOSE, sent; and the packet it was in.
  std::string sayClose(Conn* c, const ngtcp2_ccerr& err, uint64_t ts) {
    ngtcp2_path_storage path;
    ngtcp2_path_storage_zero(&path);
    ngtcp2_pkt_info pi{};
    uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
    const ngtcp2_ssize n = ngtcp2_conn_write_connection_close(c->quic, &path.path, &pi, buf, sizeof(buf), &err, ts);
    if (n <= 0) return std::string();
    UdpAddr peer, local;
    peer.set(reinterpret_cast<const sockaddr*>(path.path.remote.addr));
    local.set(reinterpret_cast<const sockaddr*>(path.path.local.addr));
    stats_.sent++;
    socket_.send(peer, local, pi.ecn, buf, static_cast<size_t>(n), static_cast<size_t>(n));
    return std::string(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
  }

  void bury(Conn* c, std::string&& packet) {
    if (c->ids.empty()) return;
    std::unique_ptr<Tomb> t(new Tomb());
    t->ids.swap(c->ids);
    t->packet = std::move(packet);
    const uint64_t pto = std::min<uint64_t>(ngtcp2_conn_get_pto2(c->quic), 3 * NGTCP2_SECONDS);
    t->until = clockNs() + 3 * pto;
    for (const Cid& id : t->ids) routes_[id] = Route{nullptr, t.get(), nullptr};
    tombs_.push_back(std::move(t));
    if (tombs_.size() > kMaxTombs) dropTomb();
  }
  void dropTomb() {
    for (const Cid& id : tombs_.front()->ids) routes_.erase(id);
    tombs_.pop_front();
  }
  void dropAway() {
    const auto it = routes_.find(away_.front().id);
    if (it != routes_.end() && it->second.away == &away_.front()) routes_.erase(it);
    away_.pop_front();
  }
  // The first packet, and then the second, fourth, eighth... that arrives for
  // a connection we closed is told so again (RFC 9000 10.2.1).
  void answerFromTomb(Tomb& t, const UdpAddr& peer, const UdpAddr& local) {
    t.seen++;
    if (t.packet.empty() || (t.seen & (t.seen - 1)) != 0) return;
    answer(peer, local, reinterpret_cast<const uint8_t*>(t.packet.data()), static_cast<ngtcp2_ssize>(t.packet.size()));
  }

  // Connections closed since this was last called, freed with none of their
  // code on the stack.
  void reap() {
    if (settling_ != nullptr || dead_.empty()) return;
    std::vector<Conn*> gone;
    gone.swap(dead_);
    for (Conn* c : gone) {
      if (c->touched) {  // still named by a read that is not over
        dead_.push_back(c);
        continue;
      }
      if (c->dirty) dirty_.erase(std::remove(dirty_.begin(), dirty_.end(), c), dirty_.end());
      destroy(c);
    }
  }
  static void destroy(Conn* c) {
    ngtcp2_conn_del(c->quic);
    SSL_free(c->ssl);
    delete c;
  }

  void checkIdle() {
    if (accepting_ || closing_ || !conns_.empty()) return;
    idleDue_ = true;
    armPrepare();
  }

  // ---- packets that are not of a connection ----

  // Not while the socket has no room: it would have to be kept, for anybody
  // who asks. They ask again.
  void answer(const UdpAddr& peer, const UdpAddr& local, const uint8_t* data, ngtcp2_ssize n) {
    if (n > 0 && !socket_.blocked()) socket_.send(peer, local, 0, data, static_cast<size_t>(n), static_cast<size_t>(n));
  }

  void negotiateVersion(const ngtcp2_version_cid& vc, size_t n, const UdpAddr& peer, const UdpAddr& local) {
    // (Only a datagram as large as a first one has to be: an answer must not
    // be worth asking for in somebody else's name. RFC 9000 5.2.2, 14.1.)
    if (n < NGTCP2_MAX_UDP_PAYLOAD_SIZE || !calm()) return;
    uint8_t random[5];
    RAND_bytes(random, sizeof(random));
    // One version nobody speaks, so that a client that cannot read past one
    // finds out here (RFC 9000 6.3).
    uint32_t reserved;
    std::memcpy(&reserved, random + 1, 4);
    const uint32_t versions[] = {(reserved & 0xf0f0f0f0u) | 0x0a0a0a0au, NGTCP2_PROTO_VER_V1, NGTCP2_PROTO_VER_V2};
    uint8_t buf[256 * 2 + 64];
    const ngtcp2_ssize w = ngtcp2_pkt_write_version_negotiation(buf, sizeof(buf), random[0], vc.scid, vc.scidlen, vc.dcid,
                                                                vc.dcidlen, versions, 3);
    answer(peer, local, buf, w);
  }

  void refuse(const ngtcp2_pkt_hd& hd, uint64_t code, const UdpAddr& peer, const UdpAddr& local) {
    if (!calm()) return;
    uint8_t buf[256];
    const ngtcp2_ssize w = ngtcp2_crypto_write_connection_close(buf, sizeof(buf), hd.version, &hd.scid, &hd.dcid, code, nullptr, 0);
    answer(peer, local, buf, w);
  }

  void retry(const ngtcp2_pkt_hd& hd, size_t n, const UdpAddr& peer, const UdpAddr& local) {
    ngtcp2_cid id;
    uint8_t token[NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2];
    if (!mint(&id)) return;
    const ngtcp2_ssize t = ngtcp2_crypto_generate_retry_token2(token, secret_, sizeof(secret_), hd.version, &peer.sa, peer.len,
                                                               &id, &hd.dcid, wallNs());
    if (t < 0) return;
    uint8_t buf[512];
    const ngtcp2_ssize w = ngtcp2_crypto_write_retry(buf, std::min(sizeof(buf), 3 * n), hd.version, &hd.scid, &id, &hd.dcid, token,
                                                     static_cast<size_t>(t));
    if (w <= 0) return;
    stats_.retried++;
    answer(peer, local, buf, w);
  }

  // A packet for a connection this server does not know (any more): the
  // client is told, in a way only this server can (RFC 9000 10.3). Smaller
  // than what it answers, so that two servers that mistake each other for
  // clients run out.
  void resetStateless(const Cid& id, size_t n, const UdpAddr& peer, const UdpAddr& local) {
    if (n < 1 + NGTCP2_MIN_STATELESS_RESET_RANDLEN + NGTCP2_STATELESS_RESET_TOKENLEN + 1 || !calm()) return;
    ngtcp2_cid cid;
    ngtcp2_cid_init(&cid, id.bytes, id.len);
    ngtcp2_stateless_reset_token token;
    if (ngtcp2_crypto_generate_stateless_reset_token(token.data, secret_, sizeof(secret_), &cid) != 0) return;
    uint8_t random[32];
    const size_t size = std::min<size_t>(n - 1, NGTCP2_STATELESS_RESET_TOKENLEN + 22 + (now_ & 7));
    const size_t randomLen = size - NGTCP2_STATELESS_RESET_TOKENLEN;
    RAND_bytes(random, randomLen);
    uint8_t buf[64];
    const ngtcp2_ssize w = ngtcp2_pkt_write_stateless_reset2(buf, sizeof(buf), &token, random, randomLen);
    if (w <= 0) return;
    stats_.resets++;
    answer(peer, local, buf, w);
  }

  // Answers to packets that belong to nothing are rationed: kCalmRate a
  // second, and as many at once.
  bool calm() {
    const uint64_t gained = (now_ - calmAt_) / (1000000000u / kCalmRate);
    if (gained > 0) {
      calm_ = static_cast<uint32_t>(std::min<uint64_t>(kCalmRate, calm_ + gained));
      calmAt_ = now_;
    }
    if (calm_ == 0) return false;
    calm_--;
    return true;
  }

  // The time in a token: the time of day, which every thread agrees on.
  static uint64_t wallNs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  }
  // `t`, unless the library has been told a later time for this connection
  // already: it takes a clock that goes back for a broken program, and ends
  // the process.
  static uint64_t clockFor(const Conn* c, uint64_t t) { return std::max<uint64_t>(t, ngtcp2_conn_get_timestamp(c->quic)); }

  void handleClosed() {
    if (--handles_ == 0 && closing_ && host_.closed) host_.closed(host_.user);
  }

  // Three are HTTP/3's own; the rest are for extensions and for the streams of
  // reserved types a client may open to see that they are ignored.
  static constexpr uint64_t kOtherStreams = 16;
  static constexpr int kMaxSends = 8;            // in a row for one connection
  static constexpr int kLastSends = 64;          // ...when there is no later
  static constexpr uint64_t kOpening = 10 * NGTCP2_MAX_UDP_PAYLOAD_SIZE;  // the initial congestion window (RFC 9002 7.2)
  static constexpr int kRounds = 8;              // looks at what is to be sent before the loop waits
  static constexpr uint64_t kLingerNs = 3 * NGTCP2_SECONDS;  // for a closed server's last answers
  static constexpr size_t kMaxTombs = 4096;
  static constexpr size_t kMaxAway = 4096;
  static constexpr uint32_t kMaxConns = 1u << 20;
  static constexpr uint64_t kRestingBytes = 48 * 1024;  // a connection at rest: ngtcp2's state, TLS, the session (measured: 43 KB)
  static constexpr uint64_t kAwayNs = 10 * NGTCP2_SECONDS;
  static constexpr uint64_t kRetryTokenNs = 10 * NGTCP2_SECONDS;
  static constexpr uint64_t kTokenNs = 24 * 3600 * NGTCP2_SECONDS;
  static constexpr uint32_t kCalmRate = 1000;

  struct Outbox {
    std::shared_ptr<Member> to;
    std::vector<Parcel> parcels;
  };

  uv_loop_t* loop_ = nullptr;
  Options options_;
  TlsContext tls_;
  Host host_;
  UdpSocket socket_;
  FineTimer timer_;
  uv_prepare_t prepare_;
  bool prepareInit_ = false;
  int handles_ = 0;
  bool accepting_ = false;
  bool parting_ = false;             // close() was called: the server is not there any more
  bool closing_ = false;             // ...and the handles are being closed
  uint64_t partBy_ = UINT64_MAX;     // when the last answers have had their time
  Endpoint* lingerNext_ = nullptr;   // (lingering())
  uint32_t ceiling_ = 0;
  bool idleDue_ = false;  // Host::idle is to be told (onPrepare)
  uint8_t secret_[32] = {};  // the group's

  uint64_t now_ = 0;  // the time of the read or the timer being handled
  h3::StreamPool pool_;
  std::unique_ptr<uint8_t[]> tx_;
  Routes routes_;
  Route last_;  // the route of the datagram before, and its id
  Cid lastId_;
  Deadlines deadlines_;
  std::vector<Conn*> conns_;
  std::vector<Conn*> touched_;  // read from, not yet settled
  std::vector<Conn*> dirty_;    // given something to send, not yet flushed
  std::vector<Conn*> dead_;     // closed, not yet freed
  Conn* settling_ = nullptr;
  std::deque<std::unique_ptr<Tomb>> tombs_;
  std::deque<Away> away_;
  uint32_t unproven_ = 0;          // handshakes of clients that have not shown that they are at their address
  std::deque<uint64_t> wasted_;    // ...and until when each of those that came to nothing counts as one
  uint64_t calmAt_ = 0;
  uint32_t calm_ = kCalmRate;
  Stats stats_;

  std::string key_;
  std::shared_ptr<Member> me_;
  std::shared_ptr<Group> group_;
  uint32_t groupSeen_ = UINT32_MAX;
  std::vector<std::shared_ptr<Member>> peers_;
  std::vector<Outbox> outboxes_;
};

}  // namespace quic
}  // namespace engine
}  // namespace moro

#endif  // MORO_HTTP3
