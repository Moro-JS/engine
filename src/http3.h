// HTTP/3 (RFC 9114) for @morojs/engine: the server side of one connection.
//
// A Session is a pure protocol machine, like the HTTP/2 session beside it. The
// difference is what is underneath: HTTP/2 gets one stream of bytes and cuts
// it into streams itself; HTTP/3 is handed streams by QUIC, each reliable and
// in order on its own, and says what the bytes on them mean. So a session is
// fed by stream (onData), and what it sends is a set of streams with bytes
// waiting, which the transport takes in the order the session names them
// (next, wrote). It knows nothing of packets, sockets, V8 or ngtcp2 - the
// transport is a table of five functions - which is what lets the fuzzer and
// the unit tests drive it directly.
//
// What the host sees of a request is what it sees of an HTTP/1 or HTTP/2 one
// (request_head.h), in the same three calls: a request is complete, a request
// the host holds was given up by the client, a stream it was told to wait on
// has room. They are made from deliver() and from nowhere else. The transport
// calls into the session from inside its own packet processing, where the
// host - which answers, and may close the whole server - must not run.
//
// Scope: a server. No server push (RFC 9114 4.6; browsers have removed it), no
// CONNECT, no 0-RTT. Priorities (RFC 9218) are followed: the priority header
// and PRIORITY_UPDATE decide whose bytes go first.
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#include "grpc.h"
#include "intake.h"
#include "qpack.h"
#include "request_head.h"

namespace moro {
namespace engine {
namespace h3 {

// Error codes (RFC 9114 8.1). QPACK's own are in qpack.h.
enum : uint64_t {
  kNoError = 0x100,
  kGeneralProtocolError = 0x101,
  kInternalError = 0x102,
  kStreamCreationError = 0x103,
  kClosedCriticalStream = 0x104,
  kFrameUnexpected = 0x105,
  kFrameError = 0x106,
  kExcessiveLoad = 0x107,
  kIdError = 0x108,
  kSettingsError = 0x109,
  kMissingSettings = 0x10a,
  kRequestRejected = 0x10b,
  kRequestCancelled = 0x10c,
  kRequestIncomplete = 0x10d,
  kMessageError = 0x10e,
};

// Frame types (7.2), and the ones HTTP/2 had that HTTP/3 forbids (7.2.8).
enum : uint64_t {
  kFrameData = 0x0,
  kFrameHeaders = 0x1,
  kFrameCancelPush = 0x3,
  kFrameSettings = 0x4,
  kFramePushPromise = 0x5,
  kFrameGoaway = 0x7,
  kFrameMaxPushId = 0xd,
  kFramePriorityUpdate = 0xf0700,      // for a request stream (RFC 9218 7.2)
  kFramePriorityUpdatePush = 0xf0701,  // for a push
};
inline bool isHttp2Frame(uint64_t type) { return type == 0x2 || type == 0x6 || type == 0x8 || type == 0x9; }

// Unidirectional stream types (6.2).
enum : uint64_t { kStreamControl = 0x0, kStreamPush = 0x1, kStreamEncoder = 0x2, kStreamDecoder = 0x3 };

// Settings (7.2.4.1).
enum : uint64_t {
  kSettingQpackMaxTableCapacity = 0x1,
  kSettingMaxFieldSectionSize = 0x6,
  kSettingQpackBlockedStreams = 0x7,
};

// ---------------------------------------------------------------------------
// Variable-length integers (RFC 9000 16)
// ---------------------------------------------------------------------------

inline size_t varintSize(uint64_t v) { return v < 64 ? 1 : v < 16384 ? 2 : v < (uint64_t{1} << 30) ? 4 : 8; }

inline char* putVarint(char* w, uint64_t v) {
  if (v < 64) {
    *w++ = static_cast<char>(v);
  } else if (v < 16384) {
    *w++ = static_cast<char>(0x40 | (v >> 8));
    *w++ = static_cast<char>(v & 0xff);
  } else if (v < (uint64_t{1} << 30)) {
    *w++ = static_cast<char>(0x80 | (v >> 24));
    *w++ = static_cast<char>((v >> 16) & 0xff);
    *w++ = static_cast<char>((v >> 8) & 0xff);
    *w++ = static_cast<char>(v & 0xff);
  } else {
    *w++ = static_cast<char>(0xc0 | (v >> 56));
    for (int shift = 48; shift >= 0; shift -= 8) *w++ = static_cast<char>((v >> shift) & 0xff);
  }
  return w;
}

// False when the integer is not all there; `p` is then left where it was.
inline bool getVarint(const uint8_t*& p, const uint8_t* end, uint64_t& out) {
  if (p >= end) return false;
  const size_t n = size_t{1} << (*p >> 6);
  if (static_cast<size_t>(end - p) < n) return false;
  uint64_t v = *p & 0x3f;
  for (size_t i = 1; i < n; i++) v = (v << 8) | p[i];
  p += n;
  out = v;
  return true;
}

// ---------------------------------------------------------------------------
// Streams
// ---------------------------------------------------------------------------

struct Settings : HeadLimits {
  uint32_t qpackMaxTableCapacity = 4096;
  // The receive windows the transport announced, of a request and of the
  // connection: what may arrive before the session gives any of it back.
  uint64_t streamWindow = 1u << 20;
  uint64_t connectionWindow = 8u << 20;
  // gRPC calls and the longest message of one, as in h2::Settings.
  size_t grpcMaxMessage = 0;
};

// Bytes on their way to the client. QUIC keeps a pointer to what it has sent
// until the client has acknowledged it, so bytes never move once they have
// been offered: they are written into chunks that are only ever appended to,
// and a chunk is freed when all of it has been acknowledged.
struct Chunk {
  Chunk* next;
  uint32_t size;  // bytes in it
  uint32_t room;  // bytes it can hold
  char* data() { return reinterpret_cast<char*>(this + 1); }
};

struct Stream : RequestHead {
  // What a stream is. A client's unidirectional stream says so in its first
  // bytes; the last two are the server's own.
  enum class Kind : uint8_t { Request, Untyped, Control, Encoder, Decoder, Ignored, OurControl, OurDecoder };
  // Where reading is (requests and the control stream).
  enum class Read : uint8_t { Frame, Headers, Data, Skip, Payload, Off };

  int64_t id = -1;
  Kind kind = Kind::Request;
  Read read = Read::Frame;
  uint8_t partLen = 0;         // bytes of a frame header (or a stream type) in `part`
  uint8_t urgency = 3;         // RFC 9218 4.1; 0 goes first
  bool incremental = false;    // RFC 9218 4.2
  bool reprioritized = false;  // a PRIORITY_UPDATE has said what it is: the request's own header does not any more
  uint8_t priorities = 0;      // `priority` fields of the request that were read
  bool arriving = false;       // has a body to come, and is counted for it (Session::turns_)
  bool headSeen = false;       // the HEADERS of the request were taken
  bool trailersSeen = false;   // ...and its trailers: nothing but unknown frames may follow
  bool remoteClosed = false;   // the request is whole
  bool dispatched = false;     // handed to the host
  bool wantDrain = false;      // the host was told to wait for onWritable
  bool drainDue = false;       // ...and is about to be told that there is room
  bool abortDue = false;       // the host is about to be told that the client has given the request up
  bool continued = false;      // a 100 (Continue) was sent
  bool ended = false;          // the response is complete: FIN goes with its last byte
  bool finSent = false;
  bool cut = false;            // our side was reset: nothing more is sent
  bool stopped = false;        // the client was told to send no more of it, and has yet to end it
  bool blocked = false;        // the client's stream window is spent
  bool queued = false;         // on a ready list
  bool gone = false;           // QUIC is done with it; it goes when no event names it
  // A gRPC call, and one whose messages the host takes as they come (`body`
  // is then what it has not taken, `complete` bytes of it whole messages): as
  // in h2::StreamState.
  bool call = false;
  bool streamed = false;
  bool readDue = false;        // the host is about to be told that there is more, or that there will be none
  uint32_t tooLong = 0;
  uint64_t begun = 0;
  size_t complete = 0;
  uint64_t came = 0;           // bytes of `body` in all
  uint8_t events = 0;          // Session::Event entries that name it
  uint8_t part[16];
  uint64_t left = 0;           // payload bytes of the current frame still to come
  uint64_t frameType = 0;      // (control stream) the frame `hold` is the payload of
  // What the request has brought, as counted by the session until the host has
  // it (Session::handOver): capacity of `body`, the bytes in it, and the
  // storage of the head.
  size_t bodyHeld = 0;
  size_t bodyIn = 0;
  size_t headHeld = 0;
  uint64_t credit = 0;         // request bytes taken and not yet given back to the stream's window
  uint64_t since = 0;          // when the client opened it (ms)
  uint64_t openedAt = 0;       // ...or was told to end it
  std::string hold;            // a HEADERS payload that is still arriving

  // The response: chunks not yet acknowledged, in order. `cur` is where the
  // next unsent byte is.
  Chunk* first = nullptr;
  Chunk* last = nullptr;
  Chunk* cur = nullptr;
  uint32_t curOff = 0;
  uint32_t firstAcked = 0;     // bytes of `first` acknowledged
  uint64_t unsent = 0;

  // The ready list this stream is on (Session::ready_), and the list of all
  // the session's streams (Session::live_).
  Stream* prev = nullptr;
  Stream* next = nullptr;
  Stream* livePrev = nullptr;
  Stream* liveNext = nullptr;

  // The host's own object for the request, while it holds one.
  void* user = nullptr;

  // The first chunk of a response lives here: most responses are one small
  // write and need no other.
  static constexpr uint32_t kInline = 240;
  bool inlineUsed = false;
  alignas(Chunk) char store[sizeof(Chunk) + kInline];
};

// Streams kept for reuse, shared by the sessions of one endpoint: a request
// costs no allocation once its server has served a few. They come back with
// their buffers, which is bounded for each of them (Session::recycle) and for
// all of them here: what clients made them grow to is not kept because they
// were many.
class StreamPool {
 public:
  ~StreamPool() {
    for (Stream* st : free_) delete st;
  }
  Stream* take() {
    if (free_.empty()) return new Stream();
    Stream* st = free_.back();
    free_.pop_back();
    bytes_ -= retained(*st);
    return st;
  }
  // `st` has been cleared (Session::recycle).
  void give(Stream* st) {
    const size_t bytes = retained(*st);
    if (free_.size() < kMax && bytes_ + bytes <= kMaxBytes) {
      bytes_ += bytes;
      free_.push_back(st);
    } else {
      delete st;
    }
  }
  size_t size() const { return free_.size(); }
  size_t bytes() const { return bytes_; }

 private:
  static size_t retained(const Stream& st) {
    return st.path.capacity() + st.query.capacity() + st.methodStr.capacity() + st.headers.retained() + st.body.capacity() + st.hold.capacity();
  }
  static constexpr size_t kMax = 1024;
  static constexpr size_t kMaxBytes = 4u << 20;
  std::vector<Stream*> free_;
  size_t bytes_ = 0;
};

// Whether requests are to be handed over now (Host::waits), or kept: behind
// what this connection already has waiting to be sent, or in any case.
enum class Hold : uint8_t { No, Behind, All };

// The host's side of a session, called from deliver() only. As h2::Host.
struct Host {
  void* user = nullptr;
  void (*dispatch)(void* user, Stream& st) = nullptr;
  void (*aborted)(void* user, void* held) = nullptr;
  void (*writable)(void* user, void* held) = nullptr;
  // As in h2::Host, the first of them from inside onData().
  bool (*streams)(void* user, const Stream& st) = nullptr;
  void (*readable)(void* user, void* held) = nullptr;
  // Optional: asked before each request. One that is kept is offered again at
  // the next deliver(). With Hold::Behind two kinds are handed over all the
  // same (RFC 9218 10): a request that is more urgent than everything there is
  // to send, since its answer is what goes first, and one whose answer is to
  // share the connection with those that are being sent, a few at a time.
  Hold (*waits)(void* user) = nullptr;
};

// The transport's side: what a session asks of QUIC. May be called from
// inside the transport's own calls into the session.
struct Transport {
  void* user = nullptr;
  // Opens a unidirectional stream of ours with `st` attached; -1 when the
  // client does not let us have one.
  int64_t (*openUni)(void* user, Stream* st) = nullptr;
  // RESET_STREAM: our side of the stream ends here.
  void (*reset)(void* user, int64_t id, uint64_t code) = nullptr;
  // STOP_SENDING: the rest of what the client sends on it is not wanted, and
  // the transport drops it from here on.
  void (*stop)(void* user, int64_t id, uint64_t code) = nullptr;
  // Bytes given back to a stream's receive window, and to the connection's.
  void (*creditStream)(void* user, int64_t id, uint64_t n) = nullptr;
  void (*creditConnection)(void* user, uint64_t n) = nullptr;
  // The stream object attached to a stream id, null when there is none.
  Stream* (*find)(void* user, int64_t id) = nullptr;
};

// A piece of a stream to put in a packet.
struct Span {
  const uint8_t* data;
  size_t size;
};

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

class Session {
 public:
  Session(const Settings& local, Host host, Transport transport, StreamPool& pool)
      : local_(local), host_(host), transport_(transport), pool_(pool), head_(headLimits(local_), /*sameHost=*/true), qpack_(local.qpackMaxTableCapacity),
        turns_(local.streamWindow, maxBuffered(), longestBody()), creditStep_(std::clamp<uint64_t>(local.streamWindow / 2, 1, kCreditStep)) {}
  // The transport is gone: QUIC says nothing of the streams it takes down with
  // a connection, so they are all let go of here. The host has been told of
  // the requests it held before this (forEachHeld).
  ~Session() {
    for (const Event& e : events_) {
      if (e.st != nullptr && e.st->gone && --e.st->events == 0) recycle(*e.st);
    }
    events_.clear();
    while (live_ != nullptr) {
      Stream* st = live_;
      unlive(*st);
      st->queued = false;
      st->events = 0;
      recycle(*st);
    }
  }
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  // ---- the transport's calls: the connection ----

  // Opens the server's own streams and announces its settings (6.2.1). As
  // soon as the transport can send application data; again when the client
  // allows more streams, if it allowed too few (then false).
  bool start() {
    if (control_ == nullptr && (control_ = openOurs(Stream::Kind::OurControl)) != nullptr) {
      std::string s;
      const auto put = [&s](uint64_t v) {
        char b[8];
        s.append(b, static_cast<size_t>(putVarint(b, v) - b));
      };
      if (local_.qpackMaxTableCapacity != 0) {
        put(kSettingQpackMaxTableCapacity);
        put(local_.qpackMaxTableCapacity);
      }
      put(kSettingMaxFieldSectionSize);
      put(local_.maxHeaderListSize);
      // A setting that means nothing (7.2.4.1): sent so that a client that
      // fails on what it does not know is found out by us and not by the
      // first extension.
      put(0x21 + 0x1f * uint64_t{7});
      put(0);
      char head[1 + 1 + 8];
      char* w = putVarint(head, kStreamControl);
      w = putVarint(w, kFrameSettings);
      w = putVarint(w, s.size());
      append(*control_, head, static_cast<size_t>(w - head));
      append(*control_, s.data(), s.size());
      ready(*control_);
    }
    if (local_.qpackMaxTableCapacity != 0 && decoder_ == nullptr &&
        (decoder_ = openOurs(Stream::Kind::OurDecoder)) != nullptr) {
      const char type = static_cast<char>(kStreamDecoder);
      append(*decoder_, &type, 1);
      ready(*decoder_);
    }
    if (goawayDue_) goaway();
    return control_ != nullptr && (local_.qpackMaxTableCapacity == 0 || decoder_ != nullptr);
  }

  // Not 0 once the connection is over: the code it is to be closed with.
  uint64_t error() const { return error_; }
  bool dead() const { return dead_; }
  // The transport found fault with the client on HTTP/3's account.
  void fail(uint64_t code) { connectionError(code); }

  // The read is over: what it leaves to be said to the client (the QPACK
  // decoder's instructions, the windows) is put where next() finds it.
  void settle() {
    if (qpack_.hasOutput() && !dead_) {
      std::string& out = qpack_.out();
      // A client that opens no window for these, and goes on giving reasons
      // for more, would have them pile up here.
      if ((decoder_ != nullptr ? decoder_->unsent : 0) + out.size() > kMaxUnsaid) return connectionError(kExcessiveLoad);
      if (decoder_ != nullptr) {
        append(*decoder_, out.data(), out.size());
        out.clear();
        ready(*decoder_);
      }
    }
    qpack_.rest();
    creditConnection();
  }

  // Everything the host is to be told of, in the order it happened. Called
  // with none of the transport's calls on the stack. The host may answer, and
  // may close the connection (abandon()), which ends it: of the requests it
  // holds then it learns by closing it (forEachHeld), and must not be told of
  // one a second time by an event that was still waiting here.
  void deliver() {
    std::vector<Event> later;
    // By index: a call may add to the list.
    for (size_t i = 0; i < events_.size(); i++) {
      const Event e = events_[i];
      Stream& st = *e.st;
      switch (e.kind) {
        case Event::kRequest:
          // Given up before the host heard of it, or (a call that is handed
          // over with its head) answered by the session for what came behind
          // that: it never does.
          if (dead_ || parted_ || st.gone || st.cut || st.ended) {
            discard(st);
            break;
          }
          if (host_.waits != nullptr && keptBack(st)) {
            later.push_back(e);
            events_[i].st = nullptr;
            continue;
          }
          if (!st.streamed) handOver(st);
          else headGone(st);
          st.dispatched = true;
          host_.dispatch(host_.user, st);
          break;
        case Event::kAborted:
          st.abortDue = false;
          if (!dead_ && !parted_) abortHeld(st);
          break;
        case Event::kWritable:
          st.drainDue = false;
          if (!dead_ && !parted_ && st.user != nullptr && st.wantDrain && host_.writable) {
            st.wantDrain = false;
            host_.writable(host_.user, st.user);
          }
          break;
        case Event::kReadable:
          st.readDue = false;
          if (!dead_ && !parted_ && st.user != nullptr && host_.readable) host_.readable(host_.user, st.user);
          break;
      }
      events_[i].st = nullptr;  // (done with: it may be another request's before this returns)
      if (--st.events == 0 && st.gone) recycle(st);
    }
    events_.swap(later);
  }
  bool pendingEvents() const { return !events_.empty(); }
  // Whether requests that were kept back (Host::waits) may be handed over now.
  bool mayGoOn() const {
    return !events_.empty() && !dead_ && (parted_ || host_.waits == nullptr || host_.waits(host_.user) == Hold::No);
  }

  // ---- the transport's calls: streams ----

  // The client opened a stream. The object is attached to it and comes back
  // with every call about it, until onClosed().
  Stream* onOpen(int64_t id, bool unidirectional, uint64_t nowMs) {
    now_ = nowMs;
    Stream* st = pool_.take();
    st->id = id;
    live(*st);
    if (unidirectional) {
      st->kind = Stream::Kind::Untyped;
      return st;
    }
    st->since = st->openedAt = nowMs;
    requests_++;
    unfinished_++;
    if (id > lastRequest_) lastRequest_ = id;
    if (!early_.empty()) [[unlikely]] applyEarly(*st);
    // Past our GOAWAY: nothing of it is acted on, and the client may send it
    // again elsewhere (5.2, 4.1.1).
    if ((goawaySent_ && id >= goawayAt_) || parted_) cancel(*st, kRequestRejected);
    return st;
  }

  // Stream bytes, in order. `fin`: these are the last.
  void onData(Stream& st, const uint8_t* p, size_t n, bool fin, uint64_t nowMs) {
    if (dead_) return;
    now_ = nowMs;
    credit_ += n;
    received_ += n;
    switch (st.kind) {
      case Stream::Kind::Request: return onRequestData(st, p, n, fin);
      case Stream::Kind::Untyped: return onTypeBytes(st, p, n, fin);
      default: return onUniData(st, p, n, fin);
    }
  }

  // RESET_STREAM from the client: the rest of what it was sending will not
  // come.
  void onReset(Stream& st, uint64_t nowMs) {
    if (dead_) return;
    now_ = nowMs;
    if (st.kind == Stream::Kind::Request) {
      if (st.stopped) {  // it was told to
        st.stopped = false;
        stopped_--;
      }
      if (st.remoteClosed) return;
      if (!calm_.gaveUp(st.since, now_)) return connectionError(kExcessiveLoad);
      st.read = Stream::Read::Off;
      // The request can never be complete, so there is nothing to answer.
      if (!st.ended) cutOurSide(st, kRequestCancelled);
      leave(st);
      return;
    }
    if (critical(st)) connectionError(kClosedCriticalStream);
  }

  // STOP_SENDING from the client: it does not want the response (any more).
  // The transport answers it with RESET_STREAM by itself.
  void onStopSending(Stream& st, uint64_t nowMs) {
    if (dead_) return;
    now_ = nowMs;
    if (st.kind == Stream::Kind::OurControl || st.kind == Stream::Kind::OurDecoder) {
      return connectionError(kClosedCriticalStream);
    }
    if (st.kind != Stream::Kind::Request || st.cut || st.finSent) return;
    if (!calm_.gaveUp(st.since, now_)) return connectionError(kExcessiveLoad);
    cutOff(st);
    givenUp(st);
    // A request that is still arriving has nobody to go to either.
    if (!st.remoteClosed) {
      st.read = Stream::Read::Off;
      leave(st);
      stop(st, kNoError);
    }
  }

  // Bytes of the stream the client has: `n` more, in order.
  void onAcked(Stream& st, uint64_t n) {
    acked_ += n;
    while (n != 0 && st.first != nullptr) {
      Chunk* c = st.first;
      const uint64_t in = std::min<uint64_t>(n, c->size - st.firstAcked);
      st.firstAcked += static_cast<uint32_t>(in);
      n -= in;
      // A chunk that may still be written to, or read from, stays.
      if (st.firstAcked < c->size || c == st.cur) break;
      dropFirst(st);
    }
  }

  // The client opened the stream's window.
  void onWindow(Stream& st) {
    if (!st.blocked) return;
    st.blocked = false;
    shutOff_ -= st.unsent;
    if (hasOutput(st)) ready(st);
  }

  // QUIC is done with the stream, in both directions. `st` is not to be used
  // again.
  void onClosed(Stream& st) {
    if (critical(st) && !dead_) connectionError(kClosedCriticalStream);
    unready(st);
    if (st.kind == Stream::Kind::Request) {
      requests_--;
      if (st.stopped) stopped_--;
      leave(st);
      givenUp(st);  // reset from both sides (one the host has ended is not its own any more)
    }
    if (&st == control_) control_ = nullptr;
    if (&st == decoder_) decoder_ = nullptr;
    unlive(st);
    st.gone = true;
    if (st.events == 0) recycle(st);
  }

  // ---- the transport's calls: what to send ----

  // The stream whose bytes go next: the server's own streams first, then by
  // urgency; of the same urgency, those that are of no use in part one after
  // the other in the order they were asked for, those that are in turns (RFC
  // 9218 10). Where there are both kinds they alternate, so that neither a
  // long response of the one nor an endless one of the other keeps the rest
  // from starting. Null: nothing is waiting.
  Stream* next() const {
    if (readyMask_ == 0) return nullptr;
    unsigned at = static_cast<unsigned>(std::countr_zero(readyMask_));
    if ((at & 1) != 0 && (readyMask_ >> (at + 1) & 1) != 0 && (sharedTurn_ >> (at >> 1) & 1) != 0) at++;
    return ready_[at].head;
  }
  // Bytes waiting to be sent, on all streams together; and the part of them
  // that is not waiting for the client to open a stream's window again - which
  // it may never do, for a download it has paused.
  uint64_t waiting() const { return waiting_; }
  uint64_t sendable() const { return waiting_ - shutOff_; }

  // Its bytes, at most `max` spans and no more than `most` bytes' worth of
  // them (a packet holds that; the last span may go past it). `fin`: they are
  // the stream's last.
  size_t peek(const Stream& st, Span* out, size_t max, size_t most, bool& fin) const {
    size_t count = 0;
    size_t bytes = 0;
    Chunk* c = st.cur;
    uint32_t off = st.curOff;
    while (c != nullptr && count < max && bytes < most) {
      if (off < c->size) {
        out[count].data = reinterpret_cast<const uint8_t*>(c->data()) + off;
        out[count].size = c->size - off;
        bytes += out[count].size;
        count++;
      }
      c = c->next;
      off = 0;
    }
    fin = st.ended && bytes == st.unsent;
    return count;
  }

  // The transport took `n` bytes of it, and its FIN when `fin`.
  void wrote(Stream& st, uint64_t n, bool fin) {
    st.unsent -= n;
    waiting_ -= n;
    while (n != 0) {
      const uint64_t in = std::min<uint64_t>(n, st.cur->size - st.curOff);
      st.curOff += static_cast<uint32_t>(in);
      n -= in;
      if (st.curOff == st.cur->size && st.cur->next != nullptr) {
        st.cur = st.cur->next;
        st.curOff = 0;
      } else if (n != 0) {
        break;  // (never: the transport takes no more than it was shown)
      }
    }
    if (fin) st.finSent = true;
    if (st.kind == Stream::Kind::Request) {
      if (st.incremental) sharedTurn_ &= ~(1u << st.urgency);
      else sharedTurn_ |= 1u << st.urgency;
    }
    if (!hasOutput(st)) {
      unready(st);
    } else if (st.incremental) {  // its turn is over: the next of its kind goes
      unready(st);
      ready(st);
    }
    if (st.wantDrain && !st.drainDue && st.user != nullptr && st.unsent < kDrainMark) {
      st.drainDue = true;
      event(st, Event::kWritable);
    }
  }

  // Its window is spent: it waits for onWindow().
  void waits(Stream& st) {
    if (!st.blocked) {
      st.blocked = true;
      shutOff_ += st.unsent;
    }
    unready(st);
  }

  // The transport will take no more of it (it was reset underneath).
  void shut(Stream& st) { cutOff(st); }

  // ---- the response side (called by the host) ----

  // The response head, and all of the body when there is no more to come:
  // `section` is a complete QPACK field section. With `end`, here and below,
  // the host is done with the request - also when the client gave it up in the
  // meantime, and the host has yet to hear of it: it is then not told.
  void sendHeaders(Stream& st, std::string_view section, bool end) {
    if (st.cut || st.ended) {
      if (end) release(st);
      return;
    }
    char head[1 + 8];
    char* w = putVarint(head, kFrameHeaders);
    w = putVarint(w, section.size());
    room(st, static_cast<size_t>(w - head) + section.size());
    append(st, head, static_cast<size_t>(w - head));
    append(st, section.data(), section.size());
    if (end) answered(st);
    ready(st);
    if (end) release(st);
  }

  // Head and body of a whole response, in one piece.
  void respond(Stream& st, std::string_view section, const char* body, size_t bodyLen) {
    if (st.cut || st.ended) return release(st);
    char head[1 + 8];
    char* w = putVarint(head, kFrameHeaders);
    w = putVarint(w, section.size());
    char data[1 + 8];
    char* d = data;
    if (bodyLen != 0) {
      d = putVarint(data, kFrameData);
      d = putVarint(d, bodyLen);
    }
    room(st, static_cast<size_t>(w - head) + section.size() + static_cast<size_t>(d - data) + bodyLen);
    append(st, head, static_cast<size_t>(w - head));
    append(st, section.data(), section.size());
    if (bodyLen != 0) {
      append(st, data, static_cast<size_t>(d - data));
      append(st, body, bodyLen);
    }
    answered(st);
    ready(st);
    release(st);
  }

  // Response body bytes. Returns how many of the stream's bytes are waiting
  // to be sent. After a call with `end` the host does not touch `st` again.
  uint64_t sendData(Stream& st, const char* data, size_t len, bool end) {
    if (st.cut || st.ended) {
      if (end) release(st);
      return 0;
    }
    if (len != 0) {
      char head[1 + 8];
      char* w = putVarint(head, kFrameData);
      w = putVarint(w, len);
      room(st, static_cast<size_t>(w - head) + len);
      append(st, head, static_cast<size_t>(w - head));
      append(st, data, len);
    }
    if (end) answered(st);
    ready(st);
    if (end) release(st);
    return st.unsent;
  }

  // One message of a call, with its prefix, as one DATA frame. As sendData.
  uint64_t sendMessage(Stream& st, bool compressed, const char* data, size_t len) {
    if (st.cut || st.ended) return 0;
    char head[1 + 8 + grpc::kPrefix];
    char* w = putVarint(head, kFrameData);
    w = putVarint(w, grpc::kPrefix + len);
    grpc::putPrefix(w, compressed, static_cast<uint32_t>(len));
    w += grpc::kPrefix;
    room(st, static_cast<size_t>(w - head) + len);
    append(st, head, static_cast<size_t>(w - head));
    if (len != 0) append(st, data, len);
    ready(st);
    return st.unsent;
  }

  // As h2::Session: what a streamed call has sent, whole messages; whether
  // that was the last of it, and whether it stopped in the middle of one.
  void take(Stream& st, std::string& out) {
    out.clear();
    if (st.complete == 0) return;
    const size_t n = st.complete;
    if (n == st.body.size()) {
      out.swap(st.body);
      st.body.clear();
    } else {
      out.assign(st.body, 0, n);
      st.body.erase(0, n);
    }
    st.complete = 0;
    untaken_ -= n;
    countBody(st);
    creditStreamed(st);
    creditConnection(/*shed=*/false);
  }
  static bool drained(const Stream& st) { return (st.remoteClosed || st.cut) && st.complete == 0; }
  static bool truncated(const Stream& st) { return st.remoteClosed && st.body.size() != st.complete; }

  // As for HTTP/2: the host keeps the request past dispatch(), and is done
  // with it.
  void hold(Stream& st, void* held) {
    if (st.user == nullptr && held != nullptr) held_++;
    st.user = held;
  }
  void release(Stream& st) {
    if (st.user != nullptr) {
      st.user = nullptr;
      if (held_ > 0) held_--;
    }
    st.wantDrain = false;
  }

  // The host's object of every request it holds: also of one whose stream is
  // closed and which it has yet to be told of.
  template <typename Fn>
  void forEachHeld(Fn&& fn) const {
    for (const Stream* st = live_; st != nullptr; st = st->liveNext) {
      if (st->user != nullptr) fn(st->user);
    }
    for (const Event& e : events_) {
      if (e.st != nullptr && e.st->gone && e.st->user != nullptr && e.kind == Event::kAborted) fn(e.st->user);
    }
  }
  // The host has let go of all of them, by closing the connection.
  void forgetHeld() {
    for (Stream* st = live_; st != nullptr; st = st->liveNext) st->user = nullptr;
    for (const Event& e : events_) {
      if (e.st != nullptr) e.st->user = nullptr;
    }
    held_ = 0;
  }

  // The host's response can never complete: the client sees a stream that was
  // cut off, not one that ended.
  void reset(Stream& st, uint64_t code) {
    release(st);
    unwanted(st);
    if (st.cut || st.finSent) return;
    cutOff(st);
    transport_.reset(transport_.user, st.id, code);
  }

  // Tell the client to open no more requests on this connection: what is in
  // flight completes, what it sends after this is refused so that it can go
  // elsewhere (5.2).
  void goaway() {
    if (goawaySent_ || dead_) return;
    if (control_ == nullptr) {  // still shaking hands: said as soon as it can be (start)
      goawayDue_ = true;
      return;
    }
    goawaySent_ = true;
    goawayAt_ = lastRequest_ < 0 ? 0 : lastRequest_ + 4;
    char b[1 + 1 + 8];
    char* w = putVarint(b, kFrameGoaway);
    w = putVarint(w, varintSize(static_cast<uint64_t>(goawayAt_)));
    w = putVarint(w, static_cast<uint64_t>(goawayAt_));
    append(*control_, b, static_cast<size_t>(w - b));
    ready(*control_);
  }
  bool goawaySent() const { return goawaySent_; }

  // The connection is going away: nothing more is read, sent or reported.
  void abandon() { dead_ = true; }

  // The host is done with the connection and has let go of its requests
  // (forgetHeld). What it has answered in full still goes to the client; what
  // it has not is given up, and the client told which of those requests were
  // never looked at (4.1.1). Nothing is reported any more.
  void part() {
    if (parted_ || dead_) return;
    parted_ = true;
    goaway();
    for (Stream* st = live_; st != nullptr;) {
      Stream* const older = st->liveNext;
      if (st->kind == Stream::Kind::Request && !st->ended) cancel(*st, st->dispatched ? kRequestCancelled : kRequestRejected);
      st = older;
    }
  }
  // Whether complete answers are still on their way: the client has not
  // acknowledged all of each.
  bool answering() const {
    for (const Stream* st = live_; st != nullptr; st = st->liveNext) {
      if (st->kind == Stream::Kind::Request && st->ended && !st->cut) return true;
    }
    return false;
  }

  // As h2::Session::turn.
  bool waitsForTurn() const { return turns_.waiting() || shedDue_; }
  void turn(uint64_t nowMs) {
    if (dead_) return;
    now_ = std::max(now_, nowMs);
    if (turns_.again(/*late=*/true)) creditWaiting();
    if (shedDue_) {
      shedDue_ = false;
      creditConnection();
    }
  }

  // Requests that have been arriving for longer than `budgetMs`, however
  // steadily, are answered 408 and read no further: a client can keep the
  // connection itself alive for as long as it likes. One that then does not
  // end the stream for as long again has the connection closed (error()): the
  // transport can be holding a window's worth of its bytes. Of a call whose
  // messages are taken as they come it is each message that is held to it
  // (h2::Session::expire). True when there is something to send.
  bool expire(uint64_t nowMs, uint64_t budgetMs) {
    if (unfinished_ + stopped_ == 0 || dead_) return false;
    now_ = std::max(now_, nowMs);
    bool any = false;
    for (Stream* st = live_; st != nullptr && !dead_;) {
      Stream* const older = st->liveNext;
      if (st->kind == Stream::Kind::Request && st->streamed && !st->stopped) {
        if (st->begun != 0 && !st->remoteClosed && now_ - st->begun > budgetMs && st->credit < local_.streamWindow && credit_ < local_.connectionWindow) {
          cancel(*st, kRequestCancelled);
          any = true;
        }
      } else if (st->kind == Stream::Kind::Request && now_ - st->openedAt > budgetMs) {
        if (st->stopped) {
          connectionError(kExcessiveLoad);
        } else if (!st->remoteClosed) {
          refuse(*st, 408);
          any = true;
        }
      }
      st = older;
    }
    return any;
  }

  // ---- what a session is doing, for the server's timeouts and budgets ----

  size_t held() const { return held_; }
  size_t streamCount() const { return streams_; }
  // Requests that are not over: arriving, held, or their answers not yet
  // with the client.
  size_t requests() const { return requests_; }
  // Response bytes a client has asked for and not taken: waiting to be sent,
  // or sent and not acknowledged.
  uint64_t owed() const { return written_ - acked_; }
  // Moves whenever the client acknowledges some of them.
  uint64_t taken() const { return acked_; }
  // What requests hold that the host does not have yet: their heads, and the
  // room set aside for their bodies; and all the session holds in buffers for
  // its peer.
  size_t arriving() const { return reserved_ + holdBytes_ + headsHeld_; }
  // As h2::Session: of the bodies, by content, what is for the client to complete.
  size_t unfinished() const { return buffered_; }
  size_t memory() const { return arriving() + chunkBytes_ + qpack_.memory(); }
  // Moves with every byte the client sends on a stream.
  uint64_t received() const { return received_; }

 private:
  // One thing the host is to be told (deliver()).
  struct Event {
    enum Kind : uint8_t { kRequest, kAborted, kWritable, kReadable };
    Stream* st;
    Kind kind;
  };
  void event(Stream& st, Event::Kind kind) {
    st.events++;  // (at most one of each kind is ever due)
    events_.push_back(Event{&st, kind});
  }

  bool keptBack(const Stream& st) const {
    const Hold hold = host_.waits(host_.user);
    if (hold != Hold::Behind) return hold == Hold::All;
    // The urgency of the most urgent response there is to send. (With none, 15:
    // everything goes ahead of it.)
    const unsigned first = static_cast<unsigned>(std::countr_zero(readyMask_ & ~1u) - 1) >> 1;
    if (st.urgency < first) return false;
    return !(st.incremental && st.urgency == first && sending_ < kShare);
  }

  // The host is to hear that a request it holds is over: once, however many
  // ways it is over in. (One it does not hold yet is never handed to it.)
  void givenUp(Stream& st) {
    if (st.user == nullptr || st.abortDue) return;
    st.abortDue = true;
    event(st, Event::kAborted);
  }
  // The host loses a request it holds.
  void abortHeld(Stream& st) {
    void* const held = st.user;
    if (held == nullptr) return;
    st.user = nullptr;
    st.wantDrain = false;
    if (held_ > 0) held_--;
    if (host_.aborted) host_.aborted(host_.user, held);
  }

  static bool critical(const Stream& st) {
    return st.kind == Stream::Kind::Control || st.kind == Stream::Kind::Encoder ||
           st.kind == Stream::Kind::Decoder || st.kind == Stream::Kind::OurControl ||
           st.kind == Stream::Kind::OurDecoder;
  }

  // An error that ends the connection. The transport reads error() when its
  // call returns and closes with it.
  void connectionError(uint64_t code) {
    if (dead_) return;
    error_ = code;
    dead_ = true;
  }

  // ---- a request ----

  void onRequestData(Stream& st, const uint8_t* p, size_t n, bool fin) {
    const uint8_t* const end = p + n;
    st.credit += n;
    if (st.arriving) turns_.came(st.id, n, now_);
    while (p < end) {
      switch (st.read) {
        case Stream::Read::Frame: {
          uint64_t type, length;
          if (!frameHeader(st, p, end, type, length)) break;  // p == end: the rest comes later
          if (!requestFrame(st, type, length)) return;
          break;
        }
        case Stream::Read::Headers: {
          const size_t have = static_cast<size_t>(end - p);
          if (st.hold.empty() && have >= st.left) {
            const size_t take = static_cast<size_t>(st.left);
            st.left = 0;
            st.read = Stream::Read::Frame;
            if (!section(st, p, take)) return;
            p += take;
            break;
          }
          const size_t take = std::min<size_t>(have, static_cast<size_t>(st.left));
          holdBytes_ += take;
          st.hold.append(reinterpret_cast<const char*>(p), take);
          p += take;
          st.left -= take;
          if (st.left == 0) {
            holdBytes_ -= st.hold.size();
            std::string whole;
            whole.swap(st.hold);
            st.read = Stream::Read::Frame;
            if (!section(st, reinterpret_cast<const uint8_t*>(whole.data()), whole.size())) return;
          }
          break;
        }
        case Stream::Read::Data: {
          const size_t take = std::min<size_t>(static_cast<size_t>(end - p), static_cast<size_t>(st.left));
          if (!st.streamed) {
            if (st.body.size() + take > bodyLimit(st)) return refuseBody(st, st.body.size() + take - (st.call ? grpc::kPrefix : 0));
            body(st, p, take);
            // (One that is too long is not waited for: its length comes first.)
            if (st.call && st.body.size() >= grpc::kPrefix) {
              if (const uint32_t length = grpc::messageLength(st.body.data()); length > local_.grpcMaxMessage) return refuseBody(st, length);
            }
          } else if (st.tooLong == 0) {
            body(st, p, take);
          } else {
            st.came += take;  // (read past: nothing more of it is wanted, and the host knows)
          }
          p += take;
          st.left -= take;
          if (st.left == 0) st.read = Stream::Read::Frame;
          break;
        }
        case Stream::Read::Skip: {
          const uint64_t take = std::min<uint64_t>(static_cast<uint64_t>(end - p), st.left);
          p += take;
          st.left -= take;
          if (st.left == 0) st.read = Stream::Read::Frame;
          break;
        }
        default:
          return;  // given up: what still comes is of no interest
      }
    }
    if (st.streamed) [[unlikely]] callBytes(st);
    if (fin) return requestEnd(st);
    if (st.expectContinue && !st.continued && st.headSeen) {  // it waits to be told to send the body
      st.continued = true;
      std::string block;
      qpack::encodePrefix(block);
      qpack::encodeStatus(block, 100);
      sendHeaders(st, block, /*end=*/false);
    }
    credit(st);
  }

  // The response is complete.
  void answered(Stream& st) {
    st.ended = true;
    if (st.dispatched) calm_.answered();
    unwanted(st);
  }
  // The host is done with a request, and takes no more of it. A call whose
  // messages are taken as they come may still be arriving: the client is told
  // to stop (4.1), and what there is that nobody took is let go of.
  void unwanted(Stream& st) {
    if (!st.streamed) return;
    if (!st.remoteClosed) {
      st.read = Stream::Read::Off;
      leave(st);
      stop(st, kNoError);
    } else {
      discard(st);
    }
    creditConnection(/*shed=*/false);
  }

  // ---- calls whose messages the host takes as they come (h2::Session says
  // why each of these is as it is) ----

  void callBytes(Stream& st) {
    if (st.tooLong != 0) return;
    const size_t had = st.complete;
    const bool fits = grpc::advance(st.body, st.complete, local_.grpcMaxMessage, st.tooLong);
    if (st.complete != had) {
      less(st, st.complete - had);
      untaken_ += st.complete - had;
      turns_.pass(st.id);
    }
    if (!fits) {
      less(st, st.body.size() - st.complete);
      st.body.resize(st.complete);
      readable(st);
    }
    if (st.body.size() == st.complete) st.begun = 0;
    else if (st.begun == 0 || st.complete != had) st.begun = std::max<uint64_t>(now_, 1);
    if (had == 0 && st.complete != 0) readable(st);
  }
  void readable(Stream& st) {
    if (st.readDue) return;
    st.readDue = true;
    event(st, Event::kReadable);
  }
  void creditStreamed(Stream& st) {
    if (st.remoteClosed || st.cut || st.tooLong != 0 || st.credit <= st.complete) return;
    const uint64_t due = st.credit - st.complete;
    if (due < creditStep_ || !turns_.give(st.id, due, buffered_, now_)) return;
    transport_.creditStream(transport_.user, st.id, due);
    st.credit -= due;
    if (st.begun != 0) st.begun = std::max<uint64_t>(now_, 1);
  }
  // What a request has used of its window is given back, unless others have
  // their turn (Turns). (Before its head is in, or behind a body that is not
  // wanted, nobody has one.)
  void credit(Stream& st) {
    if (st.streamed) return creditStreamed(st);
    if (st.credit < creditStep_) return;
    if (st.arriving && !turns_.give(st.id, st.credit, buffered_, now_)) return;
    transport_.creditStream(transport_.user, st.id, st.credit);
    st.credit = 0;
  }
  MORO_NOINLINE void creditWaiting() {
    std::vector<Stream*> waiting;
    for (Stream* st = live_; st != nullptr; st = st->liveNext) {
      if (st->arriving) waiting.push_back(st);
    }
    std::sort(waiting.begin(), waiting.end(), [](const Stream* a, const Stream* b) { return a->id < b->id; });
    for (Stream* st : waiting) credit(*st);
  }

  // Type and length of the next frame. False when they are not all there: the
  // bytes are kept.
  static bool frameHeader(Stream& st, const uint8_t*& p, const uint8_t* end, uint64_t& type, uint64_t& length) {
    if (st.partLen == 0) {
      const uint8_t* q = p;
      if (getVarint(q, end, type) && getVarint(q, end, length)) {
        p = q;
        return true;
      }
    }
    // Two integers of eight bytes each at the most: `part` holds them.
    while (p < end) {
      st.part[st.partLen++] = *p++;
      const uint8_t* q = st.part;
      const uint8_t* const e = st.part + st.partLen;
      if (getVarint(q, e, type) && getVarint(q, e, length)) {
        st.partLen = 0;
        return true;
      }
    }
    return false;
  }

  // A frame on a request stream begins. False: the stream, or the connection,
  // is over.
  bool requestFrame(Stream& st, uint64_t type, uint64_t length) {
    switch (type) {
      case kFrameData:
        if (!st.headSeen || st.trailersSeen) {  // 4.1
          connectionError(kFrameUnexpected);
          return false;
        }
        st.left = length;
        if (length != 0) st.read = Stream::Read::Data;
        return true;
      case kFrameHeaders:
        if (st.trailersSeen) {
          connectionError(kFrameUnexpected);
          return false;
        }
        // The section is read whole. One that is longer than the fields we
        // take could ever be is refused by its length; the few bytes on top
        // are for what the encoding adds.
        if (length > static_cast<uint64_t>(local_.maxHeaderListSize) + 4096) {
          refuse(st, 431);
          return false;
        }
        st.left = length;
        st.read = Stream::Read::Headers;
        // An empty payload is not a field section (it has no prefix), and
        // there will be no byte of it to find that out with.
        if (length == 0) {
          connectionError(qpack::kDecompressionFailed);
          return false;
        }
        return true;
      case kFrameCancelPush:
      case kFrameSettings:
      case kFramePushPromise:
      case kFrameGoaway:
      case kFrameMaxPushId:
      case kFramePriorityUpdate:
      case kFramePriorityUpdatePush:
        connectionError(kFrameUnexpected);
        return false;
      default:
        if (isHttp2Frame(type)) {
          connectionError(kFrameUnexpected);
          return false;
        }
        st.left = length;  // unknown: read past, whatever its length (9)
        if (length != 0) st.read = Stream::Read::Skip;
        return true;
    }
  }

  // A complete field section: the request's head, or its trailers. False: the
  // stream, or the connection, is over.
  bool section(Stream& st, const uint8_t* p, size_t n) {
    bool usedTable = false;
    if (st.headSeen) {
      st.trailersSeen = true;
      bool fine = true;
      size_t size = 0;
      // (Bounded as a head is, by what it decodes to: a byte can stand for
      // four thousand.)
      if (!qpack_.decode(p, n, usedTable, [&](std::string_view name, std::string_view value) {
            size += name.size() + value.size() + 32;
            fine = fine && size <= local_.maxHeaderListSize && HeadReader::trailerField(name, value);
          })) {
        connectionError(qpack::kDecompressionFailed);
        return false;
      }
      if (usedTable) qpack_.acknowledge(static_cast<uint64_t>(st.id));
      if (size > local_.maxHeaderListSize) {
        refuse(st, 431);
        return false;
      }
      if (!fine) return malformed(st);
      return true;
    }
    st.headSeen = true;
    HeadReader::Reading rq;
    rq.st = &st;
    if (!qpack_.decode(p, n, usedTable, [&](std::string_view name, std::string_view value) {
          head_.field(rq, name, value);
          if (name.size() == 8 && name == "priority") priority(st, value);
        })) {
      connectionError(qpack::kDecompressionFailed);
      return false;
    }
    if (usedTable) qpack_.acknowledge(static_cast<uint64_t>(st.id));
    if (const int verdict = head_.finish(st, rq); verdict != 0) {
      if (verdict == HeadReader::kMalformedHead) return malformed(st);
      refuse(st, verdict);
      return false;
    }
    if (local_.grpcMaxMessage != 0) {
      st.call = grpc::isCall(st.method, st.headers);
      if (st.call && host_.streams != nullptr) st.streamed = host_.streams(host_.user, st);
      if (!st.streamed && st.declared > 0 && static_cast<uint64_t>(st.declared) > bodyLimit(st)) {
        refuseBody(st, static_cast<uint64_t>(st.declared) - std::min<uint64_t>(static_cast<uint64_t>(st.declared), st.call ? grpc::kPrefix : 0));
        return false;
      }
    }
    st.headHeld = st.headers.retained() + st.path.capacity() + st.query.capacity();
    headsHeld_ += st.headHeld;
    st.arriving = true;
    turns_.began();
    turns_.came(st.id, st.credit, now_);  // (its head is in the window too)
    // Room for a small declared body at once; a larger one waits for part of
    // it to arrive (body()).
    if (st.declared > 0 && !st.streamed && static_cast<uint64_t>(st.declared) <= kReserveAtOnce) {
      st.body.reserve(static_cast<size_t>(st.declared));
      countBody(st);
    }
    if (st.streamed) event(st, Event::kRequest);
    return true;
  }

  // The client has finished the stream.
  void requestEnd(Stream& st) {
    if (st.read == Stream::Read::Off) return;
    // Inside a frame, or inside the header of one (7.1).
    if (st.read != Stream::Read::Frame || st.partLen != 0) return connectionError(kFrameError);
    if (!st.headSeen) return cancel(st, kRequestIncomplete);  // 4.1
    st.read = Stream::Read::Off;
    whole(st);
    if (st.declared >= 0 && static_cast<uint64_t>(st.declared) != st.came) {
      malformed(st);  // 4.1.2: the lengths must agree
      return;
    }
    if (st.streamed) return readable(st);
    event(st, Event::kRequest);
  }

  // Payload of a DATA frame. The rules for making room are the ones the
  // HTTP/2 session keeps (http2.h, dataBody and roomFor, says why): a declared
  // length is only a claim until a sixteenth of it has arrived, and room is
  // set aside for claims only while the session is within its bound.
  void body(Stream& st, const uint8_t* p, size_t n) {
    const size_t need = st.body.size() + n;
    if (need > st.body.capacity() ||
        (st.declared > 0 && !st.streamed && static_cast<size_t>(st.declared) > st.body.capacity() &&
         need >= static_cast<size_t>(st.declared) / kReserveShare)) {
      const size_t cap = st.body.capacity();
      size_t target = need > cap && need >= kGrowFrom ? std::bit_ceil(std::max(need, cap + 1)) : 0;
      size_t whole = 0;
      if (st.call && st.body.size() - st.complete >= grpc::kPrefix) {
        const size_t length = grpc::messageLength(st.body.data() + st.complete);
        if (length <= local_.grpcMaxMessage) whole = st.complete + grpc::kPrefix + length;
      } else if (st.declared > 0 && !st.streamed && static_cast<uint64_t>(st.declared) <= bodyLimit(st)) {
        whole = static_cast<size_t>(st.declared);
      }
      if (whole >= need && need >= whole / kReserveShare && reserved_ - st.bodyHeld + whole <= maxBuffered()) target = whole;
      if (target > cap) st.body.reserve(target);
    }
    st.body.append(reinterpret_cast<const char*>(p), n);
    buffered_ += n;
    st.bodyIn += n;
    st.came += n;
    countBody(st);
  }
  void countBody(Stream& st) {
    if (st.body.capacity() == st.bodyHeld) return;
    reserved_ += st.body.capacity() - st.bodyHeld;
    st.bodyHeld = st.body.capacity();
  }

  // The head of a streamed call is the host's; what comes of its body stays
  // here until it is taken.
  void headGone(Stream& st) {
    headsHeld_ -= st.headHeld;
    st.headHeld = 0;
  }
  // What the request has brought is the host's from here on, or nobody's.
  void handOver(Stream& st) {
    reserved_ -= st.bodyHeld;
    buffered_ -= st.bodyIn;
    untaken_ -= st.complete;
    headsHeld_ -= st.headHeld;
    st.bodyHeld = st.bodyIn = st.complete = st.headHeld = 0;
    turns_.eased();
  }
  // Bytes of a call's body that are no longer for the client to complete.
  void less(Stream& st, size_t n) {
    buffered_ -= n;
    st.bodyIn -= n;
    turns_.eased();
  }
  // It will not reach the host: given back now, not when the client is done
  // with the stream, which can be never.
  void discard(Stream& st) {
    handOver(st);
    holdBytes_ -= st.hold.size();
    std::string().swap(st.hold);
    std::string().swap(st.body);
    std::string().swap(st.path);
    std::string().swap(st.query);
    HeaderList().swap(st.headers);
    st.headerCount = 0;
  }

  // Nothing more of the request is to come, or to be read.
  void whole(Stream& st) {
    st.remoteClosed = true;
    unfinished_--;
    if (!st.arriving) return;
    st.arriving = false;
    turns_.ended(st.id, st.credit);
  }
  // A request that is given up before it is whole, by either side: what it
  // brought is let go of, and the client's encoder learns that no field
  // section of it still to come will be read (RFC 9204 2.2.2.2).
  void leave(Stream& st) {
    if (st.remoteClosed) return;
    whole(st);
    qpack_.cancel(static_cast<uint64_t>(st.id));
    discard(st);
  }

  // Give the connection's window back what has been read - held back while
  // more request body is buffered than the session holds at once, or more is
  // whole and not taken (as h2::Session::creditConnection), that of requests
  // kept back from the host included. A connection whose window is spent that
  // way would never move again, so the newest of the requests the host does
  // not have are given up until the rest fit, and then of the calls it has.
  void creditConnection(bool shed = true) {
    if (dead_) return;
    if (turns_.again()) [[unlikely]] creditWaiting();
    if (credit_ == 0 || untaken_ > maxBuffered()) return;
    if (buffered_ > maxBuffered()) {
      if (credit_ < local_.connectionWindow / 2) return;
      if (!shed) {
        shedDue_ = true;
        return;
      }
      shedBuffered();
      if (buffered_ > maxBuffered()) return;
    }
    transport_.creditConnection(transport_.user, credit_);
    credit_ = 0;
  }
  size_t longestBody() const {
    return std::max(local_.maxBodySize, local_.grpcMaxMessage != 0 ? local_.grpcMaxMessage + grpc::kPrefix : 0);
  }
  size_t maxBuffered() const {
    return std::max<size_t>(2 * longestBody(), static_cast<size_t>(local_.connectionWindow) * 4);
  }
  // As in h2::Session.
  static HeadLimits headLimits(const Settings& s) {
    HeadLimits l = s;
    if (s.grpcMaxMessage != 0) l.maxBodySize = SIZE_MAX;
    return l;
  }
  size_t bodyLimit(const Stream& st) const {
    return st.call ? local_.grpcMaxMessage + grpc::kPrefix : local_.maxBodySize;
  }
  void shedBuffered() {
    for (const bool held : {false, true}) {
      for (Stream* st = live_; st != nullptr && buffered_ > maxBuffered();) {  // (the newest first)
        Stream* const older = st->liveNext;
        if (st->bodyIn != 0 && st->dispatched == held) cancel(*st, held ? kExcessiveLoad : kRequestRejected);
        st = older;
      }
    }
  }

  // ---- answers the session gives by itself ----

  // Both directions of a stream end here with `code`.
  void cancel(Stream& st, uint64_t code) {
    if (!st.remoteClosed) {
      stop(st, code);
      leave(st);
    } else if (!st.dispatched || st.streamed) {
      discard(st);
    }
    st.read = Stream::Read::Off;
    cutOurSide(st, code);
  }

  void cutOurSide(Stream& st, uint64_t code) {
    if (st.cut || st.finSent) return;
    cutOff(st);
    transport_.reset(transport_.user, st.id, code);
    givenUp(st);
  }
  // Nothing more of ours goes out on the stream.
  void cutOff(Stream& st) {
    st.cut = true;
    unready(st);
    waiting_ -= st.unsent;
    if (st.blocked) shutOff_ -= st.unsent;
    st.unsent = 0;
  }

  // 4.1.2: a stream error. It costs what a request the client gave up costs:
  // the server's work was for nothing either way.
  bool malformed(Stream& st) {
    if (calm(Calm::kCostReset)) cancel(st, kMessageError);
    return false;
  }

  // A request refused before it reaches the host (431, 413, 414, 408): a
  // response with no body, and the client is told to stop sending (4.1).
  void refuse(Stream& st, int status) {
    // (A call the host was given with its head, and what is wrong is in its
    // trailers: the answer is the host's to give, and may be on its way.)
    if (st.dispatched) return cancel(st, kExcessiveLoad);
    std::string block;
    qpack::encodePrefix(block);
    qpack::encodeStatus(block, status);
    qpack::encodeField(block, "content-length", "0");
    refuseWith(st, block);
  }
  // One whose body, or of a call whose message, is longer than it may be.
  void refuseBody(Stream& st, uint64_t size) {
    if (!st.call) return refuse(st, 413);
    std::string block;
    qpack::encodePrefix(block);
    qpack::encodeStatus(block, 200);
    qpack::encodeField(block, "content-type", "application/grpc");
    qpack::encodeField(block, "grpc-status", std::to_string(grpc::kResourceExhausted));
    qpack::encodeField(block, "grpc-message", grpc::tooLongText(size, local_.grpcMaxMessage));
    refuseWith(st, block);
  }
  void refuseWith(Stream& st, const std::string& block) {
    st.read = Stream::Read::Off;
    if (!st.remoteClosed) {
      leave(st);
      stop(st, kNoError);
    }
    sendHeaders(st, block, /*end=*/true);
  }
  // The rest of a request is not wanted. The client has to end the stream when
  // it is told so (RFC 9000 3.5), and until then the transport keeps what has
  // arrived of it out of order: see expire().
  void stop(Stream& st, uint64_t code) {
    transport_.stop(transport_.user, st.id, code);
    if (st.stopped) return;
    st.stopped = true;
    st.openedAt = now_;
    stopped_++;
  }

  // ---- unidirectional streams ----

  // The first bytes of a client's unidirectional stream: its type (6.2).
  void onTypeBytes(Stream& st, const uint8_t* p, size_t n, bool fin) {
    const uint8_t* const end = p + n;
    uint64_t type = 0;
    bool known = false;
    while (p < end && !known) {
      st.part[st.partLen++] = *p++;
      const uint8_t* q = st.part;
      known = getVarint(q, st.part + st.partLen, type);
    }
    if (!known) return;  // (a stream that ends before its type is complete is nothing: 6.2)
    st.partLen = 0;
    switch (type) {
      case kStreamControl:
        if (theirControl_) return connectionError(kStreamCreationError);
        theirControl_ = true;
        st.kind = Stream::Kind::Control;
        break;
      case kStreamEncoder:
        if (theirEncoder_) return connectionError(kStreamCreationError);
        theirEncoder_ = true;
        st.kind = Stream::Kind::Encoder;
        break;
      case kStreamDecoder:
        if (theirDecoder_) return connectionError(kStreamCreationError);
        theirDecoder_ = true;
        st.kind = Stream::Kind::Decoder;
        break;
      case kStreamPush:
        return connectionError(kStreamCreationError);  // only a server pushes (6.2.2)
      default:
        // Unknown, or one of the types reserved to mean nothing: not an error
        // (6.2.3). Its bytes are of no interest and are not asked for.
        st.kind = Stream::Kind::Ignored;
        transport_.stop(transport_.user, st.id, kStreamCreationError);
        return;
    }
    if (p < end || fin) onUniData(st, p, static_cast<size_t>(end - p), fin);
  }

  void onUniData(Stream& st, const uint8_t* p, size_t n, bool fin) {
    switch (st.kind) {
      case Stream::Kind::Control: onControl(st, p, n); break;
      case Stream::Kind::Encoder:
        if (n != 0) {
          if (const uint64_t code = qpack_.onEncoderStream(p, n); code != 0) return connectionError(code);
          // An instruction of one byte can have an entry of four thousand
          // copied. Encoders do so for a few short ones.
          if (const uint32_t pages = qpack_.copiedPages(); pages != 0 && !calm(pages)) return;
        }
        break;
      case Stream::Kind::Decoder:
        if (const uint64_t code = theirAcks_.feed(p, n); code != 0) return connectionError(code);
        break;
      default: return;
    }
    if (dead_) return;
    if (fin) return connectionError(kClosedCriticalStream);
    if (n != 0) transport_.creditStream(transport_.user, st.id, n);
  }

  void onControl(Stream& st, const uint8_t* p, size_t n) {
    const uint8_t* const end = p + n;
    while (p < end && !dead_) {
      switch (st.read) {
        case Stream::Read::Frame: {
          uint64_t type, length;
          if (!frameHeader(st, p, end, type, length)) break;
          controlFrame(st, type, length);
          break;
        }
        case Stream::Read::Payload: {
          const size_t take = std::min<size_t>(static_cast<size_t>(end - p), static_cast<size_t>(st.left));
          st.hold.append(reinterpret_cast<const char*>(p), take);
          p += take;
          st.left -= take;
          if (st.left == 0) {
            st.read = Stream::Read::Frame;
            controlPayload(st.frameType, reinterpret_cast<const uint8_t*>(st.hold.data()), st.hold.size());
            st.hold.clear();
          }
          break;
        }
        default: {  // Skip
          const uint64_t take = std::min<uint64_t>(static_cast<uint64_t>(end - p), st.left);
          p += take;
          st.left -= take;
          if (st.left == 0) st.read = Stream::Read::Frame;
          break;
        }
      }
    }
  }

  // A frame on the client's control stream begins. The ones that are read are
  // read whole, so their length is bounded: by what the frame can need, or
  // for SETTINGS and PRIORITY_UPDATE by more than any client sends.
  void controlFrame(Stream& st, uint64_t type, uint64_t length) {
    if (!settingsSeen_ && type != kFrameSettings) return connectionError(kMissingSettings);  // 6.2.1
    switch (type) {
      case kFrameSettings:
        if (settingsSeen_) return connectionError(kFrameUnexpected);  // 7.2.4
        settingsSeen_ = true;
        break;
      case kFramePriorityUpdate:
      case kFramePriorityUpdatePush:
        break;
      case kFrameCancelPush:
      case kFrameGoaway:
      case kFrameMaxPushId:
        if (length > 8 && length <= kMaxControlPayload) return connectionError(kFrameError);  // an id and nothing else (7.1)
        break;
      case kFrameData:
      case kFrameHeaders:
      case kFramePushPromise:
        return connectionError(kFrameUnexpected);
      default:
        if (isHttp2Frame(type)) return connectionError(kFrameUnexpected);
        st.left = length;  // unknown: read past, whatever its length
        if (length != 0) st.read = Stream::Read::Skip;
        return;
    }
    if (length > kMaxControlPayload) return connectionError(kExcessiveLoad);
    if (length == 0) return controlPayload(type, nullptr, 0);
    st.frameType = type;
    st.left = length;
    st.read = Stream::Read::Payload;
  }

  void controlPayload(uint64_t type, const uint8_t* p, size_t n) {
    const uint8_t* const end = p + n;
    if (type == kFrameSettings) return settings(p, end);
    // Each of the others begins with an id, and all but PRIORITY_UPDATE are
    // nothing else (7.1).
    uint64_t id;
    if (!getVarint(p, end, id)) return connectionError(kFrameError);
    if (type == kFramePriorityUpdate) return priorityUpdate(id, p, end);
    if (type == kFramePriorityUpdatePush) return connectionError(kIdError);  // no push was ever promised (RFC 9218 7.2)
    if (p != end) return connectionError(kFrameError);
    switch (type) {
      case kFrameCancelPush:
        return connectionError(kIdError);  // of a push that was never promised (7.2.3)
      case kFrameGoaway:
        // From a client: a push id, which may only come down (5.2, 7.2.6).
        if (theirGoaway_ != UINT64_MAX && id > theirGoaway_) return connectionError(kIdError);
        theirGoaway_ = id;
        return;
      case kFrameMaxPushId:
        if (maxPushSeen_ && id < maxPushId_) return connectionError(kIdError);  // 7.2.7
        maxPushSeen_ = true;
        maxPushId_ = id;
        return;
      default:
        return;
    }
  }

  // Nothing a client's settings say changes what this server sends: it uses
  // no dynamic table, and the section size is advice. They are read for the
  // errors in them (7.2.4).
  void settings(const uint8_t* p, const uint8_t* end) {
    std::vector<uint64_t> seen;
    while (p < end) {
      uint64_t id, value;
      if (!getVarint(p, end, id) || !getVarint(p, end, value)) return connectionError(kFrameError);
      if (id == 0x0 || (id >= 0x2 && id <= 0x5)) return connectionError(kSettingsError);  // reserved, HTTP/2's (7.2.4.1, 11.2.2)
      seen.push_back(id);
    }
    // The same one twice. Sorted: a frame may hold thousands.
    std::sort(seen.begin(), seen.end());
    if (std::adjacent_find(seen.begin(), seen.end()) != seen.end()) connectionError(kSettingsError);
  }

  // ---- priorities (RFC 9218) ----

  // A priority field value: a dictionary (RFC 8941 3.2) of which two keys
  // mean something, `u=0..7` and `i`. What is not understood is ignored, and
  // leaves the stream as it was (4).
  static void readPriority(std::string_view v, uint8_t& urgency, bool& incremental) {
    while (!v.empty()) {
      const size_t comma = v.find(',');
      std::string_view item = trimOWS(v.substr(0, comma));
      v = comma == std::string_view::npos ? std::string_view() : v.substr(comma + 1);
      if (const size_t semi = item.find(';'); semi != std::string_view::npos) item = trimOWS(item.substr(0, semi));
      if (item.size() == 3 && item[0] == 'u' && item[1] == '=' && item[2] >= '0' && item[2] <= '7') {
        urgency = static_cast<uint8_t>(item[2] - '0');
      } else if (item == "i" || item == "i=?1") {
        incremental = true;
      } else if (item == "i=?0") {
        incremental = false;
      }
    }
  }

  // The request's own `priority` field. One that is longer than any that means
  // something, or comes a third time, is not gone through; and a
  // PRIORITY_UPDATE that came before it has the last word (7).
  void priority(Stream& st, std::string_view value) {
    if (st.reprioritized || value.size() > kMaxPriority || st.priorities == 2) return;
    st.priorities++;
    readPriority(value, st.urgency, st.incremental);
  }

  void priorityUpdate(uint64_t id, const uint8_t* p, const uint8_t* end) {
    if ((id & 3) != 0) return connectionError(kIdError);  // not a request stream (7.2)
    // An update replaces what was said before, so what it leaves out goes
    // back to the default (7).
    uint8_t urgency = 3;
    bool incremental = false;
    const std::string_view value(reinterpret_cast<const char*>(p), static_cast<size_t>(end - p));
    if (value.size() > kMaxPriority) return;
    readPriority(value, urgency, incremental);
    Stream* st = static_cast<int64_t>(id) <= lastRequest_ ? transport_.find(transport_.user, static_cast<int64_t>(id)) : nullptr;
    if (st == nullptr) {
      // Ahead of its request, or after its end (the transport does not say
      // which): kept for it (7), the last few of them.
      for (size_t i = 0; i < early_.size(); i++) {
        if (early_[i].id != static_cast<int64_t>(id)) continue;
        early_.erase(early_.begin() + static_cast<std::ptrdiff_t>(i));
        break;
      }
      if (early_.size() == kMaxEarly) early_.erase(early_.begin());
      early_.push_back(Early{static_cast<int64_t>(id), urgency, incremental});
      return;
    }
    if (st->kind != Stream::Kind::Request) return;
    st->reprioritized = true;
    const bool was = st->queued;
    if (was) unready(*st);
    st->urgency = urgency;
    st->incremental = incremental;
    if (was) ready(*st);
  }
  MORO_NOINLINE void applyEarly(Stream& st) {
    for (size_t i = 0; i < early_.size(); i++) {
      if (early_[i].id != st.id) continue;
      st.reprioritized = true;
      st.urgency = early_[i].urgency;
      st.incremental = early_[i].incremental;
      early_.erase(early_.begin() + static_cast<std::ptrdiff_t>(i));
      return;
    }
  }

  // ---- what is waiting to be sent ----

  // Two lists for each urgency - of the responses that go one after the other,
  // by their stream's id, and of those that take turns - behind one for the
  // server's own streams. A bit says which of them has anything.
  struct List {
    Stream* head = nullptr;
    Stream* tail = nullptr;
  };
  static unsigned listOf(const Stream& st) {
    return st.kind == Stream::Kind::Request ? 1u + 2u * st.urgency + (st.incremental ? 1u : 0u) : 0u;
  }
  static bool hasOutput(const Stream& st) { return !st.cut && (st.unsent != 0 || (st.ended && !st.finSent)); }

  void ready(Stream& st) {
    if (st.queued || st.blocked || !hasOutput(st)) return;
    const unsigned at = listOf(st);
    List& l = ready_[at];
    st.queued = true;
    // Behind the last one; in a list that is kept by id, behind the last one
    // that was asked for before it - which is nearly always the same.
    Stream* before = l.tail;
    if ((at & 1) != 0) {
      while (before != nullptr && before->id > st.id) before = before->prev;
    }
    st.prev = before;
    st.next = before != nullptr ? before->next : l.head;
    if (st.prev != nullptr) st.prev->next = &st;
    else l.head = &st;
    if (st.next != nullptr) st.next->prev = &st;
    else l.tail = &st;
    readyMask_ |= 1u << at;
    sending_ += at != 0;
  }
  void unready(Stream& st) {
    if (!st.queued) return;
    const unsigned at = listOf(st);
    List& l = ready_[at];
    if (st.prev != nullptr) st.prev->next = st.next;
    else l.head = st.next;
    if (st.next != nullptr) st.next->prev = st.prev;
    else l.tail = st.prev;
    if (l.head == nullptr) readyMask_ &= ~(1u << at);
    sending_ -= at != 0;
    st.prev = st.next = nullptr;
    st.queued = false;
  }

  Stream* openOurs(Stream::Kind kind) {
    Stream* st = pool_.take();
    st->kind = kind;
    st->id = transport_.openUni(transport_.user, st);
    if (st->id < 0) {
      recycle(*st);
      return nullptr;
    }
    live(*st);
    return st;
  }

  void live(Stream& st) {
    streams_++;
    st.livePrev = nullptr;
    st.liveNext = live_;
    if (live_ != nullptr) live_->livePrev = &st;
    live_ = &st;
  }
  void unlive(Stream& st) {
    streams_--;
    if (st.livePrev != nullptr) st.livePrev->liveNext = st.liveNext;
    else live_ = st.liveNext;
    if (st.liveNext != nullptr) st.liveNext->livePrev = st.livePrev;
    st.livePrev = st.liveNext = nullptr;
  }

  // Room for `n` more bytes in one piece, ahead of the appends that fill it.
  void room(Stream& st, size_t n) {
    if (st.last != nullptr && st.last->room - st.last->size >= n) return;
    if (!st.inlineUsed && n <= Stream::kInline) {
      st.inlineUsed = true;
      link(st, new (st.store) Chunk{nullptr, 0, Stream::kInline});
      return;
    }
    // A little more than was asked for when it is a small piece of what may
    // be a stream of them.
    const size_t size = n > UINT32_MAX / 2 ? UINT32_MAX / 2 : std::max<size_t>(n, kChunk);
    void* mem = std::malloc(sizeof(Chunk) + size);
    if (mem == nullptr) std::abort();
    chunkBytes_ += sizeof(Chunk) + size;
    link(st, new (mem) Chunk{nullptr, 0, static_cast<uint32_t>(size)});
  }
  static void link(Stream& st, Chunk* c) {
    if (st.last != nullptr) st.last->next = c;
    else st.first = c;
    st.last = c;
    // Everything before it has been sent: the next byte to send is its first.
    if (st.cur == nullptr || (st.curOff == st.cur->size && st.cur->next == c)) {
      st.cur = c;
      st.curOff = 0;
    }
  }
  void append(Stream& st, const char* data, size_t n) {
    while (n != 0) {
      if (st.last == nullptr || st.last->size == st.last->room) room(st, n);
      Chunk* c = st.last;
      const size_t take = std::min<size_t>(n, c->room - c->size);
      std::memcpy(c->data() + c->size, data, take);
      c->size += static_cast<uint32_t>(take);
      data += take;
      n -= take;
      st.unsent += take;
      waiting_ += take;
      if (st.blocked) shutOff_ += take;
      written_ += take;
    }
  }
  void freeChunk(Stream& st, Chunk* c) {
    if (c == reinterpret_cast<Chunk*>(st.store)) {
      st.inlineUsed = false;
      return;
    }
    chunkBytes_ -= sizeof(Chunk) + c->room;
    std::free(c);
  }
  void dropFirst(Stream& st) {
    Chunk* c = st.first;
    st.first = c->next;
    if (st.first == nullptr) st.last = nullptr;
    st.firstAcked = 0;
    freeChunk(st, c);
  }

  // The stream is over: everything it holds is let go of and it goes back to
  // the pool with its buffers, for the next request.
  void recycle(Stream& st) {
    // What was written and never acknowledged will not be.
    uint64_t lost = 0;
    for (Chunk* c = st.first; c != nullptr;) {
      Chunk* const after = c->next;
      lost += c->size - (c == st.first ? st.firstAcked : 0);
      freeChunk(st, c);
      c = after;
    }
    acked_ += lost;
    waiting_ -= st.unsent;
    if (st.blocked) shutOff_ -= st.unsent;
    holdBytes_ -= st.kind == Stream::Kind::Request ? st.hold.size() : 0;
    release(st);
    handOver(st);  // (all of it is, by now)
    st.id = -1;
    st.kind = Stream::Kind::Request;
    st.read = Stream::Read::Frame;
    st.partLen = 0;
    st.urgency = 3;
    st.incremental = st.reprioritized = false;
    st.priorities = 0;
    st.headSeen = st.trailersSeen = st.remoteClosed = st.dispatched = false;
    st.ended = st.finSent = st.cut = st.stopped = st.blocked = st.gone = false;
    st.drainDue = st.abortDue = st.continued = false;
    st.call = st.streamed = st.readDue = st.arriving = false;
    st.tooLong = 0;
    st.begun = 0;
    st.came = 0;
    st.inlineUsed = false;
    st.events = 0;
    st.left = 0;
    st.frameType = 0;
    st.credit = 0;
    st.since = st.openedAt = 0;
    st.hold.clear();
    st.first = st.last = st.cur = nullptr;
    st.curOff = st.firstAcked = 0;
    st.unsent = 0;
    // The request (RequestHead).
    st.declared = -1;
    st.method = Method::OTHER;
    st.methodStr.clear();
    st.path.clear();
    st.query.clear();
    st.headerCount = 0;
    st.body.clear();
    // With the buffers of an ordinary request, not of the largest it had.
    for (std::string* b : {&st.body, &st.hold, &st.path, &st.query, &st.methodStr}) {
      if (b->capacity() > kKeepBuffer) std::string().swap(*b);
    }
    if (st.headers.retained() > kKeepBuffer) HeaderList().swap(st.headers);
    st.expectContinue = false;
    pool_.give(&st);
  }

  // As h2::Session::calm.
  bool calm(uint32_t cost) {
    if (calm_.spend(cost, now_)) return true;
    connectionError(kExcessiveLoad);
    return false;
  }

  static constexpr size_t kMaxPriority = 64;  // bytes of a priority field value that are looked at
  static constexpr size_t kMaxEarly = 16;     // PRIORITY_UPDATEs kept for requests that have not come yet
  static constexpr size_t kKeepBuffer = 8 * 1024;
  static constexpr size_t kMaxControlPayload = 16 * 1024;
  static constexpr size_t kReserveAtOnce = 64 * 1024;
  static constexpr size_t kReserveShare = 16;
  static constexpr size_t kGrowFrom = 16 * 1024;
  static constexpr uint64_t kCreditStep = 16 * 1024;  // a stream's window is given back in steps of this, or of half of it
  static constexpr size_t kShare = 6;                 // responses sent side by side to a client that is behind (keptBack)
  static constexpr size_t kMaxUnsaid = 64 * 1024;     // bytes for the client's encoder it has opened no window for
  static constexpr uint64_t kDrainMark = 64 * 1024;
  static constexpr size_t kChunk = 2048;

  const Settings local_;
  Host host_;
  Transport transport_;
  StreamPool& pool_;
  HeadReader head_;
  qpack::Decoder qpack_;
  qpack::DecoderStream theirAcks_;
  Calm calm_;
  Turns turns_;
  const uint64_t creditStep_;

  List ready_[17];
  uint32_t readyMask_ = 0;
  uint32_t sharedTurn_ = 0;    // by urgency: whose turn it is where both lists have something (next)
  struct Early {
    int64_t id;
    uint8_t urgency;
    bool incremental;
  };
  std::vector<Early> early_;   // the oldest first
  std::vector<Event> events_;

  Stream* live_ = nullptr;     // every stream there is
  Stream* control_ = nullptr;  // ours
  Stream* decoder_ = nullptr;  // ours

  bool theirControl_ = false, theirEncoder_ = false, theirDecoder_ = false;
  bool settingsSeen_ = false;
  bool maxPushSeen_ = false;
  bool goawaySent_ = false;
  bool goawayDue_ = false;
  bool parted_ = false;
  bool dead_ = false;
  bool shedDue_ = false;    // creditConnection
  uint64_t error_ = 0;
  uint64_t maxPushId_ = 0;
  uint64_t theirGoaway_ = UINT64_MAX;
  int64_t lastRequest_ = -1;
  int64_t goawayAt_ = 0;

  size_t streams_ = 0;
  size_t requests_ = 0;     // ...of them requests
  size_t unfinished_ = 0;   // ...and those that are still arriving
  size_t stopped_ = 0;      // ...and those the client was told to end
  size_t held_ = 0;
  uint64_t credit_ = 0;     // bytes read and not yet given back to the connection's window
  uint64_t received_ = 0;   // stream bytes the client has sent
  // Of requests the host does not have: still arriving, or kept back from it.
  size_t buffered_ = 0;     // bytes of their bodies (of a call the host has, those of the message that is not whole)
  size_t untaken_ = 0;      // whole messages of such calls that the host has not taken
  size_t reserved_ = 0;     // ...and the capacity set aside for those
  size_t headsHeld_ = 0;    // their heads, by storage
  size_t holdBytes_ = 0;    // HEADERS payloads still arriving
  size_t chunkBytes_ = 0;   // chunks allocated for responses
  uint64_t written_ = 0;    // response bytes given to streams
  uint64_t waiting_ = 0;    // ...and not yet taken by the transport
  uint64_t shutOff_ = 0;    // ...because the client has shut their stream's window
  size_t sending_ = 0;      // requests on the ready lists
  uint64_t acked_ = 0;      // ...and done with: acknowledged, or gone with their stream

  uint64_t now_ = 0;
};

}  // namespace h3
}  // namespace engine
}  // namespace moro
