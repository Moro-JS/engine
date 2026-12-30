// HTTP/2 (RFC 9113) for @morojs/engine: HPACK (RFC 7541) and the server side
// of one connection.
//
// A Session is a pure protocol machine, like the HTTP/1 parser and the TLS
// session beside it: bytes in (feed), bytes out (appended to out()), and
// three calls to its host - a request is complete, a request the host holds
// was reset by the peer, a stream it was told to wait on can take more data.
// It does no I/O and knows nothing of V8 or libuv, which is what lets the
// fuzzer and the unit tests drive it directly.
//
// What the host sees of a request is exactly what it sees of an HTTP/1
// request: a method, a path, a query string, a list of lowercased header
// lines and a body. Pseudo-header fields never reach it (":authority" does,
// as the Host header: in place of the value of a Host field that came with
// it, or as one when the request carried none), so an application
// cannot tell which protocol a request arrived on unless it asks.
//
// Scope, deliberately: a server, prior-knowledge cleartext or ALPN "h2". No
// server push (RFC 9113 deprecates it and browsers have removed it), no
// "Upgrade: h2c" (RFC 9113 removed it), and priorities are parsed and
// ignored (RFC 9113 5.3 deprecates the scheme; RFC 9218 priorities are
// advisory). CONNECT is refused.
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <deque>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "flat_map.h"
#include "grpc.h"
#include "hpack_encoder.h"
#include "hpack_tables.h"
#include "http_parser.h"
#include "intake.h"
#include "request_head.h"

namespace moro {
namespace engine {
namespace h2 {

inline constexpr std::string_view kPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// Frame types (RFC 9113 6).
enum : uint8_t {
  kData = 0,
  kHeaders = 1,
  kPriority = 2,
  kRstStream = 3,
  kSettings = 4,
  kPushPromise = 5,
  kPing = 6,
  kGoaway = 7,
  kWindowUpdate = 8,
  kContinuation = 9,
};

enum : uint8_t {
  kFlagEndStream = 0x1,
  kFlagAck = 0x1,
  kFlagEndHeaders = 0x4,
  kFlagPadded = 0x8,
  kFlagPriority = 0x20,
};

// Error codes (RFC 9113 7). The names carry a prefix because <winerror.h>
// claims NO_ERROR.
enum : uint32_t {
  kNoError = 0x0,
  kProtocolError = 0x1,
  kInternalError = 0x2,
  kFlowControlError = 0x3,
  kSettingsTimeout = 0x4,
  kStreamClosed = 0x5,
  kFrameSizeError = 0x6,
  kRefusedStream = 0x7,
  kCancel = 0x8,
  kCompressionError = 0x9,
  kConnectError = 0xa,
  kEnhanceYourCalm = 0xb,
  kInadequateSecurity = 0xc,
  kHttp11Required = 0xd,
};

enum : uint16_t {
  kSettingHeaderTableSize = 0x1,
  kSettingEnablePush = 0x2,
  kSettingMaxConcurrentStreams = 0x3,
  kSettingInitialWindowSize = 0x4,
  kSettingMaxFrameSize = 0x5,
  kSettingMaxHeaderListSize = 0x6,
};

inline constexpr uint32_t kDefaultWindow = 65535;
inline constexpr uint32_t kMaxWindow = 0x7fffffffu;
inline constexpr uint32_t kMinFrameSize = 16384;
inline constexpr uint32_t kMaxFrameSizeLimit = 16777215;

// ---------------------------------------------------------------------------
// HPACK: Huffman decoding
// ---------------------------------------------------------------------------

// The code of RFC 7541 Appendix B decoded four bits at a time. A state is an
// internal node of the code tree; since the shortest code is five bits, four
// input bits finish at most one symbol, so one table entry per (state,
// nibble) carries everything a step can do: the next state, the symbol it
// completed if any, and whether it ran into EOS.
class HuffmanDecoder {
 public:
  // Decodes `n` bytes into `out` (replacing its content). False when the
  // input holds the EOS symbol, or ends in padding that is not the leading
  // bits of EOS or is longer than seven bits (RFC 7541 5.2).
  //
  // A step completes at most one symbol, so 2n bytes hold any output. The
  // symbol is stored every step and the write position moves only when the
  // step completed one; a step into EOS is remembered and the walk goes on
  // (every entry's next state is a state), which leaves one test for the
  // whole string where there were four per byte.
  static bool decode(const uint8_t* p, size_t n, std::string& out) {
    const HuffmanDecoder& d = instance();
    out.resize(2 * n);
    char* const base = out.data();
    char* w = base;
    uint16_t state = 0;
    uint8_t seen = 0;
    for (size_t i = 0; i < n; i++) {
      const Step hi = d.step_[state][p[i] >> 4];
      *w = static_cast<char>(hi.symbol);
      w += hi.flags & kEmit;
      const Step lo = d.step_[hi.next][p[i] & 0x0f];
      *w = static_cast<char>(lo.symbol);
      w += lo.flags & kEmit;
      seen |= hi.flags | lo.flags;
      state = lo.next;
    }
    out.resize(static_cast<size_t>(w - base));
    return (seen & kFail) == 0 && d.accept_[state];
  }

 private:
  enum : uint8_t { kEmit = 1, kFail = 2 };
  struct Step {
    uint16_t next;
    uint8_t symbol;
    uint8_t flags;
  };
  static constexpr int kStates = 256;  // internal nodes of a 257-leaf binary tree

  static const HuffmanDecoder& instance() {
    static const HuffmanDecoder d;
    return d;
  }

  HuffmanDecoder() {
    // The code tree: child[b] is a node index, or -(symbol + 1) for a leaf.
    struct Node {
      int child[2] = {0, 0};
    };
    std::vector<Node> nodes(1);
    for (int sym = 0; sym <= 256; sym++) {
      const uint32_t code = kHuffman[sym].code;
      const int bits = kHuffman[sym].bits;
      int at = 0;
      for (int i = bits - 1; i >= 0; i--) {
        const int b = static_cast<int>((code >> i) & 1u);
        if (i == 0) {
          nodes[at].child[b] = -(sym + 1);
        } else {
          if (nodes[at].child[b] == 0) {
            nodes[at].child[b] = static_cast<int>(nodes.size());
            nodes.emplace_back();
          }
          at = nodes[at].child[b];
        }
      }
    }
    // nodes.size() is 256 for a complete code; each is a state.
    for (int s = 0; s < kStates; s++) {
      accept_[s] = false;
      for (int v = 0; v < 16; v++) {
        Step st{0, 0, 0};
        int at = s < static_cast<int>(nodes.size()) ? s : 0;
        for (int i = 3; i >= 0; i--) {
          const int next = nodes[at].child[(v >> i) & 1];
          if (next < 0) {
            const int sym = -next - 1;
            if (sym == 256) {
              st.flags |= kFail;
              break;
            }
            st.symbol = static_cast<uint8_t>(sym);
            st.flags |= kEmit;
            at = 0;
          } else {
            at = next;
          }
        }
        st.next = static_cast<uint16_t>(at);
        step_[s][v] = st;
      }
    }
    // Valid places to stop: the root, and up to seven 1-bits below it.
    int at = 0;
    accept_[0] = true;
    for (int depth = 1; depth <= 7; depth++) {
      const int next = nodes[at].child[1];
      if (next <= 0) break;
      at = next;
      accept_[at] = true;
    }
  }

  Step step_[kStates][16];
  bool accept_[kStates];
};

// ---------------------------------------------------------------------------
// HPACK: integers, strings, the decoder
// ---------------------------------------------------------------------------

// An integer with an N-bit prefix (RFC 7541 5.1). Values past 2^30 are
// refused: nothing HPACK carries is that large, and it keeps the arithmetic
// far from overflow.
inline bool decodeInt(const uint8_t*& p, const uint8_t* end, int prefixBits, uint32_t& out) {
  if (p >= end) return false;
  const uint32_t mask = (1u << prefixBits) - 1;
  uint32_t value = *p++ & mask;
  if (value < mask) {
    out = value;
    return true;
  }
  int shift = 0;
  for (;;) {
    if (p >= end || shift > 28) return false;
    const uint8_t b = *p++;
    // 64 bits for the sum: at shift 28 the seven bits reach past bit 31, and
    // a 32-bit sum would wrap to a small value instead of being refused.
    const uint64_t sum = value + (static_cast<uint64_t>(b & 0x7f) << shift);
    if (sum > (1u << 30)) return false;
    value = static_cast<uint32_t>(sum);
    if ((b & 0x80) == 0) break;
    shift += 7;
  }
  out = value;
  return true;
}

inline void encodeInt(std::string& out, int prefixBits, uint8_t high, uint32_t value) {
  const uint32_t mask = (1u << prefixBits) - 1;
  if (value < mask) {
    out.push_back(static_cast<char>(high | value));
    return;
  }
  out.push_back(static_cast<char>(high | mask));
  value -= mask;
  while (value >= 128) {
    out.push_back(static_cast<char>((value & 0x7f) | 0x80));
    value >>= 7;
  }
  out.push_back(static_cast<char>(value));
}

class HpackDecoder {
 public:
  // The largest dynamic table the peer's encoder may use: our
  // SETTINGS_HEADER_TABLE_SIZE. The table starts at the protocol default.
  void setMaxTableSize(uint32_t settingsMax) {
    settingsMax_ = settingsMax;
    if (maxSize_ > settingsMax_) resize(settingsMax_);
  }

  // Decodes one complete header block, calling sink(name, value) for each
  // field in order. The views are valid only during the call. Returns false
  // on any error, all of which are COMPRESSION_ERROR for the connection: the
  // table can no longer be trusted to match the peer's.
  template <typename Sink>
  bool decode(const uint8_t* p, size_t n, Sink&& sink) {
    const uint8_t* const end = p + n;
    bool sawField = false;
    while (p < end) {
      const uint8_t b = *p;
      if (b & 0x80) {  // indexed field
        uint32_t index;
        if (!decodeInt(p, end, 7, index)) return false;
        std::string_view name, value;
        if (!lookup(index, name, value)) return false;
        sink(name, value);
        sawField = true;
      } else if (b & 0x40) {  // literal, added to the table
        uint32_t index;
        if (!decodeInt(p, end, 6, index)) return false;
        std::string_view name, value;
        if (index != 0) {
          std::string_view unused;
          if (!lookup(index, name, unused)) return false;
        } else if (!readString(p, end, nameBuf_, name)) {
          return false;
        }
        if (!readString(p, end, valueBuf_, value)) return false;
        // Copied before the insert: an indexed name refers to an entry the
        // insert may evict.
        std::string ownName(name), ownValue(value);
        sink(std::string_view(ownName), std::string_view(ownValue));
        insert(std::move(ownName), std::move(ownValue));
        sawField = true;
      } else if (b & 0x20) {  // dynamic table size update
        if (sawField) return false;  // only at the start of a block (RFC 7541 4.2)
        uint32_t size;
        if (!decodeInt(p, end, 5, size)) return false;
        if (size > settingsMax_) return false;
        resize(size);
      } else {  // literal, not added (0000) or never indexed (0001)
        uint32_t index;
        if (!decodeInt(p, end, 4, index)) return false;
        std::string_view name, value;
        if (index != 0) {
          std::string_view unused;
          if (!lookup(index, name, unused)) return false;
        } else if (!readString(p, end, nameBuf_, name)) {
          return false;
        }
        if (!readString(p, end, valueBuf_, value)) return false;
        sink(name, value);
        sawField = true;
      }
    }
    return true;
  }

  size_t tableSize() const { return size_; }
  size_t tableEntries() const { return table_.size(); }

 private:
  struct Entry {
    std::string name;
    std::string value;
  };

  bool lookup(uint32_t index, std::string_view& name, std::string_view& value) const {
    if (index == 0) return false;
    if (index <= kStaticCount) {
      name = kStaticTable[index].name;
      value = kStaticTable[index].value;
      return true;
    }
    const size_t i = index - kStaticCount - 1;
    if (i >= table_.size()) return false;
    name = table_[i].name;
    value = table_[i].value;
    return true;
  }

  // A string literal (RFC 7541 5.2): a view of the input when it is plain,
  // of `scratch` when it had to be Huffman-decoded.
  static bool readString(const uint8_t*& p, const uint8_t* end, std::string& scratch,
                         std::string_view& out) {
    if (p >= end) return false;
    const bool huffman = (*p & 0x80) != 0;
    uint32_t len;
    if (!decodeInt(p, end, 7, len)) return false;
    if (len > static_cast<size_t>(end - p)) return false;
    if (huffman) {
      if (!HuffmanDecoder::decode(p, len, scratch)) return false;
      out = scratch;
    } else {
      out = std::string_view(reinterpret_cast<const char*>(p), len);
    }
    p += len;
    return true;
  }

  static size_t entrySize(const std::string& name, const std::string& value) {
    return name.size() + value.size() + 32;  // RFC 7541 4.1
  }

  void insert(std::string&& name, std::string&& value) {
    const size_t sz = entrySize(name, value);
    while (!table_.empty() && size_ + sz > maxSize_) evict();
    if (sz > maxSize_) return;  // larger than the table: it is emptied, nothing added
    size_ += sz;
    table_.push_front(Entry{std::move(name), std::move(value)});
  }

  void evict() {
    size_ -= entrySize(table_.back().name, table_.back().value);
    table_.pop_back();
  }

  void resize(uint32_t size) {
    maxSize_ = size;
    while (!table_.empty() && size_ > maxSize_) evict();
  }

  std::deque<Entry> table_;  // newest first: index 62 is table_[0]
  size_t size_ = 0;
  uint32_t maxSize_ = 4096;
  uint32_t settingsMax_ = 4096;
  std::string nameBuf_;
  std::string valueBuf_;
};

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

inline void putFrameHeader(char* h, size_t length, uint8_t type, uint8_t flags, uint32_t streamId) {
  h[0] = static_cast<char>((length >> 16) & 0xff);
  h[1] = static_cast<char>((length >> 8) & 0xff);
  h[2] = static_cast<char>(length & 0xff);
  h[3] = static_cast<char>(type);
  h[4] = static_cast<char>(flags);
  h[5] = static_cast<char>((streamId >> 24) & 0x7f);
  h[6] = static_cast<char>((streamId >> 16) & 0xff);
  h[7] = static_cast<char>((streamId >> 8) & 0xff);
  h[8] = static_cast<char>(streamId & 0xff);
}

inline void appendFrameHeader(std::string& out, size_t length, uint8_t type, uint8_t flags,
                              uint32_t streamId) {
  char h[9];
  putFrameHeader(h, length, type, flags, streamId);
  out.append(h, 9);
}

inline void appendU32(std::string& out, uint32_t v) {
  const char b[4] = {static_cast<char>((v >> 24) & 0xff), static_cast<char>((v >> 16) & 0xff),
                     static_cast<char>((v >> 8) & 0xff), static_cast<char>(v & 0xff)};
  out.append(b, 4);
}

inline uint32_t readU32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

// What we advertise (SETTINGS), on top of the limits of the server itself
// (HeadLimits; maxHeaderListSize is advertised too).
struct Settings : HeadLimits {
  uint32_t headerTableSize = 4096;
  uint32_t maxConcurrentStreams = 256;
  uint32_t initialWindowSize = 1u << 20;
  uint32_t maxFrameSize = kMinFrameSize;
  // The connection-level receive window, raised from the protocol's 65,535
  // with a WINDOW_UPDATE right after the SETTINGS.
  uint32_t connectionWindow = 8u << 20;
  // Requests with a gRPC content type are calls (grpc.h): no message of one
  // may be longer than this. 0: they are requests like any other.
  size_t grpcMaxMessage = 0;
};

// One stream, and the request on it: assembled here and taken by the host at
// dispatch (RequestHead).
// (In front of the request: these are what every frame of the stream looks at.)
struct StreamState {
  uint32_t id = 0;
  int64_t sendWindow = 0;     // what the peer will take on this stream
  int64_t recvWindow = 0;     // what we have told the peer it may send
  uint32_t recvUnacked = 0;   // received and not yet given back
  uint64_t since = 0;         // when the peer opened it
  bool remoteClosed = false;  // END_STREAM received: the request is whole
  bool localClosed = false;   // END_STREAM (or a reset) sent
  bool dispatched = false;    // handed to the host
  bool wantDrain = false;     // the host was told to wait for onWritable
  bool arriving = false;      // has a body to come, and is counted for it (Session::turns_)
  bool call = false;          // gRPC (Settings::grpcMaxMessage)
  // A call whose messages the host takes as they come: it was given the
  // request when its head was in, and `body` is what has arrived since and
  // has not been taken (Session::take). `whole` bytes of that are complete
  // messages.
  bool streamed = false;
  size_t whole = 0;
  uint32_t tooLong = 0;       // ...the length of a message that was not taken for it: nothing more is
  uint64_t begun = 0;         // ...and when the one that is not whole yet began to come (0: there is none)
  uint64_t received = 0;      // ...and how much of it there has been in all, taken or not
  // Of a request that is still arriving, counted by the session (memory()):
  // the capacity of `body`, and the storage its head decoded to.
  size_t bodyHeld = 0;
  size_t headHeld = 0;
};

struct Stream : StreamState, RequestHead {
  // Response bytes flow control is holding back: pending[pendingOff..] is
  // what is still owed. The part already sent stays in front until at least
  // half of the buffer is such a part (Session::flushStream), so a body that
  // drains over many window updates is not moved down once per update.
  std::string pending;
  size_t pendingOff = 0;
  bool pendingEnd = false;
  bool blocked = false;
  // The trailers that end the response, waiting behind `pending`: fields
  // spelled out (encodeField), since other blocks go out before them.
  std::string trailers;

  // The host's own object for the request, while it holds one.
  void* user = nullptr;
};

// The host's side of a session. `user` is passed back as given.
struct Host {
  void* user = nullptr;
  // `st` is a complete request. The host takes the request fields (swapping
  // is the cheap way) and, to keep answering it after this call returns,
  // attaches its own object with Session::hold. It may answer right here.
  void (*dispatch)(void* user, Stream& st) = nullptr;
  // The peer reset a stream the host holds, or its request turned out to be
  // invalid: no response can be sent any more. `held` is what the host
  // attached; the stream itself is gone after the call.
  void (*aborted)(void* user, void* held) = nullptr;
  // A stream the host was told to wait on (sendData reported bytes held back
  // and the host set st.wantDrain) has room again.
  void (*writable)(void* user, void* held) = nullptr;
  // Whether the host takes the messages of this call as they come (`st` has
  // its head and nothing else yet), and that there are some where it had taken
  // all there were, or that there will be no more. Only with grpcMaxMessage.
  bool (*streams)(void* user, const Stream& st) = nullptr;
  void (*readable)(void* user, void* held) = nullptr;
};

class Session {
 public:
  Session(const Settings& local, Host host)
      : local_(local), host_(host), head_(headLimits(local_)), turns_(local_.initialWindowSize, maxBuffered(), longestBody()), streams_(16) {
    hpack_.setMaxTableSize(local_.headerTableSize);
    connRecvWindow_ = kDefaultWindow;
  }
  ~Session() {
    streams_.forEach([](uint32_t, Stream* st) { delete st; });
    for (Stream* st : free_) delete st;
  }
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  // Frames to put on the wire. The host writes and clears it.
  std::string& out() { return out_; }

  // What the header blocks of the responses are written with. A block made
  // with it is to be sent (sendHeaders) before the next one is begun.
  Encoder& encoder() { return enc_; }

  // The server's half of the connection preface: SETTINGS, and the window
  // update that opens the connection-level window.
  void start(uint64_t nowMs = 0) {
    begunAt_ = heardAt_ = nowMs;
    std::string s;
    auto add = [&s](uint16_t id, uint32_t v) {
      s.push_back(static_cast<char>(id >> 8));
      s.push_back(static_cast<char>(id & 0xff));
      appendU32(s, v);
    };
    if (local_.headerTableSize != 4096) add(kSettingHeaderTableSize, local_.headerTableSize);
    add(kSettingMaxConcurrentStreams, local_.maxConcurrentStreams);
    add(kSettingInitialWindowSize, local_.initialWindowSize);
    if (local_.maxFrameSize != kMinFrameSize) add(kSettingMaxFrameSize, local_.maxFrameSize);
    add(kSettingMaxHeaderListSize, local_.maxHeaderListSize);
    appendFrameHeader(out_, s.size(), kSettings, 0, 0);
    out_.append(s);
    if (local_.connectionWindow > kDefaultWindow) {
      appendFrameHeader(out_, 4, kWindowUpdate, 0, 0);
      appendU32(out_, local_.connectionWindow - kDefaultWindow);
      connRecvWindow_ = local_.connectionWindow;
    }
  }

  // True once the connection is over: a connection error was sent (GOAWAY is
  // in out()), or the peer's preface was not HTTP/2. The host flushes out()
  // and closes.
  bool dead() const { return dead_; }
  // Streams whose request the host holds.
  size_t held() const { return held_; }
  size_t streamCount() const { return streams_.size(); }
  bool goawaySent() const { return goawaySent_; }
  // The host's: how many responses of this connection have said that the
  // server can be had over HTTP/3 as well.
  uint8_t advertised = 0;
  // ...and the client's address as text, once it has been asked for.
  std::string peer;
  // Response bytes held back by the peer's flow-control windows, on every
  // stream: what it is owed and has not let the server send.
  size_t heldBytes() const {
    size_t n = 0;
    for (const uint32_t id : blocked_) {
      if (const Stream* st = find(id)) n += st->pending.size() - st->pendingOff;
    }
    return n;
  }
  // How many held-back bytes have gone out since the session began: it moves
  // only when the peer opens a window for them.
  uint64_t heldSent() const { return heldSent_; }
  // True while a response is waiting on a window.
  bool anyBlocked() const { return !blocked_.empty(); }
  // What the session holds in buffers for its peer, as the server's buffer
  // budget counts it: the storage of the responses waiting on a window (all
  // of it - the part already sent stays allocated until the buffer is
  // compacted), the heads of requests still arriving and the room set aside
  // for their bodies, input kept unread, and a header block still arriving in
  // CONTINUATION frames. Five loads when no stream is waiting.
  size_t memory() const {
    const auto heap = [](const std::string& b) { return b.capacity() >= sizeof(std::string) ? b.capacity() : 0; };
    size_t n = reserved_ + heads_ + heap(in_) + heap(late_) + heap(hbuf_);
    for (const uint32_t id : blocked_) {
      if (const Stream* st = find(id)) n += st->pending.capacity();
    }
    return n;
  }

  // True when one of the figures memory() is made of has changed since the
  // host last counted it (counted()): the host counts a session where its
  // read ends, and most reads - a request without a body, answered within
  // its window - change none of them. Set wherever kept input, a header
  // block across frames, room for a body, or a response waiting on a window
  // grows or goes.
  bool moved() const { return moved_; }
  void counted() { moved_ = false; }

  // The request side of that: requests in flight (their heads, and the room
  // set aside for their bodies), and by content, input kept unread and a
  // header block still arriving.
  size_t arriving() const { return reserved_ + heads_ + inputHeld() + hbuf_.size(); }
  // ...and of the bodies, by content, what is for the peer to complete: a
  // message the host has been told of and has not taken is not in it.
  size_t unfinished() const { return buffered_; }

  // Bytes from the peer. `nowMs` is any monotonic clock; it paces the budget
  // for frames that cost the server work and the peer nothing.
  //
  // The host is called from in here, and what it calls may turn the event loop
  // and bring more bytes of the same peer. They belong behind the frames that
  // are being gone through, and wait until those are (late_).
  void feed(const char* data, size_t len, uint64_t nowMs) {
    if (dead_) return;
    if (feeding_) [[unlikely]] {
      late_.append(data, len);
      moved_ = true;
      return;
    }
    feeding_ = true;
    take(data, len, nowMs);
    if (!late_.empty()) [[unlikely]] takeLate(nowMs);
    feeding_ = false;
  }
  bool feeding() const { return feeding_; }

 private:
  MORO_NOINLINE void takeLate(uint64_t nowMs) {
    while (!late_.empty() && !dead_) {
      std::string more;
      more.swap(late_);
      take(more.data(), more.size(), nowMs);
    }
    std::string().swap(late_);
  }
  MORO_ALWAYS_INLINE void take(const char* data, size_t len, uint64_t nowMs) {
    now_ = nowMs;
    if (len != 0) heardAt_ = nowMs;
    size_t off = 0;  // how much of `data` has been taken
    for (;;) {
      // Input kept from earlier reads comes first (joinKept); once there is
      // none, the read is gone through where it is.
      const bool kept = !in_.empty();
      const size_t taken = off;
      if (kept && !joinKept(data, len, off)) break;
      const uint8_t* const p = kept ? reinterpret_cast<const uint8_t*>(in_.data()) + inOff_
                                    : reinterpret_cast<const uint8_t*>(data) + off;
      const size_t n = kept ? in_.size() - inOff_ : len - off;
      const size_t pos = run(p, n);
      if (dead_) {
        in_.clear();
        inOff_ = 0;
        return;
      }
      if (!kept) {
        if (pos < n) {
          in_.assign(reinterpret_cast<const char*>(p) + pos, n - pos);
          moved_ = true;
        }
        break;
      }
      if (!keptDone(pos, off == len)) break;
      if (pos == 0 && off == taken && !stop_) break;  // nothing moved: never the case, and never a loop
    }
    if (in_.capacity() > 65536 && in_.empty()) in_.shrink_to_fit();
  }

 public:
  // ---- the response side (called by the host) ----

  // The response head: `block` is a complete HPACK header block.
  void sendHeaders(Stream& st, std::string_view block, bool endStream) {
    if (st.localClosed) return;
    size_t off = std::min<size_t>(block.size(), peerMaxFrame_);
    uint8_t flags = endStream ? kFlagEndStream : 0;
    if (off == block.size()) flags |= kFlagEndHeaders;
    appendFrameHeader(out_, off, kHeaders, flags, st.id);
    out_.append(block.data(), off);
    while (off < block.size()) {
      const size_t take = std::min<size_t>(block.size() - off, peerMaxFrame_);
      appendFrameHeader(out_, take, kContinuation,
                        off + take == block.size() ? kFlagEndHeaders : 0, st.id);
      out_.append(block.data() + off, take);
      off += take;
    }
    if (endStream) localEnd(st);
  }

  // Response body bytes. What the stream's and the connection's windows
  // allow goes out now; the rest is kept and sent as the peer opens them.
  // Returns the bytes still held back for this stream. After a call with
  // endStream the host must not touch `st` again unless bytes are held back.
  size_t sendData(Stream& st, const char* data, size_t len, bool endStream) {
    if (st.localClosed) return 0;
    if (len != 0) calm_.wrote();
    if (!st.pending.empty() || st.pendingEnd) {  // order: behind what is already waiting
      st.pending.append(data, len);
      st.pendingEnd = st.pendingEnd || endStream;
      moved_ = true;
      return st.pending.size() - st.pendingOff;
    }
    bool finished = false;
    const size_t sent = writeData(st, data, len, endStream, finished);
    if (finished) return 0;  // everything went, END_STREAM with it: the stream is gone
    if (sent < len || endStream) {
      st.pending.assign(data + sent, len - sent);
      st.pendingOff = 0;
      st.pendingEnd = endStream;
      moved_ = true;
      if (!st.blocked) {
        st.blocked = true;
        blocked_.push_back(st.id);
      }
      waitsForConnection();
    }
    return st.pending.size();
  }

  // Whether bytes of the response are waiting on a window: what ends it has to
  // wait behind them (sendTrailers).
  static bool waits(const Stream& st) { return !st.pending.empty() || st.pendingEnd; }

  // One message of a call, with its prefix. As sendData, which it is where the
  // windows or the frame size are in the way of sending it in one piece.
  size_t sendMessage(Stream& st, bool compressed, const char* data, size_t len) {
    if (st.localClosed) return 0;
    const size_t size = grpc::kPrefix + len;
    const int64_t allow = std::min<int64_t>(st.sendWindow, connSendWindow_);
    if (!waits(st) && size <= peerMaxFrame_ && static_cast<int64_t>(size) <= allow) [[likely]] {
      char head[9 + grpc::kPrefix];
      putFrameHeader(head, size, kData, 0, st.id);
      grpc::putPrefix(head + 9, compressed, static_cast<uint32_t>(len));
      out_.append(head, sizeof(head));
      out_.append(data, len);
      calm_.wrote();
      st.sendWindow -= static_cast<int64_t>(size);
      connSendWindow_ -= static_cast<int64_t>(size);
      return 0;
    }
    char prefix[grpc::kPrefix];
    grpc::putPrefix(prefix, compressed, static_cast<uint32_t>(len));
    const size_t held = sendData(st, prefix, sizeof(prefix), /*endStream=*/false);
    return len != 0 ? sendData(st, data, len, /*endStream=*/false) : held;
  }

  // The end of a response that has trailers. `block` is a complete header
  // block: made with encoder() where nothing waits, and of fields spelled out
  // where something does (waits). After the call the host must not touch `st`
  // again unless something does.
  void sendTrailers(Stream& st, std::string_view block) {
    if (st.localClosed) return;
    if (!waits(st)) return sendHeaders(st, block, /*endStream=*/true);
    st.trailers.assign(block);
    st.pendingEnd = true;
    moved_ = true;
  }

  // What a streamed call has sent, complete messages only, for the host to
  // keep: `out` gets them (and gives its storage in exchange). The peer may
  // send as much again.
  void take(Stream& st, std::string& out) {
    out.clear();
    if (st.whole == 0) return;
    const size_t n = st.whole;
    if (n == st.body.size()) {
      out.swap(st.body);
      st.body.clear();
    } else {
      out.assign(st.body, 0, n);
      st.body.erase(0, n);
    }
    st.whole = 0;
    untaken_ -= n;
    countBody(st);
    creditStreamed(st);
    creditConnection(/*shed=*/false);
  }
  // Whether that was the last of it: the peer has ended its side.
  static bool drained(const Stream& st) { return st.remoteClosed && st.whole == 0; }
  // ...in the middle of a message.
  static bool truncated(const Stream& st) { return st.remoteClosed && st.body.size() != st.whole; }

  // The host keeps the request past dispatch(): `held` comes back in
  // aborted() and writable(), and the stream counts as held until release().
  void hold(Stream& st, void* held) {
    if (st.user == nullptr && held != nullptr) held_++;
    st.user = held;
  }

  // The host is done with the request (it answered, or gave up).
  void release(Stream& st) {
    if (st.user != nullptr) {
      st.user = nullptr;
      if (held_ > 0) held_--;
    }
    st.wantDrain = false;
  }

  // Abandon a stream from the host's side (the handler's response can never
  // complete, the server is shedding it): RST_STREAM, and the stream is gone.
  void reset(Stream& st, uint32_t code) {
    release(st);
    const uint32_t id = st.id;
    sendRst(id, code);
    drop(st);
    creditConnection(/*shed=*/false);
  }

  // The host's object of every stream it holds.
  template <typename Fn>
  void forEachHeld(Fn&& fn) const {
    streams_.forEach([&fn](uint32_t, Stream* st) {
      if (st->user != nullptr) fn(st->user);
    });
  }

  // The connection is going away without ceremony: nothing more is read,
  // written or reported.
  void abandon() { dead_ = stop_ = true; }

  // The host stops the session where it is in its input: the answers already
  // given are waiting on a peer that is not reading them, and acting on more
  // of what it sent would only add to them. The frame being processed is
  // finished; from then on feed() keeps what arrives without acting on it,
  // until resume() - after which the host calls feed() (with or without new
  // bytes) to go on. inputHeld() is how much is waiting.
  void pause() { paused_ = stop_ = true; }
  void resume() {
    paused_ = false;
    stop_ = dead_;
  }
  bool paused() const { return paused_; }
  size_t inputHeld() const { return in_.size() - inOff_ + late_.size(); }
  const Settings& settings() const { return local_; }

  // Calls of which one message has been arriving for longer than `budgetMs`,
  // however steadily, are given up, and the host is told: a message is to a
  // call that is open for as long as it likes what a request is otherwise. (Not
  // while it is the client that waits, for the application to take what is in
  // front of it or for others to have had their turn; given more of its
  // window, it has the whole of the time again.)
  void expire(uint64_t nowMs, uint64_t budgetMs) {
    if (dead_ || held_ == 0 || buffered_ == 0) return;
    now_ = std::max(now_, nowMs);
    std::vector<uint32_t> late;
    streams_.forEach([&](uint32_t id, Stream* st) {
      if (st->streamed && st->begun != 0 && now_ - st->begun > budgetMs && st->recvWindow > 0 && connRecvWindow_ > 0) late.push_back(id);
    });
    for (const uint32_t id : late) {
      Stream* st = find(id);
      if (st == nullptr) continue;
      sendRst(id, kCancel);
      abortHeld(*st);
      drop(*st);
      creditConnection();
    }
  }

  // The server is closing the connection with requests on it: each stream
  // still open is reset (the response it was owed will not come), then
  // GOAWAY. The host is not called back - it is the one closing.
  void shutdown() {
    std::vector<uint32_t> ids;
    streams_.forEach([&ids](uint32_t id, Stream* st) {
      if (!st->localClosed) ids.push_back(id);
    });
    for (const uint32_t id : ids) sendRst(id, kInternalError);
    goaway(kNoError);
  }

  // Signs of life: when the session began, when the peer was last heard of,
  // and when it was last asked (0: never). Anything it sends after that will
  // do for an answer; what is asked with is not looked at when it comes back.
  uint64_t begunAt() const { return begunAt_; }
  uint64_t heardAt() const { return heardAt_; }
  uint64_t pinged() const { return pinged_; }
  void ping(uint64_t nowMs) {
    if (dead_) return;
    pinged_ = std::max<uint64_t>(nowMs, heardAt_ + 1);
    appendFrameHeader(out_, 8, kPing, 0, 0);
    out_.append("alive?\0\0", 8);
  }

  // Tell the peer to open no more streams (a graceful shutdown): what is in
  // flight completes, anything newer is not processed.
  void goaway(uint32_t code = kNoError) {
    if (!goawaySent_) sendGoaway(code);
  }

  // Streams that were not given more of their window while others had theirs
  // (Turns) are looked at again: for a host that comes by now and then, since a
  // stream whose turn it is can fall silent, and with it the connection. The
  // host may be told of requests that are given up (aborted). True when there is
  // something to send.
  bool waitsForTurn() const { return turns_.waiting() || shedDue_; }
  bool turn(uint64_t nowMs) {
    if (dead_) return false;
    now_ = std::max(now_, nowMs);
    const size_t had = out_.size();
    if (turns_.again(/*late=*/true)) creditWaiting();
    if (shedDue_) {
      shedDue_ = false;
      creditConnection();
    }
    return out_.size() != had;
  }

 private:
  // ---- frame dispatch ----

  // Input kept from earlier reads is joined with only as much of the new
  // bytes as completes the frame it begins - a header, or a frame that has
  // to be whole before it is acted on - and the rest of the read is gone
  // through where it is. (Joined whole with every read, a body arriving in
  // frames that never line up with the reads, which is every body over TLS,
  // was copied twice on its way to the request.) A session that is stopped
  // keeps all of it. `off` is how much of `data` has been taken. False when
  // what is kept is still not whole and there is nothing more to add.
  MORO_NOINLINE bool joinKept(const char* data, size_t len, size_t& off) {
    const size_t want = stop_ ? len - off : missing();
    const size_t take = std::min(want, len - off);
    in_.append(data + off, take);
    moved_ = true;
    off += take;
    return take == want;
  }

  // run() consumed `pos` bytes of the kept input. True when feed() is to go
  // on: with the rest of the read once nothing is kept, or with what is
  // kept when more of the read can be joined to it.
  MORO_NOINLINE bool keptDone(size_t pos, bool readTaken) {
    moved_ = true;
    inOff_ += pos;
    if (inOff_ == in_.size()) {
      in_.clear();
      inOff_ = 0;
      return true;
    }
    // What was consumed is dropped once it is at least as much as what is
    // left: a session paused over a large backlog and resumed many times
    // moves each byte once, not once per resume.
    if (inOff_ >= in_.size() - inOff_) {
      in_.erase(0, inOff_);
      inOff_ = 0;
    }
    return !(stop_ && readTaken);
  }

  // Act on the frames in [p, p + n): returns how many bytes were consumed.
  // What is left is a frame that is not all there yet (or everything, once
  // the session is stopped).
  MORO_ALWAYS_INLINE size_t run(const uint8_t* p, size_t n) {
    size_t pos = 0;
    if (prefaceSeen_ < kPreface.size()) {
      const size_t take = std::min(n, kPreface.size() - prefaceSeen_);
      if (memcmp(p, kPreface.data() + prefaceSeen_, take) != 0) {
        connectionError(kProtocolError);
        return 0;
      }
      prefaceSeen_ += take;
      pos = take;
    }
    if (dataLeft_ != 0 && !stop_) {  // the rest of a DATA frame whose payload is taken as it arrives
      pos += dataPiece(p + pos, n - pos);
      if (dataLeft_ != 0) return pos;
    }
    while (!stop_ && n - pos >= 9) {
      const uint32_t length = (static_cast<uint32_t>(p[pos]) << 16) |
                              (static_cast<uint32_t>(p[pos + 1]) << 8) | p[pos + 2];
      if (length > local_.maxFrameSize) {
        connectionError(kFrameSizeError);
        return pos;
      }
      const uint8_t type = p[pos + 3];
      const uint8_t flags = p[pos + 4];
      const uint32_t streamId = readU32(p + pos + 5) & 0x7fffffffu;
      if (n - pos < 9 + static_cast<size_t>(length)) {
        // Not all of it is here. A DATA frame is acted on from its header:
        // what there is of its payload goes to the request now and the rest
        // as it arrives, never waiting in the session's own buffer first.
        // Any other frame (and a padded DATA frame, whose padding is known
        // from its first payload byte) waits until it is whole.
        if (!streamable(type, flags)) break;
        pos += 9;
        dataBegin(flags, streamId, length);
        if (dataLeft_ != 0) pos += dataPiece(p + pos, n - pos);  // all of what is here
        break;
      }
      frame(type, flags, streamId, p + pos + 9, length);
      pos += 9 + length;
    }
    return pos;
  }

  static bool streamable(uint8_t type, uint8_t flags) {
    return type == kData && (flags & kFlagPadded) == 0;
  }

  // How many more bytes the input kept in in_ needs before run() can act on
  // what it begins: the rest of a frame header, or of a frame that must be
  // whole. Zero when it can be acted on as it is.
  size_t missing() const {
    if (dataLeft_ != 0) return 0;
    const size_t have = in_.size() - inOff_;
    if (have < 9) return 9 - have;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(in_.data()) + inOff_;
    const size_t length = (static_cast<size_t>(p[0]) << 16) | (static_cast<size_t>(p[1]) << 8) | p[2];
    if (length > local_.maxFrameSize || streamable(p[3], p[4])) return 0;
    return have >= 9 + length ? 0 : 9 + length - have;
  }

  // What every frame is checked for before its type is looked at. False: a
  // connection error was raised.
  bool admit(uint8_t type, uint32_t id) {
    // A header block in progress admits nothing but its CONTINUATION frames
    // (RFC 9113 6.10).
    if (contStream_ != 0 && (type != kContinuation || id != contStream_)) {
      connectionError(kProtocolError);
      return false;
    }
    if (!settingsSeen_ && type != kSettings) {  // the preface ends with SETTINGS (3.4)
      connectionError(kProtocolError);
      return false;
    }
    return true;
  }

  void frame(uint8_t type, uint8_t flags, uint32_t id, const uint8_t* p, uint32_t len) {
    if (!admit(type, id)) return;
    switch (type) {
      case kData: onData(flags, id, p, len); break;
      case kHeaders: onHeaders(flags, id, p, len); break;
      case kPriority: onPriority(id, p, len); break;
      case kRstStream: onRstStream(id, p, len); break;
      case kSettings: onSettings(flags, id, p, len); break;
      case kPushPromise: connectionError(kProtocolError); break;  // a client cannot push (8.4)
      case kPing: onPing(flags, id, p, len); break;
      case kGoaway: onGoaway(id, len); break;
      case kWindowUpdate: onWindowUpdate(id, p, len); break;
      case kContinuation: onContinuation(flags, id, p, len); break;
      default: break;  // unknown types are ignored (4.1)
    }
  }

  // ---- SETTINGS, PING, GOAWAY ----

  void onSettings(uint8_t flags, uint32_t id, const uint8_t* p, uint32_t len) {
    if (id != 0) return connectionError(kProtocolError);
    if (flags & kFlagAck) {
      if (len != 0) connectionError(kFrameSizeError);
      return;
    }
    if (len % 6 != 0) return connectionError(kFrameSizeError);
    if (settingsSeen_ && !calm(Calm::kCostControl)) return;
    settingsSeen_ = true;
    // SETTINGS_INITIAL_WINDOW_SIZE moves every stream's window. A frame may
    // carry it thousands of times; the streams are visited once, after the
    // loop: the last value is the one that stays, and the largest decides
    // whether some window went past 2^31-1 on the way (6.9.2).
    bool windowSet = false;
    uint32_t lastWindow = 0, largestWindow = 0;
    for (uint32_t i = 0; i + 6 <= len; i += 6) {
      const uint16_t key = static_cast<uint16_t>((p[i] << 8) | p[i + 1]);
      const uint32_t value = readU32(p + i + 2);
      switch (key) {
        case kSettingEnablePush:
          if (value > 1) return connectionError(kProtocolError);
          break;
        case kSettingInitialWindowSize:
          if (value > kMaxWindow) return connectionError(kFlowControlError);
          if (!windowSet || value > largestWindow) largestWindow = value;
          lastWindow = value;
          windowSet = true;
          break;
        case kSettingMaxFrameSize:
          if (value < kMinFrameSize || value > kMaxFrameSizeLimit)
            return connectionError(kProtocolError);
          peerMaxFrame_ = value;
          break;
        case kSettingHeaderTableSize:
          enc_.peerTable(value);
          break;
        default:
          break;  // the advisory ones, unknown ones
      }
    }
    if (windowSet) {
      const int64_t peak = static_cast<int64_t>(largestWindow) - static_cast<int64_t>(peerInitialWindow_);
      const int64_t delta = static_cast<int64_t>(lastWindow) - static_cast<int64_t>(peerInitialWindow_);
      peerInitialWindow_ = lastWindow;
      bool overflow = false;
      streams_.forEach([&](uint32_t, Stream* st) {
        if (st->sendWindow + peak > static_cast<int64_t>(kMaxWindow)) overflow = true;
        st->sendWindow += delta;
      });
      if (overflow) return connectionError(kFlowControlError);
    }
    appendFrameHeader(out_, 0, kSettings, kFlagAck, 0);
    flushBlocked();  // a larger initial window may have opened streams
  }

  void onPing(uint8_t flags, uint32_t id, const uint8_t* p, uint32_t len) {
    if (id != 0) return connectionError(kProtocolError);
    if (len != 8) return connectionError(kFrameSizeError);
    if (flags & kFlagAck) return;
    if (!calm_.ping(opened(), sentBytes(), now_)) return connectionError(kEnhanceYourCalm);
    appendFrameHeader(out_, 8, kPing, kFlagAck, 0);
    out_.append(reinterpret_cast<const char*>(p), 8);
  }

  void onGoaway(uint32_t id, uint32_t len) {
    if (id != 0) return connectionError(kProtocolError);
    if (len < 8) return connectionError(kFrameSizeError);
    // The peer will open no more streams; the ones in flight complete.
  }

  // ---- WINDOW_UPDATE, PRIORITY, RST_STREAM ----

  void onWindowUpdate(uint32_t id, const uint8_t* p, uint32_t len) {
    if (len != 4) return connectionError(kFrameSizeError);
    const uint32_t inc = readU32(p) & 0x7fffffffu;
    if (!calm_.windowUpdate(opened(), sentBytes(), now_)) return connectionError(kEnhanceYourCalm);
    if (id == 0) {
      if (inc == 0) return connectionError(kProtocolError);
      connSendWindow_ += inc;
      connGranted_ += inc;
      if (connSendWindow_ > static_cast<int64_t>(kMaxWindow))
        return connectionError(kFlowControlError);
      // Only when a stream is waiting for this window: one held back by its
      // own window gains nothing from it, and is not gone through.
      if (connStarved_) flushBlocked();
      return;
    }
    if (isIdle(id)) return connectionError(kProtocolError);
    Stream* st = find(id);
    if (!st) return;  // closed: a late update is expected and harmless (5.1)
    if (inc == 0) return streamError(id, kProtocolError);
    st->sendWindow += inc;
    if (st->sendWindow > static_cast<int64_t>(kMaxWindow)) return streamError(id, kFlowControlError);
    if (st->blocked) {
      void* wake = nullptr;
      if (flushStream(*st, wake) && !st->blocked) unblock(id);
      // Last: the host may end the stream from inside the call.
      if (wake != nullptr) host_.writable(host_.user, wake);
    }
  }

  // What the peer has had of the server (Calm): the streams it has opened, and
  // the DATA bytes it was sent.
  uint64_t opened() const { return (uint64_t{lastStreamId_} + 1) / 2; }
  uint64_t sentBytes() const { return static_cast<uint64_t>(connGranted_ - connSendWindow_); }

  void onPriority(uint32_t id, const uint8_t* p, uint32_t len) {
    if (id == 0) return connectionError(kProtocolError);
    if (len != 5) return streamError(id, kFrameSizeError);
    if ((readU32(p) & 0x7fffffffu) == id) return streamError(id, kProtocolError);  // depends on itself
    calm(Calm::kCostControl);  // otherwise ignored (5.3.2)
  }

  void onRstStream(uint32_t id, const uint8_t* /*p*/, uint32_t len) {
    if (id == 0) return connectionError(kProtocolError);
    if (len != 4) return connectionError(kFrameSizeError);
    if (isIdle(id)) return connectionError(kProtocolError);
    Stream* st = find(id);
    // Opening streams only to reset them costs the peer two frames and the
    // server a request's worth of work each (CVE-2023-44487).
    if (!(st != nullptr ? calm_.gaveUp(st->since, now_) : calm_.resetLate(opened(), now_))) return connectionError(kEnhanceYourCalm);
    if (!st) return;
    abortHeld(*st);
    drop(*st);
    creditConnection();  // what it had buffered is gone: the window may reopen
  }

  // ---- HEADERS / CONTINUATION ----

  void onHeaders(uint8_t flags, uint32_t id, const uint8_t* p, uint32_t len) {
    if (id == 0 || (id & 1) == 0) return connectionError(kProtocolError);
    size_t off = 0;
    size_t pad = 0;
    if (flags & kFlagPadded) {
      if (len < 1) return connectionError(kFrameSizeError);
      pad = p[0];
      off = 1;
    }
    if (flags & kFlagPriority) {
      if (len < off + 5) return connectionError(kFrameSizeError);
      if ((readU32(p + off) & 0x7fffffffu) == id) {
        // A stream that depends on itself (5.3.1): a stream error, but the
        // block must still be decoded to keep the table in step.
        head_.odd |= HeadReader::kOddFault;
      }
      off += 5;
    }
    if (pad > len - off) return connectionError(kProtocolError);
    const uint8_t* frag = p + off;
    const size_t fragLen = len - off - pad;
    contEndStream_ = (flags & kFlagEndStream) != 0;
    if (flags & kFlagEndHeaders) {
      headerBlock(id, frag, fragLen, contEndStream_);
      return;
    }
    contStream_ = id;
    contFrames_ = 0;
    hbuf_.assign(reinterpret_cast<const char*>(frag), fragLen);
    moved_ = true;
  }

  void onContinuation(uint8_t flags, uint32_t id, const uint8_t* p, uint32_t len) {
    if (contStream_ == 0 || id != contStream_) return connectionError(kProtocolError);
    // A header block may be cut into any number of frames, each of which may
    // be empty: bounded in bytes and in frames, or it never has to end
    // (CVE-2024-27316).
    if (++contFrames_ > kMaxContinuations || hbuf_.size() + len > maxHeaderBlock())
      return connectionError(kEnhanceYourCalm);
    hbuf_.append(reinterpret_cast<const char*>(p), len);
    moved_ = true;
    if ((flags & kFlagEndHeaders) == 0) return;
    contStream_ = 0;
    std::string block;
    block.swap(hbuf_);
    headerBlock(id, reinterpret_cast<const uint8_t*>(block.data()), block.size(), contEndStream_);
    block.clear();
    hbuf_.swap(block);  // keep the capacity
    if (hbuf_.capacity() > 65536) hbuf_.shrink_to_fit();
  }

  size_t maxHeaderBlock() const { return static_cast<size_t>(local_.maxHeaderListSize) + 4096; }

  // A complete header block for stream `id`. It is always decoded, whatever
  // becomes of the stream: the HPACK table is the connection's.
  void headerBlock(uint32_t id, const uint8_t* p, size_t n, bool endStream) {
    if (n > maxHeaderBlock()) return connectionError(kEnhanceYourCalm);

    Stream* st = find(id);
    if (st != nullptr) {  // a second block on an open stream: trailers
      head_.odd = 0;
      bool pseudo = false;
      if (!hpack_.decode(p, n, [&](std::string_view name, std::string_view) {
            if (!name.empty() && name[0] == ':') pseudo = true;
          }))
        return connectionError(kCompressionError);
      if (st->remoteClosed) return streamError(id, kStreamClosed);
      if (!endStream || pseudo) return streamError(id, kProtocolError);  // 8.1
      if (st->streamed) return streamedMore(*st, /*endStream=*/true);
      given(*st);
      return endOfRequest(*st);
    }

    if (id <= lastStreamId_) {
      // Closed. One we reset may still have frames in flight, which are
      // ignored; anything else is a peer that lost track (5.1).
      head_.odd = 0;
      if (!hpack_.decode(p, n, [](std::string_view, std::string_view) {}))
        return connectionError(kCompressionError);
      if (!recentlyReset(id)) connectionError(kStreamClosed);
      return;
    }
    lastStreamId_ = id;

    if (goawaySent_ || streams_.size() >= local_.maxConcurrentStreams) {
      head_.odd = 0;
      if (!hpack_.decode(p, n, [](std::string_view, std::string_view) {}))
        return connectionError(kCompressionError);
      if (!goawaySent_) sendRst(id, kRefusedStream);  // safe for the client to retry (8.7)
      return;
    }

    st = open(id);
    HeadReader::Reading rq;
    rq.st = st;
    if (!hpack_.decode(p, n, [&](std::string_view name, std::string_view value) {
          head_.field(rq, name, value);
        })) {
      drop(*st);
      return connectionError(kCompressionError);
    }
    if (const int verdict = head_.finish(*st, rq); verdict != 0) {
      if (verdict == HeadReader::kMalformedHead) return streamError(id, kProtocolError);
      return refuse(*st, verdict, endStream);
    }
    if (local_.grpcMaxMessage != 0 && grpc::isCall(st->method, st->headers)) {
      st->call = true;
      if (host_.streams != nullptr && host_.streams(host_.user, *st)) {
        if (endStream && st->declared > 0) return streamError(id, kProtocolError);  // 8.1.1
        return streamedBegin(*st, endStream);
      }
    }
    // (With calls about, the limit is not one for all: headLimits.)
    if (local_.grpcMaxMessage != 0 && st->declared > 0 && static_cast<uint64_t>(st->declared) > bodyLimit(*st)) {
      return refuseBody(*st, static_cast<uint64_t>(st->declared) - std::min<uint64_t>(st->declared, st->call ? grpc::kPrefix : 0), endStream);
    }

    if (endStream) return endOfRequest(*st);
    begins(*st);
    if (st->expectContinue) {  // the client is waiting to be told to send the body
      std::string block;
      enc_.begin(block);
      encodeStatus(block, 100);
      appendFrameHeader(out_, block.size(), kHeaders, kFlagEndHeaders, id);
      out_.append(block);
    }
    // A head that waits for its body is held for as long as the client takes
    // to send it, and can be a thousand times what it was sent as (a byte can
    // name an entry of the table): it counts. Most requests have no body and
    // do not come by here.
    st->headHeld = st->headers.retained() + st->path.capacity() + st->query.capacity();
    heads_ += st->headHeld;
    moved_ = true;
    // Room for a small declared body at once; a larger one waits for part
    // of it to arrive (dataBody).
    if (st->declared > 0 && static_cast<uint64_t>(st->declared) <= kReserveAtOnce) {
      st->body.reserve(static_cast<size_t>(st->declared));
      countBody(*st);
    }
  }

  // ---- DATA ----

  void onData(uint8_t flags, uint32_t id, const uint8_t* p, uint32_t len) {
    size_t off = 0;
    size_t n = 0;
    Stream* st = dataHead(flags, id, p, len, off, n);
    if (st == nullptr) return;
    dataBody(*st, p + off, n);
    dataTail(*st, len, (flags & kFlagEndStream) != 0);
  }

  // A DATA frame of `len` bytes, before any of its payload is taken: the
  // windows, the padding, the stream's state, the body limit. Returns the
  // stream the payload belongs to, with where it lies in the frame (`off`,
  // `n` bytes), or null when the frame is not going to a request (it is then
  // read past). `p` is read only for the pad length of a padded frame.
  MORO_ALWAYS_INLINE Stream* dataHead(uint8_t flags, uint32_t id, const uint8_t* p, uint32_t len,
                                      size_t& off, size_t& n) {
    if (id == 0 || isIdle(id)) {
      connectionError(kProtocolError);
      return nullptr;
    }
    // The whole frame, padding included, counts against the connection's
    // window whatever happens to the stream (6.9.1).
    connRecvWindow_ -= len;
    if (connRecvWindow_ < 0) {
      connectionError(kFlowControlError);
      return nullptr;
    }
    connRecvUnacked_ += len;

    size_t pad = 0;
    if (flags & kFlagPadded) {
      if (len < 1) {
        connectionError(kFrameSizeError);
        return nullptr;
      }
      pad = p[0];
      off = 1;
      if (pad > len - off) {
        connectionError(kProtocolError);
        return nullptr;
      }
    }
    n = len - off - pad;
    const bool endStream = (flags & kFlagEndStream) != 0;
    // A frame that carries nothing, on a stream in any state (one that is
    // closed is answered with a reset each time).
    if (n == 0 && !endStream && !calm(Calm::kCostControl)) return nullptr;

    Stream* st = find(id);
    if (st == nullptr || st->remoteClosed) {
      // Closed, or half-closed from the peer's side (5.1). A stream we reset
      // ourselves may still have frames in flight; those are read past.
      creditConnection();
      if (st != nullptr) {
        streamError(id, kStreamClosed);
      } else if (!recentlyReset(id)) {
        sendRst(id, kStreamClosed);
      }
      return nullptr;
    }
    st->recvWindow -= len;
    if (st->recvWindow < 0) {
      creditConnection();
      streamError(id, kFlowControlError);
      return nullptr;
    }
    if (st->streamed) {
      if (st->tooLong == 0) return st;
      // Nothing more of it is wanted, and the host knows: read past.
      st->received += n;
      if (endStream) {
        st->remoteClosed = true;
        ends(*st);
      }
      creditConnection();
      return nullptr;
    }
    if (st->body.size() + n > bodyLimit(*st)) {
      refuseBody(*st, st->body.size() + n - (st->call ? grpc::kPrefix : 0), endStream);
      creditConnection();  // after the stream's buffer is released
      return nullptr;
    }
    return st;
  }

  // Payload bytes of a DATA frame, appended to the request's body.
  MORO_ALWAYS_INLINE void dataBody(Stream& st, const uint8_t* p, size_t n) {
    // A declared Content-Length is room set aside in one piece: at once for
    // a body up to kReserveAtOnce (headerBlock), and for a larger one only
    // once a sixteenth of it has arrived - the rule the HTTP/1 and WebSocket
    // parsers keep. Until then the length is only a claim: set aside when
    // the header block came in, every stream of a connection had the whole
    // of what it declared reserved (maxBodySize each, 256 of them at once)
    // for a peer that had sent a few dozen bytes per stream and need never
    // send more - address space, and committed memory on a platform that
    // commits at allocation.
    const size_t need = st.body.size() + n;
    if (need > st.body.capacity() ||
        (st.declared > 0 && !st.streamed && static_cast<size_t>(st.declared) > st.body.capacity() &&
         need >= static_cast<size_t>(st.declared) / kReserveShare)) {
      roomFor(st, need);
    }
    st.body.append(reinterpret_cast<const char*>(p), n);
    st.received += n;
    buffered_ += n;
  }

  // Room in a request's body for `need` bytes: the declared length once a
  // sixteenth of it is in, and otherwise - past one frame's worth - a power
  // of two, at least double what there was. Those are the steps a body
  // arriving in whole frames always took, and the same ones when the reads
  // cut its frames into pieces; left to grow from whatever size the first
  // piece happened to have, the doubling overshot, and a 4 MiB body could end
  // in a buffer of 8.
  //
  // What the connection has set aside this way is counted (reserved_), and
  // a declared length is set aside only while the count stays within what
  // the connection may have buffered: the bound on bytes received did not
  // cover room reserved ahead of them, and forty-eight streams that each
  // declared the body limit and sent a sixteenth of it had 480 MiB reserved
  // for 30 MiB sent. Past the bound a body grows with what arrives.
  //
  // The message of a call says how long it will be, and that is taken as a
  // declared length is.
  MORO_NOINLINE void roomFor(Stream& st, size_t need) {
    const size_t cap = st.body.capacity();
    size_t target = need > cap && need >= kMinFrameSize ? bodyRoom(cap, need) : 0;
    size_t whole = 0;  // how much there will be of it
    if (st.call && st.body.size() - st.whole >= grpc::kPrefix) {
      const size_t length = grpc::messageLength(st.body.data() + st.whole);
      if (length <= local_.grpcMaxMessage) whole = st.whole + grpc::kPrefix + length;
    } else if (st.declared > 0 && !st.streamed && static_cast<uint64_t>(st.declared) <= bodyLimit(st)) {
      whole = static_cast<size_t>(st.declared);
    }
    if (whole >= need && need >= whole / kReserveShare && reserved_ - st.bodyHeld + whole <= maxBuffered()) target = whole;
    if (target > cap) st.body.reserve(target);
    countBody(st);
  }
  void countBody(Stream& st) {
    reserved_ += st.body.capacity() - st.bodyHeld;
    st.bodyHeld = st.body.capacity();
    moved_ = true;
  }

  // The frame's payload is all in.
  MORO_ALWAYS_INLINE void dataTail(Stream& st, uint32_t len, bool endStream) {
    st.recvUnacked += len;
    turns_.came(st.id, len, now_);
    if (st.call) [[unlikely]] {
      if (st.streamed) return streamedMore(st, endStream);
      // The message of a call says how long it will be: one that is too long
      // is not waited for.
      if (!endStream && st.body.size() >= grpc::kPrefix) {
        if (const uint32_t length = grpc::messageLength(st.body.data()); length > local_.grpcMaxMessage) {
          refuseBody(st, length, endStream);
          return creditConnection();
        }
      }
    }
    creditStream(st, endStream);
    if (endStream) {
      given(st);
      return endOfRequest(st);  // credits the connection once the host has the request
    }
    creditConnection();  // may give streams up, this one among them: `st` is not used after it
  }

  // A DATA frame (without padding) whose payload has not all arrived: it is
  // admitted and checked from its header, exactly as a whole one is, and its
  // payload is then taken in whatever pieces the reads bring (dataPiece).
  MORO_NOINLINE void dataBegin(uint8_t flags, uint32_t id, uint32_t len) {
    if (!admit(kData, id)) return;
    size_t off = 0;
    size_t n = 0;
    Stream* st = dataHead(flags, id, nullptr, len, off, n);
    if (dead_) return;
    dataLeft_ = len;
    dataLen_ = len;
    dataEnd_ = (flags & kFlagEndStream) != 0;
    dataStream_ = st != nullptr ? id : 0;  // 0: the payload is read past
  }

  MORO_NOINLINE size_t dataPiece(const uint8_t* p, size_t avail) {
    const size_t take = std::min<size_t>(dataLeft_, avail);
    Stream* st = dataStream_ != 0 ? find(dataStream_) : nullptr;
    if (st != nullptr && !st->remoteClosed) {
      dataBody(*st, p, take);
    } else {
      st = nullptr;  // the stream went away while its frame was arriving
    }
    dataLeft_ -= static_cast<uint32_t>(take);
    if (dataLeft_ == 0) {
      const bool mine = dataStream_ != 0;
      dataStream_ = 0;
      if (st != nullptr) dataTail(*st, dataLen_, dataEnd_);
      else if (mine) creditConnection();
    }
    return take;
  }

  // ---- calls whose messages the host takes as they come ----

  // The head of one is in: the host has it now, and what follows is taken by
  // it (take) as it says it has room, by way of the window.
  MORO_NOINLINE void streamedBegin(Stream& st, bool endStream) {
    st.streamed = true;
    st.dispatched = true;
    st.remoteClosed = endStream;
    if (!endStream) begins(st);
    if (st.expectContinue && !endStream) {
      std::string block;
      enc_.begin(block);
      encodeStatus(block, 100);
      appendFrameHeader(out_, block.size(), kHeaders, kFlagEndHeaders, st.id);
      out_.append(block);
    }
    host_.dispatch(host_.user, st);  // (`st` may be gone: it is not touched again)
  }

  // More of it is here, or its end. The host is told when there is something
  // where it had taken all there was; having been told, it takes what there is
  // when it wants it.
  MORO_NOINLINE void streamedMore(Stream& st, bool endStream) {
    const size_t had = st.whole;
    const bool fits = grpc::advance(st.body, st.whole, local_.grpcMaxMessage, st.tooLong);
    if (st.whole != had) {  // no longer for the peer to complete: for the host to take
      less(st.whole - had);
      untaken_ += st.whole - had;
      turns_.pass(st.id);
    }
    if (!fits) {
      // What there is of the message is of no use. The host finds the messages
      // before it, and then that this one was too long (tooLong).
      less(st.body.size() - st.whole);
      st.body.resize(st.whole);
    }
    if (st.body.size() == st.whole) st.begun = 0;
    else if (st.begun == 0 || st.whole != had) st.begun = std::max<uint64_t>(now_, 1);
    if (endStream) {
      st.remoteClosed = true;
      ends(st);
      if (st.declared >= 0 && static_cast<uint64_t>(st.declared) != st.received) return streamError(st.id, kProtocolError);  // 8.1.1
    } else {
      creditStreamed(st);
    }
    const bool tell = (had == 0 && st.whole != 0) || endStream || st.tooLong != 0;
    if (tell && st.user != nullptr && host_.readable != nullptr) host_.readable(host_.user, st.user);
    creditConnection();
  }

  // The peer is given back what it has used of the window, except for the
  // messages the host has yet to take: a client that sends faster than the
  // application reads is stopped by that and by nothing else. (A message that
  // is still arriving is given back for as it arrives, or one longer than the
  // window could never be sent.)
  void creditStreamed(Stream& st) {
    if (st.remoteClosed || st.tooLong != 0 || st.recvUnacked <= st.whole) return;
    const uint32_t due = st.recvUnacked - static_cast<uint32_t>(st.whole);
    if (due < local_.initialWindowSize / 2 || !turns_.give(st.id, due, buffered_, now_)) return;
    appendFrameHeader(out_, 4, kWindowUpdate, 0, st.id);
    appendU32(out_, due);
    st.recvWindow += due;
    st.recvUnacked -= due;
    if (st.begun != 0) st.begun = std::max<uint64_t>(now_, 1);
  }

  // Give the peer back what it has used of a stream's window, once that is
  // half of it: one WINDOW_UPDATE per half window rather than per frame. Not
  // while others have their turn (Turns).
  void creditStream(Stream& st, bool endStream) {
    if (endStream || st.recvUnacked < local_.initialWindowSize / 2) return;
    if (!turns_.give(st.id, st.recvUnacked, buffered_, now_)) return;
    appendFrameHeader(out_, 4, kWindowUpdate, 0, st.id);
    appendU32(out_, st.recvUnacked);
    st.recvWindow += st.recvUnacked;
    st.recvUnacked = 0;
  }

  // Those that were not given more and may be now, the oldest first.
  MORO_NOINLINE void creditWaiting() {
    std::vector<uint32_t> ids;
    streams_.forEach([&ids](uint32_t id, Stream* st) {
      if (st->arriving) ids.push_back(id);
    });
    std::sort(ids.begin(), ids.end());
    for (const uint32_t id : ids) {
      Stream* st = find(id);
      if (st->streamed) creditStreamed(*st);
      else creditStream(*st, /*endStream=*/false);
    }
  }

  // The same for the connection - held back while more request body is
  // buffered than the session will hold at once, which is what stops a peer
  // with many streams from making the server buffer maxBodySize for each. What
  // is whole and the host has yet to take is held to the same, by itself: that
  // is for the application to end, and nothing has to be given up for it.
  // Without `shed`, for a caller that cannot have a request it holds taken
  // from it now, what has to be given up is left for turn().
  void creditConnection(bool shed = true) {
    if (turns_.again()) [[unlikely]] creditWaiting();
    if (connRecvUnacked_ < local_.connectionWindow / 2 || untaken_ > maxBuffered()) return;
    if (buffered_ > maxBuffered()) {
      if (connRecvWindow_ > 0) return;
      if (!shed) {
        shedDue_ = true;
        return;
      }
      shedBuffered();
      if (buffered_ > maxBuffered()) return;
    }
    appendFrameHeader(out_, 4, kWindowUpdate, 0, 0);
    appendU32(out_, connRecvUnacked_);
    connRecvWindow_ += connRecvUnacked_;
    connRecvUnacked_ = 0;
  }

  size_t longestBody() const {
    return std::max(local_.maxBodySize, local_.grpcMaxMessage != 0 ? local_.grpcMaxMessage + grpc::kPrefix : 0);
  }
  size_t maxBuffered() const {
    return std::max<size_t>(2 * longestBody(), static_cast<size_t>(local_.connectionWindow) * 4);
  }

  // What the reader of heads is to hold them to. Where there are calls, how
  // long a body may be depends on whether the request is one, which its head
  // has to be read for (headerBlock).
  static HeadLimits headLimits(const Settings& s) {
    HeadLimits l = s;
    if (s.grpcMaxMessage != 0) l.maxBodySize = SIZE_MAX;
    return l;
  }

  // More request body is buffered than the session holds at once and the
  // connection's window is spent: no request still arriving can receive
  // another byte, so none of them would ever complete and the window would
  // never reopen. (Turns keeps it from coming to that, for as many streams as
  // there is room for the windows of.) The newest of them are given up - reset
  // as refused, which tells a client nothing was processed and it may retry
  // (8.7) - until the rest fit, and those go on. When there are none left, the
  // newest of the calls the host has and that are in the middle of a message;
  // it is told.
  void shedBuffered() {
    while (buffered_ > maxBuffered()) {
      Stream* newest = nullptr;
      streams_.forEach([&newest](uint32_t, Stream* st) {
        if (!st->arriving || st->body.size() == st->whole) return;
        if (newest == nullptr || (st->dispatched != newest->dispatched ? newest->dispatched : st->id > newest->id)) newest = st;
      });
      if (newest == nullptr) return;
      sendRst(newest->id, newest->dispatched ? kEnhanceYourCalm : kRefusedStream);
      abortHeld(*newest);
      drop(*newest);
    }
  }

  // A stream has a body to come, and has it no more.
  void begins(Stream& st) {
    st.arriving = true;
    turns_.began();
  }
  void ends(Stream& st) {
    if (!st.arriving) return;
    st.arriving = false;
    turns_.ended(st.id, st.recvUnacked);
  }
  void less(size_t n) {
    buffered_ -= std::min(buffered_, n);
    turns_.eased();
  }

  // A request with a body is complete and about to be the host's, or has been
  // given up: what it holds no longer counts here. (Where a body ends - a
  // request without one, which is most requests, was not counted and does not
  // come by here.)
  void given(Stream& st) {
    if (st.bodyHeld + st.headHeld == 0) return;
    reserved_ -= st.bodyHeld;
    heads_ -= st.headHeld;
    st.bodyHeld = st.headHeld = 0;
    moved_ = true;
  }

  // END_STREAM on a request: check the declared length, hand it to the host.
  void endOfRequest(Stream& st) {
    st.remoteClosed = true;
    ends(st);
    if (st.declared >= 0 && static_cast<uint64_t>(st.declared) != st.body.size())
      return streamError(st.id, kProtocolError);  // 8.1.1: the lengths must agree
    buffered_ -= std::min(buffered_, st.body.size());
    st.dispatched = true;
    host_.dispatch(host_.user, st);
    // The host may have answered and the stream may be gone: `st` is not
    // touched again.
    creditConnection();
  }

  // ---- answers the session gives by itself ----

  // The longest body a request may have. Of a call it is one message, and the
  // limit on those is its own.
  size_t bodyLimit(const Stream& st) const {
    return st.call ? local_.grpcMaxMessage + grpc::kPrefix : local_.maxBodySize;
  }

  // One whose body is longer. A client that makes calls is told so as the
  // status of the call (Trailers-Only: one header block, which is also the end).
  void refuseBody(Stream& st, uint64_t size, bool endStream) {
    if (!st.call) return refuse(st, 413, endStream);
    std::string block;
    enc_.begin(block);
    encodeStatus(block, 200);
    encodeField(block, "content-type", "application/grpc");
    encodeField(block, "grpc-status", std::to_string(grpc::kResourceExhausted));
    encodeField(block, "grpc-message", grpc::tooLongText(size, local_.grpcMaxMessage));
    appendFrameHeader(out_, block.size(), kHeaders, kFlagEndHeaders | kFlagEndStream, st.id);
    out_.append(block);
    if (!endStream) sendRst(st.id, kNoError);
    drop(st);
  }

  // A request refused before it reaches the host (431, 413, 414): a response
  // with no body. When the request is still arriving the client is told to
  // stop (8.1.1), and what is already in flight is read past.
  void refuse(Stream& st, int status, bool endStream) {
    std::string block;
    enc_.begin(block);
    encodeStatus(block, status);
    encodeField(block, "content-length", "0");
    appendFrameHeader(out_, block.size(), kHeaders, kFlagEndHeaders | kFlagEndStream, st.id);
    out_.append(block);
    if (!endStream) sendRst(st.id, kNoError);
    drop(st);
  }

  // ---- sending DATA ----

  // Emits DATA frames for as much of [data, data+len) as the windows and the
  // peer's frame size allow, END_STREAM on the last when everything went -
  // in which case `finished` is set and the stream no longer exists.
  size_t writeData(Stream& st, const char* data, size_t len, bool endStream, bool& finished) {
    size_t off = 0;
    // A body of many frames: room for all of them at once (payload plus nine
    // bytes a frame), so the output buffer is not regrown - and its content
    // copied - several times on the way. Never less than double, which keeps
    // the growth geometric when several such bodies are queued in one pass.
    if (len >= kReserveBody) {
      const int64_t allow = std::min<int64_t>(st.sendWindow, connSendWindow_);
      if (allow > 0) {
        const size_t body = std::min<size_t>(len, static_cast<size_t>(allow));
        const size_t need = out_.size() + body + (body / peerMaxFrame_ + 1) * 9;
        if (need > out_.capacity()) out_.reserve(std::max(need, out_.capacity() * 2));
      }
    }
    for (;;) {
      const size_t left = len - off;
      if (left == 0) {
        if (endStream) {  // an empty frame carries the flag (no window needed)
          appendFrameHeader(out_, 0, kData, kFlagEndStream, st.id);
          localEnd(st);
          finished = true;
        }
        return off;
      }
      const int64_t allow = std::min<int64_t>(st.sendWindow, connSendWindow_);
      if (allow <= 0) return off;
      size_t take = std::min<size_t>(left, peerMaxFrame_);
      if (static_cast<int64_t>(take) > allow) take = static_cast<size_t>(allow);
      const bool last = endStream && take == left;
      appendFrameHeader(out_, take, kData, last ? kFlagEndStream : 0, st.id);
      out_.append(data + off, take);
      st.sendWindow -= static_cast<int64_t>(take);
      connSendWindow_ -= static_cast<int64_t>(take);
      off += take;
      if (last) {
        localEnd(st);
        finished = true;
        return off;
      }
    }
  }

  // A stream has bytes held back. When the connection's window is what is
  // spent, a connection-level WINDOW_UPDATE has to come back for it
  // (onWindowUpdate); one held back by its own window alone gains nothing
  // from that frame. Noted where a stream is found waiting, which is off the
  // path of a response that goes out whole.
  void waitsForConnection() {
    if (connSendWindow_ <= 0) connStarved_ = true;
  }

  // Returns false when the stream finished (and is gone). `wake` is set to
  // the host's object for the stream when the host is to be told that it has
  // room again. The caller tells it (host_.writable) and does so last: told
  // from here, a host that ended the response inside the call - which it may,
  // when it is called in place - left the caller reading a stream that had
  // been released, or one already given to another request.
  bool flushStream(Stream& st, void*& wake) {
    bool finished = false;
    const bool trailed = !st.trailers.empty();
    const size_t sent = writeData(st, st.pending.data() + st.pendingOff,
                                  st.pending.size() - st.pendingOff, st.pendingEnd && !trailed, finished);
    heldSent_ += sent;
    moved_ = true;
    if (finished) return false;
    if (trailed && st.pendingOff + sent == st.pending.size()) {
      std::string block;
      enc_.begin(block);
      block.append(st.trailers);
      st.pending.clear();
      st.pendingEnd = false;
      sendHeaders(st, block, /*endStream=*/true);
      return false;
    }
    st.pendingOff += sent;
    if (st.pendingOff == st.pending.size()) {
      st.pending.clear();
      st.pendingOff = 0;
    } else if (st.pendingOff >= kPendingCompact && st.pendingOff >= st.pending.size() / 2) {
      // The sent part is dropped once it is the larger half: each byte is
      // moved at most once, whatever the number of window updates it takes
      // to drain (erasing per update moved the whole rest every time).
      st.pending.erase(0, st.pendingOff);
      st.pendingOff = 0;
    }
    if (st.pending.empty() && !st.pendingEnd) st.blocked = false;
    else waitsForConnection();
    if (st.wantDrain && st.user != nullptr && st.pending.size() - st.pendingOff < kDrainMark &&
        host_.writable) {
      st.wantDrain = false;
      wake = st.user;
    }
    return true;
  }

  // Streams waiting on a window, in the order they began to wait. The list
  // is gone through in a copy the host cannot reach (it is called from
  // here, and may queue more), kept from call to call so that going through
  // it allocates nothing; and no further than the connection's window
  // lasts - past that no stream can send, and the rest keep their places.
  void flushBlocked() {
    if (blocked_.empty()) return;
    flushing_.clear();
    flushing_.swap(blocked_);
    connStarved_ = false;
    size_t i = 0;
    for (; i < flushing_.size(); i++) {
      if (dead_) return;
      if (connSendWindow_ <= 0) break;
      const uint32_t id = flushing_[i];
      Stream* st = find(id);
      if (st == nullptr || !st->blocked) continue;
      void* wake = nullptr;
      if (flushStream(*st, wake) && st->blocked) blocked_.push_back(id);
      if (wake != nullptr) host_.writable(host_.user, wake);  // last: `st` may be gone after it
    }
    if (i < flushing_.size()) {
      blocked_.insert(blocked_.end(), flushing_.begin() + static_cast<std::ptrdiff_t>(i), flushing_.end());
      connStarved_ = true;
    }
  }

  // Our END_STREAM is out. A request still arriving is no longer wanted
  // (8.1: the response may complete first); the stream is over either way.
  void localEnd(Stream& st) {
    st.localClosed = true;
    st.trailers.clear();
    st.pending.clear();
    st.pendingOff = 0;
    st.pendingEnd = false;
    if (!st.remoteClosed) sendRst(st.id, kNoError);
    release(st);
    calm_.answered();
    const bool brought = st.arriving || st.whole != 0;
    drop(st);
    if (brought) [[unlikely]] creditConnection(/*shed=*/false);  // what it had buffered is gone
  }

  // ---- errors ----

  void sendRst(uint32_t id, uint32_t code) {
    appendFrameHeader(out_, 4, kRstStream, 0, id);
    appendU32(out_, code);
    recentReset_[recentAt_++ % kRecentResets] = id;
  }

  bool recentlyReset(uint32_t id) const {
    for (const uint32_t r : recentReset_)
      if (r == id) return true;
    return false;
  }

  // An error confined to one stream (5.4.2).
  void streamError(uint32_t id, uint32_t code) {
    Stream* st = find(id);
    // The peer made the server reset the stream. For a request the host was
    // given that is a request's worth of work for nothing, exactly as when
    // the peer resets it itself, and it costs the same (CVE-2023-44487); any
    // other is one more frame answered for free.
    if (!calm(st != nullptr && st->dispatched ? Calm::kCostReset : Calm::kCostControl)) return;
    sendRst(id, code);
    if (st == nullptr) return;
    abortHeld(*st);
    drop(*st);
    creditConnection();  // what it had buffered is gone: the window may reopen
  }

  // The host loses a request it holds: it is told, and the stream is no
  // longer its to answer.
  void abortHeld(Stream& st) {
    void* const held = st.user;
    if (held == nullptr) return;
    st.user = nullptr;
    if (held_ > 0) held_--;
    if (host_.aborted) host_.aborted(host_.user, held);
  }

  void unblock(uint32_t id) {
    moved_ = true;
    for (size_t i = 0; i < blocked_.size(); i++) {
      if (blocked_[i] == id) {
        blocked_.erase(blocked_.begin() + static_cast<std::ptrdiff_t>(i));
        return;
      }
    }
  }

  // An error that ends the connection (5.4.1): GOAWAY, then nothing more.
  void connectionError(uint32_t code) {
    if (dead_) return;
    sendGoaway(code);
    dead_ = stop_ = true;
  }

  // (A second one may not name a stream above the first's, 6.8: what came
  // between them was not processed.)
  void sendGoaway(uint32_t code) {
    if (!goawaySent_) goawayAt_ = lastStreamId_;
    goawaySent_ = true;
    appendFrameHeader(out_, 8, kGoaway, 0, 0);
    appendU32(out_, goawayAt_);
    appendU32(out_, code);
  }

  // A frame that cost the peer nothing and has nothing to show for itself
  // (Calm). False: that was one too many, and the connection is over.
  bool calm(uint32_t cost) {
    if (calm_.spend(cost, now_)) return true;
    connectionError(kEnhanceYourCalm);
    return false;
  }

  // ---- streams ----

  bool isIdle(uint32_t id) const { return (id & 1) == 0 || id > lastStreamId_; }

  Stream* find(uint32_t id) const { return streams_.find(id); }

  Stream* open(uint32_t id) {
    Stream* st;
    if (!free_.empty()) {
      st = free_.back();
      free_.pop_back();
    } else {
      st = new Stream();
    }
    st->id = id;
    st->since = now_;
    st->sendWindow = peerInitialWindow_;
    st->recvWindow = local_.initialWindowSize;
    streams_.insert(id, st);
    return st;
  }

  // The stream is over: forget it, keep its buffers for the next one.
  void drop(Stream& st) {
    if (st.user != nullptr) {
      st.user = nullptr;
      if (held_ > 0) held_--;
    }
    ends(st);
    if (!st.dispatched || st.streamed) {
      less(st.body.size() - st.whole);
      untaken_ -= st.whole;
      given(st);
    }
    if (st.blocked) unblock(st.id);
    streams_.erase(st.id);
    st.id = 0;
    st.recvUnacked = 0;
    st.declared = -1;
    st.remoteClosed = st.localClosed = st.dispatched = st.wantDrain = false;
    st.call = st.streamed = false;
    st.tooLong = 0;
    st.begun = 0;
    st.whole = 0;
    st.received = 0;
    st.trailers.clear();
    st.method = Method::OTHER;
    st.methodStr.clear();
    st.path.clear();
    st.query.clear();
    st.headerCount = 0;
    st.body.clear();
    if (st.body.capacity() > 16384) st.body.shrink_to_fit();
    // (With the head of an ordinary request, not of the largest it had: there
    // is a pool of these for every connection.)
    if (st.headers.retained() > 16384) [[unlikely]] HeaderList().swap(st.headers);
    if (st.path.capacity() + st.query.capacity() > 16384) [[unlikely]] {
      std::string().swap(st.path);
      std::string().swap(st.query);
    }
    st.expectContinue = false;
    st.pending.clear();
    st.pendingOff = 0;
    if (st.pending.capacity() > 16384) st.pending.shrink_to_fit();
    st.pendingEnd = false;
    st.blocked = false;
    if (free_.size() < kFreeStreams) {
      free_.push_back(&st);
    } else {
      delete &st;
    }
  }

  static constexpr uint32_t kMaxContinuations = 64;
  static constexpr size_t kRecentResets = 32;
  static constexpr size_t kFreeStreams = 128;
  static constexpr size_t kDrainMark = 64 * 1024;
  static constexpr size_t kPendingCompact = 64 * 1024;
  static constexpr size_t kReserveBody = 32 * 1024;
  // A request body's declared length is reserved in full when the header
  // block arrives if it is at most kReserveAtOnce, and otherwise once one
  // kReserveShare-th of it has been received (dataBody).
  static constexpr size_t kReserveAtOnce = 64 * 1024;
  static constexpr size_t kReserveShare = 16;

  Settings local_;
  Host host_;
  HeadReader head_;
  Calm calm_;
  Turns turns_;
  HpackDecoder hpack_;
  Encoder enc_;
  std::string out_;
  std::string in_;  // a frame split across reads, or input kept while paused
  size_t inOff_ = 0;  // how much of in_ has been consumed
  std::string late_;  // what came while feed() was on the stack
  size_t prefaceSeen_ = 0;
  // A DATA frame whose payload is being taken as it arrives (dataBegin):
  // the payload bytes still to come, the frame's length and END_STREAM
  // flag, and its stream (0 when the payload is only read past).
  uint32_t dataLeft_ = 0;
  uint32_t dataLen_ = 0;
  uint32_t dataStream_ = 0;
  bool dataEnd_ = false;
  bool settingsSeen_ = false;
  bool dead_ = false;
  bool paused_ = false;
  bool stop_ = false;  // dead_ || paused_: the one flag the frame loop reads
  bool goawaySent_ = false;
  bool shedDue_ = false;  // creditConnection
  uint32_t goawayAt_ = 0;

  // The peer's settings.
  uint32_t peerMaxFrame_ = kMinFrameSize;
  uint32_t peerInitialWindow_ = kDefaultWindow;

  int64_t connSendWindow_ = kDefaultWindow;
  int64_t connGranted_ = kDefaultWindow;  // the window the peer has given in all: less connSendWindow_, the DATA bytes sent
  bool connStarved_ = false;              // a stream is waiting for the connection's window
  int64_t connRecvWindow_ = kDefaultWindow;
  uint32_t connRecvUnacked_ = 0;
  size_t buffered_ = 0;  // request body bytes the host cannot have yet: of requests, and of messages (streamed), not all there
  size_t untaken_ = 0;   // ...and the ones it has been told of and not taken
  size_t reserved_ = 0;  // ...and the capacity set aside for them (roomFor)
  size_t heads_ = 0;     // the heads of requests whose bodies are still arriving, by storage
  bool moved_ = false;   // a figure of memory() changed since counted()
  bool feeding_ = false; // feed() is on the stack
  uint64_t heldSent_ = 0;  // see heldSent()

  FlatMap<Stream*> streams_;
  std::vector<Stream*> free_;
  std::vector<uint32_t> blocked_;
  std::vector<uint32_t> flushing_;  // flushBlocked's working copy
  uint32_t lastStreamId_ = 0;
  size_t held_ = 0;

  // A header block spread over CONTINUATION frames.
  uint32_t contStream_ = 0;
  uint32_t contFrames_ = 0;
  bool contEndStream_ = false;
  std::string hbuf_;

  uint32_t recentReset_[kRecentResets] = {};
  size_t recentAt_ = 0;

  uint64_t now_ = 0;
  uint64_t begunAt_ = 0;
  uint64_t heardAt_ = 0;
  uint64_t pinged_ = 0;
};

}  // namespace h2
}  // namespace engine
}  // namespace moro
