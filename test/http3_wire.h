// QUIC as an HTTP/3 session sees it (h3::Transport), for the unit tests and the
// fuzzer: streams that deliver what they are given in any pieces, windows,
// acknowledgments, resets, and what a transport is entitled to - that memory
// it was lent stays as it was until the client has acknowledged it, that
// nothing is credited that did not arrive, that a stream is reset once and not
// written after, that the host is never called from inside its calls.
//
// Whoever includes this has included src/http3.h, defined CHECK(condition),
// and is `using namespace` moro::engine and moro::engine::h3.

#pragma once

using Fields = std::vector<std::pair<std::string, std::string>>;

static const uint8_t* bytes(const std::string& s) { return reinterpret_cast<const uint8_t*>(s.data()); }

static bool decodeAll(qpack::Decoder& d, const std::string& section, Fields& out, bool* used = nullptr) {
  bool u = false;
  out.clear();
  const bool ok = d.decode(bytes(section), section.size(), u, [&](std::string_view n, std::string_view v) {
    out.emplace_back(std::string(n), std::string(v));
  });
  if (used != nullptr) *used = u;
  return ok;
}
struct Frame {
  uint64_t type;
  std::string payload;
};
static std::vector<Frame> frames(const std::string& s, bool* whole = nullptr) {
  std::vector<Frame> out;
  const uint8_t* p = bytes(s);
  const uint8_t* const end = p + s.size();
  if (whole != nullptr) *whole = true;
  while (p < end) {
    uint64_t type, length;
    if (!getVarint(p, end, type) || !getVarint(p, end, length) || length > static_cast<uint64_t>(end - p)) {
      if (whole != nullptr) *whole = false;
      break;
    }
    out.push_back({type, std::string(reinterpret_cast<const char*>(p), static_cast<size_t>(length))});
    p += length;
  }
  return out;
}

static std::string varint(uint64_t v) {
  char b[8];
  return std::string(b, static_cast<size_t>(putVarint(b, v) - b));
}
static std::string frame(uint64_t type, const std::string& payload) { return varint(type) + varint(payload.size()) + payload; }
static std::string section(const Fields& fields) {
  std::string s;
  qpack::encodePrefix(s);
  for (const auto& [n, v] : fields) {
    // (Pseudo-header names are not among the ones the encoder knows: literal.)
    qpack::encodeField(s, n, v, false, v.size() % 2 == 0);
  }
  return s;
}
static std::string request(const std::string& path, const Fields& more = {}, const std::string& method = "GET") {
  Fields f{{":method", method}, {":scheme", "https"}, {":authority", "a.example"}, {":path", path}};
  f.insert(f.end(), more.begin(), more.end());
  return frame(kFrameHeaders, section(f));
}

struct Response {
  std::string status;
  Fields fields;
  std::string body;
  int interim = 0;
};

struct Wire {
  // One stream, from the client's end.
  struct End {
    Stream* st = nullptr;
    bool ours = false;            // the server's
    std::string got;              // what the server has sent on it
    bool fin = false;             // ...and that it was all
    bool finAcked = false;
    uint64_t acked = 0;
    uint64_t window = UINT64_MAX;  // how much of it the client lets the server send
    int64_t reset = -1;           // RESET_STREAM from the server
    int64_t stop = -1;            // STOP_SENDING from the server
    bool clientDone = false;      // FIN or RESET_STREAM from the client
    bool clientStopped = false;   // STOP_SENDING from the client
    uint64_t sent = 0;            // by the client
    uint64_t credit = 0;
    bool closed = false;
  };
  // Memory the transport was given and may still have to send again.
  struct Lent {
    int64_t id;
    uint64_t end;
    const uint8_t* data;
    std::string copy;
  };

  Settings settings;
  StreamPool pool;
  std::map<int64_t, End> ends;
  std::vector<Lent> lent;
  std::unique_ptr<Session> s;
  uint64_t connCredit = 0;
  uint64_t connSent = 0;
  uint64_t now = 1000;
  int64_t nextOurs = 3;
  int uniAllowed = 16;
  bool inside = false;  // in one of the session's transport calls or ours into it: the host must not be called
  std::function<void(Stream&)> onRequest;
  std::function<void(void*)> onAborted;
  std::function<void(void*)> onWritable;
  std::function<Hold()> onWaits;
  std::function<bool(const Stream&)> onStreams;
  std::function<void(void*)> onReadable;
  std::vector<std::string> log;  // requests, as the host saw them
  std::vector<int64_t> order;    // streams, as their bytes went out
  size_t dispatched = 0, aborted = 0;

  explicit Wire(Settings with = Settings(), uint32_t headerList = 16384) : settings(with) {
    settings.maxHeaderListSize = headerList;
    Host host;
    host.user = this;
    host.dispatch = [](void* u, Stream& st) {
      Wire* w = static_cast<Wire*>(u);
      CHECK(!w->inside);
      w->dispatched++;
      const char* const method = st.method == Method::GET ? "GET" : st.method == Method::POST ? "POST" : st.method == Method::PUT ? "PUT" : "?";
      std::string line = std::to_string(st.id) + " " + method + " " + st.path + "?" + st.query;
      for (size_t i = 0; i < st.headerCount; i++) line += " " + std::string(st.headers[i].name) + "=" + std::string(st.headers[i].value);
      w->log.push_back(line + " [" + st.body + "]");
      if (w->onRequest) w->onRequest(st);
    };
    host.aborted = [](void* u, void* held) {
      Wire* w = static_cast<Wire*>(u);
      CHECK(!w->inside);
      w->aborted++;
      if (w->onAborted) w->onAborted(held);
    };
    host.writable = [](void* u, void* held) {
      Wire* w = static_cast<Wire*>(u);
      CHECK(!w->inside);
      if (w->onWritable) w->onWritable(held);
    };
    host.streams = [](void* u, const Stream& st) {
      Wire* w = static_cast<Wire*>(u);
      return w->onStreams && w->onStreams(st);
    };
    host.readable = [](void* u, void* held) {
      Wire* w = static_cast<Wire*>(u);
      CHECK(!w->inside);
      if (w->onReadable) w->onReadable(held);
    };
    host.waits = [](void* u) {
      Wire* w = static_cast<Wire*>(u);
      return w->onWaits ? w->onWaits() : Hold::No;
    };
    Transport t;
    t.user = this;
    t.openUni = [](void* u, Stream* st) {
      Wire* w = static_cast<Wire*>(u);
      if (w->uniAllowed == 0) return int64_t{-1};
      w->uniAllowed--;
      const int64_t id = w->nextOurs;
      w->nextOurs += 4;
      End& e = w->ends[id];
      e.st = st;
      e.ours = true;
      e.clientDone = true;
      return id;
    };
    t.reset = [](void* u, int64_t id, uint64_t code) {
      End& e = static_cast<Wire*>(u)->ends[id];
      CHECK(e.reset == -1 && !e.fin && !e.closed);
      e.reset = static_cast<int64_t>(code);
    };
    t.stop = [](void* u, int64_t id, uint64_t code) {
      End& e = static_cast<Wire*>(u)->ends[id];
      CHECK(!e.closed);
      if (e.stop == -1) e.stop = static_cast<int64_t>(code);
    };
    t.creditStream = [](void* u, int64_t id, uint64_t n) {
      End& e = static_cast<Wire*>(u)->ends[id];
      e.credit += n;
      CHECK(e.credit <= e.sent);
    };
    t.creditConnection = [](void* u, uint64_t n) {
      Wire* w = static_cast<Wire*>(u);
      w->connCredit += n;
      CHECK(w->connCredit <= w->connSent);
    };
    t.find = [](void* u, int64_t id) -> Stream* {
      Wire* w = static_cast<Wire*>(u);
      const auto it = w->ends.find(id);
      return it == w->ends.end() || it->second.closed ? nullptr : it->second.st;
    };
    s = std::make_unique<Session>(settings, host, t, pool);
  }

  static bool uni(int64_t id) { return (id & 2) != 0; }
  End& open(int64_t id) {
    End& e = ends[id];
    if (e.st == nullptr) {
      inside = true;
      e.st = s->onOpen(id, uni(id), now);
      inside = false;
    }
    return e;
  }
  // The client sends on a stream. (After STOP_SENDING the transport drops it.)
  void send(int64_t id, std::string_view data, bool fin = false) {
    End& e = open(id);
    if (e.closed || e.clientDone) return;
    e.sent += data.size();
    connSent += data.size();
    e.clientDone = fin;
    if (e.stop != -1) {
      connCredit += data.size();
      return;
    }
    inside = true;
    // From memory that is gone when the call returns, as a packet's is.
    std::vector<char> copy(data.begin(), data.end());
    s->onData(*e.st, reinterpret_cast<const uint8_t*>(copy.data()), copy.size(), fin, now);
    std::fill(copy.begin(), copy.end(), '\xdd');
    inside = false;
  }
  void reset(int64_t id) {
    End& e = open(id);
    if (e.closed || e.clientDone) return;
    e.clientDone = true;
    inside = true;
    s->onReset(*e.st, now);
    inside = false;
  }
  void stop(int64_t id) {
    End& e = open(id);
    if (e.closed || e.clientStopped) return;
    e.clientStopped = true;
    inside = true;
    s->onStopSending(*e.st, now);
    inside = false;
  }
  // The read is over, as quic.h ends one.
  void read() {
    if (s->pendingEvents()) s->deliver();
    s->settle();
  }

  // Puts what may go into packets of `room` bytes; at most `packets` of them.
  void flush(size_t room = 1200, size_t packets = SIZE_MAX) {
    inside = true;
    for (size_t sent = 0; sent < packets && !s->dead(); sent++) {
      size_t left = room;
      bool any = false;
      while (left > 0) {
        Stream* st = s->next();
        if (st == nullptr) break;
        End& e = ends[st->id];
        CHECK(e.st == st && !e.closed && e.reset == -1 && !e.fin);
        Span spans[4];
        bool fin = false;
        const size_t n = s->peek(*st, spans, 4, left, fin);
        size_t size = 0;
        for (size_t i = 0; i < n; i++) size += spans[i].size;
        const uint64_t window = e.window - e.got.size();
        if (window == 0 && size != 0) {
          s->waits(*st);
          continue;
        }
        size_t take = static_cast<size_t>(std::min<uint64_t>({size, left, window}));
        const bool last = fin && take == size;
        size_t rest = take;
        for (size_t i = 0; i < n && rest != 0; i++) {
          const size_t part = std::min(rest, spans[i].size);
          e.got.append(reinterpret_cast<const char*>(spans[i].data), part);
          lent.push_back({st->id, e.got.size(), spans[i].data, std::string(reinterpret_cast<const char*>(spans[i].data), part)});
          rest -= part;
        }
        if (last) e.fin = true;
        if (order.empty() || order.back() != st->id) order.push_back(st->id);
        s->wrote(*st, take, last);
        left -= take;
        any = true;
        if (take == 0 && !last) break;
      }
      if (!any) break;
    }
    inside = false;
  }
  void window(int64_t id, uint64_t upTo) {
    End& e = ends[id];
    if (e.closed || upTo <= e.window) return;
    e.window = upTo;
    if (e.st == nullptr) return;  // (not opened yet)
    inside = true;
    s->onWindow(*e.st);
    inside = false;
  }
  // The client acknowledges what it has got of a stream, up to `upTo`.
  void ack(int64_t id, uint64_t upTo = UINT64_MAX) {
    End& e = ends[id];
    if (e.closed || e.st == nullptr) return;
    upTo = std::min<uint64_t>(upTo, e.got.size());
    if (e.fin && upTo == e.got.size()) e.finAcked = true;
    if (upTo <= e.acked) return;
    // What was lent is still there, and is what it was.
    for (size_t i = 0; i < lent.size();) {
      Lent& l = lent[i];
      if (l.id == id && l.end <= upTo) {
        CHECK(std::memcmp(l.data, l.copy.data(), l.copy.size()) == 0);
        lent[i] = std::move(lent.back());
        lent.pop_back();
      } else {
        i++;
      }
    }
    const uint64_t n = upTo - e.acked;
    e.acked = upTo;
    if (e.reset != -1 || e.clientStopped) return;  // (QUIC reports nothing of a stream that was reset)
    inside = true;
    s->onAcked(*e.st, n);
    inside = false;
  }
  void checkLent() const {
    for (const Lent& l : lent) {
      const End& e = ends.at(l.id);
      if (!e.closed && e.reset == -1 && !e.clientStopped) CHECK(std::memcmp(l.data, l.copy.data(), l.copy.size()) == 0);
    }
  }
  // Streams both sides are done with are closed.
  void reap() {
    for (auto& [id, e] : ends) {
      if (e.closed || e.st == nullptr || !(e.clientDone || (e.stop != -1 && uni(id)))) continue;
      const bool ourSide = uni(id) ? !e.ours : e.finAcked || e.reset != -1 || e.clientStopped;
      if (!ourSide) continue;
      e.closed = true;
      lent.erase(std::remove_if(lent.begin(), lent.end(), [id = id](const Lent& l) { return l.id == id; }), lent.end());
      inside = true;
      s->onClosed(*e.st);
      inside = false;
    }
  }
  // Everything there is to do, until there is nothing.
  void run() {
    for (int i = 0; i < 3; i++) {
      read();
      flush();
      for (auto& [id, e] : ends) ack(id);
      reap();
    }
    read();
    flush();
  }
  Response response(int64_t id) {
    Response r;
    bool whole;
    qpack::Decoder d(0);
    for (const Frame& f : frames(ends[id].got, &whole)) {
      if (f.type == kFrameHeaders) {
        Fields fields;
        CHECK(decodeAll(d, f.payload, fields) && !fields.empty() && fields[0].first == ":status");
        if (fields[0].second[0] == '1') {
          r.interim++;
          continue;
        }
        r.status = fields[0].second;
        r.fields.assign(fields.begin() + 1, fields.end());
      } else {
        CHECK(f.type == kFrameData);
        r.body += f.payload;
      }
    }
    CHECK(whole || !ends[id].fin);
    return r;
  }
};
