// libFuzzer harness for the HTTP/3 session (src/http3.h): a client that sends
// anything on any stream, in any pieces, with windows, acknowledgments, resets
// and closes in between, to a host that answers at once, later, in parts, or
// gives a request up - over the transport of the unit tests (http3_wire.h),
// whose checks trap here: no byte lent may change before it is acknowledged,
// nothing is credited that did not arrive, no stream is written after its end,
// and the host is never called from inside the transport's calls - nor, once
// it has let go of the connection, at all. A host that does so from inside one
// of its calls learns of each request it holds once.
//
// In the end everything that was begun is let finish, or the connection is
// over: nothing may be left waiting, held or counted.
//
//   clang++ -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined \
//     test/fuzz/fuzz_http3.cc -o /tmp/fuzz_http3 && \
//   /tmp/fuzz_http3 -max_total_time=60 test/fuzz/corpus/http3
//
// Byte 0: bit 0 opens the client's control and encoder streams properly first,
// bit 1 gives the session limits small enough to reach, bits 2-3 what the host
// does with a request, bit 4 no QPACK table, bit 5 small windows, bit 6 a host
// that keeps requests behind what waits to be sent, bit 7 one that ends the
// connection from inside one of its calls: byte 1 then says which (low four
// bits), and whether it closes it at once or has its answers delivered (bit 4).
// The rest is operations: a byte (low four bits: which; high four: of which
// stream), and for the ones that send, a length and the bytes.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "../../src/http3.h"

using namespace moro::engine;
using namespace moro::engine::h3;

// (Not a trap: on arm64 that is a signal libFuzzer does not catch, and the input is lost.)
#define CHECK(c)                                                     \
  do {                                                               \
    if (!(c)) {                                                      \
      std::fprintf(stderr, "CHECK %s:%d: %s\n", __FILE__, __LINE__, #c); \
      std::abort();                                                  \
    }                                                                \
  } while (0)
#include "../http3_wire.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  const uint8_t how = data[0];
  Settings settings;
  if (how & 2) {
    settings.maxBodySize = 2000;
    settings.maxHeaders = 6;
    settings.maxUriSize = 60;
  }
  if (how & 16) settings.qpackMaxTableCapacity = 0;
  settings.grpcMaxMessage = (how & 2) ? 300 : 100000;  // (of the calls among the requests: operation 4)
  if (how & 32) {
    settings.streamWindow = 100;
    settings.connectionWindow = 3000;
  }
  Wire w(settings, (how & 2) ? 300 : 16384);
  std::vector<Stream*> held;
  const std::string head = [] {
    std::string s;
    qpack::encodePrefix(s);
    qpack::encodeStatus(s, 200);
    qpack::encodeField(s, "content-type", "text/plain");
    return s;
  }();
  uint64_t seen = 0;
  const auto forget = [&](void* h) {
    const auto it = std::find(held.begin(), held.end(), static_cast<Stream*>(h));
    CHECK(it != held.end());
    held.erase(it);
  };
  // The host lets go of the connection, as the server does.
  int endIn = (how & 128) ? 1 + (data[1] & 15) : 0;
  bool letGo = false;
  const auto end = [&](bool deliver) {
    if (letGo || w.s->dead()) return;
    letGo = true;
    w.s->forEachHeld(forget);
    CHECK(held.empty());
    w.s->forgetHeld();
    if (deliver) w.s->part();
    else w.s->abandon();
  };
  const auto called = [&] {
    CHECK(!letGo);
    if (endIn != 0 && --endIn == 0) end((data[1] & 16) != 0);
    return letGo;
  };
  w.onRequest = [&](Stream& st) {
    CHECK(!letGo);
    for (size_t i = 0; i < st.headerCount; i++) seen += st.headers[i].name.size() + st.headers[i].value.size();
    if (st.streamed) {
      if (called()) return;
      w.s->hold(st, &st);
      held.push_back(&st);
      return;
    }
    switch ((how >> 2) & 3) {
      case 0: w.s->respond(st, head, st.body.data(), st.body.size()); called(); return;
      case 1: w.s->sendHeaders(st, head, true); called(); return;
      default: break;
    }
    if (called()) return;
    w.s->hold(st, &st);
    if ((how >> 2 & 3) == 3) w.s->sendHeaders(st, head, false);
    held.push_back(&st);
  };
  w.onAborted = [&](void* h) {
    CHECK(!letGo);
    forget(h);
    called();
  };
  w.onWritable = [&](void* h) {
    CHECK(std::find(held.begin(), held.end(), static_cast<Stream*>(h)) != held.end());
    called();
  };
  w.onStreams = [](const Stream& st) { return st.path == "/s"; };
  w.onReadable = [&](void* h) {
    CHECK(!letGo && std::find(held.begin(), held.end(), static_cast<Stream*>(h)) != held.end());
    called();
  };
  if (how & 64) {
    w.onWaits = [&] {
      CHECK(!letGo);
      return w.s->sendable() >= 2000 ? Hold::Behind : Hold::No;
    };
  }
  w.s->start();
  if (how & 1) {
    w.send(2, varint(kStreamControl) + frame(kFrameSettings, ""));
    std::string table = varint(kStreamEncoder);
    if ((how & 16) == 0) qpack::writeInt(table, 5, 0x20, 4096);
    w.send(6, table);
  }
  size_t at = (how & 128) ? 2 : 1;
  const auto bytesOf = [&](size_t n) {
    n = std::min(n, size - at);
    std::string s(reinterpret_cast<const char*>(data + at), n);
    at += n;
    return s;
  };
  // Clients' streams: four of requests in each block of four, and unidirectional ones.
  const auto request = [](uint8_t op) { return int64_t{4} * (op >> 4); };
  const auto uni = [](uint8_t op) { return int64_t{4} * (op >> 6) + 2; };
  while (at < size && !w.s->dead()) {
    const uint8_t op = data[at++];
    const uint8_t arg = at < size ? data[at] : 0;
    switch (op & 15) {
      case 0:
      case 1:
      case 2:  // bytes on a request, the last of them for 2
        at += at < size;
        w.send(request(op), bytesOf(arg), (op & 15) == 2);
        break;
      case 3:  // on another stream
        at += at < size;
        w.send(uni(op), bytesOf(arg), (op & 0x20) != 0);
        break;
      case 4: {  // the head of a good request, with a field from the input
        at += at < size;
        std::string s;
        qpack::encodePrefix(s);
        for (const auto& [n, v] : Fields{{":method", (arg & 1) ? "POST" : "GET"}, {":scheme", "https"}, {":authority", "a"}, {":path", (arg & 8) ? "/s" : "/x"}}) {
          qpack::encodeField(s, n, v);
        }
        if ((arg & 5) == 5) qpack::encodeField(s, "content-type", "application/grpc");  // a call; to "/s", one that is taken as it comes
        const std::string more = bytesOf(arg >> 2);
        qpack::encodeField(s, (arg & 2) ? "content-length" : "priority", more);
        w.send(request(op), frame(kFrameHeaders, s));
        break;
      }
      case 5: {  // a frame of the right length
        at += at < size;
        const std::string body = bytesOf(arg);
        w.send(request(op), frame(kFrameData, body), (op & 0x80) != 0);
        break;
      }
      case 6: w.read(); break;
      case 7: w.flush(1 + arg, 1 + (op >> 4)); at += at < size; break;
      case 8: {
        at += at < size;
        for (auto& [id, e] : w.ends) {
          if (e.window == UINT64_MAX && !Wire::uni(id) && (op & 0x10)) e.window = e.got.size();
          else if (e.window != UINT64_MAX) w.window(id, e.window + arg * 16u);
        }
        break;
      }
      case 9:
        at += at < size;
        for (auto& [id, e] : w.ends) w.ack(id, e.acked + arg * 8u);
        w.reap();
        break;
      case 10: w.reset(request(op)); break;
      case 11: w.stop(request(op)); break;
      case 12:
        at += at < size;
        if (!held.empty()) {
          Stream* st = held[(op >> 4) % held.size()];
          if (st->streamed) {
            std::string got;
            w.s->take(*st, got);
            for (size_t in = 0; in < got.size();) {
              CHECK(got.size() - in >= grpc::kPrefix);
              const uint32_t n = grpc::messageLength(got.data() + in);
              CHECK(n <= settings.grpcMaxMessage && n <= got.size() - in - grpc::kPrefix);
              in += grpc::kPrefix + n;
            }
            if (arg & 1) break;
            w.s->sendMessage(*st, false, got.data(), got.size() % 4000);
            w.s->sendHeaders(*st, head, true);
            forget(st);
            break;
          }
          const std::string part(size_t{arg} * 300, 'r');
          const bool end = (arg & 3) == 0;
          if (((how >> 2) & 3) == 2) {
            w.s->respond(*st, head, part.data(), part.size());
            forget(st);
          } else {
            st->wantDrain = !end && w.s->sendData(*st, part.data(), part.size(), end) > 1000;
            if (end) w.s->sendData(*st, part.data(), part.size(), true), forget(st);
          }
        }
        break;
      case 13:
        if (!held.empty()) {
          Stream* st = held[(op >> 4) % held.size()];
          w.s->reset(*st, kInternalError);
          forget(st);
        }
        break;
      case 14:
        w.now += 1 + 50u * (op >> 4);
        w.s->expire(w.now, 1000);
        break;
      default:
        if (op & 0x40) end((op & 0x80) != 0);
        else w.s->goaway();
        break;
    }
    w.checkLent();
  }
  if (!w.s->dead()) {
    w.read();
    for (Stream* st : std::vector<Stream*>(held)) {
      w.s->sendHeaders(*st, head, true);
      if (((how >> 2) & 3) == 3 && !st->streamed) w.s->sendData(*st, nullptr, 0, true);
    }
    held.clear();
    for (auto& [id, e] : w.ends) {
      if (!Wire::uni(id) && !e.closed && e.st != nullptr) w.reset(id);
      w.window(id, UINT64_MAX);
    }
    w.run();
    w.run();
    if (!w.s->dead()) {
      for (const Stream* st : held) w.s->sendHeaders(*const_cast<Stream*>(st), head, true);  // (dispatched by the last read)
      held.clear();
      w.run();
      w.run();
      CHECK(w.s->waiting() == 0 && w.s->sendable() == 0 && w.s->held() == 0 && w.s->arriving() == 0);
      CHECK(!letGo || !w.s->answering());
      CHECK(w.connCredit == w.connSent);
      size_t open = 0;
      for (const auto& [id, e] : w.ends) open += !Wire::uni(id) && e.st != nullptr && !e.closed;
      CHECK(w.s->requests() == open);
    }
  }
  return seen == UINT64_MAX;
}
