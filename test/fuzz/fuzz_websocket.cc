// libFuzzer harness for the RFC 6455 WebSocket frame parser. Feeds arbitrary
// bytes as an untrusted client stream in random splits; the parser must never
// crash, over-read, or hang, and must stay failed after the first error. The
// same bytes in one piece must come to the same end: frames that are whole in
// a read are parsed in other ways (in place, short ones in one step).
//
//   clang++ -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined \
//     test/fuzz/fuzz_websocket.cc -o /tmp/fuzz_ws && /tmp/fuzz_ws -max_total_time=60

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "../../src/websocket.h"

using namespace moro::engine;

namespace {

// What the parser made of a stream: the messages and control frames in order,
// each behind a byte that says which kind, and how it failed if it did.
struct Outcome {
  std::vector<std::string> events;
  bool failed = false;
  uint16_t failCode = 0;
  bool operator==(const Outcome&) const = default;
};

Outcome parse(const uint8_t* body, size_t bodyLen, size_t chunk, const WsParser::Limits& limits, bool takes) {
  WsParser parser(limits);
  Outcome out;
  auto note = [&](int kind, std::string_view payload) {
    out.events.emplace_back(1, static_cast<char>(kind)).append(payload);
  };
  auto onMessage = [&](std::string_view payload, bool isBinary, bool isCompressed) {
    note((isBinary ? 1 : 0) | (isCompressed ? 2 : 0), payload);
  };
  auto onControl = [&](WsOpcode op, std::string_view payload) { note(0x80 | static_cast<int>(op), payload); };

  // consume() takes mutable bytes (it unmasks complete frames in place —
  // the zero-copy receive path); libFuzzer's input is const, so feed from a
  // copy, exactly like the server feeds from its own read buffer.
  std::vector<uint8_t> wire(body, body + bodyLen);
  // `takes`: the caller takes the buffer of every other buffered message (as
  // the server does for a large binary one), and the parser must carry on with
  // the string it is left.
  size_t offered = 0;
  auto onBuffer = [&](std::string& message, bool isBinary, bool isCompressed) {
    if (!takes || (offered++ & 1) != 0) return false;
    std::string mine;
    mine.swap(message);
    volatile bool more = parser.moreInRead();
    (void)more;
    onMessage(mine, isBinary, isCompressed);
    return true;
  };
  size_t off = 0;
  while (off < bodyLen) {
    size_t n = chunk < (bodyLen - off) ? chunk : (bodyLen - off);
    if (!parser.consume(wire.data() + off, n, onMessage, onControl, onBuffer)) {
      // A real server stops feeding it. If one did not: it stays failed, for
      // the same reason, and delivers nothing more.
      out.failed = true;
      out.failCode = parser.failCode();
      const size_t delivered = out.events.size();
      uint8_t empty[] = {0x81, 0x80, 0, 0, 0, 0};  // a good frame, a text of no bytes
      if (parser.consume(empty, sizeof(empty), onMessage, onControl, onBuffer) ||
          out.events.size() != delivered || parser.failCode() != out.failCode) {
        std::abort();
      }
      break;
    }
    off += n;
  }
  return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  size_t chunk = (data[0] % 16) + 1;
  // Second input byte selects the RSV1 regime so the permessage-deflate
  // parser paths (compressed first frame / continuation / control rules,
  // RFC 7692 §6) get fuzzed alongside the strict no-extension mode.
  WsParser::Limits limits;
  limits.maxMessageSize = 1 * 1024 * 1024;
  limits.pmdNegotiated = (data[1] & 1) != 0;
  const bool takes = (data[1] & 2) != 0;

  const uint8_t* body = data + 2;
  const size_t bodyLen = size - 2;
  const Outcome inPieces = parse(body, bodyLen, chunk, limits, takes);
  const Outcome inOne = parse(body, bodyLen, bodyLen, limits, false);
  if (!(inPieces == inOne)) std::abort();

  // The look for whole messages: they are what consume() makes of the same
  // bytes, or there are none and the bytes are as they were.
  WsParser parser(limits);
  std::vector<uint8_t> wire(body, body + bodyLen);
  Outcome whole;
  const uint32_t count = parser.wholeMessages(wire.data(), wire.size(), 4096, 64, [&](const char* d, size_t n, bool isBinary) {
    whole.events.emplace_back(1, static_cast<char>(isBinary ? 1 : 0)).append(d, n);
  });
  if (count != 0 ? count != whole.events.size() || !(whole == inOne)
                 : std::vector<uint8_t>(body, body + bodyLen) != wire) {
    std::abort();
  }
  return 0;
}
