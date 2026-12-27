// What gRPC is on the wire, as far as the engine deals with it: which request
// is a call, the five bytes in front of every message, and the deadline a
// client gives. (gRPC over HTTP/2, PROTOCOL-HTTP2.md of the gRPC project; the
// same over HTTP/3.)
//
// The engine knows nothing of services, of Protocol Buffers or of status
// codes beyond the two it gives by itself. It hands a call to the application
// when its message is whole, or for a method that takes a stream of them as
// they come (Server, "gRPC"), and frames what it is given in return.
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#include "http_parser.h"

namespace moro {
namespace engine {
namespace grpc {

// A message is prefixed by one byte that says whether it is compressed and
// four that give its length.
inline constexpr size_t kPrefix = 5;

// Status codes the engine answers with by itself.
inline constexpr int kResourceExhausted = 8;

inline uint32_t messageLength(const char* prefix) {
  const unsigned char* p = reinterpret_cast<const unsigned char*>(prefix);
  return (static_cast<uint32_t>(p[1]) << 24) | (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 8) | p[4];
}

inline void putPrefix(char* w, bool compressed, uint32_t length) {
  w[0] = compressed ? 1 : 0;
  w[1] = static_cast<char>(length >> 24);
  w[2] = static_cast<char>((length >> 16) & 0xff);
  w[3] = static_cast<char>((length >> 8) & 0xff);
  w[4] = static_cast<char>(length & 0xff);
}

// "application/grpc", or that with a "+" and the name of a codec behind it, or
// with parameters. "application/grpc-web" is another protocol.
inline bool isCallType(std::string_view v) {
  constexpr std::string_view type = "application/grpc";
  if (v.size() < type.size() || !iequals(v.substr(0, type.size()), type)) return false;
  return v.size() == type.size() || v[type.size()] == '+' || v[type.size()] == ';';
}

// A request that is a call: POST with that content type.
inline bool isCall(Method method, const HeaderList& headers) {
  if (method != Method::POST) return false;
  for (const Header h : headers) {
    if (h.name.size() == 12 && h.name == "content-type") return isCallType(h.value);
  }
  return false;
}

// `grpc-timeout`: at most eight digits and a unit. In whole milliseconds,
// rounded up, so that a deadline is never early; what is longer than 49 days is
// 49 days. False when it is not of that form.
inline bool parseTimeout(std::string_view v, uint32_t& ms) {
  if (v.size() < 2 || v.size() > 9) return false;
  uint64_t n = 0;
  for (const char ch : v.substr(0, v.size() - 1)) {
    if (ch < '0' || ch > '9') return false;
    n = n * 10 + static_cast<uint64_t>(ch - '0');
  }
  switch (v.back()) {
    case 'H': n *= 3600000; break;
    case 'M': n *= 60000; break;
    case 'S': n *= 1000; break;
    case 'm': break;
    case 'u': n = (n + 999) / 1000; break;
    case 'n': n = (n + 999999) / 1000000; break;
    default: return false;
  }
  ms = static_cast<uint32_t>(std::min<uint64_t>(n, UINT32_MAX));
  return true;
}

// The compressions of messages the application can be told of by number.
enum : uint32_t { kIdentity = 0, kGzip = 1, kDeflate = 2, kOther = 3 };

inline uint32_t encodingOf(std::string_view v) {
  if (v.empty() || v == "identity") return kIdentity;
  if (v == "gzip") return kGzip;
  if (v == "deflate") return kDeflate;
  return kOther;
}

// `grpc-accept-encoding`, as one bit for each of those the application can
// use (bit 0: gzip, bit 1: deflate).
inline uint32_t acceptedEncodings(std::string_view v) {
  uint32_t bits = 0;
  while (!v.empty()) {
    const size_t comma = v.find(',');
    const std::string_view one = trimOWS(v.substr(0, comma));
    if (one == "gzip") bits |= 1;
    else if (one == "deflate") bits |= 2;
    if (comma == std::string_view::npos) break;
    v.remove_prefix(comma + 1);
  }
  return bits;
}

// The messages at the front of what a call has sent so far. `whole` is how
// many bytes of `body` are complete messages, as found up to now, and moves
// on over those that have become complete since. False when the next message
// is longer than `maxMessage`: it is not going to be received, and `tooLong` is
// what it said.
inline bool advance(const std::string& body, size_t& whole, size_t maxMessage, uint32_t& tooLong) {
  while (body.size() - whole >= kPrefix) {
    const uint32_t length = messageLength(body.data() + whole);
    if (length > maxMessage) {
      tooLong = length;
      return false;
    }
    if (body.size() - whole < kPrefix + static_cast<size_t>(length)) break;
    whole += kPrefix + length;
  }
  return true;
}

// What a client is told of a message the server does not take.
inline std::string tooLongText(uint64_t size, size_t max) {
  return "Received message larger than max (" + std::to_string(size) + " vs " + std::to_string(max) + ")";
}

}  // namespace grpc
}  // namespace engine
}  // namespace moro
