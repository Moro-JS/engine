// The head of a request that arrives as a list of fields: what HTTP/2
// (RFC 9113 8.2 and 8.3) and HTTP/3 (RFC 9114 4.2 and 4.3) ask of one, which
// is the same in both. A session decodes its field section (HPACK, QPACK) and
// gives every field to a HeadReader, which decides what it means, whether it
// may be there and what the host is given for it; when the section is over,
// finish() says whether the request stands.
//
// This is the code that keeps a request from meaning one thing here and
// another behind a proxy that writes it out as HTTP/1.1, so there is one copy
// of it. What becomes of a request that does not stand - which error, on the
// stream or as a response - is each protocol's own business.
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "hpack_tables.h"
#include "http_parser.h"

// Every call in the body of a function so marked is made in line.
#if defined(__GNUC__) || defined(__clang__)
#define MORO_FLATTEN __attribute__((flatten))
#else
#define MORO_FLATTEN
#endif

namespace moro {
namespace engine {

// A byte of a field name as HTTP/2 and HTTP/3 write one (RFC 9113 8.2.1,
// RFC 9114 4.2): a token character that is not an uppercase letter.
inline constexpr std::array<bool, 256> kFieldNameChar = [] {
  std::array<bool, 256> t{};
  for (unsigned c = 0; c < 256; ++c) t[c] = kTokenChar[c] && !(c >= 'A' && c <= 'Z');
  return t;
}();

// The header names RFC 9113 8.2.2 bars from HTTP/2 and RFC 9114 4.2 from
// HTTP/3: they describe an HTTP/1.1 connection. A response carrying one is
// malformed, so the host drops them from a block written for HTTP/1.
inline bool isConnectionSpecific(std::string_view lowerName) {
  switch (lowerName.size()) {
    case 7: return lowerName == "upgrade";
    case 10: return lowerName == "connection" || lowerName == "keep-alive";
    case 16: return lowerName == "proxy-connection";
    case 17: return lowerName == "transfer-encoding";
    default: return false;
  }
}

// The request as a session assembles it. The host takes the fields at
// dispatch, by swapping: the stream gets the host's previous buffers for the
// next request it assembles.
struct RequestHead {
  long long declared = -1;    // the request's Content-Length, -1 when it gave none
  Method method = Method::OTHER;
  std::string methodStr;
  std::string path;
  std::string query;
  HeaderList headers;
  size_t headerCount = 0;
  std::string body;
  bool expectContinue = false;
};

// The server's own limits, applied to each request as HTTP/1 applies them.
struct HeadLimits {
  uint32_t maxHeaderListSize = 64 * 1024;
  size_t maxBodySize = 10 * 1024 * 1024;
  size_t maxHeaders = 100;
  size_t maxUriSize = 0;
  bool allowNonAsciiTarget = false;
};

class HeadReader {
 public:
  // `sameHost`: a request with both :authority and Host is malformed when they
  // differ (HTTP/3: RFC 9114 4.3.1 says MUST contain the same value). Without
  // it Host is replaced by :authority (HTTP/2, where a server SHOULD refuse it
  // and this one never has).
  explicit HeadReader(const HeadLimits& limits, bool sameHost = false) : limits_(limits), sameHost_(sameHost) {}

  // What is known of a head while its fields are read.
  struct Reading {
    RequestHead* st = nullptr;
    bool method = false, path = false;
    uint8_t scheme = 0;     // kSchemeNone until :scheme is seen, then what kind it names
    bool regular = false;   // a regular field has been seen: no pseudo-header may follow
    uint8_t bad = 0;        // kMalformed, kTooLarge: one byte, looked at once for every field
    bool sawHost = false;
    bool authoritySeen = false;
    uint8_t cookie = 0;     // cookie fields seen: none, one (in the list, at cookieAt), or more (joined in cookie_)
    size_t cookieAt = 0;
    size_t listSize = 0;
    long long contentLength = -1;
    std::string authority;
  };

  // One decoded field of a request head (RFC 9113 8.2, 8.3; RFC 9114 4.2,
  // 4.3).
  void field(Reading& rq, std::string_view name, std::string_view value) {
    RequestHead& st = *rq.st;
    rq.listSize += name.size() + value.size() + 32;
    if (rq.listSize > limits_.maxHeaderListSize) rq.bad |= kTooLarge;
    if (rq.bad != 0) return;  // still decoded, no longer kept
    if (name.empty()) {
      rq.bad |= kMalformed;
      return;
    }
    // Field values carry no NUL, CR or LF, and no surrounding whitespace
    // (8.2.1): what would split a line once this is forwarded as HTTP/1. The
    // other control bytes are refused with them (RFC 9110 5.5), as the
    // HTTP/1 parser refuses them: a request reaches a handler with the same
    // bytes ruled out whichever protocol carried it.
    if (!validValueBytes(reinterpret_cast<const unsigned char*>(value.data()), value.size())) {
      rq.bad |= kMalformed;
      return;
    }
    if (!value.empty() && (value.front() == ' ' || value.front() == '\t' || value.back() == ' ' ||
                           value.back() == '\t')) {
      rq.bad |= kMalformed;
      return;
    }
    if (name[0] == ':') {
      if (rq.regular) {
        rq.bad |= kMalformed;
        return;
      }
      if (name == ":method") {
        // Once, not empty, and no longer than the method token HTTP/1 takes
        // for a method at all (HttpParser::kMaxMethodLen, answered 501
        // there): one unsigned comparison for the two bounds.
        if (rq.method || value.size() - 1 >= HttpParser::kMaxMethodLen) {
          rq.bad |= kMalformed;
          return;
        }
        for (const char ch : value) {
          if (!isTokenChar(static_cast<unsigned char>(ch))) {
            rq.bad |= kMalformed;
            return;
          }
        }
        rq.method = true;
        st.method = methodFrom(value);
        if (st.method == Method::OTHER) st.methodStr.assign(value);
        if (value == "CONNECT") rq.bad |= kMalformed;
      } else if (name == ":path") {
        if (rq.path) {
          rq.bad |= kMalformed;
          return;
        }
        rq.path = true;
        for (const char ch : value) {  // the request-target hygiene of the HTTP/1 parser
          const unsigned char u = static_cast<unsigned char>(ch);
          if (u <= 0x20 || u == 0x7f || (u > 0x7f && !limits_.allowNonAsciiTarget)) {
            rq.bad |= kMalformed;
            return;
          }
        }
        const size_t q = value.find('?');
        if (q == std::string_view::npos) {
          st.path.assign(value);
          st.query.clear();
        } else {
          st.path.assign(value.data(), q);
          st.query.assign(value.data() + q + 1, value.size() - q - 1);
        }
      } else if (name == ":scheme") {
        if (rq.scheme) {
          rq.bad |= kMalformed;
          return;
        }
        rq.scheme = isHttpScheme(value) ? kSchemeHttp : kSchemeOther;
      } else if (name == ":authority") {
        // Once (8.3), and of the shape the HTTP/1 parser asks of Host: it is
        // what the application reads as the host. (Never empty either: that
        // is settled with the rest of the authority, once the block is
        // complete - finish.)
        if (rq.authoritySeen || !validHostValue(value)) {
          rq.bad |= kMalformed;
          return;
        }
        rq.authoritySeen = true;
        rq.authority.assign(value);
      } else {
        rq.bad |= kMalformed;  // a response pseudo-header, or one that does not exist
      }
      return;
    }
    rq.regular = true;
    std::string_view stored = value;  // what the host is given for this field
    // Names are lowercase tokens (8.2.1); an uppercase letter is a token
    // character, so it is checked for separately.
    for (const char ch : name) {
      if (!kFieldNameChar[static_cast<unsigned char>(ch)]) {
        rq.bad |= kMalformed;
        return;
      }
    }
    if (isConnectionSpecific(name)) {
      rq.bad |= kMalformed;
      return;
    }
    switch (name.size()) {
      case 2:
        if (name == "te" && value != "trailers") {
          rq.bad |= kMalformed;
          return;
        }
        break;
      case 4:
        if (name == "host") {
          // One Host line, holding a host (RFC 9112 3.2, as on HTTP/1) - and
          // not an empty one, for the reason :authority may not be.
          if (rq.sawHost || value.empty() || !validHostValue(value)) {
            rq.bad |= kMalformed;
            return;
          }
          rq.sawHost = true;
          // With :authority present a server must not use Host (RFC 9113
          // 8.3.1): the line stays where the client put it and holds the
          // :authority value. Pseudo-header fields precede regular ones
          // (8.3), so :authority, if the request has one, is already known.
          if (!rq.authority.empty()) {
            if (sameHost_ && !sameAuthority(value, rq.authority)) {
              rq.bad |= kMalformed;
              return;
            }
            stored = rq.authority;
          }
        }
        break;
      case 6:
        // (By first letter: "accept" is in nearly every request and is
        // neither, and is not compared with both.)
        if (name[0] == 'e') {
          if (name == "expect" && iequals(value, "100-continue")) st.expectContinue = true;
        } else if (name[0] == 'c' && name == "cookie") {
          // A client may send each cookie pair as a field of its own, which
          // compresses better (8.2.3). They are one field to anything that
          // reads HTTP. The first is added to the request like any other
          // field; the ones behind it are joined to its value with "; ", and
          // the field is given the whole once the block is complete
          // (finish, joinedCookie). Left as several, a framework that
          // folds repeated fields with ", " would hand its application
          // cookie values that are not the ones sent.
          if (rq.cookie != 0) {
            if (!value.empty()) {
              if (rq.cookie == 1) {
                cookie_.assign(st.headers[rq.cookieAt].value);
                rq.cookie = 2;
                odd |= kOddCookies;
              }
              if (!cookie_.empty()) cookie_ += "; ";
              cookie_ += value;
            }
            return;
          }
          rq.cookie = 1;
          rq.cookieAt = st.headerCount;
        }
        break;
      case 14:
        if (name == "content-length") {
          long long v = 0;
          if (value.empty() || value.size() > 18) {
            rq.bad |= kMalformed;
            return;
          }
          for (const char ch : value) {
            if (ch < '0' || ch > '9') {
              rq.bad |= kMalformed;
              return;
            }
            v = v * 10 + (ch - '0');
          }
          if (rq.contentLength >= 0 && rq.contentLength != v) {
            rq.bad |= kMalformed;
            return;
          }
          rq.contentLength = v;
        }
        break;
      default:
        break;
    }
    if (st.headerCount >= limits_.maxHeaders) {
      rq.bad |= kTooLarge;
      return;
    }
    addHeader(st, name, stored);
  }

  // All the fields of the head have been given. Returns 0 when the request
  // stands, kMalformedHead when it is malformed, and otherwise the status it
  // is refused with: 431, 414 or 413. (`st` is what rq.st is: named by the
  // caller, it need not be read again after every call made here.)
  static constexpr int kMalformedHead = 400;
  MORO_ALWAYS_INLINE int finish(RequestHead& st, Reading& rq) {
    st.headers.resize(st.headerCount);
    // What few heads have, behind one test: a fault the protocol found by
    // itself (kOddFault), and cookie fields to join (field()).
    if (const uint8_t has = odd; has != 0) {
      odd = 0;
      if (has & kOddFault) return kMalformedHead;
      joinedCookie(st, rq.cookieAt);
    }

    // A request is malformed without exactly one :method, :scheme and :path
    // (RFC 9113 8.3.1, RFC 9114 4.3.1); CONNECT, which has neither of the
    // last two, is not served. And :path is never empty: it begins with "/",
    // which its first byte settles (an empty string's is the terminator), or
    // it is the "*" of a server-wide OPTIONS (pathIsAsterisk).
    if ((rq.bad & kMalformed) || !rq.method || !rq.scheme || !rq.path ||
        (st.path[0] != '/' && !pathIsAsterisk(st)))
      return kMalformedHead;
    if (rq.bad != 0) return 431;  // too large (malformed was seen to above)
    if (limits_.maxUriSize && st.path.size() + st.query.size() + 1 > limits_.maxUriSize) return 414;
    if (rq.contentLength >= 0 && static_cast<uint64_t>(rq.contentLength) > limits_.maxBodySize) return 413;
    st.declared = rq.contentLength;
    if (!rq.sawHost && !rq.authority.empty()) {
      addHeader(st, "host", rq.authority);
    } else if ((rq.authoritySeen && rq.authority.empty()) || (!rq.sawHost && rq.scheme == kSchemeHttp)) {
      // The authority of a request is never empty: there is no target
      // without a host (RFC 9110 4.2), and a request with no authority to
      // convey carries no :authority at all (RFC 9113 8.3.1). And an http or
      // https target always has one, which a client must send, as :authority
      // or as Host (RFC 9110 7.2, RFC 9114 4.3.1): a request with neither is
      // malformed, as an HTTP/1.1 request without Host is a 400 - and, as
      // there, only once the limits above have had their say. That holds for
      // OPTIONS * as for any other target. A scheme of another kind may have
      // no authority at all and is left as it is. (Looked at here, where a
      // request that names its authority in :authority alone - nearly every
      // one - has already been told apart.)
      return kMalformedHead;
    }
    st.headers.resize(st.headerCount);
    return 0;
  }

  // One field of a request's trailers: whether it may be there. Trailers are
  // checked and dropped; no field of theirs reaches the host.
  static bool trailerField(std::string_view name, std::string_view value) {
    if (name.empty() || name[0] == ':') return false;
    for (const char ch : name) {
      if (!kFieldNameChar[static_cast<unsigned char>(ch)]) return false;
    }
    if (isConnectionSpecific(name) || (name == "te" && value != "trailers")) return false;
    if (!value.empty() && (value.front() == ' ' || value.front() == '\t' || value.back() == ' ' || value.back() == '\t')) {
      return false;
    }
    return validValueBytes(reinterpret_cast<const unsigned char*>(value.data()), value.size());
  }

  // What the head being read has that few have. kOddFault is the session's to
  // set: a fault that is not in the fields.
  enum : uint8_t { kOddFault = 1, kOddCookies = 2 };
  uint8_t odd = 0;

 private:
  enum : uint8_t { kMalformed = 1, kTooLarge = 2 };

  // A :path that does not begin with "/". RFC 9113 8.3.1 allows one such
  // value: "*", exactly, for an OPTIONS request that names no path - the
  // asterisk-form of HTTP/1 (RFC 9112 3.2.4), under the rule the HTTP/1
  // parser applies to it. There is no absolute-form here (scheme and
  // authority travel in pseudo-header fields of their own) and no
  // authority-form (CONNECT is not served), so everything else - "abc",
  // "*x", "*?q", "http://host/", a query with no path before it - is
  // malformed, where HTTP/1 answers 400.
  static MORO_NOINLINE bool pathIsAsterisk(const RequestHead& st) {
    return st.path.size() == 1 && st.path[0] == '*' && st.query.empty() && st.method == Method::OPTIONS;
  }

  // What :scheme names: http and https, whose requests must name their
  // authority, or something else.
  enum : uint8_t { kSchemeNone = 0, kSchemeOther = 1, kSchemeHttp = 2 };

  // "http" or "https", in any case (RFC 3986 3.1). This is asked of every
  // request, and nearly every request names its scheme by one of the two
  // entries of the static table (HPACK's here, and QPACK's hold the same two
  // literals): the value is then that entry's own, known by where it is, and
  // the test is two comparisons in line. Spelled out, it is compared four
  // bytes at once (httpSchemeSpelled).
  static MORO_ALWAYS_INLINE bool isHttpScheme(std::string_view v) {
    return v.data() == h2::kStaticTable[6].value.data() || v.data() == h2::kStaticTable[7].value.data() ||
           httpSchemeSpelled(v);
  }

  static MORO_NOINLINE bool httpSchemeSpelled(std::string_view v) {
    if (v.size() - 4 > 1) return false;
    uint32_t word;
    std::memcpy(&word, v.data(), 4);
    constexpr uint32_t http = std::endian::native == std::endian::little ? 0x70747468u : 0x68747470u;
    if ((word | 0x20202020u) != http) return false;
    return v.size() == 4 || (v[4] | 0x20) == 's';
  }

  // The same host and port, whatever the case of the letters, and whether or
  // not the port of https is spelled out (RFC 9110 4.2.3).
  static bool sameAuthority(std::string_view a, std::string_view b) {
    const auto bare = [](std::string_view v) {
      return v.size() > 4 && v.substr(v.size() - 4) == ":443" ? v.substr(0, v.size() - 4) : v;
    };
    return iequals(bare(a), bare(b));
  }

  // In line wherever it is called, and the list's own add() in line in it:
  // two of the calls are made for every request, and as functions of their
  // own each cost more than its body.
  static MORO_ALWAYS_INLINE MORO_FLATTEN void addHeader(RequestHead& st, std::string_view name,
                                                        std::string_view value) {
    if (st.headerCount == 0) st.headers.clear();
    st.headers.add(name, value);
    st.headerCount++;
  }

  // More than one cookie field came, and the field the first of them became
  // (number `at` of the request's) is given the joined value. The list keeps
  // its text behind offsets and a field of it cannot be changed, so that
  // field and the ones after it are taken out and put back. Out of line:
  // most requests carry one cookie field or none, and pay one test for this.
  MORO_NOINLINE void joinedCookie(RequestHead& st, size_t at) {
    std::string later;  // the fields behind the cookie: names and values end to end
    std::vector<std::pair<size_t, size_t>> lengths;
    for (size_t i = at + 1; i < st.headerCount; i++) {
      const Header h = st.headers[i];
      lengths.emplace_back(h.name.size(), h.value.size());
      later.append(h.name);
      later.append(h.value);
    }
    st.headers.resize(at);
    st.headerCount = at;
    addHeader(st, "cookie", cookie_);
    size_t off = 0;
    for (const auto& [nameLen, valueLen] : lengths) {
      addHeader(st, std::string_view(later.data() + off, nameLen),
                std::string_view(later.data() + off + nameLen, valueLen));
      off += nameLen + valueLen;
    }
    if (cookie_.capacity() > 16384) std::string().swap(cookie_);
  }

  const HeadLimits limits_;  // (a copy: they are looked at for every field)
  const bool sameHost_;
  std::string cookie_;  // the cookie fields of the head being read, joined
};

}  // namespace engine
}  // namespace moro
