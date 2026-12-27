// Prepared response templates for @morojs/engine.
//
// A template is the part of a response that never varies between requests:
// status, the app's header block (already validated, CRLF-terminated lines,
// never Content-Length - the binding strips that into customCL), and the
// app-supplied Content-Length for HEAD/bodyless replies. It is materialised
// ONCE (prepareResponse / setStaticRoute) with the same header builder the
// per-request respond() path uses, then replayed per request with a body:
// the bytes on the wire are identical to respond(status, headers, body), the
// per-request header walk is simply gone. The actual Content-Length and the
// Connection header stay per response (appendResponseHead); the part ahead
// of them - status line, Date, header block - is kept rendered beside the
// header block and rebuilt when the Date second changes (`head`).
//
// Ids are per Server, dense from 1 (0 = none/invalid). Original-code policy
// applies (CONTRIBUTING.md).

#pragma once

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <string>
#include <utility>
#include <vector>

#include "hpack_encoder.h"

namespace moro {
namespace engine {

struct ResponseTemplate {
  int status = 200;
  long long customCL = -1;  // app-supplied Content-Length (honoured on HEAD/bodyless only)
  std::string headers;      // app header block; never contains Content-Length
  // The same headers as the fields an HTTP/2 connection is told once and
  // reminded of from then on (hpack_encoder.h), made the first time the
  // template answers an HTTP/2 request.
  mutable std::vector<h2::Field> h2Fields;
  mutable bool h2Made = false;
  // The status and the headers as an HTTP/3 field section (QPACK), in the
  // same way.
  mutable std::string h3Block;
  mutable std::string h3Fields;  // ...and the headers alone, for one that is sent behind a body
  // The HTTP/1 head up to and including "Content-Length: " - status line,
  // Date, the header block - as it is on the wire for a response that has a
  // body length: rebuilt when the server's Date cache ticks (`headAt` is the
  // second it was built for, as StaticRoute::frame), appended in one piece
  // otherwise. See Server::appendResponseHead.
  mutable std::string head;
  mutable time_t headAt = 0;
};

class TemplateStore {
 public:
  // Hard cap per server: a template is registered at setup time, never per
  // request, so a store this size only ever fills through a caller bug (or a
  // caller that never releases) - and the cap turns that into an error at
  // prepare time instead of unbounded native memory.
  static constexpr uint32_t kMax = 4096;

  // Returns the new id (>= 1), or 0 when the store is full.
  uint32_t add(ResponseTemplate&& t) {
    if (items_.size() >= kMax) return 0;
    items_.push_back(std::move(t));
    return static_cast<uint32_t>(items_.size());
  }

  // nullptr for 0 and any id never issued (or released).
  const ResponseTemplate* get(uint32_t id) const {
    if (id == 0 || id > items_.size()) return nullptr;
    return &items_[id - 1];
  }

  // Invalidates every id; the next add() issues 1 again.
  void clear() {
    items_.clear();
    items_.shrink_to_fit();
  }

  size_t size() const { return items_.size(); }

 private:
  std::vector<ResponseTemplate> items_;
};

// A static route is a template plus its fixed body, keyed by (path, method)
// and answered by the engine before the request ever reaches JS.
struct StaticRoute {
  int32_t method;
  ResponseTemplate tpl;
  std::string body;
  // The complete wire frame for the common request shape (HTTP/1.1
  // keep-alive, not HEAD): status line, Date, headers, Content-Length, blank
  // line, body. Only the Date line ever changes, so the frame is rebuilt when
  // the server's Date cache ticks (once per second) and otherwise copied out
  // in one append. See Server::answerFromParser.
  std::string frame;
  time_t frameAt = 0;
};

// A parameter route: one variable path segment between prefix and suffix,
// echoed as the body. `head` caches the status line, Date and headers the
// same way StaticRoute::frame does; the length and segment are appended per
// request.
struct ParamRoute {
  int32_t method;
  std::string prefix;
  std::string suffix;
  ResponseTemplate tpl;
  std::string head;
  time_t headAt = 0;
};

}  // namespace engine
}  // namespace moro
