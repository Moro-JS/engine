// Differential unit test for src/text.h: the word-at-a-time ASCII scan and
// the Latin-1 -> UTF-8 encoder must agree with byte-at-a-time reference
// implementations on every byte value, every buffer length up to a few of the
// scan's thirty-two-byte steps, and random buffers (so odd tails and non-ASCII
// bytes anywhere in a step are covered). The UTF-16 -> UTF-8 encoder likewise,
// against a unit-at-a-time reference: every code unit alone, every pairing of
// surrogate halves, one unit outside ASCII at every position of buffers that
// span several of its sixteen-unit steps, and random text; and what it writes
// must be well-formed UTF-8.
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "../src/text.h"

static int checks = 0;
static int failures = 0;
#define CHECK(cond)                                                          \
  do {                                                                       \
    ++checks;                                                                \
    if (!(cond)) {                                                           \
      ++failures;                                                            \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
    }                                                                        \
  } while (0)

static bool refIsAscii(const std::vector<uint8_t>& v) {
  for (uint8_t b : v)
    if (b >= 0x80) return false;
  return true;
}

static std::string refLatin1ToUtf8(const std::vector<uint8_t>& v) {
  std::string out;
  for (uint8_t c : v) {
    if (c < 0x80) {
      out.push_back(static_cast<char>(c));
    } else {
      // U+0080..U+00FF: 110xxxxx 10xxxxxx
      out.push_back(static_cast<char>(0xC0 | (c >> 6)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
    }
  }
  return out;
}

// What String::Utf8Value writes: a pair is one code point, half a pair U+FFFD.
static std::string refUtf16ToUtf8(const std::vector<uint16_t>& v) {
  std::string out;
  for (size_t i = 0; i < v.size(); ++i) {
    uint32_t cp = v[i];
    if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < v.size() && v[i + 1] >= 0xDC00 && v[i + 1] <= 0xDFFF) {
      cp = 0x10000 + ((cp - 0xD800) << 10) + (v[i + 1] - 0xDC00);
      ++i;
    } else if (cp >= 0xD800 && cp <= 0xDFFF) {
      cp = 0xFFFD;
    }
    if (cp < 0x80) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
      out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
      out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }
  return out;
}

// Well-formed UTF-8, the long way round: each sequence decoded to its code
// point, which must need that many bytes, be no surrogate and no more than
// U+10FFFF.
static bool refIsUtf8(const std::vector<uint8_t>& v) {
  size_t i = 0;
  while (i < v.size()) {
    const uint8_t c = v[i];
    size_t len;
    uint32_t cp, least;
    if (c < 0x80) { len = 1; cp = c; least = 0; }
    else if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1F; least = 0x80; }
    else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0F; least = 0x800; }
    else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07; least = 0x10000; }
    else return false;
    if (i + len > v.size()) return false;
    for (size_t k = 1; k < len; ++k) {
      if ((v[i + k] & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (v[i + k] & 0x3F);
    }
    if (cp < least || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
    i += len;
  }
  return true;
}

static uint32_t rng = 0x9E3779B9u;
static uint8_t nextByte() {
  rng = rng * 1664525u + 1013904223u;
  return static_cast<uint8_t>(rng >> 24);
}

int main() {
  using moro::text::isAscii;
  using moro::text::latin1ToUtf8;
  std::string out;

  // Every single byte value, alone.
  for (int b = 0; b < 256; ++b) {
    std::vector<uint8_t> v{static_cast<uint8_t>(b)};
    CHECK(isAscii(v.data(), v.size()) == refIsAscii(v));
    latin1ToUtf8(v.data(), v.size(), out);
    CHECK(out == refLatin1ToUtf8(v));
  }

  // Empty input.
  CHECK(isAscii(nullptr, 0) == true);
  // Every length through several 32-byte steps, with the one high byte at
  // every position: each step width and both tails see it.
  for (size_t len = 1; len <= 130; ++len) {
    std::string b(len, 'a');
    bool ok = isAscii(reinterpret_cast<const uint8_t*>(b.data()), b.size());
    for (size_t pos = 0; pos < len; ++pos) {
      b[pos] = static_cast<char>(0x80 + (pos & 0x7f));
      ok = ok && !isAscii(reinterpret_cast<const uint8_t*>(b.data()), b.size());
      b[pos] = 'a';
    }
    CHECK(ok);
  }
  latin1ToUtf8(nullptr, 0, out);
  CHECK(out.empty());

  // One non-ASCII byte at every position of buffers spanning several words
  // (catches a wrong mask, a wrong tail loop, an off-by-one at a word edge).
  for (size_t len = 1; len <= 104; ++len) {
    for (size_t pos = 0; pos < len; ++pos) {
      std::vector<uint8_t> v(len, 'a');
      v[pos] = 0xE9;  // 'é'
      CHECK(isAscii(v.data(), v.size()) == false);
      latin1ToUtf8(v.data(), v.size(), out);
      CHECK(out == refLatin1ToUtf8(v));
      CHECK(out.size() == len + 1);
    }
    std::vector<uint8_t> all(len, 'z');
    CHECK(isAscii(all.data(), all.size()) == true);
  }

  // Random buffers, both mixed and forced-ASCII.
  for (int iter = 0; iter < 20000; ++iter) {
    const size_t len = (nextByte() | (iter & 1 ? 0x100 : 0)) % 300;
    std::vector<uint8_t> v(len);
    const bool forceAscii = (nextByte() & 1) != 0;
    for (size_t i = 0; i < len; ++i) v[i] = forceAscii ? (nextByte() & 0x7F) : nextByte();
    CHECK(isAscii(v.data(), v.size()) == refIsAscii(v));
    latin1ToUtf8(v.data(), v.size(), out);
    CHECK(out == refLatin1ToUtf8(v));
  }

  // The reused-output contract: a second encode replaces, never appends.
  std::vector<uint8_t> a{'x', 0xFF};
  latin1ToUtf8(a.data(), a.size(), out);
  std::vector<uint8_t> b{'y'};
  latin1ToUtf8(b.data(), b.size(), out);
  CHECK(out == "y");

  // ---- UTF-16 -> UTF-8 ----
  using moro::text::utf16ToUtf8;
  utf16ToUtf8(nullptr, 0, out);
  CHECK(out.empty());

  // Every code unit alone (a lone surrogate half included), and alone at the
  // end of a full step of ASCII.
  for (uint32_t u = 0; u < 0x10000; ++u) {
    std::vector<uint16_t> v{static_cast<uint16_t>(u)};
    utf16ToUtf8(v.data(), v.size(), out);
    CHECK(out == refUtf16ToUtf8(v));
    std::vector<uint16_t> w(17, 'a');
    w[16] = static_cast<uint16_t>(u);
    utf16ToUtf8(w.data(), w.size(), out);
    CHECK(out == refUtf16ToUtf8(w));
  }

  // Surrogate halves in every order and at the ends: a pair, a pair the
  // wrong way round, two high halves, two low halves, a high half last.
  {
    const uint16_t hi[] = {0xD800, 0xD83D, 0xDBFF}, lo[] = {0xDC00, 0xDE80, 0xDFFF};
    for (uint16_t h : hi)
      for (uint16_t l : lo) {
        const std::vector<std::vector<uint16_t>> cases = {
            {h, l}, {l, h}, {h, h}, {l, l}, {h}, {l}, {'a', h, l, 'b'}, {h, 'a', l}, {h, l, h}, {h, h, l}, {l, h, l, l},
        };
        for (const auto& v : cases) {
          utf16ToUtf8(v.data(), v.size(), out);
          CHECK(out == refUtf16ToUtf8(v));
        }
      }
  }

  // One unit outside ASCII (two bytes, three bytes, a pair, a lone half) at
  // every position of buffers that span several sixteen-unit steps.
  for (size_t len = 1; len <= 70; ++len) {
    for (size_t pos = 0; pos < len; ++pos) {
      const uint16_t units[] = {0x00E9, 0x0395, 0x20AC, 0xFFFF, 0xD83D, 0xDE80};
      for (uint16_t u : units) {
        std::vector<uint16_t> v(len, 'a');
        v[pos] = u;
        utf16ToUtf8(v.data(), v.size(), out);
        CHECK(out == refUtf16ToUtf8(v));
      }
      if (pos + 1 < len) {
        std::vector<uint16_t> v(len, 'a');
        v[pos] = 0xD83D;
        v[pos + 1] = 0xDE80;
        utf16ToUtf8(v.data(), v.size(), out);
        CHECK(out == refUtf16ToUtf8(v));
        CHECK(out.size() == len + 2);
      }
    }
  }

  // Random text: mostly ASCII, all of the plane, and surrogate halves often.
  for (int iter = 0; iter < 30000; ++iter) {
    const size_t len = (nextByte() | (iter & 1 ? 0x100 : 0)) % 400;
    const int kind = nextByte() % 3;
    std::vector<uint16_t> v(len);
    for (size_t i = 0; i < len; ++i) {
      const uint16_t any = static_cast<uint16_t>((nextByte() << 8) | nextByte());
      if (kind == 0) v[i] = (nextByte() % 12) ? static_cast<uint16_t>(nextByte() & 0x7F) : any;
      else if (kind == 1) v[i] = any;
      else v[i] = (nextByte() & 1) ? static_cast<uint16_t>(0xD800 | (any & 0x7FF)) : static_cast<uint16_t>(any & 0xFF);
    }
    utf16ToUtf8(v.data(), v.size(), out);
    CHECK(out == refUtf16ToUtf8(v));
  }

  // Halves of surrogate pairs written by themselves, as an older V8's
  // Utf8Value has them: made into what the encoder above writes, and nothing
  // else touched (Hangul begins with the same byte).
  const auto withHalves = [](const std::vector<uint16_t>& v) {
    std::string s;
    for (size_t i = 0; i < v.size(); ++i) {
      const bool isPair = (v[i] & 0xFC00) == 0xD800 && i + 1 < v.size() && (v[i + 1] & 0xFC00) == 0xDC00;
      if (!isPair && (v[i] & 0xF800) == 0xD800) {
        s += static_cast<char>(0xED);
        s += static_cast<char>(0x80 | ((v[i] >> 6) & 0x3F));
        s += static_cast<char>(0x80 | (v[i] & 0x3F));
      } else {
        s += refUtf16ToUtf8(std::vector<uint16_t>(v.begin() + static_cast<long>(i), v.begin() + static_cast<long>(i) + (isPair ? 2 : 1)));
        i += isPair;
      }
    }
    return s;
  };
  const auto replaced = [&](const std::vector<uint16_t>& v) {
    std::string s = withHalves(v);
    moro::text::replaceSurrogates(s.data(), s.size());
    return s == refUtf16ToUtf8(v);
  };
  CHECK(replaced({}));
  for (uint32_t u = 0; u < 0x10000; ++u) {
    const uint16_t c = static_cast<uint16_t>(u);
    CHECK(replaced({c}));
    CHECK(replaced({'a', c, 'b'}));
    CHECK(replaced({0xD55C, c, 0xD83D}));
  }
  for (int iter = 0; iter < 20000; ++iter) {
    std::vector<uint16_t> v(nextByte() % 60);
    for (uint16_t& c : v) c = static_cast<uint16_t>((nextByte() & 3 ? 0xD0 | (nextByte() & 15) : nextByte()) << 8 | nextByte());
    CHECK(replaced(v));
  }

  // A second encode replaces, never appends.
  {
    std::vector<uint16_t> a16{'x', 0x20AC, 'y'}, b16{'z'};
    utf16ToUtf8(a16.data(), a16.size(), out);
    utf16ToUtf8(b16.data(), b16.size(), out);
    CHECK(out == "z");
  }

  // What the encoder writes is well-formed UTF-8, whatever it was given.
  for (int iter = 0; iter < 20000; ++iter) {
    const size_t len = (nextByte() | (iter & 1 ? 0x100 : 0)) % 300;
    std::vector<uint16_t> u(len);
    for (size_t i = 0; i < len; ++i)
      u[i] = (nextByte() % 6) ? static_cast<uint16_t>(nextByte() & 0x7F) : static_cast<uint16_t>((nextByte() << 8) | nextByte());
    utf16ToUtf8(u.data(), u.size(), out);
    CHECK(refIsUtf8(std::vector<uint8_t>(out.begin(), out.end())));
  }

  if (failures) {
    std::fprintf(stderr, "%d of %d checks failed\n", failures, checks);
    return 1;
  }
  std::printf("all text unit tests passed (%d checks)\n", checks);
  return 0;
}
