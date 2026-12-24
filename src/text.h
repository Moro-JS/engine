// Byte-level text helpers shared by the binding's string paths.
//
// V8 hands the engine one-byte strings as Latin-1. On the wire we send UTF-8,
// so ASCII passes through untouched and anything >= 0x80 is encoded exactly
// the way String::Utf8Value would encode it (two bytes per code point) -
// byte-for-byte identical output whichever path a body took.
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace moro {
namespace text {

// True when every byte is < 0x80 (Latin-1 == UTF-8 for the whole buffer).
// Thirty-two bytes per step while that many remain - four words OR-ed
// together and tested once, which is what a response body of any size spends
// its time in - then eight per step through a word mask; the tail byte-wise.
inline bool isAscii(const uint8_t* p, size_t n) {
  size_t i = 0;
  for (; i + 32 <= n; i += 32) {
    uint64_t a, b, c, d;
    std::memcpy(&a, p + i, 8);
    std::memcpy(&b, p + i + 8, 8);
    std::memcpy(&c, p + i + 16, 8);
    std::memcpy(&d, p + i + 24, 8);
    if ((a | b | c | d) & 0x8080808080808080ULL) return false;
  }
  for (; i + 8 <= n; i += 8) {
    uint64_t w;
    std::memcpy(&w, p + i, 8);
    if (w & 0x8080808080808080ULL) return false;
  }
  for (; i < n; ++i)
    if (p[i] & 0x80) return false;
  return true;
}

// Latin-1 (ISO-8859-1, one byte per code point U+0000..U+00FF) -> UTF-8.
// Output replaces `out`. Capacity is reserved for the worst case (every byte
// >= 0x80) so a warm reused buffer never reallocates mid-encode.
inline void latin1ToUtf8(const uint8_t* p, size_t n, std::string& out) {
  out.clear();
  out.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    const uint8_t c = p[i];
    if (c < 0x80) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back(static_cast<char>(0xC0 | (c >> 6)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
    }
  }
}

// Halves of surrogate pairs that were encoded by themselves, each in three
// bytes that are not UTF-8 (ED A0..BF xx, RFC 3629 §3), become U+FFFD, which
// takes three bytes as well. The rest of `p` has to be UTF-8.
inline void replaceSurrogates(char* p, size_t n) {
  char* const end = p + n;
  while (end - p >= 3) {
    p = static_cast<char*>(std::memchr(p, 0xED, static_cast<size_t>(end - p) - 2));
    if (p == nullptr) return;
    if (static_cast<uint8_t>(p[1]) >= 0xA0) std::memcpy(p, "\xEF\xBF\xBD", 3);
    p += 3;
  }
}

// UTF-16 (a two-byte V8 string's code units) -> UTF-8, byte for byte what
// String::Utf8Value writes: a surrogate pair is one four-byte sequence and a
// surrogate without its other half is U+FFFD. Output replaces `out`.
//
// Text that needs a two-byte string is rarely all outside ASCII: a JSON
// document with a few names in Greek or an emoji in it is still mostly
// quotes, digits and Latin letters. So a run of ASCII is taken sixteen units
// a step - four words OR-ed together, tested once and narrowed - and a unit
// outside ASCII is encoded on its own,
// along with the ones that follow it until ASCII comes back, so text with
// no ASCII to speak of does not pay for the test on every unit.
//
// Three bytes a unit is the worst case (a pair is four bytes for two units).
inline void utf16ToUtf8(const uint16_t* p, size_t n, std::string& out) {
  out.resize(n * 3);
  char* const begin = out.data();
  char* o = begin;
  size_t i = 0;
  while (i < n) {
    while (i + 16 <= n) {
#if defined(_WIN32) || (defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
      // Four units to a word. A word of ASCII has no bit set outside the low
      // seven of each unit; its four low bytes are brought together by two
      // shifts (0x00dd00cc00bb00aa -> 0x0000ddcc0000bbaa -> 0xddccbbaa).
      uint64_t w[4];
      std::memcpy(w, p + i, 32);
      if ((w[0] | w[1] | w[2] | w[3]) & 0xFF80FF80FF80FF80ULL) break;
      for (size_t k = 0; k < 4; ++k) {
        uint64_t t = (w[k] | (w[k] >> 8)) & 0x0000FFFF0000FFFFULL;
        const uint32_t four = static_cast<uint32_t>(t | (t >> 16));
        std::memcpy(o + 4 * k, &four, 4);
      }
#else
      uint16_t any = 0;
      for (size_t k = 0; k < 16; ++k) any |= p[i + k];
      if (any & 0xFF80) break;
      for (size_t k = 0; k < 16; ++k) o[k] = static_cast<char>(p[i + k]);
#endif
      o += 16;
      i += 16;
    }
    // Unit by unit: the tail, and from a unit outside ASCII until one inside
    // it has been written.
    while (i < n) {
      const uint32_t c = p[i++];
      if (c < 0x80) {
        *o++ = static_cast<char>(c);
        if (i + 16 <= n) break;
        continue;
      }
      if (c < 0x800) {
        *o++ = static_cast<char>(0xC0 | (c >> 6));
        *o++ = static_cast<char>(0x80 | (c & 0x3F));
        continue;
      }
      uint32_t cp = c;
      if (c - 0xD800u < 0x800u) {
        // A surrogate: the high half with its low half after it is a code
        // point past U+FFFF, anything else is replaced.
        if (c < 0xDC00 && i < n && static_cast<uint32_t>(p[i]) - 0xDC00u < 0x400u) {
          cp = 0x10000u + ((c - 0xD800u) << 10) + (static_cast<uint32_t>(p[i]) - 0xDC00u);
          ++i;
          *o++ = static_cast<char>(0xF0 | (cp >> 18));
          *o++ = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
          *o++ = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
          *o++ = static_cast<char>(0x80 | (cp & 0x3F));
          continue;
        }
        cp = 0xFFFD;
      }
      *o++ = static_cast<char>(0xE0 | (cp >> 12));
      *o++ = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
      *o++ = static_cast<char>(0x80 | (cp & 0x3F));
    }
  }
  out.resize(static_cast<size_t>(o - begin));
}

// Hash for the engine's small string-keyed tables that are looked up per
// request with the request's own path or a header name (StringMap,
// flat_map.h). Keys are short, so a word at a time through a
// multiply-xorshift step, keyed with a value fixed per process at load: no
// worse against a peer choosing paths to collide than an unkeyed hash (the
// tables a peer can add to are capped by their owners).
inline const uint64_t kKeySeed =
    static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()) * 0x9E3779B97F4A7C15ull ^
    static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&kKeySeed));
struct KeyHash {
  uint64_t operator()(std::string_view s) const {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(s.data());
    const size_t n = s.size();
    uint64_t h = kKeySeed ^ (n * 0x9E3779B97F4A7C15ull);
    uint64_t w = 0;
    if (n >= 8) {
      size_t i = 0;
      for (; i + 8 <= n; i += 8) {
        std::memcpy(&w, p + i, 8);
        h = (h ^ w) * 0xBF58476D1CE4E5B9ull;
        h ^= h >> 31;
      }
      // The tail as the last eight bytes (the length is in the seed).
      if (i < n) std::memcpy(&w, p + n - 8, 8);
      else w = 0;
    } else if (n >= 4) {
      uint32_t a, b;
      std::memcpy(&a, p, 4);
      std::memcpy(&b, p + n - 4, 4);
      w = (static_cast<uint64_t>(b) << 32) | a;
    } else if (n > 0) {
      w = p[0] | (static_cast<uint64_t>(p[n / 2]) << 8) | (static_cast<uint64_t>(p[n - 1]) << 16);
    }
    // The low bits of a product depend only on the low bits of its factors,
    // and the slot is chosen by the low bits: the high half is folded down,
    // multiplied through and folded again, so every input bit reaches them.
    h = (h ^ w) * 0x94D049BB133111EBull;
    h ^= h >> 32;
    h *= 0x9E3779B97F4A7C15ull;
    h ^= h >> 32;
    return h;
  }
};

}  // namespace text
}  // namespace moro
