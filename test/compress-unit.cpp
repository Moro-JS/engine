// Unit tests of the response compressor (src/compress.h).
//
// gzip is decoded by zlib here. There is no Brotli decoder to link in a
// standalone test: what it writes is checked against node's in
// test/compress.test.mjs, and here for what can be told without one.
//
//   clang++ -std=c++20 -O2 test/compress-unit.cpp -lz -o /tmp/t && /tmp/t

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "../src/compress.h"

#if !defined(MORO_COMPRESS)
int main() {
  std::puts("compress: not built for this processor, nothing to test");
  return 0;
}
#else

using moro::compress::Format;
using moro::compress::Packer;
using moro::compress::Word;

static int checks = 0, failures = 0;
#define CHECK(cond, ...)                                 \
  do {                                                   \
    ++checks;                                            \
    if (!(cond)) {                                       \
      ++failures;                                        \
      std::printf("FAIL %s:%d: ", __FILE__, __LINE__);   \
      std::printf(__VA_ARGS__);                          \
      std::printf("\n");                                 \
    }                                                    \
  } while (0)

static Packer packer;

struct Random {
  uint64_t state = 88172645463325252ull;
  uint32_t next() {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return static_cast<uint32_t>(state >> 16);
  }
  uint32_t below(uint32_t n) { return next() % n; }
};

// In buffers of exactly the size that is allowed for, with guards behind what
// is written, so that a sanitizer build sees a step too far on either side.
static std::string pack(Format format, const std::string& body) {
  const size_t room = Packer::bound(body.size());
  uint8_t* in = static_cast<uint8_t*>(std::malloc(body.size() + 1));
  std::memcpy(in, body.data(), body.size());
  uint8_t* exact = static_cast<uint8_t*>(std::malloc(body.empty() ? 1 : body.size()));
  std::memcpy(exact, in, body.size());
  uint8_t* out = static_cast<uint8_t*>(std::malloc(room));
  const size_t n = packer.pack(format, exact, body.size(), out);
  CHECK(n > 0 && n <= room, "%zu bytes for a body of %zu", n, body.size());
  std::string result(reinterpret_cast<char*>(out), n);
  std::free(out);
  std::free(exact);
  std::free(in);
  return result;
}

static bool gunzip(const std::string& packed, std::string& body) {
  z_stream z{};
  if (inflateInit2(&z, 15 + 16) != Z_OK) return false;
  std::string out(body.size() + 64, '\0');
  z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(packed.data()));
  z.avail_in = static_cast<uInt>(packed.size());
  z.next_out = reinterpret_cast<Bytef*>(out.data());
  z.avail_out = static_cast<uInt>(out.size());
  const int r = inflate(&z, Z_FINISH);
  const bool ok = r == Z_STREAM_END && z.avail_in == 0;
  out.resize(z.total_out);
  inflateEnd(&z);
  body = out;
  return ok;
}

static void roundTrip(const std::string& body, const char* what) {
  std::string back = body;
  const std::string gzip = pack(Format::Gzip, body);
  CHECK(gunzip(gzip, back), "%s, %zu bytes: zlib does not take it", what, body.size());
  CHECK(back == body, "%s, %zu bytes: comes back different", what, body.size());
  // Never longer than the body as it is, but for what has to be around it.
  const size_t pieces = body.size() / moro::compress::kPiece + 1;
  CHECK(gzip.size() <= body.size() + 18 + 5 * pieces, "%s, %zu bytes: %zu in gzip", what, body.size(), gzip.size());
  const std::string brotli = pack(Format::Brotli, body);
  CHECK(brotli.size() <= body.size() + 2 + 4 * pieces, "%s, %zu bytes: %zu in Brotli", what, body.size(), brotli.size());
}

static std::string json(uint32_t records, Random& r) {
  std::string s = "{\"items\":[";
  for (uint32_t i = 0; i < records; ++i) {
    char one[256];
    std::snprintf(one, sizeof one, "%s{\"id\":%u,\"name\":\"Item %u\",\"category\":\"%s\",\"price\":%u.%02u,\"active\":%s,\"tags\":[\"fast\",\"new\"]}", i ? "," : "", i,
                  r.below(100000), r.below(2) ? "electronics" : "books", r.below(500), r.below(100), r.below(2) ? "true" : "false");
    s += one;
  }
  return s + "]}";
}

// Bytes that come once in a long body have the longest codewords there are.
// Here eight of them are side by side, between others of which there is
// little to repeat: half are spread over 128 values, and of the rest each
// value is half as frequent as the one before it.
static std::string rareInARow(Random& r) {
  std::string s;
  for (int i = 0; i < 32000; ++i) s += static_cast<char>(128 + r.below(128));
  for (uint32_t many = 16384, value = 1; many > 0; many /= 2, ++value) s.append(many, static_cast<char>(value));
  for (uint32_t i = static_cast<uint32_t>(s.size()); i > 1; --i) std::swap(s[i - 1], s[r.below(i)]);
  return s.insert(s.size() / 2, "stuvwxyz");
}

// Words, the frequent ones more often, as prose has them.
static std::string prose(uint32_t n, Random& r) {
  static const char* const kWords[] = {"the", "of", "and", "to", "in", "is", "that", "for", "it", "as", "was", "with", "be", "by", "on", "not", "he", "this", "are", "or",
                                       "his", "from", "at", "which", "but", "have", "an", "had", "they", "you", "were", "there", "one", "all", "we", "their", "has", "would",
                                       "what", "will", "server", "request", "connection", "response", "compress", "header", "between", "because", "nothing", "another"};
  std::string s;
  while (s.size() < n) {
    s += kWords[r.below(1 + r.below(50))];
    s += r.below(9) ? " " : r.below(3) ? ", " : ". ";
  }
  return s;
}

static size_t withZlib(const std::string& body, int level) {
  z_stream z{};
  if (deflateInit2(&z, level, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return 0;
  std::string out(body.size() + body.size() / 8 + 200, '\0');
  z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(body.data()));
  z.avail_in = static_cast<uInt>(body.size());
  z.next_out = reinterpret_cast<Bytef*>(out.data());
  z.avail_out = static_cast<uInt>(out.size());
  deflate(&z, Z_FINISH);
  const size_t n = z.total_out;
  deflateEnd(&z);
  return n;
}

// The lengths make a complete code, none longer than allowed, and a symbol
// that is used more often never has a longer codeword.
static void codeOf(const std::vector<uint32_t>& freq, uint32_t limit, const char* what) {
  std::vector<Word> code(freq.size(), Word{0, 0});
  std::vector<uint16_t> list;
  for (size_t i = 0; i < freq.size(); ++i)
    if (freq[i]) list.push_back(static_cast<uint16_t>(i));
  moro::compress::makeCode(freq.data(), list.data(), static_cast<uint32_t>(list.size()), limit, code.data());
  uint64_t sum = 0;
  bool inOrder = true;
  for (uint16_t a : list) {
    CHECK(code[a].len >= 1 && code[a].len <= limit, "%s: %u bits", what, code[a].len);
    sum += 1ull << (limit - code[a].len);
    for (uint16_t b : list)
      if (freq[a] > freq[b] && code[a].len > code[b].len) inOrder = false;
  }
  CHECK(sum == 1ull << limit, "%s: the code is not complete (%llu of %llu)", what, static_cast<unsigned long long>(sum), 1ull << limit);
  CHECK(inOrder, "%s: a symbol used more often has a longer codeword", what);
  // No codeword is the start of another one: they are read lowest bit first.
  for (uint16_t a : list)
    for (uint16_t b : list)
      if (a != b && code[a].len <= code[b].len && (code[b].bits & ((1u << code[a].len) - 1)) == code[a].bits) {
        CHECK(false, "%s: symbols %u and %u cannot be told apart", what, a, b);
        return;
      }
}

int main() {
  Random r;

  // Codes. Frequencies like Fibonacci's numbers make the longest codewords
  // there are, so the limit has to be enforced.
  for (uint32_t limit : {5u, 7u, 14u, 15u}) {
    const uint32_t most = std::min(1u << limit, 280u);
    for (uint32_t symbols = 2; symbols <= std::min(most, 30u); ++symbols) {
      std::vector<uint32_t> fib(symbols), same(symbols, 7), steep(symbols, 1);
      uint32_t a = 1, b = 1;
      for (uint32_t& f : fib) {
        f = std::min(a, 1u << 20);
        const uint32_t next = a + b;
        a = b;
        b = next;
      }
      steep[symbols / 2] = 1u << 20;
      codeOf(fib, limit, "Fibonacci");
      codeOf(same, limit, "all the same");
      codeOf(steep, limit, "one above all");
    }
    for (int round = 0; round < 300; ++round) {
      std::vector<uint32_t> freq(2 + r.below(most - 1));
      for (uint32_t& f : freq) f = r.below(3) ? 1 + r.below(1u << r.below(18)) : 0;
      freq[0] = freq[freq.size() - 1] = 1;
      codeOf(freq, limit, "random");
    }
  }

  // Every short length, and the ones around the size of a piece.
  const std::string text = json(2000, r);
  std::string noise(140000, '\0');
  for (char& c : noise) c = static_cast<char>(r.next());
  for (size_t n = 0; n <= 400; ++n) {
    roundTrip(text.substr(0, n), "json");
    roundTrip(noise.substr(0, n), "noise");
    roundTrip(std::string(n, 'a'), "one byte");
  }
  for (size_t n : {size_t(65535), size_t(131070)})
    for (int d = -9; d <= 9; ++d) {
      roundTrip(text.substr(0, n + d), "json around a piece");
      roundTrip(noise.substr(0, n + d), "noise around a piece");
      roundTrip(std::string(n + d, ' '), "spaces around a piece");
    }

  // Repeats at every distance and length that has a symbol of its own.
  for (uint32_t distance : {1u, 2u, 3u, 4u, 5u, 7u, 8u, 9u, 31u, 32u, 33u, 255u, 256u, 257u, 4096u, 24577u, 32767u, 32768u, 32769u, 40000u})
    for (uint32_t len : {3u, 4u, 5u, 9u, 10u, 31u, 32u, 33u, 64u, 256u, 257u, 258u, 259u, 260u, 515u, 2000u}) {
      std::string s = noise.substr(0, distance);
      for (uint32_t i = 0; i < len; ++i) s += s[s.size() - distance];
      s += noise.substr(100000, 40);
      roundTrip(s, "a repeat");
    }

  // The longest codewords, as many as are written at once.
  for (int round = 0; round < 5; ++round) roundTrip(rareInARow(r), "rare bytes in a row");

  // Data and text of all sorts.
  for (int round = 0; round < 1500; ++round) {
    std::string s;
    const uint32_t n = r.below(r.below(4) ? 6000 : 60000), kinds = 1 + r.below(200);
    while (s.size() < n) switch (r.below(5)) {
        case 0: s += static_cast<char>(r.below(kinds)); break;
        case 1: s.append(1 + r.below(300), static_cast<char>(r.below(kinds))); break;
        case 2: s += text.substr(r.below(static_cast<uint32_t>(text.size() - 400)), 1 + r.below(400)); break;
        case 3: s += noise.substr(r.below(100000), r.below(30)); break;
        default:
          if (!s.empty()) {
            const size_t from = r.below(static_cast<uint32_t>(s.size()));
            for (uint32_t i = 0, len = 1 + r.below(120); i < len; ++i) s += s[from + i];
          }
      }
    roundTrip(s, "mixed");
  }

  // What came before does not show: the same body is the same bytes again,
  // whatever has been compressed in between.
  const std::string body = json(40, r);
  const std::string first = pack(Format::Brotli, body), firstGzip = pack(Format::Gzip, body);
  for (int round = 0; round < 20; ++round) {
    pack(Format::Brotli, noise.substr(r.below(1000), r.below(100000)));
    pack(Format::Gzip, json(r.below(300), r));
    CHECK(pack(Format::Brotli, body) == first && pack(Format::Gzip, body) == firstGzip, "a body depends on the ones before it");
  }
  // At the end of a text, strings are looked up that reach past it.
  const std::string story = prose(9000, r);
  for (size_t n = 7000; n < 7400; ++n) {
    pack(Format::Gzip, story);
    const std::string behindMore = pack(Format::Gzip, story.substr(0, n));
    pack(Format::Gzip, noise.substr(n, 9000));
    CHECK(pack(Format::Gzip, story.substr(0, n)) == behindMore, "%zu bytes of prose depend on the body before them", n);
  }

  // It is worth it: records of a JSON array take a fifth of their size.
  CHECK(first.size() * 5 < body.size(), "%zu bytes of JSON to %zu in Brotli", body.size(), first.size());
  CHECK(firstGzip.size() * 4 < body.size(), "%zu bytes of JSON to %zu in gzip", body.size(), firstGzip.size());
  CHECK(first.size() < firstGzip.size(), "Brotli is longer than gzip");

  // As small as the fast levels of zlib: data, prose, and bodies so short that
  // describing a code costs more than it saves.
  const auto notLonger = [&](const std::string& s, int level, double by, const char* what) {
    const size_t gzip = pack(Format::Gzip, s).size(), brotli = pack(Format::Brotli, s).size(), theirs = withZlib(s, level);
    CHECK(gzip <= theirs * by, "%s: %zu bytes in gzip, zlib at level %d makes %zu", what, gzip, level, theirs);
    CHECK(brotli <= theirs * by, "%s: %zu bytes in Brotli, zlib at level %d makes %zu", what, brotli, level, theirs);
  };
  notLonger(json(40, r), 3, 1.0, "records");
  notLonger(json(300, r), 3, 1.0, "more records");
  notLonger(prose(6000, r), 1, 1.0, "prose");
  notLonger(prose(40000, r), 1, 1.0, "more prose");
  notLonger(json(1, r), 9, 1.05, "one record");
  notLonger(std::string(120, 'a') + "bcd", 9, 1.1, "next to nothing");
  notLonger("{\"success\":false,\"error\":\"Not found\",\"path\":\"/api/users/17\"}", 9, 1.05, "an error");

  // One long repeat is one, however long.
  for (const char* unit : {" ", "ab", "0123456789", "{\"a\":1},"}) {
    std::string s;
    while (s.size() < 60000) s += unit;
    const size_t gzip = pack(Format::Gzip, s).size(), brotli = pack(Format::Brotli, s).size();
    CHECK(gzip <= 320, "60000 bytes of \"%s\": %zu in gzip", unit, gzip);
    CHECK(brotli <= 40, "60000 bytes of \"%s\": %zu in Brotli", unit, brotli);
  }

  // A short body does not reserve what a long one needs.
  Packer fresh;
  uint8_t out[256];
  CHECK(fresh.held() == 0, "memory before the first body");
  fresh.pack(Format::Gzip, reinterpret_cast<const uint8_t*>("hello"), 5, out);
  CHECK(fresh.held() > 0 && fresh.held() < 512 * 1024, "%zu bytes held for a short body", fresh.held());

  std::printf("compress unit: %d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
#endif
