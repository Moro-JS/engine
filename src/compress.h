// Response compression: a body of a few kilobytes that is whole in memory, in
// gzip (RFC 1951, RFC 1952) or Brotli (RFC 7932), for @morojs/engine.
//
// zlib and the Brotli library are made for streams of any length, and for a
// short body most of their time is not spent on compressing: they set up
// windows and tables made for more, and they decide byte by byte, where what
// comes next cannot be foreseen, so that the processor guesses wrong and
// starts over a thousand times per body. Here nothing is kept between bodies,
// the tables are as large as the body needs, and the search is a row of
// passes over all of it, each of them without a branch that depends on the
// text:
//
//   pick    one position of every four, by what is there and not by where it
//           is: both copies of a repeated string tend to pick the same one
//   lookUp  where the five bytes at each of them were seen last
//   thin    of neighbours with the same distance, all but the first go
//   extend  how far each repeat reaches, in both directions
//   bare    what lies within a neighbour's reach goes
//   choose  repeats that do not overlap (few are left: this one may branch)
//
// Text and program code, whose repeats are many and short, get a second round
// with a position of every two and two strings looked up at each.
//
// Then one of two writers turns the repeats into the format's symbols, counts
// them, builds the prefix codes and writes. What is found is the same for
// both; Brotli is some 5% shorter, mostly for its codes for "the distance of
// the one before", which is what the records of a JSON array are full of.
//
// That one position per few bytes, chosen by content, is enough to find
// nearly all repeats is an idea seen in the compressor of the Bun runtime;
// the code here is original (CONTRIBUTING.md), from the RFCs.
//
// No state is shared between bodies on purpose: tables or codes that carried
// over from one response to the next would make the length of a response
// depend on what somebody else was sent.

#pragma once

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <type_traits>

#include <zlib.h>  // crc32: the host node's

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#define MORO_COMPRESS_NEON 1
#elif defined(__SSE4_2__) || defined(_M_X64)
#include <immintrin.h>
#define MORO_COMPRESS_X64 1
#endif

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#define MORO_COMPRESS_INLINE __forceinline
#define MORO_COMPRESS_RARE(x) (x)
#else
// The passes are compiled a second time for newer processors, and which of
// the two runs is found out once. (MORO_COMPRESS_PLAIN_ONLY is for tests.)
#if defined(MORO_COMPRESS_X64) && !defined(MORO_COMPRESS_PLAIN_ONLY)
#include <cpuid.h>
#define MORO_COMPRESS_AVX2_TOO 1
#endif
#define MORO_COMPRESS_INLINE __attribute__((always_inline)) inline
#define MORO_COMPRESS_RARE(x) __builtin_expect(!!(x), 0)
#endif

namespace moro {
namespace compress {

enum class Format : uint8_t { Gzip, Brotli };

// A body is taken in pieces of this size at the most: a position in one fits
// 16 bits. Repeats are looked for within a piece.
constexpr uint32_t kPiece = 65535;
// The farthest a repeat may be away (RFC 1951 §3.2.5; Brotli's window here is
// larger).
constexpr uint32_t kFarthest = 32768;
constexpr uint32_t kLeast = 4;  // shorter repeats are not worth it
// Readable bytes around the copy of the input that the passes work on.
constexpr uint32_t kMargin = 64;

// ---------------------------------------------------------------------------
// Bytes, and eight numbers of 16 bits at once

MORO_COMPRESS_INLINE uint64_t load64(const uint8_t* p) {
  uint64_t v;
  std::memcpy(&v, p, 8);
  return v;
}

// A condition as a number, 0 or 1. The compiler cannot see where it comes
// from: if it did, it would branch on it, and which way it goes cannot be
// foreseen.
MORO_COMPRESS_INLINE uint32_t flag(bool c) {
  uint32_t v = c;
#if !(defined(_MSC_VER) && !defined(__clang__))
  __asm__("" : "+r"(v));
#endif
  return v;
}

#if defined(MORO_COMPRESS_NEON)
using Eight = uint16x8_t;
MORO_COMPRESS_INLINE Eight load(const uint16_t* p) { return vld1q_u16(p); }
MORO_COMPRESS_INLINE void store(uint16_t* p, Eight v) { vst1q_u16(p, v); }
MORO_COMPRESS_INLINE Eight all(uint16_t x) { return vdupq_n_u16(x); }
MORO_COMPRESS_INLINE Eight minus(Eight a, Eight b) { return vsubq_u16(a, b); }
MORO_COMPRESS_INLINE Eight equal(Eight a, Eight b) { return vceqq_u16(a, b); }
MORO_COMPRESS_INLINE Eight atMost(Eight a, Eight b) { return vcleq_u16(a, b); }
MORO_COMPRESS_INLINE Eight both(Eight a, Eight b) { return vandq_u16(a, b); }
MORO_COMPRESS_INLINE Eight any(Eight a, Eight b) { return vorrq_u16(a, b); }
MORO_COMPRESS_INLINE Eight without(Eight a, Eight b) { return vbicq_u16(a, b); }
// The last kLanes of `before`, then the first of `v`.
template <int kLanes>
MORO_COMPRESS_INLINE Eight slide(Eight before, Eight v) {
  return vextq_u16(before, v, 8 - kLanes);
}
// Eight numbers of 32 bits, less one, or 65535 for what does not fit.
MORO_COMPRESS_INLINE Eight lessOne(const uint32_t* p) {
  const uint32x4_t one = vdupq_n_u32(1);
  return vqmovn_high_u32(vqmovn_u32(vsubq_u32(vld1q_u32(p), one)), vsubq_u32(vld1q_u32(p + 4), one));
}
// A bit for each lane that is set.
MORO_COMPRESS_INLINE uint32_t lanes(Eight m) {
  static constexpr uint16_t kBit[8] = {1, 2, 4, 8, 16, 32, 64, 128};
  return vaddvq_u16(vandq_u16(m, vld1q_u16(kBit)));
}
MORO_COMPRESS_INLINE Eight shuffle(Eight v, const uint8_t* how) {
  return vreinterpretq_u16_u8(vqtbl1q_u8(vreinterpretq_u8_u16(v), vld1q_u8(how)));
}
#elif defined(MORO_COMPRESS_X64)
using Eight = __m128i;
MORO_COMPRESS_INLINE __m128i loadAny(const void* p) { return _mm_loadu_si128(static_cast<const __m128i*>(p)); }
MORO_COMPRESS_INLINE Eight load(const uint16_t* p) { return loadAny(p); }
MORO_COMPRESS_INLINE void store(uint16_t* p, Eight v) { _mm_storeu_si128(reinterpret_cast<__m128i*>(p), v); }
MORO_COMPRESS_INLINE Eight all(uint16_t x) { return _mm_set1_epi16(static_cast<short>(x)); }
MORO_COMPRESS_INLINE Eight minus(Eight a, Eight b) { return _mm_sub_epi16(a, b); }
MORO_COMPRESS_INLINE Eight equal(Eight a, Eight b) { return _mm_cmpeq_epi16(a, b); }
MORO_COMPRESS_INLINE Eight atMost(Eight a, Eight b) { return _mm_cmpeq_epi16(_mm_max_epu16(a, b), b); }
MORO_COMPRESS_INLINE Eight both(Eight a, Eight b) { return _mm_and_si128(a, b); }
MORO_COMPRESS_INLINE Eight any(Eight a, Eight b) { return _mm_or_si128(a, b); }
MORO_COMPRESS_INLINE Eight without(Eight a, Eight b) { return _mm_andnot_si128(b, a); }
template <int kLanes>
MORO_COMPRESS_INLINE Eight slide(Eight before, Eight v) {
  return _mm_alignr_epi8(v, before, 16 - 2 * kLanes);
}
MORO_COMPRESS_INLINE Eight lessOne(const uint32_t* p) {
  const __m128i one = _mm_set1_epi32(1), most = _mm_set1_epi32(65535);
  return _mm_packus_epi32(_mm_min_epu32(_mm_sub_epi32(loadAny(p), one), most),
                          _mm_min_epu32(_mm_sub_epi32(loadAny(p + 4), one), most));
}
MORO_COMPRESS_INLINE uint32_t lanes(Eight m) {
  return static_cast<uint32_t>(_mm_movemask_epi8(_mm_packs_epi16(m, _mm_setzero_si128())));
}
MORO_COMPRESS_INLINE Eight shuffle(Eight v, const uint8_t* how) {
  return _mm_shuffle_epi8(v, _mm_load_si128(reinterpret_cast<const __m128i*>(how)));
}
#endif

#if defined(MORO_COMPRESS_NEON) || defined(MORO_COMPRESS_X64)
#define MORO_COMPRESS 1

// For each choice of eight lanes, the shuffle that moves them to the front.
struct Together {
  alignas(16) uint8_t how[256][16];
};
inline constexpr Together kTogether = [] {
  Together t{};
  for (int m = 0; m < 256; ++m) {
    int k = 0;
    for (int i = 0; i < 8; ++i) {
      if (!(m >> i & 1)) continue;
      t.how[m][2 * k] = static_cast<uint8_t>(2 * i);
      t.how[m][2 * k + 1] = static_cast<uint8_t>(2 * i + 1);
      ++k;
    }
  }
  return t;
}();

// How far two places are alike: of the 32 bytes in front of them, and of the
// 32 from there on.
struct Reach {
  uint32_t back, on;
};
struct ReachPlain {
  static MORO_COMPRESS_INLINE Reach of(const uint8_t* a, const uint8_t* b) {
#if defined(MORO_COMPRESS_NEON)
    const uint8x16_t bit = vreinterpretq_u8_u64(vdupq_n_u64(0x8040201008040201ull));
    const uint8x16_t m0 = vandq_u8(vceqq_u8(vld1q_u8(a - 32), vld1q_u8(b - 32)), bit);
    const uint8x16_t m1 = vandq_u8(vceqq_u8(vld1q_u8(a - 16), vld1q_u8(b - 16)), bit);
    const uint8x16_t m2 = vandq_u8(vceqq_u8(vld1q_u8(a), vld1q_u8(b)), bit);
    const uint8x16_t m3 = vandq_u8(vceqq_u8(vld1q_u8(a + 16), vld1q_u8(b + 16)), bit);
    const uint8x16_t half = vpaddq_u8(vpaddq_u8(m0, m1), vpaddq_u8(m2, m3));
    const uint64_t differs = ~vgetq_lane_u64(vreinterpretq_u64_u8(vpaddq_u8(half, half)), 0);
    return {static_cast<uint32_t>(std::countl_zero(static_cast<uint32_t>(differs))),
            static_cast<uint32_t>(std::countr_zero(static_cast<uint32_t>(differs >> 32)))};
#else
    const auto same = [&](int i) {
      return static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi8(loadAny(a + i), loadAny(b + i))));
    };
    return {static_cast<uint32_t>(std::countl_zero(~(same(-32) | same(-16) << 16))),
            static_cast<uint32_t>(std::countr_zero(~(same(0) | same(16) << 16)))};
#endif
  }
};

// ---------------------------------------------------------------------------
// Prefix codes

// A codeword with its first bit lowest, as both formats want it.
struct Word {
  uint16_t bits, len;
};

// Turns how often each symbol is used into codewords of at most `limit` bits,
// those of an optimal code unless the limit is in the way. `list` has the
// symbols that are used, in order; the words of others are left alone. With
// fewer than two there is no code to speak of, and the lengths are 0. The
// lengths are all that a decoder needs (RFC 1951 §3.2.2, RFC 7932 §3.2:
// canonical codes).
inline void makeCode(const uint32_t* freq, const uint16_t* list, uint32_t used, uint32_t limit, Word* out) {
  constexpr uint32_t kMost = 704, kSmall = 64;
  uint32_t inOrder[kMost + 1], sorted[kMost + 1];
  for (uint32_t i = 0; i < used; ++i) inOrder[i] = freq[list[i]] << 10 | list[i];
  if (used < 2) {
    if (used == 1) out[list[0]] = {0, 0};
    return;
  }
  // By frequency: most are small numbers, which are counted; the others, a
  // handful, are put in their places one by one.
  uint16_t count[kSmall + 1] = {0}, at[kSmall + 1];
  for (uint32_t i = 0; i < used; ++i) ++count[std::min(inOrder[i] >> 10, kSmall)];
  uint32_t sum = 0;
  for (uint32_t f = 1; f <= kSmall; ++f) {
    at[f] = static_cast<uint16_t>(sum);
    sum += count[f];
  }
  const uint32_t large = at[kSmall];
  for (uint32_t i = 0; i < used; ++i) sorted[at[std::min(inOrder[i] >> 10, kSmall)]++] = inOrder[i];
  for (uint32_t i = large + 1; i < used; ++i) {
    const uint32_t v = sorted[i];
    uint32_t j = i;
    for (; j > large && sorted[j - 1] > v; --j) sorted[j] = sorted[j - 1];
    sorted[j] = v;
  }
  // Huffman's construction: the two lightest become one, until one is left.
  // What it makes comes out in order of weight too, so the lightest is at the
  // front of one of two queues.
  uint32_t weight[kMost];
  uint16_t aboveLeaf[kMost], above[kMost];
  uint32_t leaf = 0, node = 0;
  for (uint32_t made = 0; made + 1 < used; ++made) {
    uint32_t total = 0;
    for (int two = 0; two < 2; ++two) {
      if (node == made || (leaf < used && sorted[leaf] >> 10 <= weight[node])) {
        total += sorted[leaf] >> 10;
        aboveLeaf[leaf++] = static_cast<uint16_t>(made);
      } else {
        total += weight[node];
        above[node++] = static_cast<uint16_t>(made);
      }
    }
    weight[made] = total;
  }
  uint16_t depth[kMost];
  depth[used - 2] = 0;
  uint32_t perLen[17] = {0};
  for (uint32_t i = used - 2; i-- > 0;) depth[i] = static_cast<uint16_t>(depth[above[i]] + 1);
  for (uint32_t i = 0; i < used; ++i) ++perLen[std::min<uint32_t>(depth[aboveLeaf[i]] + 1u, limit)];
  // Codewords that were cut short take more than there is, in units of what
  // one of the longest takes. One of the greatest length below the limit
  // becomes two that are one bit longer, one for itself and one for a word
  // from the limit: that gives back one unit.
  uint32_t taken = 0;
  for (uint32_t len = 1; len <= limit; ++len) taken += perLen[len] << (limit - len);
  for (; taken > 1u << limit; --taken) {
    uint32_t len = limit - 1;
    while (perLen[len] == 0) --len;
    --perLen[len];
    perLen[len + 1] += 2;
    --perLen[limit];
  }
  // The rarest get the longest. Then codewords in order of length and symbol.
  for (uint32_t len = limit, i = 0; len > 0; --len)
    for (uint32_t k = perLen[len]; k > 0; --k) out[sorted[i++] & 1023].len = static_cast<uint16_t>(len);
  uint32_t next[17], code = 0;
  for (uint32_t len = 1; len <= limit; ++len) {
    next[len] = code;
    code = (code + perLen[len]) << 1;
  }
  for (uint32_t i = 0; i < used; ++i) {
    Word& w = out[inOrder[i] & 1023];
    uint32_t c = next[w.len]++;
    c = (c & 0x5555) << 1 | (c >> 1 & 0x5555);
    c = (c & 0x3333) << 2 | (c >> 2 & 0x3333);
    c = (c & 0x0F0F) << 4 | (c >> 4 & 0x0F0F);
    c = (c & 0x00FF) << 8 | c >> 8;
    w.bits = static_cast<uint16_t>(c >> (16 - w.len));
  }
}

// The symbols that are used, in order. Returns how many.
MORO_COMPRESS_INLINE uint32_t listUsed(const uint32_t* freq, uint32_t symbols, uint16_t* list) {
  uint32_t used = 0;
  for (uint32_t i = 0; i < symbols; ++i) {
    list[used] = static_cast<uint16_t>(i);
    used += freq[i] != 0;
  }
  return used;
}

// Bits, lowest first. Up to 57 may be added between two flushes, and a flush
// writes eight bytes, of which those behind `to` are written again.
struct Bits {
  uint8_t* to;
  uint64_t held = 0;
  uint32_t count = 0;
  MORO_COMPRESS_INLINE void add(uint64_t v, uint32_t n) {
    held |= v << count;
    count += n;
  }
  MORO_COMPRESS_INLINE void flush() {
    std::memcpy(to, &held, 8);
    to += count >> 3;
    held >>= count & 56;
    count &= 7;
  }
  // Zeros up to the next whole byte.
  void align() {
    flush();
    to += count > 0;
    held = 0;
    count = 0;
  }
};

MORO_COMPRESS_INLINE uint32_t log2Of(uint32_t v) { return 31u - static_cast<uint32_t>(std::countl_zero(v)); }

// RFC 7932 §5: the ranges of the insert and copy lengths.
struct Ranges {
  uint32_t base[24];
  uint8_t more[24];
};
inline constexpr Ranges kInsert = {{0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594},
                                   {0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24}};
inline constexpr Ranges kCopy = {{2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118},
                                 {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24}};
constexpr uint32_t kShort = 256;
struct Short {
  uint8_t insert[kShort], copy[kShort];
};
constexpr uint32_t rangeOf(const Ranges& r, uint32_t n) {
  uint32_t i = 23;
  while (r.base[i] > n) --i;
  return i;
}
inline constexpr Short kShortRanges = [] {
  Short s{};
  for (uint32_t n = 0; n < kShort; ++n) {
    s.insert[n] = static_cast<uint8_t>(rangeOf(kInsert, n));
    s.copy[n] = static_cast<uint8_t>(n < 2 ? 0 : rangeOf(kCopy, n));
  }
  return s;
}();

// ---------------------------------------------------------------------------

// RFC 7932 §3.5: how a row of symbols that are not used is said, as up to
// three items: one or two zeros as they are, longer rows by symbol 17, with
// three bits of a number each. An item is a symbol, and above it what goes
// with it.
struct Gap {
  uint32_t items;
  uint8_t count, zeros, rows;
};
constexpr uint32_t kMostCommands = 704;
struct Gaps {
  Gap of[kMostCommands];
};
inline constexpr Gaps kGaps = [] {
  Gaps g{};
  for (uint32_t n = 0; n < kMostCommands; ++n) {
    Gap& gap = g.of[n];
    if (n < 3) {
      gap.count = gap.zeros = static_cast<uint8_t>(n);
      continue;
    }
    uint32_t left = n - 3;
    for (;;) {
      gap.items = gap.items << 8 | (left & 7) << 5 | 17;
      ++gap.count;
      ++gap.rows;
      left >>= 3;
      if (left == 0) break;
      --left;
    }
  }
  return g;
}();

// What one thread needs to compress a body. Nothing in it outlives a call,
// but the memory does.
class Packer {
 public:
  // Whether this processor has what the code was built for.
  static bool supported() {
#if defined(_MSC_VER) && !defined(__clang__) && defined(MORO_COMPRESS_X64)
    int info[4];
    __cpuid(info, 1);
    constexpr int kNeeded = 1 << 9 | 1 << 19 | 1 << 20 | 1 << 23;  // SSSE3, SSE4.1, SSE4.2, POPCNT
    return (info[2] & kNeeded) == kNeeded;
#else
    return true;  // the build's baseline
#endif
  }

  // The most that pack() writes for `n` bytes, with what it may scribble
  // behind the end of it.
  static size_t bound(size_t n) { return n + (n / kPiece + 1) * 8 + 64; }

  // `out` has room for bound(n) bytes. Returns how many of them are used, or
  // 0 if there is no memory.
  size_t pack(Format format, const uint8_t* in, size_t n, uint8_t* out) {
    if (!reserve(static_cast<uint32_t>(std::min<size_t>(n, kPiece)))) return 0;
#if defined(MORO_COMPRESS_AVX2_TOO)
    static const bool kNewer = newer();
    if (kNewer) return packAvx2(format, in, n, out);
#endif
    return packPlain(format, in, n, out);
  }

  // Bytes kept for the next body.
  size_t held() const { return room_ == 0 ? 0 : bytesFor(room_); }

 private:
#if defined(MORO_COMPRESS_AVX2_TOO)
  // Whether this processor has what packAvx2() is compiled for. LZCNT is asked
  // of the processor itself: clang has a name for it in __builtin_cpu_supports
  // from version 19 on, and the Linux binaries are built with 18. It has to be
  // asked: a processor without it runs the instruction as BSR, which counts
  // from the other end.
  static bool newer() {
    unsigned a = 0, b = 0, c = 0, d = 0;
    const bool lzcnt = __get_cpuid(0x80000001, &a, &b, &c, &d) != 0 && (c & 1u << 5) != 0;
    return lzcnt && __builtin_cpu_supports("avx2") && __builtin_cpu_supports("bmi") && __builtin_cpu_supports("bmi2");
  }
#endif

  static constexpr uint32_t kSlack = 48;  // vectors read and write past the end of a list
  static constexpr uint32_t kMostTableBits = 13;
  static constexpr uint32_t kUsualRoom = 16 * 1024;
  static constexpr uint32_t kHeaderRoom = 3 * 1024;

  // So many bytes as they are, then a repeat, as symbols: `symbol` is that of
  // the length (gzip) or of both lengths (Brotli), `off` that of the distance.
  static constexpr size_t stepLen(uint32_t room) { return room / kLeast + 2 * kSlack; }
  struct Step {
    uint32_t run, more;
    uint16_t symbol, moreOff;
    uint8_t moreBits, off, moreOffBits, spare;
  };

  static constexpr size_t listLen(uint32_t room) { return room / 2 + 2 * kSlack; }
  static constexpr size_t bytesFor(uint32_t room) {
    return 4 * (static_cast<size_t>(room) + 2 * kMargin)  // text, plain, coded
           + 4 * (static_cast<size_t>(room) + kSlack)     // starts
           + 4 * listLen(room)                            // apart
           + 5 * 2 * listLen(room)                        // picks, at, off, from, to
           + sizeof(Step) * stepLen(room) + 7 * 64;
  }

  bool reserve(uint32_t need) {
    if (room_ != 0 && need <= room_) return true;
    const uint32_t room = need <= kUsualRoom ? kUsualRoom : kPiece;
    uint8_t* const memory = static_cast<uint8_t*>(::operator new(bytesFor(room), std::align_val_t{64}, std::nothrow));
    if (memory == nullptr) return false;
    memory_.reset(memory);
    room_ = room;
    uint8_t* at = memory;
    const auto take = [&](auto*& list, size_t count) {
      list = reinterpret_cast<std::remove_reference_t<decltype(list)>>(at);
      at += (count * sizeof(*list) + 63) & ~static_cast<size_t>(63);
    };
    const size_t bytes = static_cast<size_t>(room) + 2 * kMargin, n = listLen(room);
    take(text_, bytes);
    std::memset(text_, 0, kMargin);
    text_ += kMargin;
    take(plain_, bytes);
    take(coded_, 2 * bytes);
    take(starts_, static_cast<size_t>(room) + kSlack);
    take(apart_, n);
    take(picks_, n);
    take(at_, n);
    take(off_, n);
    take(from_, n);
    take(to_, n);
    take(steps_, stepLen(room));
    return true;
  }

  // Of every four bytes, where the smallest is, the first if there are more.
  // A byte like the next one counts as the largest: with an indented text,
  // most picks would be in the white space, which is the same everywhere.
  // The last five bytes are left out: there is no string of five behind them.
  MORO_COMPRESS_INLINE uint32_t pick(uint32_t n) {
    if (n < 12) return 0;
    const uint32_t groups = (n - 4) / 4;
    const uint8_t* const in = text_;
#if defined(MORO_COMPRESS_NEON)
    // A lane of 16 bits per byte, with the byte above its place in the group,
    // so that the smallest number is the first of the smallest bytes.
    static constexpr uint16_t kFirst[8] = {0, 4, 8, 12, 16, 20, 24, 28};
    const uint8x16_t place = vreinterpretq_u8_u32(vdupq_n_u32(0x03020100));
    const auto unlikeNext = [](const uint8_t* p) {
      const uint8x16_t v = vld1q_u8(p);
      return vorrq_u8(v, vceqq_u8(v, vld1q_u8(p + 1)));
    };
    const uint16x8_t step = vdupq_n_u16(32), low = vdupq_n_u16(3);
    uint16x8_t first = vld1q_u16(kFirst);
    for (uint32_t g = 0; g < groups; g += 8) {
      const uint8x16_t a = unlikeNext(in + 4 * g), b = unlikeNext(in + 4 * g + 16);
      const uint16x8_t twoOfA = vpminq_u16(vreinterpretq_u16_u8(vzip1q_u8(place, a)), vreinterpretq_u16_u8(vzip2q_u8(place, a)));
      const uint16x8_t twoOfB = vpminq_u16(vreinterpretq_u16_u8(vzip1q_u8(place, b)), vreinterpretq_u16_u8(vzip2q_u8(place, b)));
      vst1q_u16(picks_ + g, vaddq_u16(vandq_u16(vpminq_u16(twoOfA, twoOfB), low), first));
      first = vaddq_u16(first, step);
    }
#else
    const __m128i place = _mm_set1_epi32(0x03020100), low = _mm_set1_epi64x(3), step = _mm_set1_epi16(32);
    const auto unlikeNext = [](const uint8_t* p) {
      const __m128i v = loadAny(p);
      return _mm_or_si128(v, _mm_cmpeq_epi8(v, loadAny(p + 1)));
    };
    __m128i first = _mm_setr_epi16(0, 4, 8, 12, 16, 20, 24, 28);
    const auto smallest = [&](__m128i four) {  // of four lanes, in the lowest
      four = _mm_min_epu16(four, _mm_srli_epi64(four, 32));
      return _mm_and_si128(_mm_min_epu16(four, _mm_srli_epi64(four, 16)), low);
    };
    for (uint32_t g = 0; g < groups; g += 8) {
      const __m128i a = unlikeNext(in + 4 * g), b = unlikeNext(in + 4 * g + 16);
      const __m128i ofA = _mm_packus_epi32(smallest(_mm_unpacklo_epi8(place, a)), smallest(_mm_unpackhi_epi8(place, a)));
      const __m128i ofB = _mm_packus_epi32(smallest(_mm_unpacklo_epi8(place, b)), smallest(_mm_unpackhi_epi8(place, b)));
      store(picks_ + g, _mm_add_epi16(_mm_packus_epi32(ofA, ofB), first));
      first = _mm_add_epi16(first, step);
    }
#endif
    return groups;
  }

  // Of every two bytes, where the smaller is.
  MORO_COMPRESS_INLINE uint32_t pickMore(uint32_t n) {
    if (n < 12) return 0;
    const uint32_t groups = (n - 4) / 2;
    Eight first = load(kFirstOfTwo);
    const Eight step = all(16), one = all(1);
    for (uint32_t g = 0; g < groups; g += 8) {
#if defined(MORO_COMPRESS_NEON)
      const uint16x8_t pairs = vreinterpretq_u16_u8(vld1q_u8(text_ + 2 * g));  // the second byte is the upper half
      const uint16x8_t isSecond = vcltq_u16(vshrq_n_u16(pairs, 8), vandq_u16(pairs, vdupq_n_u16(255)));
      store(picks_ + g, vaddq_u16(first, both(isSecond, one)));
      first = vaddq_u16(first, step);
#else
      const __m128i pairs = loadAny(text_ + 2 * g);
      const __m128i isSecond = _mm_cmplt_epi16(_mm_srli_epi16(pairs, 8), _mm_and_si128(pairs, _mm_set1_epi16(255)));
      store(picks_ + g, _mm_add_epi16(first, both(isSecond, one)));
      first = _mm_add_epi16(first, step);
#endif
    }
    return groups;
  }
  static constexpr uint16_t kFirstOfTwo[8] = {0, 2, 4, 6, 8, 10, 12, 14};

  // An entry of the table is a tag of 16 bits above a position. The
  // difference of two is their distance if the tags are the same, and larger
  // than any distance if they are not: positions only grow.
  static constexpr uint32_t kString = 5;
  MORO_COMPRESS_INLINE void lookUp(uint32_t picks, uint32_t n) {
    const uint32_t bits = n <= 2048 ? 10 : n <= 4096 ? 11 : n <= kUsualRoom ? 12 : kMostTableBits;
    std::memset(table_, 0, sizeof(uint32_t) << bits);
    constexpr uint64_t kOdd = 0x9E3779B185EBCA87ull << (64 - 8 * kString);  // the bytes above fall out of the product
    for (uint32_t i = 0; i < picks; ++i) {
      const uint32_t p = picks_[i];
      const uint64_t mixed = load64(text_ + p) * kOdd;
      const uint32_t entry = static_cast<uint32_t>(mixed >> (48 - bits)) << 16 | p;
      uint32_t& slot = table_[mixed >> (64 - bits)];
      apart_[i] = entry - slot;
      slot = entry;
    }
    std::memset(apart_ + picks, 0, 8 * sizeof(uint32_t));
  }

  // The same for the denser round: where the seven bytes were last, or if they
  // were nowhere, the four. The table for the longer strings lies where the
  // writers will have their own things.
  static constexpr uint32_t kLongString = 7;
  MORO_COMPRESS_INLINE void lookUpMore(uint32_t picks, uint32_t n) {
    const uint32_t bits = n <= 2048 ? 10 : n <= 4096 ? 11 : n <= kUsualRoom ? 12 : kMostTableBits;
    uint32_t* const longTable = starts_;  // as many entries as the text may have bytes
    std::memset(table_, 0, sizeof(uint32_t) << bits);
    std::memset(longTable, 0, sizeof(uint32_t) << bits);
    constexpr uint64_t kOdd = 0x9E3779B185EBCA87ull << (64 - 8 * 4), kOddLong = 0x9E3779B185EBCA87ull << (64 - 8 * kLongString);
    for (uint32_t i = 0; i < picks; ++i) {
      const uint32_t p = picks_[i];
      const uint64_t text = load64(text_ + p), mixed = text * kOdd, mixedLong = text * kOddLong;
      const uint32_t entry = static_cast<uint32_t>(mixed >> (48 - bits)) << 16 | p, entryLong = static_cast<uint32_t>(mixedLong >> (48 - bits)) << 16 | p;
      uint32_t& slot = table_[mixed >> (64 - bits)];
      uint32_t& slotLong = longTable[mixedLong >> (64 - bits)];
      const uint32_t apart = entry - slot, apartLong = entryLong - slotLong, isLong = 0u - flag(apartLong - 1 < kFarthest);
      apart_[i] = (apartLong & isLong) | (apart & ~isLong);
      slot = entry;
      slotLong = entryLong;
    }
    std::memset(apart_ + picks, 0, 8 * sizeof(uint32_t));
  }

  // Within a repeat, one pick after another is at the same distance, and the
  // bytes that are alike at one of them, a string of kAlike, reach the next
  // if that is no further on: nothing in between can differ. The first of
  // such a row stands for the others, and one in four does so again, because
  // extend() only looks so far.
  template <uint32_t kAlike>
  MORO_COMPRESS_INLINE uint32_t thin(uint32_t picks) {
    static constexpr uint16_t kMayGo[8] = {0, 65535, 65535, 65535, 0, 65535, 65535, 65535};
    const Eight farthest = all(kFarthest - 1), string = all(kAlike), mayGo = load(kMayGo);
    Eight lastOff = all(65535), lastPlace = all(0);
    uint32_t kept = 0;
    for (uint32_t i = 0; i < picks; i += 8) {
      const Eight place = load(picks_ + i), off = lessOne(apart_ + i);
      const Eight goesOn = both(equal(off, slide<1>(lastOff, off)), both(atMost(minus(place, slide<1>(lastPlace, place)), string), mayGo));
      const uint32_t m = lanes(without(atMost(off, farthest), goesOn));
      lastOff = off;
      lastPlace = place;
      store(at_ + kept, shuffle(place, kTogether.how[m]));
      store(off_ + kept, shuffle(off, kTogether.how[m]));
      kept += static_cast<uint32_t>(std::popcount(m));
    }
    return kept;
  }

  template <class ReachOf>
  MORO_COMPRESS_INLINE void extend(uint32_t repeats, uint32_t n) {
    for (uint32_t i = 0; i < repeats; ++i) {
      const uint32_t p = at_[i], earlier = p - off_[i] - 1;
      const Reach r = ReachOf::of(text_ + p, text_ + earlier);
      from_[i] = static_cast<uint16_t>(p - std::min(r.back, earlier));
      to_[i] = static_cast<uint16_t>(std::min(p + r.on, n));
    }
  }

  // Drops a repeat that lies within one of its two neighbours on either side,
  // and the few that are none, where two tags were the same by chance. In the
  // denser round, those too that would take more bits than the bytes they
  // stand for: the further away, the longer they have to be.
  static constexpr uint16_t kFar = 2048, kVeryFar = 16384;
  template <bool kIsDense>
  MORO_COMPRESS_INLINE uint32_t bare(uint32_t repeats) {
    std::memset(from_ + repeats, 0xFF, 32);
    std::memset(to_ + repeats, 0, 32);
    std::memset(at_ + repeats, 0, 16);
    const Eight least = all(kLeast);
    Eight lastFrom = all(65535), lastTo = all(0);
    uint32_t kept = 0;
    for (uint32_t i = 0; i < repeats; i += 8) {
      const Eight from = load(from_ + i), to = load(to_ + i), off = load(off_ + i);
      const auto within = [&](Eight otherFrom, Eight otherTo) { return both(atMost(otherFrom, from), atMost(to, otherTo)); };
      const auto isSame = [&](Eight otherFrom, Eight otherTo) { return both(equal(otherFrom, from), equal(otherTo, to)); };
      // Of two that are the same, the first stays.
      const Eight f1 = load(from_ + i + 1), t1 = load(to_ + i + 1), f2 = load(from_ + i + 2), t2 = load(to_ + i + 2);
      const Eight drop = any(any(within(slide<1>(lastFrom, from), slide<1>(lastTo, to)), within(slide<2>(lastFrom, from), slide<2>(lastTo, to))),
                             any(without(within(f1, t1), isSame(f1, t1)), without(within(f2, t2), isSame(f2, t2))));
      Eight stay = atMost(least, minus(to, load(at_ + i)));
      if constexpr (kIsDense) {  // what is true is -1
        const Eight worth = minus(minus(least, atMost(all(kFar), off)), atMost(all(kVeryFar), off));
        stay = both(stay, atMost(worth, minus(to, from)));
      }
      const uint32_t m = lanes(without(stay, drop));
      lastFrom = from;
      lastTo = to;
      store(from_ + kept, shuffle(from, kTogether.how[m]));
      store(to_ + kept, shuffle(to, kTogether.how[m]));
      store(off_ + kept, shuffle(off, kTogether.how[m]));
      kept += static_cast<uint32_t>(std::popcount(m));
    }
    return kept;
  }

  // Where a repeat ends for good that extend() may have seen only a part of.
  // One it has seen the end of stops at the first comparison.
  template <class ReachOf>
  MORO_COMPRESS_INLINE uint32_t endOf(uint32_t to, uint32_t off, uint32_t n) {
    if (MORO_COMPRESS_RARE(text_[to] == text_[to - off - 1])) {
      while (to < n) {
        const uint32_t on = ReachOf::of(text_ + to, text_ + to - off - 1).on;
        to += on;
        if (on < 32) break;
      }
      to = std::min(to, n);
    }
    return to;
  }

  // Goes through the repeats in order. Where two overlap, the bytes stay with
  // the first; if it would be left with next to nothing of its own, it goes.
  template <class ReachOf, bool kIsDense>
  MORO_COMPRESS_INLINE uint32_t choose(uint32_t repeats, uint32_t n) {
    constexpr uint32_t kNextToNothing = 3;
    uint32_t kept = 0, lastFrom = 0, lastTo = 0, lastOff = 65535, before = 0;  // before: where the one in front of the last ends
    for (uint32_t i = 0; i < repeats; ++i) {
      uint32_t from = from_[i];
      const uint32_t to = to_[i], off = off_[i];
      if (to <= lastTo) continue;
      if (off == lastOff && from <= lastTo) {  // the same repeat, further on
        to_[kept - 1] = static_cast<uint16_t>(lastTo = endOf<ReachOf>(to, off, n));
        continue;
      }
      const uint32_t back = std::max(from, before);
      if (kept > 0 && back <= lastFrom + kNextToNothing && to >= back + kLeast) {
        from = back;
        --kept;
      } else {
        from = std::max(from, lastTo);
        if (to < from + kLeast + (kIsDense ? flag(off >= kFar) + flag(off >= kVeryFar) : 0)) continue;
        before = lastTo;
      }
      from_[kept] = static_cast<uint16_t>(lastFrom = from);
      to_[kept] = static_cast<uint16_t>(lastTo = endOf<ReachOf>(to, off, n));
      off_[kept] = static_cast<uint16_t>(lastOff = off);
      ++kept;
    }
    return kept;
  }

  // Appends the bytes from `from` on, which no repeat covers, to the others.
  MORO_COMPRESS_INLINE void addPlain(uint8_t*& to, uint32_t from, uint32_t run) {
    std::memcpy(to, text_ + from, 32);
    if (MORO_COMPRESS_RARE(run > 32)) std::memcpy(to + 32, text_ + from + 32, run - 32);
    to += run;
  }

  MORO_COMPRESS_INLINE void countPlain(uint32_t plain, uint32_t* freq) {
    // In four, or a byte that comes twice in a row would have to wait for its
    // own count.
    uint32_t c[4][256];
    std::memset(c, 0, sizeof(c));
    uint32_t i = 0;
    for (; i + 4 <= plain; i += 4) {
      ++c[0][plain_[i]];
      ++c[1][plain_[i + 1]];
      ++c[2][plain_[i + 2]];
      ++c[3][plain_[i + 3]];
    }
    for (; i < plain; ++i) ++c[0][plain_[i]];
    for (uint32_t b = 0; b < 256; ++b) freq[b] = c[0][b] + c[1][b] + c[2][b] + c[3][b];
  }

  // Writes the codewords of all plain bytes as one string of bits, and where
  // each of them starts. A run of them is then copied from it as it is,
  // however many they are. Returns how many bits they take.
  MORO_COMPRESS_INLINE uint32_t codePlain(uint32_t plain, const Word* code) {
    std::memset(plain_ + plain, 0, 8);
    Bits bits{coded_};
    uint32_t at = 0;
    for (uint32_t i = 0; i < plain; i += 4) {
      const Word a = code[plain_[i]], b = code[plain_[i + 1]], c = code[plain_[i + 2]], d = code[plain_[i + 3]];
      const uint32_t two = a.len + b.len, three = two + c.len, four = three + d.len;
      starts_[i] = at;
      starts_[i + 1] = at + a.len;
      starts_[i + 2] = at + two;
      starts_[i + 3] = at + three;
      bits.add(a.bits | static_cast<uint64_t>(b.bits) << a.len | static_cast<uint64_t>(c.bits) << two | static_cast<uint64_t>(d.bits) << three, four);
      bits.flush();
      at += four;
    }
    std::memcpy(bits.to, &bits.held, 8);
    if (plain % 4 == 0) starts_[plain] = at;
    return starts_[plain];
  }

  // The bits of `source` from `from` to `to`. `bits` has to be flushed.
  MORO_COMPRESS_INLINE void copyBits(const uint8_t* source, uint32_t from, uint32_t to, Bits& bits) {
    constexpr uint32_t kAtOnce = 48;
    uint32_t left = to - from;
    while (MORO_COMPRESS_RARE(left > 56)) {
      bits.add(load64(source + (from >> 3)) >> (from & 7) & ((1ull << kAtOnce) - 1), kAtOnce);
      bits.flush();
      from += kAtOnce;
      left -= kAtOnce;
    }
    bits.add(load64(source + (from >> 3)) >> (from & 7) & ((1ull << left) - 1), left);
    bits.flush();
  }

  static uint64_t bitsFor(const uint32_t* freq, const Word* code, uint32_t symbols) {
    uint32_t sum = 0;
    for (uint32_t i = 0; i < symbols; ++i) sum += freq[i] * code[i].len;
    return sum;
  }
  static uint64_t bitsFor(const uint32_t* freq, const Word* code, const uint16_t* list, uint32_t used) {
    uint32_t sum = 0;
    for (uint32_t i = 0; i < used; ++i) sum += freq[list[i]] * code[list[i]].len;
    return sum;
  }

  // ---- gzip

  // RFC 1951 §3.2.7: the lengths of the codewords, as symbols of a code of
  // their own. `code` has been made with makeCode.
  static uint32_t deflateLengths(const uint8_t* lens, uint32_t total, uint16_t* items, uint32_t* freq) {
    uint32_t count = 0;
    const auto item = [&](uint32_t symbol, uint32_t more) {
      items[count++] = static_cast<uint16_t>(symbol | more << 5);
      ++freq[symbol];
    };
    for (uint32_t i = 0; i < total;) {
      const uint32_t len = lens[i], start = i;
      while (i < total && lens[i] == len) ++i;
      uint32_t left = i - start;
      if (len == 0) {
        for (; left >= 11; left -= std::min(left, 138u)) item(18, std::min(left, 138u) - 11);
        if (left >= 3) {
          item(17, left - 3);
          left = 0;
        }
      } else {
        item(len, 0);
        --left;
        for (; left >= 3; left -= std::min(left, 6u)) item(16, std::min(left, 6u) - 3);
      }
      for (; left > 0; --left) item(len, 0);
    }
    return count;
  }

  // The codes that need no description (RFC 1951 §3.2.6).
  static void fixedCodes(Word* symbols, Word* offs) {
    const auto word = [](uint32_t code, uint32_t len) {
      uint32_t bits = 0;
      for (uint32_t i = 0; i < len; ++i) bits |= (code >> i & 1) << (len - 1 - i);
      return Word{static_cast<uint16_t>(bits), static_cast<uint16_t>(len)};
    };
    for (uint32_t i = 0; i < 144; ++i) symbols[i] = word(0x30 + i, 8);
    for (uint32_t i = 144; i < 256; ++i) symbols[i] = word(0x190 + i - 144, 9);
    for (uint32_t i = 256; i < 280; ++i) symbols[i] = word(i - 256, 7);
    for (uint32_t i = 280; i < 286; ++i) symbols[i] = word(0xC0 + i - 280, 8);
    for (uint32_t i = 0; i < 30; ++i) offs[i] = word(i, 5);
  }

  MORO_COMPRESS_INLINE void deflateBlock(uint32_t repeats, uint32_t n, bool last, Bits& bits) {
    constexpr uint32_t kSymbols = 286, kOffs = 30, kEnd = 256;
    constexpr uint32_t kLongest = 257;  // 258 has a symbol of its own, which is not worth asking for
    uint32_t* const freq = symbolFreq_;
    std::memset(freq + kEnd, 0, (kSymbols - kEnd) * sizeof(uint32_t));
    std::memset(offFreq_, 0, sizeof(offFreq_));
    Step* step = steps_;
    uint8_t* plain = plain_;
    uint32_t at = 0, more = 0;
    // RFC 1951 §3.2.5: symbols stand for ranges that are twice as wide every
    // four lengths, or every two distances.
    const auto add = [&](uint32_t run, uint32_t len, uint32_t off) {
      const uint32_t l = len - 3, lengthBits = log2Of(l | 4) - 2, offBits = log2Of(off | 2) - 1;
      const uint32_t symbol = 257 + 4 * lengthBits + (l >> lengthBits), offSymbol = 2 * offBits + (off >> offBits);
      *step++ = {run, l & ((1u << lengthBits) - 1), static_cast<uint16_t>(symbol), static_cast<uint16_t>(off & ((1u << offBits) - 1)),
                 static_cast<uint8_t>(lengthBits), static_cast<uint8_t>(offSymbol), static_cast<uint8_t>(offBits), 0};
      ++freq[symbol];
      ++offFreq_[offSymbol];
      more += lengthBits + offBits;
    };
    for (uint32_t i = 0; i < repeats; ++i) {
      uint32_t run = from_[i] - at, len = to_[i] - from_[i];
      addPlain(plain, at, run);
      at = to_[i];
      for (; MORO_COMPRESS_RARE(len > kLongest); run = 0) {
        const uint32_t part = std::min(len - 3, kLongest);  // the rest is long enough to be one
        add(run, part, off_[i]);
        len -= part;
      }
      add(run, len, off_[i]);
    }
    const uint32_t tail = n - at;
    std::memcpy(plain, text_ + at, tail);
    const uint32_t plainCount = static_cast<uint32_t>(plain - plain_) + tail, steps = static_cast<uint32_t>(step - steps_);
    countPlain(plainCount, freq);
    freq[kEnd] = 1;
    uint16_t list[kSymbols + 1];
    std::memset(symbolCode_, 0, kSymbols * sizeof(Word));
    std::memset(offCode_, 0, kOffs * sizeof(Word));
    // A code of one codeword is one bit long, and there has to be one (§3.2.7).
    const auto codeFor = [&](const uint32_t* counts, uint32_t most, uint32_t limit, Word* code) {
      const uint32_t used = listUsed(counts, most, list);
      makeCode(counts, list, used, limit, code);
      if (used < 2) code[used == 0 ? 0 : list[0]].len = 1;
    };
    codeFor(freq, kSymbols, 14, symbolCode_);  // four of 14 bits fit between two flushes
    codeFor(offFreq_, kOffs, 15, offCode_);
    // The description of the two codes.
    uint32_t symbols = kSymbols, offSymbols = kOffs;
    while (symbolCode_[symbols - 1].len == 0) --symbols;
    while (offCode_[offSymbols - 1].len == 0) --offSymbols;
    uint8_t lens[kSymbols + kOffs];
    for (uint32_t i = 0; i < symbols; ++i) lens[i] = static_cast<uint8_t>(symbolCode_[i].len);
    for (uint32_t i = 0; i < offSymbols; ++i) lens[symbols + i] = static_cast<uint8_t>(offCode_[i].len);
    uint16_t items[kSymbols + kOffs];
    uint32_t itemFreq[19] = {0};
    const uint32_t itemCount = deflateLengths(lens, symbols + offSymbols, items, itemFreq);
    Word itemCode[19] = {};
    makeCode(itemFreq, list, listUsed(itemFreq, 19, list), 7, itemCode);
    static constexpr uint8_t kOrder[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    static constexpr uint8_t kMoreBits[19] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7};
    uint32_t itemLens = 19;
    while (itemLens > 4 && itemCode[kOrder[itemLens - 1]].len == 0) --itemLens;
    uint32_t described = 14 + 3 * itemLens;
    for (uint32_t i = 0; i < 19; ++i) described += itemFreq[i] * (itemCode[i].len + kMoreBits[i]);
    const uint64_t dynamic = 3 + described + bitsFor(freq, symbolCode_, symbols) + bitsFor(offFreq_, offCode_, offSymbols) + more;
    const uint64_t asItIs = 3 + ((5 - bits.count) & 7) + 32 + 8 * static_cast<uint64_t>(n);  // with zeros up to a whole byte
    bool isFixed = false;
    if (MORO_COMPRESS_RARE(n < 1536)) {  // where the description weighs most
      Word fixedSymbols[kSymbols], fixedOffs[kOffs];
      fixedCodes(fixedSymbols, fixedOffs);
      const uint64_t fixed = 3 + bitsFor(freq, fixedSymbols, kSymbols) + bitsFor(offFreq_, fixedOffs, kOffs) + more;
      if (fixed <= dynamic && fixed < asItIs) {
        isFixed = true;
        std::memcpy(symbolCode_, fixedSymbols, sizeof(fixedSymbols));
        std::memcpy(offCode_, fixedOffs, sizeof(fixedOffs));
      }
    }
    if (MORO_COMPRESS_RARE(!isFixed && dynamic >= asItIs)) {  // §3.2.4
      bits.add(last ? 1 : 0, 3);
      bits.align();
      bits.add(n | (n ^ 0xFFFFu) << 16, 32);
      bits.flush();
      std::memcpy(bits.to, text_, n);
      bits.to += n;
      bits.held = 0;
      return;
    }
    Bits b = bits;
    b.add((last ? 1 : 0) | (isFixed ? 1 : 2) << 1, 3);
    b.flush();
    if (!isFixed) {
      b.add((symbols - 257) | (offSymbols - 1) << 5 | (itemLens - 4) << 10, 14);
      b.flush();
      for (uint32_t i = 0; i < itemLens; ++i) {
        b.add(itemCode[kOrder[i]].len, 3);
        if (i % 16 == 15) b.flush();
      }
      b.flush();
      for (uint32_t i = 0; i < itemCount; ++i) {
        const uint32_t symbol = items[i] & 31, len = itemCode[symbol].len;
        b.add(itemCode[symbol].bits | static_cast<uint32_t>(items[i] >> 5) << len, len + kMoreBits[symbol]);
        b.flush();
      }
    }
    codePlain(plainCount, symbolCode_);
    uint32_t done = 0, bitsDone = 0;
    const auto run = [&](uint32_t count) {
      done += count;
      const uint32_t to = starts_[done];
      copyBits(coded_, bitsDone, to, b);
      bitsDone = to;
    };
    for (uint32_t i = 0; i < steps; ++i) {
      const Step s = steps_[i];
      run(s.run);
      const Word w = symbolCode_[s.symbol], o = offCode_[s.off];
      const uint32_t lengthLen = w.len + s.moreBits;
      b.add(w.bits | static_cast<uint64_t>(s.more) << w.len | (o.bits | static_cast<uint64_t>(s.moreOff) << o.len) << lengthLen, lengthLen + o.len + s.moreOffBits);
      b.flush();
    }
    run(tail);
    b.add(symbolCode_[kEnd].bits, symbolCode_[kEnd].len);
    b.flush();
    bits = b;
  }

  // ---- Brotli

  static constexpr uint32_t kCommands = kMostCommands, kDistances = 64;
  static constexpr uint64_t kFirstFour = 4 | 11ull << 16 | 15ull << 32 | 16ull << 48;  // RFC 7932 §4

  // Which of the sixteen distances that have a symbol of their own because of
  // the last four this one is, the first if it is several, or 16 or more.
  static MORO_COMPRESS_INLINE uint32_t likeLast(uint64_t lastFour, uint32_t distance) {
    alignas(16) static constexpr uint8_t kWhich[2][16] = {{0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 0, 1, 0, 1, 0, 1}, {0, 1, 0, 1, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3}};
    alignas(16) static constexpr uint16_t kMore[2][8] = {{0, 0, 0, 0, 65535, 1, 65534, 2}, {65533, 3, 65535, 1, 65534, 2, 65533, 3}};
#if defined(MORO_COMPRESS_NEON)
    const uint8x16_t last = vreinterpretq_u8_u64(vdupq_n_u64(lastFour));
    const uint16x8_t wanted = all(static_cast<uint16_t>(distance));
    const uint16x8_t a = vceqq_u16(vaddq_u16(vreinterpretq_u16_u8(vqtbl1q_u8(last, vld1q_u8(kWhich[0]))), load(kMore[0])), wanted);
    const uint16x8_t b = vceqq_u16(vaddq_u16(vreinterpretq_u16_u8(vqtbl1q_u8(last, vld1q_u8(kWhich[1]))), load(kMore[1])), wanted);
    const uint64_t like = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vuzp1q_u8(vreinterpretq_u8_u16(a), vreinterpretq_u8_u16(b))), 4)), 0);
    return static_cast<uint32_t>(std::countr_zero(like)) >> 2;
#else
    const __m128i last = _mm_set1_epi64x(static_cast<long long>(lastFour)), wanted = all(static_cast<uint16_t>(distance));
    const __m128i a = _mm_cmpeq_epi16(_mm_add_epi16(shuffle(last, kWhich[0]), load(kMore[0])), wanted);
    const __m128i b = _mm_cmpeq_epi16(_mm_add_epi16(shuffle(last, kWhich[1]), load(kMore[1])), wanted);
    return static_cast<uint32_t>(std::countr_zero(static_cast<uint32_t>(_mm_movemask_epi8(_mm_packs_epi16(a, b))) | 1u << 16));
#endif
  }

  // RFC 7932 §3.4 and §3.5: the description of a code.
  static MORO_COMPRESS_INLINE void brotliCode(const Word* code, const uint16_t* list, uint32_t used, uint32_t symbolBits, Bits& bits) {
    if (used <= 4) {  // a simple one: the symbols, the shortest codeword first
      const uint32_t count = std::max(used, 1u);
      bits.add(1 | (count - 1) << 2, 4);
      if (used == 0) bits.add(0, symbolBits);
      for (uint32_t len = 0; len <= 3; ++len)
        for (uint32_t i = 0; i < used; ++i)
          if (code[list[i]].len == len) bits.add(list[i], symbolBits);
      if (count == 4) bits.add(std::max({code[list[0]].len, code[list[1]].len, code[list[2]].len}) == 3 || code[list[3]].len == 3 ? 1 : 0, 1);
      bits.flush();
      return;
    }
    // The lengths of the codewords as items, and between them the gaps.
    uint8_t items[2 * kCommands + 8];
    uint32_t count = 0, itemFreq[18] = {0}, next = 0;
    for (uint32_t i = 0; i < used; ++i) {
      const uint32_t symbol = list[i], len = code[symbol].len;
      const Gap& gap = kGaps.of[symbol - next];
      next = symbol + 1;
      std::memcpy(items + count, &gap.items, 4);
      count += gap.count;
      itemFreq[0] += gap.zeros;
      itemFreq[17] += gap.rows;
      items[count++] = static_cast<uint8_t>(len);
      ++itemFreq[len];
    }
    Word itemCode[18] = {};
    uint16_t itemList[19];
    makeCode(itemFreq, itemList, listUsed(itemFreq, 18, itemList), 5, itemCode);
    static constexpr uint8_t kOrder[18] = {1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    static constexpr Word kLenWord[6] = {{0, 2}, {7, 4}, {3, 3}, {2, 2}, {1, 2}, {15, 4}};
    uint32_t itemLens = 18, skip = 0;
    if (MORO_COMPRESS_RARE(itemCode[items[0] & 31].len == 0)) {
      // All of them are the same length and there is no gap: with a second
      // item, which is not used, this code is like any other.
      const uint32_t only = items[0];
      itemCode[only] = {1, 1};
      itemCode[0] = {0, 1};
    }
    while (itemCode[kOrder[itemLens - 1]].len == 0) --itemLens;
    if (itemCode[1].len == 0 && itemCode[2].len == 0) skip = itemCode[3].len == 0 ? 3 : 2;
    bits.add(skip, 2);
    for (uint32_t i = skip; i < itemLens; ++i) {
      const Word w = kLenWord[itemCode[kOrder[i]].len];
      bits.add(w.bits, w.len);
      if (i == 11) bits.flush();
    }
    bits.flush();
    for (uint32_t i = 0; i < count; ++i) {
      const uint32_t symbol = items[i] & 31;
      const Word w = itemCode[symbol];
      bits.add(w.bits | static_cast<uint32_t>(items[i] >> 5) << w.len, w.len + (symbol == 17 ? 3 : 0));
      bits.flush();
    }
  }

  // RFC 7932 §9.2: how long the piece is, for the last one and for others.
  static void brotliLength(uint32_t n, bool last, Bits& bits) {
    bits.add(last ? 1 : 0, last ? 2 : 1);  // the last one is not empty
    bits.add(0, 2);                        // four digits
    bits.add(n - 1, 16);
    if (!last) bits.add(0, 1);  // compressed
  }

  MORO_COMPRESS_INLINE void brotliBlock(uint32_t repeats, uint32_t n, bool last, Bits& bits) {
    static constexpr uint16_t kCell[3][3] = {{128, 192, 384}, {256, 320, 512}, {448, 576, 640}};
    uint32_t* const freq = symbolFreq_;
    std::memset(freq, 0, kCommands * sizeof(uint32_t));
    std::memset(offFreq_, 0, sizeof(offFreq_));
    Step* step = steps_;
    uint8_t* plain = plain_;
    uint32_t at = 0, moreBits = 0;
    uint64_t lastFour = lastFour_;
    for (uint32_t i = 0; i < repeats; ++i) {
      const uint32_t run = from_[i] - at, len = to_[i] - from_[i], distance = off_[i] + 1u;
      addPlain(plain, at, run);
      at = to_[i];
      const uint32_t insert = MORO_COMPRESS_RARE(run >= kShort) ? rangeOf(kInsert, run) : kShortRanges.insert[run];
      const uint32_t copy = MORO_COMPRESS_RARE(len >= kShort) ? rangeOf(kCopy, len) : kShortRanges.copy[len];
      // §4: a symbol for a distance like one of the last four, or for a range.
      const uint32_t x = distance + 3, offBits = log2Of(x) - 1, like = likeLast(lastFour, distance);
      // Whether it is the last one is asked once more, without the way through
      // the vectors: the next round has to wait for it.
      const uint32_t isNear = flag(like < 16), isLast = flag(distance == (lastFour & 0xFFFF));
      const uint32_t off = isNear ? like : 14 + 2 * offBits + (x >> offBits & 1), moreOffBits = isNear ? 0 : offBits;
      lastFour = isLast ? lastFour : lastFour << 16 | distance;
      // §5: one symbol for both lengths, some of which say that the distance
      // is the last one, so that it does not follow.
      const uint32_t isImplied = isLast & flag(insert < 8) & flag(copy < 16);
      const uint32_t symbol = (isImplied ? copy >> 3 << 6 : kCell[insert >> 3][copy >> 3]) + ((insert & 7) << 3 | (copy & 7));
      const uint32_t insertBits = kInsert.more[insert], lengthBits = insertBits + kCopy.more[copy];
      *step++ = {run, (run - kInsert.base[insert]) | (len - kCopy.base[copy]) << insertBits, static_cast<uint16_t>(symbol),
                 static_cast<uint16_t>(x & ((1u << moreOffBits) - 1)), static_cast<uint8_t>(lengthBits), static_cast<uint8_t>(off),
                 static_cast<uint8_t>(moreOffBits), 0};
      ++freq[symbol];
      offFreq_[off] += isImplied ^ 1;
      moreBits += lengthBits + moreOffBits;
    }
    const uint32_t tail = n - at;
    if (tail > 0) {  // the block ends before a copy
      std::memcpy(plain, text_ + at, tail);
      plain += tail;
      const uint32_t insert = rangeOf(kInsert, tail), symbol = kCell[insert >> 3][0] + ((insert & 7) << 3);
      *step++ = {tail, tail - kInsert.base[insert], static_cast<uint16_t>(symbol), 0, kInsert.more[insert], 0, 0, 0};
      ++freq[symbol];
      moreBits += kInsert.more[insert];
    }
    const uint32_t plainCount = static_cast<uint32_t>(plain - plain_), steps = static_cast<uint32_t>(step - steps_);
    countPlain(plainCount, plainFreq_);
    uint16_t bytes[257], symbols[kCommands + 1], offs[kDistances + 1];
    const uint32_t bytesUsed = listUsed(plainFreq_, 256, bytes), symbolsUsed = listUsed(freq, kCommands, symbols), offsUsed = listUsed(offFreq_, kDistances, offs);
    makeCode(plainFreq_, bytes, bytesUsed, 14, plainCode_);
    makeCode(freq, symbols, symbolsUsed, 15, symbolCode_);
    makeCode(offFreq_, offs, offsUsed, 15, offCode_);
    uint8_t header[kHeaderRoom];
    Bits h{header};
    brotliLength(n, last, h);
    h.add(0, 3 + 6 + 2 + 2);  // §9.2: one type of block each, plain distances, one code for literals and one for distances
    h.flush();
    brotliCode(plainCode_, bytes, bytesUsed, 8, h);
    brotliCode(symbolCode_, symbols, symbolsUsed, 10, h);
    brotliCode(offCode_, offs, offsUsed, 6, h);
    std::memcpy(h.to, &h.held, 8);
    const uint32_t described = static_cast<uint32_t>(h.to - header) * 8 + h.count;
    const uint32_t plainBits = codePlain(plainCount, plainCode_);
    const uint64_t all = static_cast<uint64_t>(described) + plainBits + bitsFor(freq, symbolCode_, symbols, symbolsUsed) + bitsFor(offFreq_, offCode_, offs, offsUsed) + moreBits;
    if (MORO_COMPRESS_RARE(all >= 20 + ((4 - bits.count) & 7) + 8 * static_cast<uint64_t>(n))) {
      // As it is, which the last piece may not be: an empty one follows it.
      bits.add(static_cast<uint64_t>(n - 1) << 3 | 1ull << 19, 20);
      bits.align();
      std::memcpy(bits.to, text_, n);
      bits.to += n;
      if (last) bits.add(3, 2);
      return;
    }
    lastFour_ = lastFour;
    Bits b = bits;
    copyBits(header, 0, described, b);
    uint32_t done = 0, bitsDone = 0;
    for (uint32_t i = 0; i < steps; ++i) {
      const Step s = steps_[i];
      const Word w = symbolCode_[s.symbol];
      b.add(w.bits | static_cast<uint64_t>(s.more) << w.len, w.len + s.moreBits);
      b.flush();
      done += s.run;
      const uint32_t to = starts_[done];
      copyBits(coded_, bitsDone, to, b);
      bitsDone = to;
      if (i + 1 == steps && tail > 0) break;
      const Word o = offCode_[s.off];
      const uint32_t isTold = 0u - flag(s.symbol >= 128);  // all bits, or none
      b.add((o.bits | static_cast<uint64_t>(s.moreOff) << o.len) & isTold, (o.len + s.moreOffBits) & isTold);
      b.flush();
    }
    bits = b;
  }

  // ----

  template <class ReachOf, bool kIsDense>
  MORO_COMPRESS_INLINE uint32_t search(uint32_t n) {
    uint32_t repeats;
    if constexpr (kIsDense) {
      const uint32_t picks = pickMore(n);
      lookUpMore(picks, n);
      repeats = thin<4>(picks);
    } else {
      const uint32_t picks = pick(n);
      lookUp(picks, n);
      repeats = thin<kString>(picks);
    }
    extend<ReachOf>(repeats, n);
    return choose<ReachOf, kIsDense>(bare<kIsDense>(repeats), n);
  }

  // Whether the first round has found what there is. The records of an array
  // repeat in long pieces, and one pick in four finds those. Text and code
  // repeat in short ones, of which it misses many: that shows in how long the
  // ones are that it found, and in how much they leave uncovered. Unless they
  // leave nearly everything: then there is nothing to be found.
  static bool isEnough(uint32_t covered, uint32_t repeats, uint32_t n) {
    constexpr uint32_t kShortRepeats = 14;
    return covered <= n / 16 || (covered >= n - n / 4 && covered >= kShortRepeats * repeats);
  }

  template <class ReachOf>
  MORO_COMPRESS_INLINE size_t packWith(Format format, const uint8_t* in, size_t n, uint8_t* out) {
    Bits bits{out};
    if (format == Format::Gzip) {
      static constexpr uint8_t kHead[10] = {0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255};  // RFC 1952 §2.3: no name, no time, no system
      std::memcpy(out, kHead, sizeof(kHead));
      bits.to += sizeof(kHead);
    } else {
      lastFour_ = kFirstFour;
      bits.add(0, 1);  // RFC 7932 §9.1: a window of 65520 bytes
      if (n == 0) bits.add(3, 2);
    }
    for (size_t at = 0; at < n || (at == 0 && format == Format::Gzip);) {
      const uint32_t piece = static_cast<uint32_t>(std::min<size_t>(n - at, kPiece));
      if (piece > 0) std::memcpy(text_, in + at, piece);
      std::memset(text_ + piece, 0, kMargin);
      at += piece;
      uint32_t repeats = search<ReachOf, false>(piece), covered = 0;
      for (uint32_t i = 0; i < repeats; ++i) covered += to_[i] - from_[i];
      if (MORO_COMPRESS_RARE(!isEnough(covered, repeats, piece))) repeats = search<ReachOf, true>(piece);
      if (format == Format::Gzip) {
        deflateBlock(repeats, piece, at == n, bits);
        if (piece == 0) break;
      } else {
        brotliBlock(repeats, piece, at == n, bits);
      }
    }
    bits.align();
    if (format == Format::Gzip) {
      const uint32_t end[2] = {static_cast<uint32_t>(crc32_z(0, in, n)), static_cast<uint32_t>(n)};
      std::memcpy(bits.to, end, 8);
      bits.to += 8;
    }
    return static_cast<size_t>(bits.to - out);
  }

  size_t packPlain(Format format, const uint8_t* in, size_t n, uint8_t* out) { return packWith<ReachPlain>(format, in, n, out); }

#if defined(MORO_COMPRESS_AVX2_TOO)
  // The same for processors since 2013. The other passes gain from the
  // shifts and counts those have.
#define MORO_COMPRESS_AVX2 __attribute__((target("avx2,bmi,bmi2,lzcnt,popcnt")))
  struct ReachAvx2 {
    static MORO_COMPRESS_AVX2 Reach of(const uint8_t* a, const uint8_t* b) {
      const auto differs = [](const uint8_t* x, const uint8_t* y) MORO_COMPRESS_AVX2 {
        return ~static_cast<uint32_t>(_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(x)), _mm256_loadu_si256(reinterpret_cast<const __m256i*>(y)))));
      };
      return {static_cast<uint32_t>(std::countl_zero(differs(a - 32, b - 32))), static_cast<uint32_t>(std::countr_zero(differs(a, b)))};
    }
  };
  MORO_COMPRESS_AVX2 size_t packAvx2(Format format, const uint8_t* in, size_t n, uint8_t* out) { return packWith<ReachAvx2>(format, in, n, out); }
#undef MORO_COMPRESS_AVX2
#endif

  struct Free {
    void operator()(uint8_t* p) const { ::operator delete(p, std::align_val_t{64}); }
  };
  std::unique_ptr<uint8_t, Free> memory_;
  uint32_t room_ = 0;
  uint8_t* text_ = nullptr;     // the piece, with a margin of zeros on both sides
  uint8_t* plain_ = nullptr;    // the bytes that no repeat covers, in one row
  uint8_t* coded_ = nullptr;    // ... as one string of bits
  uint32_t* starts_ = nullptr;  // ... and where in it each of them begins
  uint32_t* apart_ = nullptr;   // from each pick to what the table had for it
  uint16_t* picks_ = nullptr;
  uint16_t *at_ = nullptr, *off_ = nullptr, *from_ = nullptr, *to_ = nullptr;  // of a repeat: a place in it, its distance less 1, where it begins and ends
  Step* steps_ = nullptr;
  uint64_t lastFour_ = 0;  // Brotli's last four distances, the latest lowest
  alignas(64) uint32_t table_[1u << kMostTableBits];
  uint32_t plainFreq_[256], symbolFreq_[kCommands], offFreq_[kDistances];
  Word plainCode_[256], symbolCode_[kCommands], offCode_[kDistances];
};

#endif  // MORO_COMPRESS_NEON || MORO_COMPRESS_X64

}  // namespace compress
}  // namespace moro
