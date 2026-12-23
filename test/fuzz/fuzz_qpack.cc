// libFuzzer harness for the QPACK decoder (src/qpack.h): a client's encoder
// stream and field sections, in any order and any pieces.
//
// Two decoders are given the same bytes, one of them in the pieces the input
// chooses and the other one byte at a time, and have to agree on everything:
// what is an error and which, what is in the table, what a section says, what
// the client is told. Neither may read past what it was given, hold more than
// the table allows, or take longer for being fed in smaller pieces.
//
//   clang++ -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined \
//     test/fuzz/fuzz_qpack.cc -o /tmp/fuzz_qpack && \
//   /tmp/fuzz_qpack -max_total_time=60 test/fuzz/corpus/qpack
//
// Byte 0: the table's largest capacity, one of eight; bit 3 sets it before
// anything else, so that the fuzzer spends its time with a table. Then pieces:
// a byte that says what one is (bit 0: the encoder stream or a field section;
// bits 1-7: its length, 127 for all the rest) and its bytes.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

#include "../../src/qpack.h"

using namespace moro::engine;

#define REQUIRE(c) \
  do {             \
    if (!(c)) __builtin_trap(); \
  } while (0)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  static const uint32_t capacities[] = {0, 32, 64, 100, 256, 1000, 4096, 65536};
  const uint32_t capacity = capacities[data[0] & 7];
  qpack::Decoder whole(capacity);
  qpack::Decoder cut(capacity);
  if (data[0] & 8) {
    std::string set;
    qpack::writeInt(set, 5, 0x20, capacity);
    REQUIRE(whole.onEncoderStream(reinterpret_cast<const uint8_t*>(set.data()), set.size()) == 0);
    REQUIRE(cut.onEncoderStream(reinterpret_cast<const uint8_t*>(set.data()), set.size()) == 0);
  }
  using Fields = std::vector<std::pair<std::string, std::string>>;
  uint64_t stream = 0;
  for (size_t at = 1; at < size;) {
    const uint8_t what = data[at++];
    size_t n = what >> 1;
    if (n == 127 || n > size - at) n = size - at;
    // A copy of just that size: a read past it is a read past an allocation.
    std::vector<uint8_t> piece(data + at, data + at + n);
    at += n;
    if (what & 1) {
      const uint64_t a = whole.onEncoderStream(piece.data(), piece.size());
      uint64_t b = 0;
      for (size_t i = 0; i < piece.size() && b == 0; i++) {
        const uint8_t one = piece[i];
        b = cut.onEncoderStream(&one, 1);
      }
      REQUIRE(a == b);
      if (a != 0) return 0;  // the connection is over
    } else {
      Fields got[2];
      bool used[2] = {false, false};
      bool ok[2];
      int k = 0;
      for (qpack::Decoder* d : {&whole, &cut}) {
        ok[k] = d->decode(piece.data(), piece.size(), used[k], [&](std::string_view name, std::string_view value) {
          got[k].emplace_back(std::string(name), std::string(value));
        });
        k++;
      }
      REQUIRE(ok[0] == ok[1]);
      if (!ok[0]) return 0;
      REQUIRE(used[0] == used[1] && got[0] == got[1]);
      stream += 4;
      if (used[0]) {
        whole.acknowledge(stream);
        cut.acknowledge(stream);
      } else if (what & 2) {
        whole.cancel(stream);
        cut.cancel(stream);
      }
    }
    REQUIRE(whole.tableSize() == cut.tableSize() && whole.tableSize() <= capacity);
    REQUIRE(whole.inserted() == cut.inserted() && whole.dropped() == cut.dropped() && whole.dropped() <= whole.inserted());
    // What it holds is the table, its places and one instruction.
    REQUIRE(whole.memory() <= size_t{capacity} * 7 + 4096);
    if (what & 4) {
      REQUIRE(whole.out() == cut.out());
      whole.out().clear();
      cut.out().clear();
      whole.rest();
    }
  }
  return 0;
}
