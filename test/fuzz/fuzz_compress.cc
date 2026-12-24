// libFuzzer harness for the response compressor (src/compress.h).
//
// The input is a response body. gzip has to come back from zlib as it was;
// for both formats the invariants are no step outside the buffers, which are
// exactly as large as promised, and a result no longer than the body with
// what has to be around it. What Brotli decodes to is checked against node's
// decoder in test/compress.test.mjs.
//
// Build (see run.sh): clang++ -fsanitize=fuzzer,address,undefined \
//   test/fuzz/fuzz_compress.cc -lz -o /tmp/moro_fuzz_compress

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "../../src/compress.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
#if defined(MORO_COMPRESS)
  using moro::compress::Format;
  using moro::compress::Packer;
  static Packer packer;
  // The first byte says how often the rest is repeated, so that short inputs
  // reach long bodies and long distances too.
  const size_t times = size > 0 ? 1 + data[0] % 16 : 1, one = size > 0 ? size - 1 : 0, n = one * times;
  std::unique_ptr<uint8_t[]> body(new uint8_t[n ? n : 1]);
  for (size_t i = 0; i < times && one > 0; ++i) std::memcpy(body.get() + i * one, data + 1, one);
  const size_t room = Packer::bound(n), pieces = n / moro::compress::kPiece + 1;
  std::unique_ptr<uint8_t[]> out(new uint8_t[room]);

  const size_t gzip = packer.pack(Format::Gzip, body.get(), n, out.get());
  if (gzip == 0 || gzip > n + 18 + 5 * pieces) std::abort();
  std::unique_ptr<uint8_t[]> back(new uint8_t[n + 1]);
  z_stream z{};
  if (inflateInit2(&z, 15 + 16) != Z_OK) std::abort();
  z.next_in = out.get();
  z.avail_in = static_cast<uInt>(gzip);
  z.next_out = back.get();
  z.avail_out = static_cast<uInt>(n + 1);
  const int result = inflate(&z, Z_FINISH);
  if (result != Z_STREAM_END || z.total_out != n || z.avail_in != 0) std::abort();
  inflateEnd(&z);
  if (n > 0 && std::memcmp(back.get(), body.get(), n) != 0) std::abort();

  out.reset(new uint8_t[room]);
  const size_t brotli = packer.pack(Format::Brotli, body.get(), n, out.get());
  if (brotli == 0 || brotli > n + 2 + 4 * pieces) std::abort();
#endif
  return 0;
}
