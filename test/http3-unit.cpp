// Unit tests for src/qpack.h and src/http3.h: QPACK and the HTTP/3 session,
// driven directly.
//
// QPACK decoding is checked against test/fixtures/qpack-vectors.txt - encoder
// streams and field sections made by an independent encoder (ls-qpack), with
// tables of every size, entries evicted and referred to, every byte value and
// both string forms (qpack-vectors.py beside it makes them) - and against the
// examples of RFC 9204, byte for byte in both directions.
//
// The session is driven through its transport, a table of functions that
// http3_wire.h plays QUIC behind: what a stream delivers, in any pieces, what
// the client's windows let out, what it acknowledges, resets and closes, and
// when.
// The end-to-end tests (http3.test.mjs) see the same machine through a real
// client; what is here is what they cannot see - that nothing depends on how
// bytes were cut, that every byte and every stream is accounted for when it is
// over - and what no client could bring about in reasonable time.
#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "../src/http3.h"

static size_t gLiveBytes = 0;  // allocated and not freed
static size_t gPeakBytes = 0;
static size_t gLargestAlloc = 0;  // since it was last cleared
// (Not inlined, for UBSan's sake: http2-unit.cpp.)
__attribute__((noinline)) void* operator new(size_t n) {
  size_t* p = static_cast<size_t*>(std::malloc(n + 16));
  if (p == nullptr) std::abort();
  p[0] = n;
  gLiveBytes += n;
  if (gLiveBytes > gPeakBytes) gPeakBytes = gLiveBytes;
  if (n > gLargestAlloc) gLargestAlloc = n;
  return p + 2;
}
__attribute__((noinline)) void operator delete(void* p) noexcept {
  if (p == nullptr) return;
  size_t* q = static_cast<size_t*>(p) - 2;
  gLiveBytes -= q[0];
  std::free(q);
}
void operator delete(void* p, size_t) noexcept { operator delete(p); }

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

using namespace moro::engine;
using namespace moro::engine::h3;

#include "http3_wire.h"

static std::string unhex(std::string_view h) {
  std::string out;
  if (h == "-") return out;
  int have = 0;
  unsigned v = 0;
  for (const char c : h) {
    if (c == ' ') continue;
    v = v << 4 | static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10);
    if (++have == 2) {
      out.push_back(static_cast<char>(v));
      have = 0;
      v = 0;
    }
  }
  return out;
}
// ---------------------------------------------------------------------------
// QPACK
// ---------------------------------------------------------------------------

static std::string took(qpack::Decoder& d) {
  std::string s;
  s.swap(d.out());
  return s;
}

// `cut`: the encoder stream arrives in pieces of that many bytes.
static void qpackVectors(const char* path, size_t cut) {
  std::ifstream in(path);
  if (!in) {
    std::fprintf(stderr, "cannot open %s\n", path);
    ++failures;
    return;
  }
  std::unique_ptr<qpack::Decoder> d;
  std::string line, section;
  Fields expected, got;
  size_t sections = 0, usedTable = 0;
  while (std::getline(in, line)) {
    const size_t sp = line.find(' ', 2);
    switch (line[0]) {
      case 'N': d = std::make_unique<qpack::Decoder>(static_cast<uint32_t>(std::atoi(line.c_str() + 2))); break;
      case 'I': {
        const std::string b = unhex(std::string_view(line).substr(2));
        for (size_t at = 0; at < b.size(); at += cut) {
          CHECK(d->onEncoderStream(bytes(b) + at, std::min(cut, b.size() - at)) == 0);
        }
        break;
      }
      case 'B':
        section = unhex(std::string_view(line).substr(sp + 1));
        expected.clear();
        break;
      case 'H':
        expected.emplace_back(unhex(std::string_view(line).substr(2, sp - 2)), unhex(std::string_view(line).substr(sp + 1)));
        break;
      case 'E': {
        ++sections;
        bool used = false;
        const bool ok = decodeAll(*d, section, got, &used);
        CHECK(ok && got == expected);
        CHECK(d->inserted() == static_cast<uint64_t>(std::atoi(line.c_str() + 2)));
        CHECK(used == (line.back() == '1'));
        usedTable += used;
        if (failures > 5) return;
        break;
      }
      default: break;
    }
  }
  CHECK(sections > 300 && usedTable > 100);
}

// RFC 9204 Appendix B: one exchange, both directions.
static void qpackAppendixB() {
  qpack::Decoder d(220);
  Fields f;
  bool used;
  const auto feed = [&](std::string_view h) {
    const std::string b = unhex(h);
    return d.onEncoderStream(bytes(b), b.size());
  };
  CHECK(decodeAll(d, unhex("0000 510b 2f69 6e64 6578 2e68 746d 6c"), f, &used));
  CHECK((f == Fields{{":path", "/index.html"}}) && !used);
  CHECK(!d.hasOutput());

  CHECK(feed("3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d c10c 2f73 616d 706c 652f 7061 7468") == 0);
  CHECK(d.tableSize() == 106);
  CHECK(decodeAll(d, unhex("0381 10 11"), f, &used) && used);
  CHECK((f == Fields{{":authority", "www.example.com"}, {":path", "/sample/path"}}));
  d.acknowledge(4);
  CHECK(took(d) == unhex("84"));  // ...and nothing about the two entries: the acknowledgment says it

  CHECK(feed("4a63 7573 746f 6d2d 6b65 790c 6375 7374 6f6d 2d76 616c 7565") == 0);
  CHECK(d.tableSize() == 160);
  CHECK(took(d) == unhex("01"));

  // The section that refers to the duplicate comes before it here, so it would
  // block: that was never offered. (The example's decoder allows it.)
  CHECK(!decodeAll(d, unhex("0500 80 c1 81"), f));
  d.cancel(8);
  CHECK(took(d) == unhex("48"));
  CHECK(feed("02") == 0);
  CHECK(d.tableSize() == 217);
  CHECK(decodeAll(d, unhex("0500 80 c1 81"), f, &used) && used);
  CHECK((f == Fields{{":authority", "www.example.com"}, {":path", "/"}, {"custom-key", "custom-value"}}));

  CHECK(feed("810d 6375 7374 6f6d 2d76 616c 7565 32") == 0);
  CHECK(d.tableSize() == 215);
  CHECK(d.inserted() == 5 && d.dropped() == 1);
  // The entry that made room is gone.
  CHECK(!decodeAll(d, unhex("0600 84"), f));
  CHECK(decodeAll(d, unhex("0600 80 83"), f));
  CHECK((f == Fields{{"custom-key", "custom-value2"}, {":path", "/sample/path"}}));
}

static void qpackErrors() {
  Fields f;
  {
    qpack::Decoder d(4096);
    for (const char* bad : {
             "-",                    // no prefix
             "00",                   // half of one
             "0000 ff",              // an index that does not end
             "0000 ff24",            // static entry 99: there are 99, from 0
             "0000 5f",              // a name index that does not end
             "0000 5f54 00",         // static name 99
             "0000 51",              // a name and no value
             "0000 5105 6162",       // a value cut short
             "0000 23 6162",         // a name cut short
             "0000 80",              // a dynamic entry, in a section that says it uses none
             "0000 4000",            // ...as a name
             "0000 10",              // ...past the base
             "0000 0000",            // ...as a name past the base
             "0180",                 // required count 0 is not sent as 1... with a base below zero
             "0200",                 // needs an entry that is not there
             "ff 0000",              // needs more than any table has
             "0000 5181 ff",         // a Huffman string of padding that is a whole byte
             "0000 5184 ffffffff",   // the end-of-string code in a string
             "0000 ffffffffff7f",    // an index past 32 bits
         }) {
      CHECK(!decodeAll(d, unhex(bad), f));
    }
    // The base may be anything when nothing refers to it.
    CHECK(decodeAll(d, unhex("0005 d1"), f) && f.size() == 1);
  }
  {  // A section may not refer past what it said it needs, there or not, and its base may not be below zero.
    qpack::Decoder d(4096);
    const std::string two = unhex("3fe11f 41 61 01 31 41 62 01 32");
    CHECK(d.onEncoderStream(bytes(two), two.size()) == 0 && d.inserted() == 2);
    CHECK(decodeAll(d, unhex("0201 81"), f) && (f == Fields{{"a", "1"}}));  // needs one entry, base two
    CHECK(!decodeAll(d, unhex("0201 80"), f));
    CHECK(!decodeAll(d, unhex("0200 10"), f));
    CHECK(decodeAll(d, unhex("0280 10"), f) && (f == Fields{{"a", "1"}}));  // base zero
    CHECK(!decodeAll(d, unhex("0281 d1"), f));
    CHECK(decodeAll(d, unhex("0381 10 11"), f) && f.size() == 2);
  }
  {  // Without a table every reference to one is an error, and so is making one.
    qpack::Decoder d(0);
    CHECK(!decodeAll(d, unhex("0200 80"), f));
    CHECK(d.onEncoderStream(bytes(unhex("20")), 1) == 0);  // capacity 0
    CHECK(d.onEncoderStream(bytes(unhex("21")), 1) == qpack::kEncoderStreamError);
  }
  for (const char* bad : {
           "3fe21f",                 // a capacity above the setting
           "c0 0161",                // an insert before there is a capacity
           "3fe11f ff24 0161",       // the name of static entry 99
           "3fe11f 80 0161",         // the name of an entry that is not there
           "3fe11f 00",              // a duplicate of one
           "3f45 41 61 45 6162636465",  // an entry larger than the capacity (100), by its value's length
           "3f45 57 6161616161616161616161616161616161616161616161 2e "
           "6262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262",  // ...by both
           "3f 808080808080808080808080 00",  // an integer that is all padding
           "3fe11f c0 7fff7f",       // a value longer than the table, refused by its length
           "3fe11f c0 ffffff7f",     // ...in the Huffman code
           "3fe11f 5fffffffffffffffffff7f",  // a length past 62 bits
           "3fffffffffffffffffffff01",       // a capacity past 62 bits
           "3fe11f c0 81ff",         // bad Huffman padding
       }) {
    const std::string b = unhex(bad);
    qpack::Decoder whole(4096);
    CHECK(whole.onEncoderStream(bytes(b), b.size()) == qpack::kEncoderStreamError);
    qpack::Decoder cut(4096);
    uint64_t code = 0;
    for (size_t i = 0; i < b.size() && code == 0; i++) code = cut.onEncoderStream(bytes(b) + i, 1);
    CHECK(code == qpack::kEncoderStreamError);
  }
  // The client's decoder stream: cancellations, whole or cut, and nothing else.
  for (const auto& [text, code] : std::map<std::string, uint64_t>{{"40", 0}, {"7f8001 41", 0}, {"7fffffffffffffffffff01", qpack::kDecoderStreamError},
                                                                 {"84", qpack::kDecoderStreamError}, {"01", qpack::kDecoderStreamError}, {"00", qpack::kDecoderStreamError}}) {
    const std::string b = unhex(text);
    qpack::DecoderStream s;
    uint64_t got = 0;
    for (size_t i = 0; i < b.size() && got == 0; i++) got = s.feed(bytes(b) + i, 1);
    CHECK(got == code);
  }
}

// Capacity changes, evictions one by one, and what a peer can make it hold.
static void qpackTable() {
  qpack::Decoder d(4096);
  std::string in;
  qpack::writeInt(in, 5, 0x20, 4096);
  const auto insert = [&in](std::string_view name, std::string_view value, bool huffman = false) {
    qpack::encodeString(in, 5, 0x40, name, huffman);
    qpack::encodeString(in, 7, 0x00, value, huffman);
  };
  const auto feed = [&] {
    const uint64_t r = d.onEncoderStream(bytes(in), in.size());
    in.clear();
    return r;
  };
  for (int i = 0; i < 128; i++) insert("", "");  // the most entries there can be
  CHECK(feed() == 0 && d.tableSize() == 4096 && d.dropped() == 0);
  insert("a", "");
  CHECK(feed() == 0 && d.tableSize() == 31 * 32 + 95 * 32 + 33 && d.dropped() == 2);
  qpack::writeInt(in, 5, 0x20, 70);
  CHECK(feed() == 0 && d.tableSize() == 65);
  qpack::writeInt(in, 5, 0x20, 0);
  CHECK(feed() == 0 && d.tableSize() == 0);
  // One long entry after another through every place of the ring: what is held
  // is what the table holds, not what every place has held.
  qpack::writeInt(in, 5, 0x20, 4096);
  const size_t before = gLiveBytes;
  for (int i = 0; i < 1000; i++) {
    insert(std::string(2000, 'n'), std::string(2000, 'v'));
    CHECK(feed() == 0);
  }
  CHECK(d.tableSize() == 4032);
  CHECK(gLiveBytes - before < 32 * 1024);
  // The name of the entry that has to make room for its own copy.
  const std::string last(1900, 'x');
  qpack::writeInt(in, 6, 0x80, 0);
  qpack::encodeString(in, 7, 0x00, last, false);
  CHECK(feed() == 0);
  std::string section;
  qpack::writeInt(section, 8, 0x00, d.inserted() % 256 + 1);
  section.push_back('\0');
  section.push_back('\x80');
  Fields f;
  CHECK(decodeAll(d, section, f) && f.size() == 1 && f[0].first == std::string(2000, 'n') && f[0].second == last);
  // A long string is not kept past the read that brought it.
  {
    std::string big(2, '\0');
    Fields got;
    qpack::encodeField(big, "x-long", std::string(60000, 'a'), false, true);
    CHECK(decodeAll(d, big, got) && got[0].second.size() == 60000);
  }
  CHECK(gLiveBytes - before > 60000);
  d.rest();
  CHECK(gLiveBytes - before < 32 * 1024);
}

// An entry that arrives a byte at a time is decoded once. (It used to be begun
// again with every byte: sixteen kilobytes of them then cost what a gigabyte
// does.)
static void qpackTrickle() {
  std::string in;
  qpack::writeInt(in, 5, 0x20, 4096);
  std::string name(2000, 'a');
  std::string value(2000, '\x16');  // 30 bits each in the Huffman code
  qpack::encodeString(in, 5, 0x40, name, true);
  std::string coded;
  // (Longer in the code than plain, so encodeString would not: written here.)
  uint64_t acc = 0;
  int have = 0;
  for (const char ch : value) {
    const auto& c = h2::kHuffman[static_cast<uint8_t>(ch)];
    acc = (acc << c.bits) | c.code;
    have += c.bits;
    while (have >= 8) {
      have -= 8;
      coded.push_back(static_cast<char>((acc >> have) & 0xff));
    }
  }
  if (have > 0) coded.push_back(static_cast<char>(((acc << (8 - have)) | (0xffu >> have)) & 0xff));
  qpack::writeInt(in, 7, 0x80, coded.size());
  in += coded;
  const auto time = [&](size_t step, int times) {
    const auto start = std::chrono::steady_clock::now();
    for (int t = 0; t < times; t++) {
      qpack::Decoder d(4096);
      for (size_t at = 0; at < in.size(); at += step) CHECK(d.onEncoderStream(bytes(in) + at, std::min(step, in.size() - at)) == 0);
      CHECK(d.inserted() == 1 && d.tableSize() == 4032);
    }
    return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - start).count() / times;
  };
  const double whole = time(in.size(), 20);
  const double bytewise = time(1, 5);
  // Nine thousand calls instead of one, and the same work: far under a
  // hundred times as long, where decoding it anew each time is thousands.
  CHECK(bytewise < 300 * whole);
}

// What the server writes, read by the decoder that is checked above.
static void qpackEncoder() {
  qpack::Decoder d(0);
  Fields f;
  for (const bool huffman : {false, true}) {
    for (int status = 100; status < 1000; status++) {
      std::string s;
      qpack::encodePrefix(s);
      qpack::encodeStatus(s, status);
      CHECK(decodeAll(d, s, f) && (f == Fields{{":status", std::to_string(status)}}));
    }
    Fields want;
    std::string s;
    qpack::encodePrefix(s);
    // Every field of the static table, and each name with a value it has not.
    for (const auto& e : qpack::kStaticTable) {
      if (e.name[0] == ':') continue;
      for (const std::string& v : {std::string(e.value), std::string("other \x80 value"), std::string(), std::string(300, 'q')}) {
        for (const bool sensitive : {false, true}) {
          want.emplace_back(e.name, v);
          qpack::encodeField(s, e.name, v, sensitive, huffman);
        }
      }
    }
    for (int b = 0; b < 256; b++) {
      want.emplace_back("x-byte", std::string(1 + b % 5, static_cast<char>(b)));
      qpack::encodeField(s, want.back().first, want.back().second, false, huffman);
    }
    want.emplace_back(std::string(500, 'n'), std::string(70000, 'v'));
    qpack::encodeField(s, want.back().first, want.back().second, false, huffman);
    CHECK(decodeAll(d, s, f) && f == want);
  }
  // Exact matches are one or two bytes, and a sensitive one never is.
  std::string s;
  qpack::encodeField(s, "content-type", "application/json");
  CHECK(s == unhex("ee"));
  s.clear();
  qpack::encodeField(s, "x-frame-options", "sameorigin");
  CHECK(s == unhex("ff23"));
  s.clear();
  qpack::encodeField(s, "set-cookie", "", true);
  CHECK(s == unhex("7e00"));
}

// ---------------------------------------------------------------------------
// The session, with http3_wire.h for its transport
// ---------------------------------------------------------------------------

static std::string okHead(int status = 200, const Fields& more = {}) {
  std::string s;
  qpack::encodePrefix(s);
  qpack::encodeStatus(s, status);
  for (const auto& [n, v] : more) qpack::encodeField(s, n, v);
  return s;
}
static void answer(Wire& w, Stream& st, const std::string& body) { w.s->respond(st, okHead(), body.data(), body.size()); }

// The encoder stream's instructions for a table with one entry in it.
static std::string tableOf(const std::string& name, const std::string& value) {
  std::string s;
  qpack::writeInt(s, 5, 0x20, 4096);
  qpack::encodeString(s, 5, 0x40, name, false);
  qpack::encodeString(s, 7, 0x00, value, false);
  return s;
}
// The pseudo-header fields of a request, for a section with a prefix of its own.
static std::string pseudo(const std::string& path, const std::string& method) {
  return section({{":method", method}, {":scheme", "https"}, {":authority", "a.example"}, {":path", path}}).substr(2);
}

// The client's control stream (2) and its settings; its encoder stream is 6.
static void hello(Wire& w) {
  w.s->start();
  w.send(2, varint(kStreamControl) + frame(kFrameSettings, varint(1) + varint(4096) + varint(7) + varint(16)));
}

static void sessionStart() {
  Wire w;
  CHECK(w.s->start());
  w.flush();
  CHECK(w.ends.size() == 2);
  // Ours: the control stream with our settings first, and the QPACK decoder's.
  const std::string control = w.ends[3].got;
  CHECK(control[0] == 0);
  const auto fs = frames(control.substr(1));
  CHECK(fs.size() == 1 && fs[0].type == kFrameSettings);
  std::map<uint64_t, uint64_t> got;
  const uint8_t* p = bytes(fs[0].payload);
  const uint8_t* const end = p + fs[0].payload.size();
  while (p < end) {
    uint64_t id = 0, v = 0;
    CHECK(getVarint(p, end, id) && getVarint(p, end, v));
    got[id] = v;
  }
  CHECK(got[1] == 4096 && got[6] == 16384);
  CHECK(got.count(7) == 0);  // no blocked streams
  CHECK(got.size() == 3);    // and one that means nothing
  CHECK(w.ends[7].got == std::string(1, '\x03'));
  {  // Without a table there is no need of the second one.
    Settings s;
    s.qpackMaxTableCapacity = 0;
    Wire none(s);
    CHECK(none.s->start());
    CHECK(none.ends.size() == 1);
  }
  {  // A client that lets us open one stream only, and then another.
    Wire tight;
    tight.uniAllowed = 1;
    CHECK(!tight.s->start());
    CHECK(!tight.s->start());
    tight.uniAllowed = 1;
    CHECK(tight.s->start());
    CHECK(tight.ends.size() == 2);
  }
}

static void sessionBasics() {
  const size_t before = gLiveBytes;
  {
    Wire w;
    hello(w);
    std::vector<Stream*> kept;
    w.onRequest = [&](Stream& st) {
      if (st.path == "/kept") {
        w.s->hold(st, &st);
        kept.push_back(&st);
      } else {
        answer(w, st, st.path + st.body);
      }
    };
    w.send(0, request("/a", {{"x-one", "1"}}), true);
    CHECK(w.dispatched == 0);  // not from inside the transport's call
    w.read();
    CHECK(w.dispatched == 1 && w.log[0] == "0 GET /a? x-one=1 host=a.example []");
    w.flush();
    CHECK(w.response(0).status == "200" && w.response(0).body == "/a" && w.ends[0].fin);
    // Body, trailers, frames of types nobody knows in between.
    w.send(4, frame(0x21, "zz") + request("/b?q=1", {{"content-length", "6"}}, "POST") + frame(kFrameData, "abc") + frame(0x40, "") +
                  frame(kFrameData, "") + frame(kFrameData, "def") + frame(kFrameHeaders, section({{"x-sum", "7"}})) + frame(0x5f, "after"),
           true);
    w.send(8, request("/kept"), true);
    w.run();
    CHECK(w.response(4).body == "/babcdef");
    CHECK(w.log[1] == "4 POST /b?q=1 content-length=6 host=a.example [abcdef]");
    CHECK(w.s->held() == 1 && w.s->requests() == 1);
    CHECK(w.s->memory() < 2 * 4096 + 1024);
    // In pieces, with the wait that a full stream is worth.
    Stream& st = *kept[0];
    w.ends[8].window = 5000;
    w.s->sendHeaders(st, okHead(200, {{"content-type", "text/plain"}}), false);
    std::string want;
    int more = 0;
    w.onWritable = [&](void* held) {
      CHECK(held == &st);
      more++;
      const std::string part(70000, static_cast<char>('a' + more));
      want += part;
      const bool end = more == 5;
      w.s->sendData(st, part.data(), part.size(), end);
      if (!end) st.wantDrain = true;
    };
    want.assign(100000, 'a');
    CHECK(w.s->sendData(st, want.data(), want.size(), false) > 64 * 1024);
    st.wantDrain = true;
    for (int i = 0; i < 400 && !w.ends[8].fin; i++) {
      w.flush(1200, 3);
      w.read();
      w.checkLent();
      w.window(8, w.ends[8].window + 3000);
      if (i % 5 == 0) w.ack(8, w.ends[8].got.size() - w.ends[8].got.size() % 1777);
    }
    CHECK(more == 5 && w.ends[8].fin);
    CHECK(w.response(8).body == want);
    CHECK(w.s->held() == 0);
    w.run();
    CHECK(w.s->requests() == 0 && w.s->owed() - w.s->waiting() <= 40 && w.s->arriving() == 0);
    CHECK(w.connCredit == w.connSent);
    for (const auto& [id, e] : w.ends) CHECK(e.closed || Wire::uni(id));
  }
  CHECK(gLiveBytes == before);
}

// The same connection, cut in every way: what the host sees and what the
// client gets are the same.
static void sessionSplitting() {
  // (Order between streams is the cuts' own; order on each is the script's.)
  std::map<int64_t, std::pair<std::string, bool>> script;
  std::string table;
  qpack::writeInt(table, 5, 0x20, 4096);
  qpack::encodeString(table, 5, 0x40, "x-from-the-table", true);
  qpack::encodeString(table, 7, 0x00, std::string(300, 'T'), true);
  std::string settings = varint(1) + varint(0) + varint(0x4000 + 0x21) + varint(1u << 20);
  script[2] = {varint(kStreamControl) + frame(kFrameSettings, settings) + frame(kFrameMaxPushId, varint(1000)) + frame(0x2f, std::string(200, 'g')) +
                   frame(kFramePriorityUpdate, varint(4) + "u=1, i"),
               false};
  script[6] = {varint(kStreamEncoder) + table, false};
  script[10] = {varint(kStreamDecoder) + unhex("7f8001"), false};
  script[14] = {varint(0x4000 + 0x5f) + std::string(100, 'i'), true};
  std::string used = unhex("0200 80");  // the entry, by its index, in the section of a request
  used += section({{":method", "PUT"}, {":scheme", "https"}, {":authority", "a.example"}, {":path", "/table"}}).substr(2);
  // (Pseudo-headers first: the entry goes last.)
  used = unhex("0200") + used.substr(3) + unhex("80");
  script[0] = {request("/one", {{"x-long", std::string(1500, 'L')}}), true};
  script[4] = {request("/two?x", {{"content-length", "70000"}}, "POST") + frame(kFrameData, std::string(30000, 'm')) + frame(0x21 + 0x1f * 1000, std::string(99, '?')) +
                   frame(kFrameData, std::string(40000, 'n')) + frame(kFrameHeaders, section({{"x-end", "yes"}})),
               true};
  script[8] = {frame(kFrameHeaders, used) + frame(kFrameData, "body"), true};
  std::vector<std::string> wantLog;
  std::map<int64_t, std::string> wantGot;
  for (const size_t cut : {size_t{1000000}, size_t{1}, size_t{2}, size_t{3}, size_t{5}, size_t{17}, size_t{255}, size_t{1199}, size_t{16384}}) {
    Wire w;
    w.s->start();
    w.onRequest = [&](Stream& st) { answer(w, st, std::to_string(st.body.size()) + st.path); };
    std::map<int64_t, size_t> at;
    // The table's stream first (nothing may wait for it), the rest in turns.
    for (const int64_t id : {int64_t{2}, int64_t{6}}) {
      for (size_t i = 0; i < script[id].first.size(); i += cut) w.send(id, std::string_view(script[id].first).substr(i, cut), false);
    }
    for (bool more = true; more;) {
      more = false;
      for (auto& [id, one] : script) {
        size_t& i = at[id];
        if (id == 2 || id == 6 || i > one.first.size()) continue;
        const std::string_view part = std::string_view(one.first).substr(i, cut);
        i += part.size();
        const bool end = i == one.first.size();
        w.send(id, part, end && one.second);
        if (end) i++;
        more = true;
      }
      w.read();
      w.flush();
    }
    w.run();
    CHECK(w.s->error() == 0);
    std::sort(w.log.begin(), w.log.end());
    std::map<int64_t, std::string> got;
    for (const auto& [id, e] : w.ends) {
      if (!Wire::uni(id)) got[id] = e.got;
    }
    CHECK(w.log.size() == 3 && w.s->requests() == 0);
    CHECK(w.ends[14].stop == static_cast<int64_t>(kStreamCreationError));
    // One entry, one section of stream 8 - which says by itself that the entry
    // is there, when both came in one read.
    CHECK(w.ends[7].got == unhex("03 01 88") || w.ends[7].got == unhex("03 88"));
    if (wantLog.empty()) {
      wantLog = w.log;
      wantGot = got;
      CHECK(w.log[2].find("x-from-the-table=TTT") != std::string::npos);
    }
    CHECK(w.log == wantLog && got == wantGot);
  }
}

static void sessionErrors() {
  const std::string ctl = varint(kStreamControl);
  const std::string set = frame(kFrameSettings, "");
  struct Case {
    const char* what;
    int64_t id;
    std::string sent;
    bool fin;
    uint64_t code;
  };
  const std::vector<Case> cases{
      {"a control stream that begins with something else", 2, ctl + frame(kFrameGoaway, varint(0)), false, kMissingSettings},
      {"...with an unknown frame", 2, ctl + frame(0x21, ""), false, kMissingSettings},
      {"settings twice", 2, ctl + set + set, false, kFrameUnexpected},
      {"DATA on it", 2, ctl + set + frame(kFrameData, ""), false, kFrameUnexpected},
      {"HEADERS on it", 2, ctl + set + frame(kFrameHeaders, ""), false, kFrameUnexpected},
      {"PUSH_PROMISE on it", 2, ctl + set + frame(kFramePushPromise, ""), false, kFrameUnexpected},
      {"HTTP/2's PING", 2, ctl + set + frame(0x6, ""), false, kFrameUnexpected},
      {"HTTP/2's setting", 2, ctl + frame(kFrameSettings, varint(4) + varint(1)), false, kSettingsError},
      {"a setting that is reserved", 2, ctl + frame(kFrameSettings, varint(0) + varint(0)), false, kSettingsError},
      {"a setting twice", 2, ctl + frame(kFrameSettings, varint(6) + varint(1) + varint(6) + varint(1)), false, kSettingsError},
      {"half a setting", 2, ctl + frame(kFrameSettings, varint(6)), false, kFrameError},
      {"too many settings", 2, ctl + varint(kFrameSettings) + varint(20000), false, kExcessiveLoad},
      {"MAX_PUSH_ID that goes back", 2, ctl + set + frame(kFrameMaxPushId, varint(9)) + frame(kFrameMaxPushId, varint(8)), false, kIdError},
      {"MAX_PUSH_ID with more in it", 2, ctl + set + frame(kFrameMaxPushId, varint(9) + "x"), false, kFrameError},
      {"MAX_PUSH_ID with nothing in it", 2, ctl + set + frame(kFrameMaxPushId, ""), false, kFrameError},
      {"MAX_PUSH_ID longer than any id", 2, ctl + set + varint(kFrameMaxPushId) + varint(9), false, kFrameError},
      {"GOAWAY longer than anything that is read", 2, ctl + set + varint(kFrameGoaway) + varint(1 << 20), false, kExcessiveLoad},
      {"a priority that long", 2, ctl + set + varint(kFramePriorityUpdate) + varint(1 << 20), false, kExcessiveLoad},
      {"CANCEL_PUSH of nothing", 2, ctl + set + frame(kFrameCancelPush, varint(0)), false, kIdError},
      {"GOAWAY that goes up", 2, ctl + set + frame(kFrameGoaway, varint(3)) + frame(kFrameGoaway, varint(4)), false, kIdError},
      {"a priority for a push", 2, ctl + set + frame(kFramePriorityUpdatePush, varint(0) + "u=1"), false, kIdError},
      {"a priority for a stream that is not a request", 2, ctl + set + frame(kFramePriorityUpdate, varint(3) + "u=1"), false, kIdError},
      {"the end of the control stream", 2, ctl + set, true, kClosedCriticalStream},
      {"the end of the encoder stream", 6, varint(kStreamEncoder), true, kClosedCriticalStream},
      {"the end of the decoder stream", 10, varint(kStreamDecoder), true, kClosedCriticalStream},
      {"a push stream", 6, varint(kStreamPush), false, kStreamCreationError},
      {"an acknowledgment of nothing", 10, varint(kStreamDecoder) + unhex("80"), false, qpack::kDecoderStreamError},
      {"an entry before there is a table", 6, varint(kStreamEncoder) + unhex("c00161"), false, qpack::kEncoderStreamError},
      {"DATA first", 0, frame(kFrameData, "x"), false, kFrameUnexpected},
      {"SETTINGS on a request", 0, frame(kFrameSettings, ""), false, kFrameUnexpected},
      {"HTTP/2's CONTINUATION", 0, frame(0x9, ""), false, kFrameUnexpected},
      {"DATA after trailers", 0, request("/") + frame(kFrameHeaders, section({{"a", "b"}})) + frame(kFrameData, "x"), false, kFrameUnexpected},
      {"a third HEADERS", 0, request("/") + frame(kFrameHeaders, section({{"a", "b"}})) + frame(kFrameHeaders, section({{"a", "b"}})), false, kFrameUnexpected},
      {"the end inside a frame", 0, request("/") + varint(kFrameData) + varint(5) + "abc", true, kFrameError},
      {"the end inside a frame's header", 0, request("/") + std::string("\x40", 1), true, kFrameError},
      {"an empty field section", 0, frame(kFrameHeaders, ""), false, qpack::kDecompressionFailed},
      {"a field section that is none", 0, frame(kFrameHeaders, unhex("0000ff")), false, qpack::kDecompressionFailed},
      {"trailers that are none", 0, request("/") + frame(kFrameHeaders, unhex("0200")), false, qpack::kDecompressionFailed},
  };
  for (const Case& c : cases) {
    for (const size_t cut : {size_t{1000}, size_t{1}}) {
      Wire w;
      w.s->start();
      if (c.id != 2) hello(w);
      for (size_t i = 0; i < c.sent.size(); i += cut) w.send(c.id, std::string_view(c.sent).substr(i, cut), c.fin && i + cut >= c.sent.size());
      w.read();
      if (w.s->error() != c.code || !w.s->dead() || w.dispatched != 0) {
        std::fprintf(stderr, "%s (cut %zu): %#llx, expected %#llx\n", c.what, cut, static_cast<unsigned long long>(w.s->error()),
                     static_cast<unsigned long long>(c.code));
        ++failures;
      }
      ++checks;
    }
  }
  // Critical streams that are reset, by either side.
  for (const int64_t id : {int64_t{2}, int64_t{6}}) {
    Wire w;
    w.s->start();
    w.send(id, id == 2 ? ctl + set : varint(kStreamEncoder));
    w.reset(id);
    CHECK(w.s->error() == kClosedCriticalStream);
  }
  for (const int64_t id : {int64_t{3}, int64_t{7}}) {
    Wire w;
    w.s->start();
    w.stop(id);
    CHECK(w.s->error() == kClosedCriticalStream);
  }
  // Two of a kind that there is one of.
  for (const uint64_t type : {kStreamControl, kStreamEncoder, kStreamDecoder}) {
    Wire w;
    w.s->start();
    w.send(2, varint(type));
    w.send(6, varint(type));
    CHECK(w.s->error() == kStreamCreationError);
  }
  // Wrong with one request, and the others go on.
  Wire w;
  hello(w);
  w.onRequest = [&](Stream& st) { answer(w, st, "fine"); };
  int64_t id = 0;
  const auto one = [&](const std::string& sent, bool fin) {
    const int64_t at = id;
    id += 4;
    w.send(at, sent, fin);
    w.run();
    CHECK(w.s->error() == 0);
    return at;
  };
  CHECK(w.ends[one(frame(kFrameHeaders, section({{":method", "GET"}})), true)].reset == static_cast<int64_t>(kMessageError));
  CHECK(w.ends[one(request("/", {{"content-length", "3"}}, "POST") + frame(kFrameData, "four"), true)].reset == static_cast<int64_t>(kMessageError));
  CHECK(w.ends[one(request("/", {{"content-length", "3"}}, "POST") + frame(kFrameData, "tw"), true)].reset == static_cast<int64_t>(kMessageError));
  CHECK(w.ends[one(request("/") + frame(kFrameHeaders, section({{":path", "/"}})), true)].reset == static_cast<int64_t>(kMessageError));
  for (const auto& [name, value] : Fields{{"te", "gzip"}, {"x", " y"}, {"x", "y\t"}, {"X", "y"}, {"connection", "close"}, {"x", "a\nb"}}) {
    CHECK(w.ends[one(request("/", {}, "POST") + frame(kFrameHeaders, section({{name, value}})), true)].reset == static_cast<int64_t>(kMessageError));
  }
  // Host and :authority are the same (RFC 9114 4.3.1).
  for (const char* const host : {"b.example", "a.example.org", "a.example:80", "xa.example", "a.exampl"}) {
    CHECK(w.ends[one(request("/", {{"host", host}}), true)].reset == static_cast<int64_t>(kMessageError));
  }
  CHECK(w.dispatched == 0);
  for (const char* const host : {"a.example", "A.Example", "a.example:443"}) CHECK(w.response(one(request("/", {{"host", host}}), true)).body == "fine");
  for (const std::string& line : w.log) CHECK(line.find("host=a.example []") != std::string::npos);
  CHECK(w.dispatched == 3);
  w.dispatched = 0;
  CHECK(w.ends[one("", true)].reset == static_cast<int64_t>(kRequestIncomplete));
  CHECK(w.ends[one(frame(0x21, "x"), true)].reset == static_cast<int64_t>(kRequestIncomplete));
  CHECK(w.response(one(varint(kFrameHeaders) + varint(16384 + 4097), false)).status == "431");
  CHECK(w.response(one(request("/last"), true)).body == "fine");
  CHECK(w.dispatched == 1);
}

// The client's encoder is told of every request that is not read to its end -
// a field section it has still to read may name entries it could not drop.
static void sessionCancellations() {
  Wire w;
  hello(w);
  std::vector<Stream*> kept;
  w.onRequest = [&](Stream& st) {
    w.s->hold(st, &st);
    kept.push_back(&st);
  };
  std::string table;
  qpack::writeInt(table, 5, 0x20, 4096);
  const auto said = [&] {
    w.read();
    w.flush();
    std::string s = w.ends[7].got;
    w.ends[7].got.clear();
    w.ends[7].acked = 0;
    w.lent.clear();
    return s;
  };
  CHECK(said() == unhex("03"));
  // Before there is an entry nothing can name one.
  w.send(0, request("/"));
  w.reset(0);
  CHECK(said().empty());
  qpack::encodeString(table, 5, 0x40, "k", false);
  qpack::encodeString(table, 7, 0x00, "v", false);
  w.send(6, varint(kStreamEncoder) + table);
  CHECK(said() == unhex("01"));
  w.send(4, varint(kFrameHeaders) + varint(100) + "abc");
  w.reset(4);  // its first section was not read
  CHECK(said() == unhex("44"));
  w.send(8, request("/", {}, "POST") + frame(kFrameData, "x"));
  w.reset(8);  // there may be trailers
  CHECK(said() == unhex("48"));
  w.send(12, request("/", {}, "POST"));
  w.stop(12);
  CHECK(w.ends[12].stop == static_cast<int64_t>(kNoError));
  CHECK(said() == unhex("4c"));
  w.reset(12);  // (as it has to when it is told to stop: RFC 9000 3.5)
  CHECK(said().empty());
  w.send(16, request("/"), true);
  CHECK(said().empty());
  w.stop(16);  // read to its end: nothing is outstanding
  CHECK(said().empty());
  CHECK(w.aborted == 1 && w.s->held() == 0);
  w.now += 1000000;
  w.send(20, request("/", {}, "POST"));
  w.now += 5000;
  CHECK(!w.s->expire(w.now, 6000));
  CHECK(w.s->expire(w.now, 4000));
  CHECK(said() == unhex("54"));
  CHECK(w.response(20).status == "408" && w.ends[20].fin);
  CHECK(!w.s->expire(w.now, 4000));
  // It has as long again to end the stream. (What it sent of it out of order
  // stays with the transport until then.)
  w.now += 3000;
  CHECK(!w.s->expire(w.now, 4000) && w.s->error() == 0);
  w.send(24, request("/", {}, "POST"));
  w.now += 3000;
  CHECK(!w.s->expire(w.now, 4000) && w.s->error() == kExcessiveLoad);
  // One that does is as good as any, however long the connection lasts.
  Wire fine;
  hello(fine);
  for (int64_t id = 0; id < 40; id += 4) {
    fine.send(id, request("/", {}, "POST") + frame(kFrameData, "abc"));
    fine.now += 5000;
    CHECK(fine.s->expire(fine.now, 4000));
    fine.run();
    CHECK(fine.response(id).status == "408" && fine.ends[id].stop == static_cast<int64_t>(kNoError));
    fine.reset(id);
    fine.run();
    CHECK(fine.s->error() == 0 && fine.s->requests() == 0);
  }
}

// The host is done with the connection: what it has answered is delivered,
// and everything else given up.
static void sessionParting() {
  const size_t before = gLiveBytes;
  for (int order = 0; order < 2; order++) {
    Wire w;
    hello(w);
    w.run();
    std::map<int64_t, Stream*> held;
    int told = 0;
    w.onAborted = [&](void*) { told++; };
    w.onRequest = [&](Stream& st) {
      w.s->hold(st, &st);
      held[st.id] = &st;
    };
    bool wait = false;
    w.onWaits = [&] {
      CHECK(!wait || told == 0);
      return wait ? Hold::All : Hold::No;
    };
    for (int64_t id = 0; id < 16; id += 4) w.send(id, request("/"), true);
    w.read();
    CHECK(held.size() == 4);
    const std::string big(50000, 'b');
    answer(w, *held[0], big);                                  // answered, and on its way
    w.s->sendHeaders(*held[4], okHead(), false);               // answered in part
    w.s->sendData(*held[4], big.data(), big.size(), false);
    w.flush(1200, 3);
    wait = true;
    w.send(16, request("/kept-back"), true);
    w.send(20, request("/arriving", {}, "POST") + frame(kFrameData, "part"));
    w.send(28, request("/arriving-too", {}, "POST"));
    if (order == 0) w.read();  // (or the host closes from inside what this read brings)
    if (order == 1) w.stop(12);
    answer(w, *held[8], "small");
    // As the server does it.
    int given = 0;
    w.s->forEachHeld([&](void*) { given++; });
    w.s->forgetHeld();
    w.s->part();
    w.s->part();
    CHECK(given == 2 && w.s->held() == 0 && w.s->answering());
    CHECK(w.ends[4].reset == static_cast<int64_t>(kRequestCancelled));
    CHECK(order == 1 || w.ends[12].reset == static_cast<int64_t>(kRequestCancelled));
    for (const int64_t id : {int64_t{16}, int64_t{20}, int64_t{28}}) CHECK(w.ends[id].reset == static_cast<int64_t>(kRequestRejected));
    CHECK(w.ends[20].stop == static_cast<int64_t>(kRequestRejected) && w.ends[16].stop == -1);
    CHECK(w.s->arriving() == 0);
    // Whatever comes now, from streams of before (24) and after it.
    w.send(24, request("/"), true);
    w.send(32, request("/"), true);
    CHECK(w.ends[24].reset == static_cast<int64_t>(kRequestRejected) && w.ends[32].reset == static_cast<int64_t>(kRequestRejected));
    CHECK(!w.s->pendingEvents() || w.s->mayGoOn());
    w.run();
    CHECK(w.response(0).body == big && w.ends[0].fin && w.response(8).body == "small" && w.ends[8].fin);
    CHECK(!w.s->answering() && w.s->error() == 0 && told == 0 && w.dispatched == 4 && !w.s->pendingEvents());
    const auto fs = frames(w.ends[3].got.substr(1));
    CHECK(fs.size() == 2 && fs[1].type == kFrameGoaway && fs[1].payload == varint(32));
  }
  {  // From inside a handler, with more to come behind it.
    Wire w;
    hello(w);
    w.onRequest = [&](Stream& st) {
      answer(w, st, "last");
      w.s->forgetHeld();
      w.s->part();
    };
    for (int64_t id = 0; id < 12; id += 4) w.send(id, request("/"), true);
    w.run();
    CHECK(w.dispatched == 1 && w.response(0).body == "last" && !w.s->answering() && w.s->requests() == 0);
    CHECK(w.ends[4].reset == static_cast<int64_t>(kRequestRejected) && w.ends[8].reset == static_cast<int64_t>(kRequestRejected));
  }
  {  // While the client is still shaking hands, and on a connection that is over.
    Wire w;
    w.uniAllowed = 0;
    w.s->start();
    w.s->part();
    CHECK(!w.s->answering());
    Wire over;
    over.s->start();
    over.send(2, varint(kStreamControl) + frame(kFrameGoaway, varint(0)));
    CHECK(over.s->error() == kMissingSettings);
    over.s->part();
    CHECK(!over.s->answering());
  }
  CHECK(gLiveBytes == before);
}

static void sessionLimits() {
  {  // Requests given up as fast as they are opened: five hundred at once, then two hundred a second... of a quarter each.
    Wire w;
    hello(w);
    int64_t id = 0;
    const auto storm = [&](int n) {
      int i = 0;
      for (; i < n && w.s->error() == 0; i++, id += 4) {
        w.send(id, request("/x"), true);
        w.stop(id);
        w.read();
        w.reap();
      }
      return i;
    };
    CHECK(storm(400) == 400);
    w.now += 2000;
    CHECK(storm(180) == 180);
    CHECK(storm(1000) < 40);
    CHECK(w.s->error() == kExcessiveLoad);
  }
  {  // One that never lets the decoder's instructions out.
    Wire w;
    hello(w);
    w.ends[7].window = 1;
    w.onRequest = [&](Stream& st) { answer(w, st, ""); };
    std::string table;
    qpack::writeInt(table, 5, 0x20, 4096);
    qpack::encodeString(table, 5, 0x40, "k", false);
    qpack::encodeString(table, 7, 0x00, "v", false);
    w.send(6, varint(kStreamEncoder) + table);
    const std::string head = frame(kFrameHeaders, unhex("0200") + section({{":method", "GET"}, {":scheme", "https"}, {":authority", "a"}, {":path", "/"}}).substr(2) + unhex("80"));
    int64_t id = 0;
    for (; id < 4 * 100000 && w.s->error() == 0; id += 4) {
      w.send(id, head, true);
      w.read();
      w.flush();
      w.ack(id);
      w.reap();
      w.ends.erase(id);
      w.log.clear();
    }
    CHECK(w.s->error() == kExcessiveLoad);
    CHECK(id > 4 * 10000 && w.s->memory() < 200 * 1024);
  }
  {  // The windows are given back as the bytes are read, in steps that fit them.
    for (const uint64_t window : {uint64_t{1}, uint64_t{2}, uint64_t{1000}, uint64_t{1} << 20}) {
      Settings s;
      s.streamWindow = window;
      Wire w(s);
      hello(w);
      w.onRequest = [&](Stream& st) { answer(w, st, std::to_string(st.body.size())); };
      const std::string all = request("/", {}, "POST") + frame(kFrameData, std::string(3000, 'x'));
      size_t at = 0;
      for (int turns = 0; at < all.size() && turns < 10000; turns++) {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(all.size() - at, window + w.ends[0].credit - w.ends[0].sent));
        if (n == 0) break;
        w.send(0, std::string_view(all).substr(at, n), at + n == all.size());
        w.read();
        at += n;
      }
      CHECK(at == all.size());
      w.run();
      CHECK(w.response(0).body == "3000");
      CHECK(w.connCredit == w.connSent);
    }
  }
  {  // More body than is held at once: the connection's window stays shut, and the newest are given up.
    Settings s;
    s.maxBodySize = 1 << 20;
    s.connectionWindow = 1 << 20;
    Wire w(s);
    hello(w);
    std::string part(64 * 1024, 'b');
    int64_t rejected = -1;
    for (int64_t id = 0; id < 4 * 20 && rejected == -1; id += 4) {
      w.send(id, request("/", {}, "POST") + varint(kFrameData) + varint(1 << 20));
      for (int i = 0; i < 12; i++) {
        w.send(id, part);
        w.read();
        CHECK(w.connSent - w.connCredit <= (1 << 20));
      }
      for (int64_t k = 0; k <= id; k += 4) {
        if (w.ends[k].reset != -1) rejected = k;
      }
    }
    CHECK(rejected >= 12);
    CHECK(w.ends[rejected].reset == static_cast<int64_t>(kRequestRejected));
    CHECK(w.ends[0].reset == -1);
    CHECK(w.s->arriving() <= (6u << 20));
    CHECK(w.s->error() == 0);
  }
  {  // A length that is only claimed takes no room.
    Wire w;
    hello(w);
    const size_t before = gLiveBytes;
    for (int64_t id = 0; id < 400; id += 4) {
      w.send(id, request("/", {{"content-length", "900000"}}, "POST") + varint(kFrameData) + varint(900000) + std::string(100, 'x'));
    }
    w.read();
    CHECK(gLiveBytes - before < 100 * 6000);
  }
  {  // One that part of has arrived does, while there is room for claims.
    Settings s;
    s.maxBodySize = 1 << 20;
    s.connectionWindow = 1 << 20;
    Wire w(s);
    hello(w);
    for (int64_t id = 0; id < 80; id += 4) {
      w.send(id, request("/", {{"content-length", "1048576"}}, "POST") + varint(kFrameData) + varint(1 << 20) + std::string(65536, 'x'));
      w.read();
    }
    CHECK(w.s->arriving() >= (3u << 20) && w.s->arriving() <= (7u << 20));
    CHECK(w.s->memory() >= w.s->arriving() && w.s->memory() < w.s->arriving() + 16 * 1024);
  }
  // A body whose length is not declared ends in a buffer of the power of two it
  // fits in, whatever pieces it came in.
  for (const size_t size : {size_t{100000}, size_t{1} << 20, (size_t{1} << 20) + 1, size_t{1} << 22}) {
    for (const size_t cut : {size_t{1000}, size_t{1200}, size_t{5000}, size_t{65536}}) {
      Wire w;
      hello(w);
      w.send(0, request("/", {}, "POST") + varint(kFrameData) + varint(size));
      w.read();
      gLargestAlloc = 0;
      size_t largestWhileArriving = 0;
      for (size_t off = 0; off < size; off += cut) {
        // (The test's own record of the whole request is not the session's.)
        if (off + cut >= size) largestWhileArriving = gLargestAlloc;
        w.send(0, std::string(std::min(cut, size - off), 'x'), off + cut >= size);
        w.read();
      }
      const size_t fits = std::bit_ceil(size), before = std::bit_ceil(size - std::min(size - 1, cut));
      CHECK(largestWhileArriving >= before && largestWhileArriving <= fits + 64);
      CHECK(w.dispatched == 1 && w.s->error() == 0);
    }
  }
  {  // The room for a small body is set aside with the head, and counts from then on.
    Wire w;
    hello(w);
    for (int64_t id = 0; id < 40; id += 4) w.send(id, request("/", {{"content-length", "60000"}}, "POST"));
    w.read();
    CHECK(w.s->arriving() >= 10 * 60000 && w.s->arriving() < 10 * 65000);
    for (int64_t id = 0; id < 40; id += 4) w.send(id, frame(kFrameData, std::string(60000, 'x')), true);
    w.read();
    CHECK(w.dispatched == 10 && w.s->arriving() == 0);
  }
  {  // Heads count as they decode, not as they are sent: a byte can name an entry of four thousand.
    Settings s;
    s.maxHeaders = 1000;
    Wire w(s, 64 * 1024);
    hello(w);
    w.send(6, varint(kStreamEncoder) + tableOf("x-long", std::string(3900, 'v')));
    w.read();
    const size_t before = gLiveBytes;
    const std::string head = frame(kFrameHeaders, unhex("0200") + pseudo("/", "POST") + std::string(15, '\x80'));
    CHECK(head.size() < 100);
    for (int64_t id = 0; id < 40; id += 4) w.send(id, head);
    w.read();
    CHECK(w.s->error() == 0);
    CHECK(w.s->arriving() > 10 * 15 * 3900 && w.s->memory() >= gLiveBytes - before - 64 * 1024);
    // Let go of with the request, however it is given up.
    w.now += 100000;
    for (int64_t id = 0; id < 16; id += 4) w.reset(id);
    for (int64_t id = 16; id < 28; id += 4) w.stop(id);
    CHECK(w.s->expire(w.now, 1000));
    CHECK(w.s->arriving() == 0 && w.s->memory() < 32 * 1024);
    w.lent.clear();
    CHECK(gLiveBytes - before < 32 * 1024);
    CHECK(w.s->error() == 0);
  }
  {  // One that is refused leaves nothing behind either, nor does the work of going through its fields grow with it.
    Settings s;
    s.maxHeaders = 100000;
    Wire w(s, 64 * 1024);
    hello(w);
    std::string many;
    while (many.size() < 3990) many += "u=1,";
    w.send(6, varint(kStreamEncoder) + tableOf("priority", many));
    w.read();
    const auto start = std::chrono::steady_clock::now();
    for (int64_t id = 0; id < 40; id += 4) {
      w.send(id, frame(kFrameHeaders, unhex("0200") + pseudo("/", "GET") + std::string(65000, '\x80')));
      w.run();
      CHECK(w.response(id).status == "431");
    }
    // (650,000 fields of 4 KB each: seconds, gone through; a hundredth of one, counted.)
    CHECK(std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() < 1.0);
    CHECK(w.s->arriving() == 0 && w.s->memory() < 32 * 1024 && w.s->error() == 0);
  }
  {  // Trailers are bounded as a head is, by what they decode to.
    Wire w;
    hello(w);
    w.onRequest = [&](Stream& st) { answer(w, st, "fine"); };
    w.send(6, varint(kStreamEncoder) + tableOf("x-long", std::string(3900, 'v')));
    for (const int n : {4, 5}) {
      const int64_t id = 4 * n;
      w.send(id, request("/", {}, "POST") + frame(kFrameHeaders, unhex("0200") + std::string(static_cast<size_t>(n), '\x80')), true);
      w.run();
      CHECK(w.response(id).status == (n == 4 ? "200" : "431"));
    }
    w.send(40, request("/", {}, "POST") + varint(kFrameHeaders) + varint(16384 + 4097));
    w.run();
    CHECK(w.response(40).status == "431" && w.dispatched == 1 && w.s->error() == 0 && w.s->requests() == 1);
    // Nor is what is past the bound looked at: 4 KB for each of 65,000 bytes.
    Settings s;
    Wire long1(s, 64 * 1024);
    hello(long1);
    long1.send(6, varint(kStreamEncoder) + tableOf("x-long", std::string(3900, 'v')));
    const auto start = std::chrono::steady_clock::now();
    for (int64_t id = 0; id < 80; id += 4) {
      long1.send(id, request("/", {}, "POST") + frame(kFrameHeaders, unhex("0200") + std::string(65000, '\x80')), true);
      long1.run();
      CHECK(long1.response(id).status == "431");
    }
    CHECK(std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() < 1.0);
  }
  {  // An instruction of one byte that has an entry of four thousand copied: a few are nothing, a storm of them is one.
    Wire w;
    hello(w);
    w.send(6, varint(kStreamEncoder) + tableOf("x-long", std::string(3900, 'v')));
    w.send(6, std::string(1000, '\0'));
    w.read();
    CHECK(w.s->error() == 0);
    w.send(6, std::string(2000, '\0'));
    CHECK(w.s->error() == kExcessiveLoad);
    Wire usual;
    hello(usual);
    usual.send(6, varint(kStreamEncoder) + tableOf("x-short", "value"));
    usual.send(6, std::string(20000, '\0'));
    CHECK(usual.s->error() == 0);
  }
  {  // Requests that are whole and kept back from the host are its client's to answer for: they count, and hold its window shut.
    Settings s;
    s.maxBodySize = 1 << 20;
    s.connectionWindow = 1 << 20;
    Wire w(s);
    hello(w);
    bool wait = true;
    w.onWaits = [&] { return wait ? Hold::All : Hold::No; };
    w.onRequest = [&](Stream& st) { answer(w, st, std::to_string(st.body.size())); };
    const std::string all = request("/", {}, "POST") + frame(kFrameData, std::string(1 << 20, 'b'));
    int64_t id = 0;
    for (; id < 4 * 12; id += 4) {
      w.send(id, all, true);
      w.read();
      CHECK(w.s->arriving() <= (6u << 20));
    }
    CHECK(w.dispatched == 0);
    CHECK(w.s->arriving() >= (4u << 20));
    CHECK(w.s->memory() >= w.s->arriving());
    int rejected = 0;
    int64_t oldest = -1;
    for (int64_t k = 0; k < id; k += 4) {
      if (w.ends[k].reset == -1) continue;
      CHECK(w.ends[k].reset == static_cast<int64_t>(kRequestRejected));
      if (oldest == -1) oldest = k;
      rejected++;
    }
    CHECK(rejected >= 6 && oldest >= 12);  // (the newest go: the first ones stay)
    wait = false;
    w.run();
    CHECK(w.dispatched == static_cast<size_t>(12 - rejected) && w.response(0).body == "1048576");
    CHECK(w.s->arriving() == 0 && w.s->requests() == 0 && w.s->error() == 0);
    CHECK(w.connCredit == w.connSent);
  }
  {  // Every byte a client sends is a sign of life, also of a body whose room was made at once.
    Wire w;
    hello(w);
    w.send(0, request("/", {{"content-length", "60000"}}, "POST") + varint(kFrameData) + varint(60000));
    uint64_t last = w.s->received();
    const size_t memory = w.s->memory();
    for (int i = 0; i < 50; i++) {
      w.send(0, "x");
      CHECK(w.s->received() > last);
      last = w.s->received();
    }
    CHECK(w.s->memory() == memory);
  }
  {  // The budget for requests given up fills with the clock, whichever of the client's words brings the time.
    Wire w;
    hello(w);
    int64_t id = 0;
    const auto giveUp = [&](int n) {
      for (int64_t k = id; k < id + 4 * n; k += 4) w.send(k, request("/", {}, "POST"));
      for (; n > 0; n--, id += 4) (id % 8 != 0 ? w.stop(id) : w.reset(id));
    };
    giveUp(500);
    CHECK(w.s->error() == 0);
    w.now += 2000;
    giveUp(95);
    CHECK(w.s->error() == 0);
    giveUp(15);
    CHECK(w.s->error() == kExcessiveLoad);
  }
  {  // Streams come back to the pool with the buffers of an ordinary request, and not with more of them than that is worth.
    Settings s;
    s.maxHeaders = 1000;
    Wire w(s, 64 * 1024);
    hello(w);
    w.onRequest = [&](Stream& st) { answer(w, st, ""); };
    const size_t before = gLiveBytes;
    for (int turn = 0; turn < 2; turn++) {
      const int64_t base = turn * 4 * 1000;
      for (int64_t id = base; id < base + 4 * 1000; id += 4) {
        const size_t each = turn == 0 ? 50000 : 7000;
        const size_t part = turn == 0 ? 15000 : 1000;
        w.send(id, request("/" + std::string(part, 'p') + "?" + std::string(part, 'q'), {{"x-long", std::string(part, 'h')}}, "POST") +
                       frame(kFrameData, std::string(each, 'b')),
               true);
        w.read();
        w.flush();
        w.ack(id);
      }
      w.log.clear();
      w.reap();
      CHECK(w.s->requests() == 0);
      CHECK(w.pool.bytes() <= (4u << 20));
      CHECK(turn == 0 ? w.pool.bytes() < 1u << 20 : w.pool.bytes() > 3u << 20);
    }
    w.ends.clear();
    CHECK(gLiveBytes - before < (5u << 20));
  }
}

static void sessionGoaway() {
  Wire w;
  hello(w);
  Stream* kept = nullptr;
  w.onRequest = [&](Stream& st) {
    w.s->hold(st, &st);
    kept = &st;
  };
  w.send(8, request("/in-flight"), true);
  w.run();
  w.s->goaway();
  w.s->goaway();
  w.send(12, request("/late"), true);
  w.send(4, request("/opened-late-and-older"), true);
  w.run();
  const auto fs = frames(w.ends[3].got.substr(1));
  CHECK(fs.size() == 2 && fs[1].type == kFrameGoaway && fs[1].payload == varint(12));
  CHECK(w.ends[12].reset == static_cast<int64_t>(kRequestRejected));
  CHECK(w.dispatched == 2);
  CHECK(w.s->requests() == 2);
  answer(w, *kept, "x");
  w.run();
  CHECK(w.s->requests() == 1);
  {  // While the client is still shaking hands: said as soon as anything can be.
    Wire soon;
    soon.uniAllowed = 0;
    soon.s->start();
    soon.s->goaway();
    CHECK(!soon.s->goawaySent());
    soon.uniAllowed = 16;
    soon.s->start();
    CHECK(soon.s->goawaySent());
    soon.send(2, varint(kStreamControl) + frame(kFrameSettings, ""));
    soon.send(0, request("/"), true);
    soon.run();
    const auto said = frames(soon.ends[3].got.substr(1));
    CHECK(said.size() == 2 && said[0].type == kFrameSettings && said[1].type == kFrameGoaway && said[1].payload == varint(0));
    CHECK(soon.dispatched == 0 && soon.ends[0].reset == static_cast<int64_t>(kRequestRejected));
  }
  // Before any request: everything is refused.
  Wire none;
  hello(none);
  none.s->goaway();
  none.send(0, request("/"), true);
  none.run();
  CHECK(none.dispatched == 0 && none.ends[0].reset == static_cast<int64_t>(kRequestRejected));
}

static void sessionPriorities() {
  Wire w;
  hello(w);
  w.run();
  std::vector<Stream*> held;
  w.onRequest = [&](Stream& st) {
    w.s->hold(st, &st);
    held.push_back(&st);
  };
  const char* const said[] = {"", "u=1", "u=0;x=1", "u=7, i", "u=3,i", "i=?1, u=3", "u=9, nonsense, u=2", "u=2, i=?0"};
  const unsigned urgency[] = {3, 1, 0, 7, 3, 3, 2, 2};
  const bool incremental[] = {false, false, false, true, true, true, false, false};
  for (size_t i = 0; i < 8; i++) w.send(static_cast<int64_t>(4 * i), request("/", {{"priority", said[i]}}), true);
  w.read();
  CHECK(held.size() == 8);
  for (size_t i = 0; i < held.size(); i++) CHECK(held[i]->urgency == urgency[i] && held[i]->incremental == incremental[i]);
  // Moved by the client after it was sent, before and while it waits.
  w.send(2, frame(kFramePriorityUpdate, varint(0) + "u=6"));
  w.send(2, frame(kFramePriorityUpdate, varint(400) + "u=1"));  // of a stream there is not: nothing
  const std::string body(3000, 'p');
  for (Stream* st : held) answer(w, *st, body);
  w.send(2, frame(kFramePriorityUpdate, varint(12)));  // back to the defaults: u=3
  CHECK(w.s->error() == 0);
  w.order.clear();
  w.flush(1000);
  // By urgency; of the third, the one that is of no use in part (12) goes in
  // turns with the two that are, which take turns between them.
  const std::vector<int64_t> want{8, 4, 24, 28, 12, 16, 12, 20, 12, 16};
  CHECK(w.order.size() > 10 && std::equal(want.begin(), want.end(), w.order.begin()));
  CHECK(w.order.back() == 0);
  w.run();
  CHECK(w.s->requests() == 0);
  {  // Those that are of no use in part go in the order they were asked for, whichever was answered first.
    Wire one;
    hello(one);
    one.run();
    std::vector<Stream*> kept;
    one.onRequest = [&](Stream& st) {
      one.s->hold(st, &st);
      kept.push_back(&st);
    };
    for (int64_t id = 0; id < 24; id += 4) one.send(id, request("/"), true);
    one.read();
    one.order.clear();
    for (const size_t i : {size_t{5}, size_t{2}}) answer(one, *kept[i], body);
    one.flush(1000, 1);
    for (const size_t i : {size_t{4}, size_t{0}, size_t{3}, size_t{1}}) answer(one, *kept[i], body);
    one.flush(1000);
    CHECK((one.order == std::vector<int64_t>{8, 0, 4, 8, 12, 16, 20}));
    one.run();
    CHECK(one.s->requests() == 0);
  }
  {  // An endless one that is to be sent in turns leaves the others theirs, and they leave it its own.
    Wire w2;
    hello(w2);
    w2.run();
    std::vector<Stream*> kept;
    w2.onRequest = [&](Stream& st) {
      w2.s->hold(st, &st);
      kept.push_back(&st);
    };
    w2.send(0, request("/", {{"priority", "i"}}), true);
    w2.send(4, request("/"), true);
    w2.read();
    const std::string lot(1000000, 'l');
    w2.s->sendHeaders(*kept[0], okHead(), false);
    w2.s->sendHeaders(*kept[1], okHead(), false);
    for (Stream* st : kept) w2.s->sendData(*st, lot.data(), lot.size(), false);
    w2.flush(1000, 100);
    const size_t a = w2.ends[0].got.size(), b = w2.ends[4].got.size();
    CHECK(a > 40000 && b > 40000 && a + b > 99000);
  }
  {  // Ahead of the request it is about, and then it has the last word (RFC 9218 7); the last of several does.
    Wire early;
    hello(early);
    std::vector<Stream*> got;
    early.onRequest = [&](Stream& st) {
      early.s->hold(st, &st);
      got.push_back(&st);
    };
    const auto update = [&](int64_t id, const std::string& value) { early.send(2, frame(kFramePriorityUpdate, varint(static_cast<uint64_t>(id)) + value)); };
    update(4, "u=6");
    update(8, "u=1");
    update(4, "u=2, i");
    update(12, "");
    early.send(12, request("/", {{"priority", "u=0"}}), true);
    early.send(4, request("/", {{"priority", "u=5"}}), true);  // (opened late, and older)
    early.send(16, request("/", {{"priority", "u=5"}}), true);
    early.read();
    CHECK(got.size() == 3);
    CHECK(got[0]->id == 12 && got[0]->urgency == 3 && !got[0]->incremental);
    CHECK(got[1]->id == 4 && got[1]->urgency == 2 && got[1]->incremental);
    CHECK(got[2]->id == 16 && got[2]->urgency == 5);
    // The last few of them are kept: a client can name as many as it likes.
    const size_t before = gLiveBytes;
    for (int64_t id = 400; id < 4 * 5000; id += 4) update(id, "u=1");
    CHECK(gLiveBytes - before < 2048);
    got.clear();
    early.send(4 * 4999, request("/"), true);
    early.send(400, request("/"), true);
    early.send(8, request("/"), true);
    early.read();
    CHECK(got.size() == 3 && got[0]->urgency == 1 && got[1]->urgency == 3 && got[2]->urgency == 3);
    CHECK(early.s->error() == 0);
  }
  {  // What is longer than any that says something is not gone through, nor is a third field.
    Wire long1;
    hello(long1);
    std::vector<unsigned> got;
    long1.onRequest = [&](Stream& st) { got.push_back(st.urgency); };
    long1.send(0, request("/", {{"priority", "u=1" + std::string(61, ' ') + ",i"}}), true);
    long1.send(4, request("/", {{"priority", std::string(61, 'x') + "=,u=1"}}), true);
    long1.send(8, request("/", {{"priority", "u=1"}, {"priority", "u=2"}, {"priority", "u=4"}}), true);
    long1.read();
    CHECK((got == std::vector<unsigned>{3, 3, 2}));
  }
}

// As the server closes a connection: it lets go of what it holds, and nothing
// is reported any more.
template <typename Fn>
static void closeByHost(Wire& w, Fn&& fn) {
  w.s->forEachHeld(fn);
  w.s->forgetHeld();
  w.s->abandon();
}

// The host closes the connection, or answers something else, from inside what
// it is told.
static void sessionHost() {
  {
    Wire w;
    hello(w);
    w.onRequest = [&](Stream&) { w.s->abandon(); };
    w.send(0, request("/a"), true);
    w.send(4, request("/b"), true);
    w.s->deliver();
    CHECK(w.dispatched == 1);
  }
  // Closed with requests in its hands that the client has given up and it has
  // not been told of: it learns of each once, by closing.
  for (int how = 0; how < 3; how++) {
    Wire w;
    hello(w);
    int objects[3];
    std::map<void*, int> told;
    w.onAborted = [&](void* held) { told[held]++; };
    w.onRequest = [&](Stream& st) {
      if (st.path == "/held") return w.s->hold(st, &objects[st.id / 4]);
      closeByHost(w, [&](void* held) { told[held]++; });
    };
    w.send(0, request("/held"), true);
    w.send(4, request("/held"), true);
    w.send(8, request("/held"), true);
    w.read();
    CHECK(w.s->held() == 3);
    if (how == 2) w.stop(4);  // (before the one whose handler closes)
    w.send(12, request("/close"), true);
    w.stop(0);
    if (how != 2) w.stop(4);
    if (how != 0) w.reap();  // the transport has closed them by then, too
    w.s->deliver();
    CHECK(told.size() == 3);
    for (const auto& [held, times] : told) CHECK(times == 1);
    CHECK(w.s->held() == 0 && w.aborted == (how == 2 ? 1 : 0));
    w.s->deliver();
    CHECK(told.size() == 3);
  }
  {  // The streams of what has been told already may be no more: the pool keeps so many, and no more.
    Wire w;
    hello(w);
    w.onRequest = [&](Stream& st) {
      if (st.path == "/held") return w.s->hold(st, &st);
      if (st.path == "/close") return closeByHost(w, [](void*) {});
      answer(w, st, "");
    };
    for (int64_t id = 0; id < 4 * 1100; id += 4) w.send(id, request("/"), true);
    w.run();
    CHECK(w.pool.size() == 1024);
    const int64_t base = 4 * 1100;
    for (int64_t id = base; id < base + 40; id += 4) w.send(id, request("/held"), true);
    w.read();
    for (int64_t id = base; id < base + 40; id += 4) w.stop(id);
    w.send(base + 40, request("/close"), true);
    w.reap();
    while (w.pool.size() < 1024) w.pool.give(new Stream());
    CHECK(w.pool.size() == 1024);
    w.s->deliver();
    CHECK(w.aborted == 10 && w.s->dead());
  }
  {  // One request's handler gives up another that is still to be told of.
    Wire w;
    hello(w);
    w.onRequest = [&](Stream& st) { answer(w, st, "x"); };
    w.send(0, request("/a"), true);
    w.send(4, request("/b"), true);
    w.stop(4);  // before the host heard of it: it never does
    w.run();
    CHECK(w.dispatched == 1 && w.aborted == 0);
    CHECK(w.s->requests() == 0);
  }
  {  // A client that does not take its answers is not asked for more questions.
    Wire w;
    hello(w);
    bool full = false;
    w.onWaits = [&] { return full ? Hold::All : Hold::No; };
    w.onRequest = [&](Stream& st) {
      full = true;
      answer(w, st, st.path);
    };
    for (int64_t id = 0; id < 12; id += 4) w.send(id, request("/" + std::to_string(id)), true);
    w.read();
    CHECK(w.dispatched == 1 && w.s->pendingEvents());
    w.reset(8);  // (whole already: nothing)
    w.stop(8);
    full = false;
    w.read();
    CHECK(w.dispatched == 2);
    full = false;
    w.run();
    CHECK(w.dispatched == 2 && !w.s->pendingEvents());
    CHECK(w.response(0).body == "/0" && w.response(4).body == "/4" && w.ends[8].got.empty());
    CHECK(w.s->requests() == 0);
  }
  {  // ...except for the ones that are more urgent than all that waits to be sent.
    Wire w;
    hello(w);
    w.run();
    w.onWaits = [&] { return w.s->waiting() >= 1000 ? Hold::Behind : Hold::No; };
    w.onRequest = [&](Stream& st) { answer(w, st, std::string(800, 'x')); };
    const auto ask = [&](int64_t id, const char* priority) { w.send(id, request("/", {{"priority", priority}}), true); };
    for (int64_t id = 0; id < 20; id += 4) ask(id, "u=5");
    w.read();
    CHECK(w.dispatched == 2);  // two answers are more than enough to wait for
    ask(20, "u=5");
    ask(24, "u=6");
    ask(28, "u=1");
    ask(32, "u=1");
    ask(36, "u=0");
    w.read();
    CHECK(w.dispatched == 4 && w.s->pendingEvents());  // 28, and 36: 32 is not ahead of 28
    CHECK(w.log[2].substr(0, 3) == "28 " && w.log[3].substr(0, 3) == "36 ");
    CHECK(!w.s->mayGoOn());
    w.order.clear();
    w.flush(1200, 2);
    CHECK(w.order.size() >= 2 && w.order[0] == 36 && w.order[1] == 28);
    for (int i = 0; i < 20 && w.dispatched < 10; i++) {
      w.flush(1200, 1);
      if (w.s->mayGoOn()) w.read();
    }
    CHECK(w.dispatched == 10);
    w.run();
    for (int64_t id = 0; id < 40; id += 4) CHECK(w.response(id).body.size() == 800);
    CHECK(w.s->requests() == 0);
  }
  {  // ...and for the ones that are to share it, six at a time.
    Wire w;
    hello(w);
    w.run();
    w.onWaits = [&] { return w.s->sendable() >= 1000 ? Hold::Behind : Hold::No; };
    w.onRequest = [&](Stream& st) { answer(w, st, std::string(5000, 'x')); };
    for (int64_t id = 0; id < 40; id += 4) w.send(id, request("/", {{"priority", "i"}}), true);
    w.send(40, request("/", {{"priority", "u=3"}}), true);
    w.send(44, request("/", {{"priority", "u=4, i"}}), true);
    w.read();
    CHECK(w.dispatched == 6);
    w.order.clear();
    w.flush(1200, 6);
    CHECK((w.order == std::vector<int64_t>{0, 4, 8, 12, 16, 20}));
    // One of them done, the next has its place.
    w.stop(4);
    w.read();
    CHECK(w.dispatched == 7 && w.log[6].substr(0, 3) == "24 ");
    w.flush();
    w.read();
    w.run();
    CHECK(w.dispatched == 12 && w.s->sendable() == 0);
  }
  {  // A response the client has shut the window of holds nothing back.
    Wire w;
    hello(w);
    w.run();
    w.onWaits = [&] { return w.s->sendable() >= 1000 ? Hold::Behind : Hold::No; };
    w.onRequest = [&](Stream& st) { answer(w, st, std::string(st.id == 0 ? 100000 : 100, 'x')); };
    w.ends[0].window = 3000;
    w.send(0, request("/"), true);
    w.run();
    CHECK(w.s->waiting() > 90000 && w.s->sendable() == 0);
    w.send(4, request("/"), true);
    w.send(8, request("/"), true);
    w.run();
    CHECK(w.dispatched == 3 && w.ends[8].fin && !w.ends[0].fin);
    w.window(0, UINT64_MAX);
    CHECK(w.s->sendable() > 90000);
    w.send(12, request("/"), true);
    w.read();
    CHECK(w.dispatched == 3);
    w.run();
    CHECK(w.dispatched == 4 && w.s->waiting() == 0 && w.s->sendable() == 0 && w.s->requests() == 0);
  }
  // Finished by the host while the client gives it up: the host is done with
  // it, and is not told of an end after its own.
  for (int how = 0; how < 3; how++) {
    Wire w;
    hello(w);
    Stream* st = nullptr;
    w.onRequest = [&](Stream& r) {
      w.s->hold(r, &r);
      st = &r;
    };
    w.send(0, request("/"), true);
    w.read();
    w.stop(0);
    if (how == 0) answer(w, *st, "x");
    if (how == 1) w.s->sendHeaders(*st, okHead(204), true);
    if (how == 2) w.s->sendData(*st, "x", 1, true);
    w.run();
    CHECK(w.aborted == 0 && w.s->held() == 0 && w.s->requests() == 0 && w.ends[0].got.empty());
  }
  {  // Its response can never be complete: cut off, with everything it had queued.
    Wire w;
    hello(w);
    Stream* st = nullptr;
    w.onRequest = [&](Stream& r) {
      w.s->hold(r, &r);
      st = &r;
    };
    w.send(0, request("/"), true);
    w.read();
    w.s->sendHeaders(*st, okHead(), false);
    const std::string part(100000, 'z');
    w.s->sendData(*st, part.data(), part.size(), false);
    w.flush(1200, 2);
    w.s->reset(*st, kInternalError);
    CHECK(w.ends[0].reset == static_cast<int64_t>(kInternalError) && w.s->held() == 0);
    w.run();
    CHECK(w.s->requests() == 0 && w.s->waiting() == 0 && w.aborted == 0);
  }
}

// Random clients and hosts, against what must always hold.
static void sessionRandom() {
  uint32_t seed = 9114;
  const auto pick = [&seed](uint32_t n) {
    seed = seed * 1664525u + 1013904223u;
    return static_cast<uint32_t>((static_cast<uint64_t>(seed) * n) >> 32);
  };
  const size_t before = gLiveBytes;
  size_t served = 0, gone = 0, closed = 0, keptBack = 0;
  for (int round = 0; round < 600; round++) {
    Wire w;
    hello(w);
    // Every other round the host closes the connection from inside one of the
    // calls it gets; in every third it has requests wait now and then.
    int closeIn = round % 2 != 0 ? 1 + static_cast<int>(pick(40)) : -1;
    if (round % 3 == 0) {
      w.onWaits = [&] {
        const uint32_t p = pick(8);
        keptBack += p < 3;
        return p == 0 ? Hold::All : p < 3 ? Hold::Behind : Hold::No;
      };
    }
    // The host's, and what it has answered so far. By id: a run is to go the
    // same way every time.
    struct ById {
      bool operator()(const Stream* a, const Stream* b) const { return a->id < b->id; }
    };
    std::map<Stream*, std::string, ById> held;
    std::map<int64_t, std::string> answered;
    std::map<int64_t, std::string> bodies;
    const auto closes = [&] {
      if (closeIn < 0 || --closeIn > 0) return false;
      closeIn = -1;
      closeByHost(w, [&](void* h) { CHECK(held.erase(static_cast<Stream*>(h)) == 1); });
      CHECK(held.empty() && w.s->held() == 0);
      closed++;
      return true;
    };
    w.onRequest = [&](Stream& st) {
      CHECK(!w.s->dead());
      CHECK(st.body == bodies[st.id]);
      if (closes()) return;
      if (pick(3) == 0) {
        answered[st.id] = std::string(pick(5000), 'r');
        answer(w, st, answered[st.id]);
        return;
      }
      w.s->hold(st, &st);
      w.s->sendHeaders(st, okHead(), false);
      held[&st];
    };
    w.onAborted = [&](void* h) {
      CHECK(!w.s->dead());
      CHECK(held.erase(static_cast<Stream*>(h)) == 1);
      gone++;
      closes();
    };
    w.onWritable = [&](void* h) {
      CHECK(!w.s->dead());
      CHECK(held.count(static_cast<Stream*>(h)) == 1);
      closes();
    };
    int64_t next = 0;
    std::map<int64_t, std::string> sending;
    for (int step = 0; step < 200 && !w.s->dead(); step++) {
      switch (pick(10)) {
        case 0:
        case 1: {
          const std::string b(pick(4) == 0 ? pick(40000) : pick(50), static_cast<char>('a' + pick(26)));
          bodies[next] = b;
          sending[next] = request("/r", {}, "POST");
          for (size_t at = 0; at < b.size();) {
            const size_t n = std::min<size_t>(b.size() - at, 1 + pick(9000));
            sending[next] += frame(kFrameData, b.substr(at, n));
            at += n;
          }
          w.ends[next].window = pick(20000);
          next += 4;
          break;
        }
        case 2:
        case 3:
          for (auto it = sending.begin(); it != sending.end();) {
            const size_t n = std::min<size_t>(it->second.size(), 1 + pick(3000));
            w.send(it->first, std::string_view(it->second).substr(0, n), n == it->second.size());
            it->second.erase(0, n);
            it = it->second.empty() ? sending.erase(it) : std::next(it);
          }
          break;
        case 4:
          w.read();
          break;
        case 5:
          w.flush(200 + pick(1300), 1 + pick(20));
          break;
        case 6:
          for (auto& [id, e] : w.ends) {
            if (pick(2)) w.window(id, e.window + pick(30000));
            if (pick(2)) w.ack(id, e.acked + pick(20000));
          }
          break;
        case 7:
          for (auto it = held.begin(); it != held.end();) {
            Stream* st = it->first;
            const std::string part(pick(30000), static_cast<char>('A' + pick(26)));
            const bool end = pick(4) == 0;
            if (pick(15) == 0) {
              w.s->reset(*st, kInternalError);
              it = held.erase(it);
              continue;
            }
            it->second += part;
            if (end) answered[st->id] = it->second;
            if (!end && pick(2)) st->wantDrain = true;
            w.s->sendData(*st, part.data(), part.size(), end);
            it = end ? held.erase(it) : std::next(it);
          }
          break;
        case 8:
          if (next != 0 && pick(2) == 0) {
            const int64_t id = 4 * pick(static_cast<uint32_t>(next / 4));
            if (w.ends[id].st != nullptr || pick(2)) {
              if (pick(2)) w.reset(id);
              else w.stop(id);
              sending.erase(id);
            }
          }
          break;
        default:
          w.reap();
          w.checkLent();
          break;
      }
    }
    // Everything that was begun is let finish.
    w.onWaits = nullptr;
    if (!w.s->dead()) {
      for (auto& [id, rest] : sending) w.send(id, rest, true);
      w.read();
    }
    if (w.s->dead()) {  // (the host's doing: what is left goes with the session)
      CHECK(w.s->error() == 0 && held.empty());
      if (failures > 20) return;
      continue;
    }
    closeIn = -1;
    for (auto& [st, body] : held) {
      w.s->sendData(*st, nullptr, 0, true);
      answered[st->id] = body;
    }
    held.clear();
    for (auto& [id, e] : w.ends) w.window(id, UINT64_MAX);
    w.run();
    w.run();
    CHECK(w.s->error() == 0);
    for (auto& [id, e] : w.ends) {
      if (Wire::uni(id) || e.st == nullptr) continue;
      if (!e.closed) {  // (opened by its reset alone, before a byte of it)
        CHECK(e.clientStopped && !e.clientDone);
        continue;
      }
      if (e.fin) {
        served++;
        const Response r = w.response(id);
        CHECK(r.status == "200" && r.body == answered[id]);
      }
    }
    CHECK(w.s->waiting() == 0 && w.s->sendable() == 0 && w.s->held() == 0 && w.s->arriving() == 0);
    CHECK(w.connCredit == w.connSent);
    size_t open = 0;
    for (const auto& [id, e] : w.ends) open += !Wire::uni(id) && e.st != nullptr && !e.closed;
    CHECK(w.s->requests() == open);
    CHECK(w.s->owed() == 0 || open != 0);
    if (failures > 20) return;
  }
  CHECK(served > 2000 && gone > 100 && closed > 200 && keptBack > 200);
  CHECK(gLiveBytes == before);
}

// Calls whose messages the host takes as they come (h2's sessionCalls is the
// other half of this), among ones that are taken whole, at random: heads,
// messages cut anywhere, trailers that are fine and trailers that are not, in
// one read or in many; a host that knows only what it is told, answers late or
// early, and is never given a request that has been answered, nor left with one
// that is gone.
static void sessionCalls() {
  uint32_t seed = 4242;
  const auto pick = [&seed](uint32_t n) {
    seed = seed * 1664525u + 1013904223u;
    return static_cast<uint32_t>((static_cast<uint64_t>(seed) * n) >> 32);
  };
  const auto messageOf = [](const std::string& body) {
    char prefix[grpc::kPrefix];
    grpc::putPrefix(prefix, false, static_cast<uint32_t>(body.size()));
    return std::string(prefix, sizeof(prefix)) + body;
  };
  // What the host does not take, the client is not given back.
  {
    Settings settings;
    settings.grpcMaxMessage = 100000;
    settings.streamWindow = 20000;
    Wire w(settings);
    Stream* held = nullptr;
    w.onStreams = [](const Stream&) { return true; };
    w.onRequest = [&](Stream& st) { w.s->hold(st, held = &st); };
    hello(w);
    const std::string head = request("/s", {{"content-type", "application/grpc"}}, "POST");
    w.send(0, head);
    w.read();
    const uint64_t forHead = w.ends[0].credit;
    std::string sent;
    for (int i = 0; i < 20; i++) {
      const std::string m = messageOf(std::string(995, static_cast<char>('a' + i)));
      sent += m;
      w.send(0, frame(kFrameData, m));
      w.read();
    }
    CHECK(held != nullptr && w.ends[0].credit - forHead < 200);  // (the frames around the messages)
    std::string got;
    w.s->take(*held, got);
    CHECK(got == sent && w.ends[0].credit - forHead >= 20000);
    // One that is still arriving is given back for: it is longer than the window.
    const std::string big = frame(kFrameData, messageOf(std::string(90000, 'y')));
    const uint64_t start = w.ends[0].credit;
    w.send(0, big.substr(0, 60000));
    w.read();
    CHECK(w.ends[0].credit - start > 40000);
    w.send(0, big.substr(60000), true);
    w.read();
    w.s->take(*held, got);
    CHECK(got.size() == 90005 && Session::drained(*held) && !Session::truncated(*held));
    w.s->sendHeaders(*held, okHead(), true);
    w.run();
  }

  const size_t before = gLiveBytes;
  size_t whole = 0, streamed = 0, refused = 0, gone = 0, taken = 0;
  for (int round = 0; round < 800; round++) {
    Settings settings;
    settings.grpcMaxMessage = 50000;
    settings.maxBodySize = 100;
    settings.streamWindow = 1000 + pick(100000);
    Wire w(settings, 400);
    w.onStreams = [](const Stream& st) { return st.path == "/s"; };
    hello(w);
    struct Call {
      Stream* st;
      std::string got;
      bool told = true;
    };
    std::map<int64_t, Call> held;
    std::map<int64_t, std::string> bodies;
    std::map<int64_t, bool> bad;  // its trailers are refused
    const auto end = [&](Stream& st) {
      std::string trailers;
      qpack::encodePrefix(trailers);
      qpack::encodeField(trailers, "grpc-status", "0");
      w.s->sendHeaders(st, trailers, true);
    };
    w.onRequest = [&](Stream& st) {
      CHECK(st.call && !st.ended && !st.cut && !st.gone);
      CHECK(held.count(st.id) == 0);
      for (const auto& [id, c] : held) CHECK(c.st != &st);
      if (!st.streamed) {
        CHECK(st.body == bodies[st.id]);
        whole++;
        w.s->sendHeaders(st, okHead(), false);
        w.s->sendMessage(st, false, "answer", 6);
        end(st);
        return;
      }
      streamed++;
      w.s->hold(st, &st);
      held[st.id] = Call{&st, std::string(), true};
    };
    w.onAborted = [&](void* h) {
      gone++;
      size_t n = 0;
      for (auto it = held.begin(); it != held.end();) {
        if (it->second.st == h) it = held.erase(it), n++;
        else ++it;
      }
      CHECK(n == 1);
    };
    w.onReadable = [&](void* h) {
      size_t n = 0;
      for (auto& [id, c] : held) {
        if (c.st == h) c.told = true, n++;
      }
      CHECK(n == 1);
    };
    const auto look = [&](bool all) {
      for (auto it = held.begin(); it != held.end();) {
        Call& c = it->second;
        if (!c.told || (!all && pick(3) != 0)) {
          ++it;
          continue;
        }
        std::string more;
        w.s->take(*c.st, more);
        taken += more.size();
        c.got += more;
        c.told = false;
        CHECK(bodies[it->first].compare(0, c.got.size(), c.got) == 0);
        const bool over = Session::drained(*c.st) || c.st->tooLong != 0;
        if (!over && (all || pick(12) != 0)) {
          ++it;
          continue;
        }
        if (over && c.st->tooLong == 0 && !c.st->cut && !Session::truncated(*c.st)) CHECK(c.got == bodies[it->first]);
        w.s->sendHeaders(*c.st, okHead(), false);
        w.s->sendMessage(*c.st, false, more.data(), more.size() % 3000);
        end(*c.st);
        it = held.erase(it);
      }
    };
    int64_t next = 0;
    std::map<int64_t, std::string> sending;
    for (int step = 0; step < 150 && !w.s->dead(); step++) {
      switch (pick(9)) {
        case 0:
        case 1: {
          const bool stream = pick(4) != 0;
          std::string body;
          for (uint32_t m = stream ? pick(6) : 1; m > 0; m--) body += messageOf(std::string(pick(5) == 0 ? pick(50000) : pick(200), static_cast<char>('a' + pick(26))));
          if (stream && pick(10) == 0) body += messageOf("cut").substr(0, 1 + pick(7));
          const bool tooLong = pick(12) == 0;
          if (tooLong) body += messageOf(std::string(50001, 'z'));
          bodies[next] = body;
          sending[next] = request(stream ? "/s" : "/one", {{"content-type", "application/grpc"}}, "POST");
          for (size_t at = 0; at < body.size();) {
            const size_t n = std::min<size_t>(body.size() - at, 1 + pick(9000));
            sending[next] += frame(kFrameData, body.substr(at, n));
            at += n;
          }
          const uint32_t t = pick(6);
          if (t < 2) {
            std::string trailers;
            qpack::encodePrefix(trailers);
            qpack::encodeField(trailers, "x-end", std::string(t == 0 ? 3 : 500, 'e'));
            sending[next] += frame(kFrameHeaders, trailers);
            bad[next] = t == 1;
          }
          w.ends[next].window = pick(20000);
          next += 4;
          break;
        }
        case 2:
        case 3:
        case 4:
          for (auto it = sending.begin(); it != sending.end();) {
            const size_t n = pick(3) == 0 ? it->second.size() : std::min<size_t>(it->second.size(), 1 + pick(6000));
            // (The end of the stream can come by itself, later.)
            const bool fin = n == it->second.size() && (n == 0 || pick(2) != 0);
            w.send(it->first, std::string_view(it->second).substr(0, n), fin);
            it->second.erase(0, n);
            it = fin ? sending.erase(it) : std::next(it);
          }
          if (pick(2)) w.read();
          break;
        case 5:
          w.read();
          look(false);
          break;
        case 6:
          w.flush(200 + pick(1300), 1 + pick(20));
          for (auto& [id, e] : w.ends) {
            if (pick(2)) w.window(id, e.window + pick(30000));
            if (pick(2)) w.ack(id, e.acked + pick(20000));
          }
          break;
        case 7:
          if (next != 0 && pick(3) == 0) {
            const int64_t id = 4 * pick(static_cast<uint32_t>(next / 4));
            if (w.ends[id].st != nullptr) {
              if (pick(2)) w.reset(id);
              else w.stop(id);
              sending.erase(id);
            }
          }
          break;
        default:
          w.reap();
          w.checkLent();
          break;
      }
    }
    if (!w.s->dead()) {
      for (auto& [id, rest] : sending) w.send(id, rest, true);
      w.read();
      for (int i = 0; i < 3; i++) look(true), w.read();
    }
    CHECK(w.s->error() == 0 && !w.s->dead());
    // (A host that has been told everything and has taken it all is done with
    // every call: none of them waits for something it was not told.)
    CHECK(held.empty());
    for (auto& [id, e] : w.ends) w.window(id, UINT64_MAX);
    w.run();
    w.run();
    for (const auto& [id, b] : bad) refused += b;
    CHECK(w.s->waiting() == 0 && w.s->held() == 0 && w.s->arriving() == 0);
    CHECK(w.connCredit == w.connSent);
    if (failures > 20) return;
  }
  CHECK(whole > 1000 && streamed > 3000 && refused > 500 && gone > 100 && taken > 10000000);
  CHECK(gLiveBytes == before);
}

// What a client may put upon a session, and what becomes of a call it is still
// sending when one of the two has had enough of it (intake.h; the HTTP/2
// session's tests have the same).
static void sessionIntake() {
  const auto messageOf = [](size_t size, char fill = 'm') {
    std::string m(grpc::kPrefix + size, fill);
    grpc::putPrefix(m.data(), false, static_cast<uint32_t>(size));
    return m;
  };
  const Fields type = {{"content-type", "application/grpc"}};
  Settings calls;
  calls.grpcMaxMessage = 4u << 20;
  struct Host {
    Wire w;
    std::map<int64_t, Stream*> held;
    std::map<int64_t, size_t> taken;
    std::vector<int64_t> aborted;
    bool takes = true;
    explicit Host(const Settings& s, uint32_t headerList = 16384) : w(s, headerList) {
      w.onStreams = [](const Stream& st) { return st.path == "/s"; };
      w.onRequest = [this](Stream& st) {
        w.s->hold(st, &st);
        held[st.id] = &st;
        if (!st.streamed) taken[st.id] = st.body.size();
        else if (takes) take(st);
      };
      w.onReadable = [this](void* h) {
        if (takes) take(*static_cast<Stream*>(h));
      };
      w.onAborted = [this](void* h) {
        for (auto it = held.begin(); it != held.end(); ++it) {
          if (it->second != h) continue;
          aborted.push_back(it->first);
          held.erase(it);
          return;
        }
        CHECK(false);
      };
      hello(w);
    }
    size_t take(Stream& st) {
      std::string got;
      w.s->take(st, got);
      taken[st.id] += got.size();
      return got.size();
    }
    void end(int64_t id) {
      w.s->sendHeaders(*held[id], okHead(), true);
      held.erase(id);
    }
  };

  // What the session refuses about a call before the host has heard of it, the
  // host does not hear of: neither of the call, nor that it is over.
  for (const bool byLength : {true, false}) {
    std::string trailers;
    qpack::encodePrefix(trailers);
    qpack::encodeField(trailers, "x-big", std::string(3000, 'b'));
    const std::string more = byLength ? varint(kFrameHeaders) + varint(1u << 20) : frame(kFrameHeaders, trailers);
    Host h(calls, 2000);
    h.w.send(0, request("/s", type, "POST") + more);  // in one read
    h.w.read();
    h.w.run();
    CHECK(h.w.dispatched == 0 && h.aborted.empty() && h.w.response(0).status == "431" && h.w.ends[0].stop == static_cast<int64_t>(kNoError));
    // ...and when it has it, it is told, once.
    h.w.send(4, request("/s", type, "POST"));
    h.w.read();
    CHECK(h.w.dispatched == 1 && h.held.count(4) == 1);
    h.w.send(4, more);
    h.w.read();
    h.w.reset(4);
    h.w.reset(0);  // (as it was told to)
    h.w.run();
    CHECK(h.aborted == std::vector<int64_t>{4} && h.w.ends[4].reset == static_cast<int64_t>(kExcessiveLoad));
    CHECK(h.w.s->error() == 0 && h.w.s->arriving() == 0 && h.w.s->held() == 0 && h.w.s->requests() == 0);
  }

  // A call the host ends, or gives up, while it is still arriving: the client
  // is told to stop, and nothing it still sends is kept.
  for (const bool ends : {true, false}) {
    Host h(calls);
    h.takes = false;
    for (int64_t id = 0; id < 4 * 60; id += 4) {
      h.w.send(id, request("/s", type, "POST") + frame(kFrameData, messageOf(2u << 20)).substr(0, 1u << 20));
      h.w.read();
      if (ends) h.end(id);
      else h.w.s->reset(*h.held[id], kRequestCancelled), h.held.erase(id);
      h.w.read();
      CHECK(h.w.ends[id].stop == static_cast<int64_t>(kNoError));
      CHECK(h.w.s->arriving() == 0 && h.w.s->unfinished() == 0 && h.w.connCredit == h.w.connSent);
      h.w.send(id, std::string(100000, 'm'));
      h.w.read();
      CHECK(h.w.s->arriving() == 0);
    }
    CHECK(h.aborted.empty() && h.w.s->error() == 0);
  }

  // Taken from after the client has reset it, before the host was told: there
  // is nothing, and nothing is counted twice.
  {
    Host h(calls);
    h.takes = false;
    h.w.send(0, request("/s", type, "POST") + frame(kFrameData, messageOf(1000)));
    h.w.read();
    h.w.reset(0);
    CHECK(h.take(*h.held[0]) == 0 && h.w.s->unfinished() == 0);
    h.w.read();
    CHECK(h.aborted == std::vector<int64_t>{0});
    h.w.send(4, request("/", {}, "POST") + frame(kFrameData, std::string(500000, 'u')), true);
    h.w.run();
    CHECK(h.taken[4] == 500000 && h.w.s->arriving() == 0 && h.w.connCredit == h.w.connSent);
  }

  // The length a call declares is held to, whatever becomes of its messages.
  {
    Host h(calls);
    h.w.send(0, request("/s", {{"content-type", "application/grpc"}, {"content-length", std::to_string(5 + (5u << 20))}}, "POST"));
    const std::string m = messageOf(5u << 20);
    h.w.send(0, varint(kFrameData) + varint(m.size()));
    for (size_t at = 0; at < m.size(); at += 1u << 20) h.w.send(0, std::string_view(m).substr(at, 1u << 20), at + (1u << 20) >= m.size()), h.w.read();
    CHECK(h.aborted.empty() && h.held.count(0) == 1 && h.held[0]->tooLong == 5u << 20 && h.w.ends[0].reset == -1);
  }

  // Calls with a long message each, sent side by side by a client that keeps to
  // its windows: all of them get there, taken as they come or handed over whole.
  for (const char* path : {"/s", "/unary"}) {
    for (const int n : {10, 20}) {
      Host h(calls);
      const std::string m = frame(kFrameData, messageOf(4u << 20));
      for (int i = 0; i < n; i++) h.w.send(4 * i, request(path, type, "POST"));
      h.w.read();
      std::vector<size_t> sent(static_cast<size_t>(n));
      size_t peak = 0;
      for (bool any = true; any && !h.w.s->dead();) {
        any = false;
        for (int i = 0; i < n; i++) {
          Wire::End& e = h.w.ends[4 * i];
          const uint64_t room = std::min<uint64_t>(h.w.settings.streamWindow - (e.sent - e.credit), h.w.settings.connectionWindow - (h.w.connSent - h.w.connCredit));
          size_t& at = sent[static_cast<size_t>(i)];
          const size_t k = static_cast<size_t>(std::min<uint64_t>({16384, room, m.size() - at}));
          if (k == 0) continue;
          any = true;
          at += k;
          h.w.send(4 * i, std::string_view(m).substr(at - k, k), at == m.size());
          h.w.read();
          peak = std::max(peak, h.w.s->unfinished());
        }
      }
      CHECK(h.taken.size() == static_cast<size_t>(n) && h.aborted.empty() && h.w.s->error() == 0);
      for (const auto& [id, got] : h.taken) CHECK(got == grpc::kPrefix + (4u << 20));
      CHECK(peak <= (32u << 20) && h.w.s->unfinished() == 0 && !h.w.s->waitsForTurn());
    }
  }
  // Seventy, more than there is room for the windows of: the newest are given
  // up, and the host is told. The others go on.
  {
    Host h(calls);
    const std::string m = frame(kFrameData, messageOf(1u << 20));
    for (int64_t i = 0; i < 70; i++) h.w.send(4 * i, request("/s", type, "POST"));
    h.w.read();
    for (size_t at = 0; at < (1u << 20) - 16384 && h.aborted.empty(); at += 16384) {
      for (int64_t i = 0; i < 70 && h.aborted.empty(); i++) h.w.send(4 * i, std::string_view(m).substr(at, 16384)), h.w.read();
    }
    CHECK(!h.aborted.empty() && h.aborted.front() == 4 * 69 && h.w.ends[4 * 69].reset == static_cast<int64_t>(kExcessiveLoad));
    CHECK(h.w.s->error() == 0 && h.w.s->unfinished() <= (32u << 20) && h.w.connCredit == h.w.connSent);
  }

  // Requests given up are free of charge when they were open for a while, and
  // as many as were answered.
  for (const uint64_t wait : {100u, 99u}) {
    Host h((Settings()));
    int64_t id = 0;
    for (int round = 0; round < 20 && h.w.s->error() == 0; round++) {
      const int64_t from = id;
      for (int i = 0; i < 200; i++, id += 4) h.w.send(id, request("/", {}, "POST"));
      h.w.now += wait;
      for (int64_t k = from; k < id && h.w.s->error() == 0; k += 4) h.w.reset(k);
      h.w.read();
      h.w.reap();
    }
    CHECK((h.w.s->error() == kExcessiveLoad) == (wait < 100));
  }
  {
    Host h((Settings()));
    int64_t id = 0;
    for (; id < 4 * 600; id += 4) {
      h.w.send(id, request("/"), true);
      h.w.read();
      h.end(id);
      h.w.run();
    }
    for (int i = 0; i < 600 + 500; i++, id += 4) h.w.send(id, request("/", {}, "POST")), h.w.reset(id);
    CHECK(h.w.s->error() == 0);
    h.w.send(id, request("/", {}, "POST")), h.w.reset(id);
    CHECK(h.w.s->error() == kExcessiveLoad);
  }
}

int main(int argc, char** argv) {
  const char* const vectors = argc > 1 ? argv[1] : "test/fixtures/qpack-vectors.txt";
  for (const size_t cut : {size_t{100000}, size_t{1}, size_t{7}}) qpackVectors(vectors, cut);
  qpackAppendixB();
  qpackErrors();
  qpackTable();
  qpackTrickle();
  qpackEncoder();
  sessionStart();
  sessionBasics();
  sessionSplitting();
  sessionErrors();
  sessionCancellations();
  sessionParting();
  sessionLimits();
  sessionGoaway();
  sessionPriorities();
  sessionHost();
  sessionRandom();
  sessionCalls();
  sessionIntake();
  if (failures != 0) {
    std::fprintf(stderr, "%d of %d checks failed\n", failures, checks);
    return 1;
  }
  std::printf("%d checks passed\n", checks);
  return 0;
}
