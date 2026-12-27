// The sending half of HPACK (RFC 7541) for @morojs/engine: the header fields
// of a response, and the table that makes a repeated one a single byte.
//
// A server says the same few things in every response: its content types,
// the security headers an application sets once and for all, the date of the
// second. A client that has been told one of them keeps it in a table, and is
// from then on given its number. What stands in the way of doing that cheaply
// is that the table belongs to the connection while a prepared response (a
// template) belongs to the server: its header block cannot be kept ready and
// copied out, because the numbers in it differ from connection to connection.
//
// So a field is prepared once and named by an id (FieldBook), which stands
// for the same name and value for as long as the server runs, and a
// connection keeps nothing but which ids it has told its client, and when
// (Encoder). Writing a field that is there is a look at one slot and one
// byte; nothing is hashed or compared on the way, and no connection holds a
// copy of any text. A header that an application sets response by response
// is not prepared: its id is a hash of what it says.
//
// What goes in the table: the fields of templates, the date, a status or a
// content length that comes again, and of the headers an application sets
// response by response those that the client is sent a second time (a request
// id never is). Set-Cookie never goes in, and is marked so that nobody between
// here and the client puts it in a table either (6.2.3).
//
// Nothing one client is sent shows in how anything is written to another.
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "flat_map.h"
#include "http_parser.h"
#include "text.h"

namespace moro {
namespace engine {
namespace h2 {

// The static-table index of a response header name (lowercase), 0 when it
// has none. Only names a server sends are listed.
inline uint32_t staticNameIndex(std::string_view name) {
  // By length first: a name the table does not have - most of what an
  // application adds - is turned away on one comparison.
  const auto is = [name](std::string_view known) {
    return memcmp(name.data(), known.data(), known.size()) == 0;
  };
  switch (name.size()) {
    case 3: return is("age") ? 21 : 0;
    case 4: return is("etag") ? 34 : is("date") ? 33 : is("link") ? 45 : is("vary") ? 59 : 0;
    case 5: return is("allow") ? 22 : 0;
    case 6: return is("server") ? 54 : 0;
    case 7: return is("expires") ? 36 : 0;
    case 8: return is("location") ? 46 : 0;
    case 10: return is("set-cookie") ? 55 : 0;
    case 11: return is("retry-after") ? 53 : 0;
    case 12: return is("content-type") ? 31 : 0;
    case 13:
      return is("cache-control") ? 24
             : is("accept-ranges") ? 18
             : is("content-range") ? 30
             : is("last-modified") ? 44
             : 0;
    case 14: return is("content-length") ? 28 : 0;
    case 16:
      return is("content-encoding") ? 26
             : is("content-language") ? 27
             : is("content-location") ? 29
             : is("www-authenticate") ? 61
             : 0;
    case 19: return is("content-disposition") ? 25 : 0;
    case 25: return is("strict-transport-security") ? 56 : 0;
    case 27: return is("access-control-allow-origin") ? 20 : 0;
    default: return 0;
  }
}

// An HPACK integer (RFC 7541 5.1) written at `w`: at most six bytes for a
// 32-bit value. Returns the end.
inline char* putInt(char* w, int prefixBits, uint8_t high, uint32_t value) {
  const uint32_t mask = (1u << prefixBits) - 1;
  if (value < mask) {
    *w++ = static_cast<char>(high | value);
    return w;
  }
  *w++ = static_cast<char>(high | mask);
  value -= mask;
  while (value >= 128) {
    *w++ = static_cast<char>((value & 0x7f) | 0x80);
    value >>= 7;
  }
  *w++ = static_cast<char>(value);
  return w;
}

// One header field, spelled out: `kind` with a name index of `prefix` bits,
// then the name if the static table does not have it, then the value. Nothing
// is Huffman-coded: the bytes saved are not worth a table lookup per
// character on the way out.
inline void encodeLiteral(std::string& out, uint8_t kind, int prefix, std::string_view lowerName, std::string_view value) {
  const uint32_t index = staticNameIndex(lowerName);
  // The bytes around the strings are put together first and appended in one
  // piece, not a byte at a time.
  char pre[16];
  char* w = pre;
  if (index != 0) {
    w = putInt(w, prefix, kind, index);
  } else {
    *w++ = static_cast<char>(kind);
    w = putInt(w, 7, 0, static_cast<uint32_t>(lowerName.size()));
    out.append(pre, static_cast<size_t>(w - pre));
    out.append(lowerName);
    w = pre;
  }
  w = putInt(w, 7, 0, static_cast<uint32_t>(value.size()));
  out.append(pre, static_cast<size_t>(w - pre));
  out.append(value);
}

// One that is not indexed (6.2.2), or one that must never be (6.2.3) when
// `sensitive`: a credential an intermediary re-encoding the block must not
// put in a table either.
inline void encodeField(std::string& out, std::string_view lowerName, std::string_view value,
                        bool sensitive = false) {
  encodeLiteral(out, sensitive ? 0x10 : 0x00, 4, lowerName, value);
}

// The statuses the static table has, as the one byte each is there; 0 for the
// others.
inline uint8_t staticStatus(int status) {
  switch (status) {
    case 200: return 0x88;
    case 204: return 0x89;
    case 206: return 0x8a;
    case 304: return 0x8b;
    case 400: return 0x8c;
    case 404: return 0x8d;
    case 500: return 0x8e;
    default: return 0;
  }
}

inline void encodeStatus(std::string& out, int status) {
  if (const uint8_t known = staticStatus(status); known != 0) {
    out.push_back(static_cast<char>(known));
    return;
  }
  if (status < 100 || status > 999) status = 500;
  out.push_back(static_cast<char>(0x08));  // literal, name = index 8 (":status")
  out.push_back(static_cast<char>(0x03));
  out.push_back(static_cast<char>('0' + status / 100));
  out.push_back(static_cast<char>('0' + (status / 10) % 10));
  out.push_back(static_cast<char>('0' + status % 10));
}

// ---------------------------------------------------------------------------
// The server's fields
// ---------------------------------------------------------------------------

// A hash that whoever chooses what goes in can do nothing with, for want of
// the key: SipHash (Aumasson and Bernstein, 2012), with kEach rounds for eight
// bytes and kLast at the end. Written from the paper.
template <int kEach, int kLast>
class SipHash {
 public:
  SipHash(uint64_t k0, uint64_t k1)
      : a_(k0 ^ 0x736f6d6570736575), b_(k1 ^ 0x646f72616e646f6d), c_(k0 ^ 0x6c7967656e657261), d_(k1 ^ 0x7465646279746573) {}

  void word(uint64_t w) {
    d_ ^= w;
    for (int i = 0; i < kEach; i++) round();
    a_ ^= w;
  }
  // The bytes of a text whose length has been told: two of the same length
  // give different words. (The last word is the last eight bytes, some of
  // which the one before it may have had.)
  void text(std::string_view s) {
    const char* const p = s.data();
    const size_t n = s.size();
    uint64_t w = 0;
    if (n >= 8) {
      for (size_t i = 0; i + 8 < n; i += 8) {
        std::memcpy(&w, p + i, 8);
        word(w);
      }
      std::memcpy(&w, p + n - 8, 8);
    } else if (n >= 4) {
      uint32_t from, to;
      std::memcpy(&from, p, 4);
      std::memcpy(&to, p + n - 4, 4);
      w = uint64_t{to} << 32 | from;
    } else {
      for (size_t i = 0; i < n; i++) w = w << 8 | static_cast<unsigned char>(p[i]);
    }
    word(w);
  }
  uint64_t value() {
    c_ ^= 0xff;
    for (int i = 0; i < kLast; i++) round();
    return a_ ^ b_ ^ c_ ^ d_;
  }

 private:
  MORO_ALWAYS_INLINE void round() {
    a_ += b_;
    b_ = std::rotl(b_, 13) ^ a_;
    a_ = std::rotl(a_, 32);
    c_ += d_;
    d_ = std::rotl(d_, 16) ^ c_;
    a_ += d_;
    d_ = std::rotl(d_, 21) ^ a_;
    c_ += b_;
    b_ = std::rotl(b_, 17) ^ c_;
    c_ = std::rotl(c_, 32);
  }

  uint64_t a_, b_, c_, d_;
};

// The size of the table, which is what every client allows unless it says
// otherwise (RFC 9113 6.5.2). One that allows less gets every field spelled
// out: nobody asks for a smaller table to have it used.
inline constexpr uint32_t kTableSize = 4096;

// A field as it is told a client for the first time: the literal that also
// puts it in the client's table (6.2.1), what it takes there (4.1), and its
// id. Id 0 is a field that is not to be in the table: `literal` is then one
// of those that stay out.
struct Field {
  uint64_t id = 0;
  uint32_t size = 0;
  std::string literal;
};

// The ids. Those below kHashes are given out one after the other; a content
// length and a status are their own, and a header an application set on one
// response has a hash for one (named()). The key of that is `k0` and `k1`,
// which are to be random.
class FieldBook {
 public:
  static constexpr uint64_t kLengths = uint64_t{1} << 63;
  static constexpr uint64_t kStatuses = uint64_t{1} << 62;
  static constexpr uint64_t kHashes = uint64_t{1} << 61;

  FieldBook(uint64_t k0, uint64_t k1) : k0_(k0), k1_(k1) {}

  // A field of a template, or the date: it will be sent again.
  Field lasting(std::string_view lowerName, std::string_view value) {
    Field f;
    const size_t size = lowerName.size() + value.size() + 32;
    if (size > kTableSize || lowerName == "set-cookie") {
      encodeField(f.literal, lowerName, value, lowerName == "set-cookie");
      return f;
    }
    f.size = static_cast<uint32_t>(size);
    encodeLiteral(f.literal, 0x40, 6, lowerName, value);
    // Two templates that share a field share its id, or it would be in every
    // client's table twice.
    std::string key = keyOf(lowerName, value);
    if (const uint64_t* known = lasting_.find(key)) {
      f.id = *known;
    } else {
      f.id = ++last_;
      // (A bound, for an application that makes templates without end: past
      // it an id is still right, only not shared.)
      if (lasting_.size() < kMaxLasting) lasting_.insert(key, f.id);
    }
    return f;
  }
  // The same for a value that is not coming back once it has gone (the date).
  Field passing(std::string_view lowerName, std::string_view value) {
    Field f;
    f.size = static_cast<uint32_t>(lowerName.size() + value.size() + 32);
    encodeLiteral(f.literal, 0x40, 6, lowerName, value);
    f.id = ++last_;
    return f;
  }

  // The id of a header an application set on one response. Nobody has a list of
  // those: a list has an end, and what is on it depends on what other clients
  // are sent. So two of them can have the same id, and a client be told the one
  // for the other; the chance of that is one in 2^61 for any two, whoever chose
  // them.
  uint64_t named(std::string_view lowerName, std::string_view value) const {
    SipHash<1, 3> h(k0_, k1_);
    h.word(uint64_t{lowerName.size()} << 32 | value.size());
    h.text(lowerName);
    h.text(value);
    return kHashes | (h.value() & (kHashes - 1));
  }

 private:
  static constexpr size_t kMaxLasting = 4096;

  static std::string keyOf(std::string_view name, std::string_view value) {
    std::string key(name);
    key.push_back('\0');  // in neither of them
    key.append(value);
    return key;
  }

  const uint64_t k0_, k1_;
  uint64_t last_ = 0;
  StringMap<uint64_t> lasting_;
};

// ---------------------------------------------------------------------------
// The connection's table
// ---------------------------------------------------------------------------

// What this side knows of the table on the other: which fields are in it, by
// id, and where. Header blocks have to go out in the order they were written
// with it, which they do: a block is appended to the connection's output as
// soon as it is made. (One that has to wait is made of literals, encodeField.)
class Encoder {
 public:
  // The client's SETTINGS_HEADER_TABLE_SIZE. A client that has made its table
  // smaller is owed a word about it before anything else in the next block
  // (RFC 9113 4.3.1, RFC 7541 4.2), and so is one that has made it larger
  // again if that is to be used.
  void peerTable(uint32_t size) {
    const bool on = size >= kTableSize;
    if (on == on_) return;
    on_ = on;
    if (on) {
      toFull_ = true;
    } else {
      table_.reset();
      lastLength_ = -1;
      passing_ = 0;
      toZero_ = true;
      toFull_ = false;
    }
  }

  // Whether fields are given by number. Otherwise the block is literals.
  bool on() const { return on_; }

  // Every block begins here.
  MORO_ALWAYS_INLINE void begin(std::string& out) {
    if (toZero_ || toFull_) [[unlikely]] resized(out);
  }

  MORO_ALWAYS_INLINE void put(std::string& out, const Field& f) {
    if (f.id == 0) [[unlikely]] {
      out.append(f.literal);
      return;
    }
    if (const uint32_t index = find(f.id); index != 0) [[likely]] {
      byIndex(out, index);
      return;
    }
    if (const uint32_t index = search(f.id); index != 0) {
      byIndex(out, index);
      return;
    }
    add(f.id, f.size);
    out.append(f.literal);
  }

  // One that will not last (the date): spelled out the first time and in the
  // table from the second, so that a connection with a response now and then
  // does not fill the table with the seconds they were sent in.
  MORO_ALWAYS_INLINE void putPassing(std::string& out, const Field& f, std::string_view lowerName, std::string_view value) {
    if (f.id == passing_) [[likely]] return put(out, f);
    passing_ = f.id;
    encodeField(out, lowerName, value);
  }

  // A header an application set on this one response: spelled out the first
  // time this client gets it, and in its table from the second, since most of
  // those that change never come again. What decides that is what this client
  // has been sent and nothing else: what a header's value was for somebody else
  // must not show in how it is written here, or one who can have a value put in
  // a response could find out by trying.
  void putSeen(std::string& out, const FieldBook& book, std::string_view lowerName, std::string_view value) {
    const size_t size = lowerName.size() + value.size() + 32;
    if (size > kMaxSeen) return encodeField(out, lowerName, value);
    const uint64_t id = book.named(lowerName, value);
    if (const uint32_t index = find(id); index != 0) return byIndex(out, index);
    if (const uint32_t index = search(id); index != 0) return byIndex(out, index);
    if (!again(id)) return encodeField(out, lowerName, value);
    add(id, static_cast<uint32_t>(size));
    encodeLiteral(out, 0x40, 6, lowerName, value);
  }

  void status(std::string& out, int status) {
    if (const uint8_t known = staticStatus(status); known != 0) [[likely]] {
      out.push_back(static_cast<char>(known));
      return;
    }
    if (status < 100 || status > 999) status = 500;
    const uint64_t id = FieldBook::kStatuses | static_cast<uint64_t>(status);
    if (const uint32_t index = find(id); index != 0) return byIndex(out, index);
    if (const uint32_t index = search(id); index != 0) return byIndex(out, index);
    add(id, 7 + 3 + 32);
    const char literal[5] = {0x48, 0x03, static_cast<char>('0' + status / 100), static_cast<char>('0' + (status / 10) % 10),
                             static_cast<char>('0' + status % 10)};
    out.append(literal, sizeof(literal));
  }

  // Content-Length: in the table when it is there, put there when it is what
  // the response before this one had, and spelled out otherwise. Bodies of one
  // length after another are an API's; of a length each, a file server's.
  MORO_ALWAYS_INLINE void length(std::string& out, uint64_t n, std::string_view digits) {
    const uint64_t id = FieldBook::kLengths | n;
    if (const uint32_t index = find(id); index != 0) return byIndex(out, index);
    const bool again = static_cast<int64_t>(n) == lastLength_;
    if (again) {
      if (const uint32_t index = search(id); index != 0) return byIndex(out, index);
    }
    lastLength_ = static_cast<int64_t>(n);
    char pre[3];
    size_t k = 0;
    if (again) {
      add(id, static_cast<uint32_t>(14 + digits.size() + 32));
      pre[k++] = 0x40 | 28;
    } else {
      pre[k++] = 0x0f;
      pre[k++] = 28 - 15;
    }
    pre[k++] = static_cast<char>(digits.size());
    out.append(pre, k);
    out.append(digits);
  }

  // What it holds in memory, for a connection that has been answered.
  size_t memory() const { return table_ != nullptr ? sizeof(Table) : 0; }

 private:
  static constexpr size_t kSlots = 32;                    // a power of two; where a field is looked for first
  static constexpr size_t kEntries = kTableSize / 32;     // as many as the table can have (4.1), a power of two
  static constexpr size_t kOnce = 64;                     // a power of two
  static constexpr uint32_t kFirstIndex = 62;             // of the newest entry (2.3.3)
  static constexpr size_t kMaxSeen = kTableSize / 2;      // one that would leave less than that for the others is spelled out

  struct Slot {
    uint64_t id = 0;
    uint64_t at = 0;  // which entry it was, counted from the connection's first
  };
  struct Table {
    Slot slots[kSlots];
    uint64_t ids[kEntries];    // of the entries there are, by number
    uint16_t sizes[kEntries];
    uint16_t once[kOnce] = {};  // marks of fields that were spelled out (again)
    uint16_t dice = 1;
    uint64_t count = 0;        // entries ever added
    uint64_t first = 0;        // the oldest that is still there
    uint32_t bytes = 0;

    // 0 or 1, in no order that a response could be in step with (a shift
    // register that comes round after 65,535).
    size_t toss() {
      dice = static_cast<uint16_t>(dice ^ (dice << 7));
      dice = static_cast<uint16_t>(dice ^ (dice >> 9));
      dice = static_cast<uint16_t>(dice ^ (dice << 8));
      return dice & 1;
    }
  };

  // The index of a field in the client's table, 0 when it is not there.
  MORO_ALWAYS_INLINE uint32_t find(uint64_t id) const {
    const Table* t = table_.get();
    if (t == nullptr) return 0;
    const size_t i = id & (kSlots - 1);
    const Slot* s = &t->slots[i];
    if (s->id != id) s = &t->slots[i ^ 1];
    if (s->id != id || s->at < t->first) return 0;
    return kFirstIndex + static_cast<uint32_t>(t->count - 1 - s->at);
  }

  // Whether this client has been given the field with this hash before, as far
  // as that is remembered. (By two bytes. When they are another field's, this
  // one is in the table the first time already, which is no harm.)
  //
  // A mark has two places it can be in, never the same one twice. When others
  // have both, chance decides which of them it takes: by any rule, two fields
  // that come with every response could go on taking theirs from each other for
  // as long as the connection lasts, and neither would ever be in the table.
  bool again(uint64_t h) {
    if (table_ == nullptr) table_ = std::make_unique<Table>();
    Table& t = *table_;
    const size_t at = (h >> 12) % kOnce;
    uint16_t* const place[2] = {&t.once[at], &t.once[at ^ (1 + (h >> 44) % (kOnce - 1))]};
    const uint16_t mark = static_cast<uint16_t>((h ^ (h >> 24) ^ (h >> 48)) | 1);
    if (*place[0] == mark || *place[1] == mark) return true;
    *place[*place[0] == 0 ? 0 : *place[1] == 0 ? 1 : t.toss()] = mark;
    return false;
  }

  static MORO_ALWAYS_INLINE void byIndex(std::string& out, uint32_t index) {
    if (index < 127) [[likely]] {
      out.push_back(static_cast<char>(0x80 | index));
      return;
    }
    char b[6];
    out.append(b, static_cast<size_t>(putInt(b, 7, 0x80, index) - b));
  }

  // The client is about to be given the field with an instruction to add it:
  // what had to go to make room for it there goes here (4.4).
  MORO_NOINLINE void add(uint64_t id, uint32_t size) {
    if (table_ == nullptr) table_ = std::make_unique<Table>();
    Table& t = *table_;
    while (t.bytes + size > kTableSize) t.bytes -= t.sizes[t.first++ & (kEntries - 1)];
    t.ids[t.count & (kEntries - 1)] = id;
    t.sizes[t.count & (kEntries - 1)] = static_cast<uint16_t>(size);
    t.bytes += size;
    slot(t, id, t.count++);
  }

  static void slot(Table& t, uint64_t id, uint64_t at) {
    const size_t i = id & (kSlots - 1);
    Slot& a = t.slots[i];
    Slot& b = t.slots[i ^ 1];
    Slot& s = b.id == id || (a.id != id && b.at < a.at) ? b : a;  // its own, or the older of the two
    s.id = id;
    s.at = at;
  }

  // The same question put to the table itself, for a field that is not where
  // it is looked for first: it is new to the client, or others have its place
  // there. (Told a second time it would be in the table twice, and so would
  // they in turn.)
  MORO_NOINLINE uint32_t search(uint64_t id) {
    Table* t = table_.get();
    if (t == nullptr) return 0;
    for (uint64_t at = t->count; at-- > t->first;) {
      if (t->ids[at & (kEntries - 1)] != id) continue;
      slot(*t, id, at);
      return kFirstIndex + static_cast<uint32_t>(t->count - 1 - at);
    }
    return 0;
  }

  MORO_NOINLINE void resized(std::string& out) {
    if (toZero_) out.push_back(0x20);
    if (toFull_) out.append("\x3f\xe1\x1f", 3);  // 4096
    toZero_ = toFull_ = false;
  }

  std::unique_ptr<Table> table_;
  int64_t lastLength_ = -1;
  uint64_t passing_ = 0;  // the one of these it was given last (putPassing)
  bool on_ = true;
  bool toZero_ = false;  // the client is still to be told that its table is not used
  bool toFull_ = false;  // ...that it is again
};

}  // namespace h2
}  // namespace engine
}  // namespace moro
