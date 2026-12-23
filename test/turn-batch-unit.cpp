// When a loop turn is served in batches and for how long a write may be held
// (src/turn_batch.h), with a clock the test turns, and the buffer the held
// writes wait in. What the server does with the two is tested over sockets in
// test/turn-batches.test.mjs.
#include <cstdio>
#include <string>
#include <vector>

#include "../src/turn_batch.h"

using moro::engine::HeldWrites;
using moro::engine::TurnBatches;

static int failures = 0;
static int checks = 0;
#define CHECK(cond)                                               \
  do {                                                            \
    checks++;                                                     \
    if (!(cond)) {                                                \
      std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      failures++;                                                 \
    }                                                             \
  } while (0)

static constexpr uint64_t us = 1000;
static constexpr uint64_t ms = 1000 * us;

// A turn of `ready` sockets on a clock of its own, the way
// EpollLoop::serveBatches goes through one: `cost(i)` is what serving socket
// i takes, every service holds one write, and sending one takes 4 us.
struct Turn {
  uint64_t longest = 0;   // the longest any write was held
  uint64_t waited = 0;    // all waits, summed
  size_t batches = 0, early = 0, largest = 0;
};
template <class Cost>
static Turn serve(TurnBatches& b, uint64_t& now, size_t ready, Cost cost) {
  Turn t;
  const size_t part = b.part(ready);
  if (part == 0) {
    for (size_t i = 0; i < ready; i++) now += cost(i) + 4 * us;
    return t;
  }
  std::vector<uint64_t> held;
  const auto send = [&] {
    for (uint64_t at : held) {
      now += 4 * us;
      t.waited += now - at;
      if (now - at > t.longest) t.longest = now - at;
    }
    if (held.size() > t.largest) t.largest = held.size();
    b.sent(held.size());
    held.clear();
  };
  for (size_t i = 0; i < ready;) {
    const size_t end = ready - i < part ? ready : i + part;
    b.begin(ready, now);
    t.batches++;
    for (; i < end; i++) {
      const size_t before = held.size();
      now += cost(i);
      held.push_back(now);
      if (b.served(now, before, held.size())) {
        t.early++;
        send();
        b.resume(now);
      }
    }
    send();
  }
  return t;
}

static void sizes() {
  TurnBatches b;
  CHECK(b.part(0) == 0);
  CHECK(b.part(1) == 0);
  CHECK(b.part(TurnBatches::kLeast - 1) == 0);
  CHECK(b.part(TurnBatches::kLeast) == TurnBatches::kLeast / 2);
  CHECK(b.part(20) == 10);
  CHECK(b.part(31) == 15);
  CHECK(b.part(32) == TurnBatches::kMost);
  CHECK(b.part(5000) == TurnBatches::kMost);
  for (size_t n = TurnBatches::kLeast; n < 3000; n++) CHECK(b.part(n) <= n / 2 && b.part(n) != 0);
  b.turnOff();
  CHECK(b.part(16) == 0);
  CHECK(b.part(100000) == 0);
}

// Handlers that take a microsecond: whole batches, nothing sent early.
static void fast() {
  TurnBatches b;
  uint64_t now = 5 * ms;
  const Turn t = serve(b, now, 64, [](size_t) { return us; });
  CHECK(t.batches == 4);
  CHECK(t.early == 0);
  CHECK(t.largest == 16);
}

// The wait: two microseconds for each socket of the turn, a tenth of a
// millisecond at the most.
static void waits() {
  for (size_t ready : {16, 24, 40, 64, 300}) {
    const uint64_t bound = ready * 2 * us < 100 * us ? ready * 2 * us : 100 * us;
    for (uint64_t service : {us, 3 * us, 9 * us, 20 * us, 31 * us, 49 * us, 99 * us}) {
      TurnBatches b;
      uint64_t now = 0;
      const Turn t = serve(b, now, ready, [&](size_t) { return service; });
      // (the sends of a batch follow one another: the last is behind the first)
      CHECK(t.longest <= bound + t.largest * 4 * us);
      // What fits is held: three services of a third of the wait are.
      if (service * 3 <= bound && ready >= 24) CHECK(t.largest >= 3);
    }
    // A socket that takes longer than the ones before it: what is held waits
    // for it, and then goes.
    TurnBatches b;
    uint64_t now = 0;
    const Turn t = serve(b, now, ready, [&](size_t i) { return i % 7 == 6 ? bound - us : us; });
    CHECK(t.longest <= bound + 6 * us + t.largest * 4 * us);
  }
}

// What waited past its time is charged for, whether or not the service that
// took it there was a long one.
static void late() {
  TurnBatches b;
  uint64_t now = 0;
  b.begin(50, now);  // 100 us at the most
  for (size_t i = 0; i < 14; i++) {
    now += 5 * us;
    CHECK(!b.served(now, i, i + 1));
  }
  const int64_t before = b.account();
  now += 99 * us;  // not long, for all that is known of it
  CHECK(b.served(now, 14, 15));
  CHECK(b.account() == before - static_cast<int64_t>(14 * 99 * us));
  // The same service with nothing waiting costs nothing, and neither does one
  // that what was held had time for.
  b.sent(15);
  const int64_t then = b.account();
  b.begin(50, now);
  now += 99 * us;
  CHECK(!b.served(now, 0, 0));
  now += 20 * us;
  CHECK(!b.served(now, 0, 1));
  now += 79 * us;
  CHECK(b.served(now, 1, 2));
  CHECK(b.account() == then);
}

// A handler that takes longer than anything may be held for: its response
// goes at once, and with every handler like it none ever waits for another.
static void slow() {
  TurnBatches b;
  uint64_t now = 0;
  const int64_t account = b.account();
  for (int turn = 0; turn < 20; turn++) {
    const Turn t = serve(b, now, 32, [](size_t) { return 300 * us; });
    CHECK(t.largest <= 1);
    CHECK(t.longest <= 4 * us);
  }
  CHECK(b.account() >= account);  // nothing waited, nothing was charged
}

// Fast handlers with a slow one among them now and then: what the held
// responses waited for the slow ones, over any length of time, is at most
// what the account started with and was paid.
static void account() {
  for (uint64_t each : {200 * us, 2 * ms, 50 * ms}) {
    for (size_t every : {2, 7, 100, 3000}) {
      TurnBatches b;
      uint64_t now = 0;
      size_t served = 0;
      uint64_t lost = 0, turns = 0, batched = 0;
      const size_t ready = 40;
      for (int turn = 0; turn < 4000; turn++) {
        const size_t part = b.part(ready);
        turns++;
        if (part == 0) {
          served += ready;
          continue;
        }
        batched++;
        size_t held = 0;
        for (size_t i = 0; i < ready;) {
          const size_t end = ready - i < part ? ready : i + part;
          b.begin(ready, now);
          for (; i < end; i++) {
            const bool isSlow = ++served % every == 0;
            now += isSlow ? each : us;
            if (isSlow) lost += held * each;
            if (b.served(now, held, held + 1)) {
              b.sent(held + 1);
              held = 0;
              b.resume(now);
            } else {
              held++;
            }
          }
          b.sent(held);
          held = 0;
        }
      }
      // Every response served, in batches or while the account was
      // overdrawn, pays in at most kSaves / 2 for each of the turn's sockets.
      const uint64_t paid = served * ready * (TurnBatches::kSaves / 2);
      // The charge that overdraws it is the last before batching stops: one
      // long handler, with a full batch waiting for it.
      const uint64_t most = paid + TurnBatches::kAccountMost + TurnBatches::kMost * each;
      CHECK(lost <= most);
      if (every == 2) CHECK(batched < turns);            // mostly slow: hardly ever batched
      if (every == 3000 && each == 200 * us) CHECK(batched == turns);  // a pause now and then changes nothing
    }
  }
}

// Overdrawn, and back: turns are served one by one until what batching would
// have saved has covered it.
static void overdrawn() {
  TurnBatches b;
  uint64_t now = 0;
  b.begin(64, now);
  now += us;
  CHECK(!b.served(now, 0, 1));
  now += us;
  CHECK(!b.served(now, 1, 2));
  now += 200 * ms;  // with two held
  CHECK(b.served(now, 2, 3));
  CHECK(b.account() < 0);
  b.sent(3);
  size_t turns = 0;
  while (b.part(64) == 0) {
    turns++;
    CHECK(turns < 100000);
    if (turns >= 100000) break;
  }
  // 400 ms of one response's waiting, at 64 x 64 x 250 ns a turn.
  CHECK(turns > 300 && turns < 500);
  CHECK(b.part(64) == 16);
  // However long a process was stopped for, it is not for ever.
  b.begin(64, now);
  now += us;
  (void)b.served(now, 0, 16);
  now += 3600ull * 1000 * ms;
  CHECK(b.served(now, 16, 17));
  turns = 0;
  while (b.part(64) == 0 && turns < 100000) turns++;
  CHECK(turns < 6000);
}

// A clock that stands still, or a first service with nothing held before it.
static void edges() {
  TurnBatches b;
  b.begin(16, 1000);
  CHECK(!b.served(1000, 0, 0));
  CHECK(!b.served(1000, 0, 1));
  CHECK(!b.served(1000, 1, 2));
  const int64_t before = b.account();
  b.sent(0);
  CHECK(b.account() == before);
  // A long service that answered nothing, with nothing held: nothing to send.
  b.begin(16, 1000);
  CHECK(!b.served(1000 + 50 * ms, 0, 0));
  CHECK(b.account() == before);
}

struct Conn {
  std::string got;
  uint32_t place = 0;
};
static void put(HeldWrites<Conn>& w, Conn& c, const std::string& bytes) {
  c.place = w.add(&c, bytes.data(), bytes.size());
  CHECK(c.place != 0);
}
static void take(HeldWrites<Conn>& w, Conn& c) {
  const HeldWrites<Conn>::Piece p = w.take(c.place);
  CHECK(p.to == &c);
  c.place = 0;
  c.got.append(w.bytes(p), p.len);
}
static void drain(HeldWrites<Conn>& w) {
  for (size_t i = 0; i < w.pieces(); i++) {
    if (Conn* c = w.piece(i).to) take(w, *c);
  }
  w.clear();
}

static void held() {
  HeldWrites<Conn> w;
  CHECK(!w.holds(0));
  CHECK(w.holds(1));
  CHECK(w.holds(w.kLargest));
  CHECK(!w.holds(w.kLargest + 1));
  CHECK(w.roomy());

  Conn a, b, c;
  put(w, a, "one");
  put(w, b, "two");
  put(w, c, "three");
  CHECK(w.pieces() == 3 && w.waiting() == 3);
  // One is taken out of its turn, and not met again; the others are as they
  // were.
  take(w, b);
  CHECK(b.got == "two");
  CHECK(w.pieces() == 3 && w.waiting() == 2 && w.piece(1).to == nullptr);
  // ... and its connection may have another after that.
  put(w, b, "four");
  CHECK(w.pieces() == 4 && w.waiting() == 3);
  drain(w);
  CHECK(a.got == "one" && b.got == "twofour" && c.got == "three");
  CHECK(w.waiting() == 0 && w.pieces() == 0 && w.roomy());

  // Filled to the last byte, and used again.
  Conn many[w.kRoom / w.kLargest];
  for (int round = 0; round < 3; round++) {
    size_t n = 0;
    while (w.roomy()) {
      put(w, many[n], std::string(w.kLargest, static_cast<char>('a' + n)));
      n++;
    }
    CHECK(n == w.kRoom / w.kLargest);
    drain(w);
  }
  for (size_t n = 0; n < w.kRoom / w.kLargest; n++) CHECK(many[n].got == std::string(3 * w.kLargest, static_cast<char>('a' + n)));
  // Whatever the sizes, room for the largest is room for any.
  Conn d;
  size_t sum = 0;
  for (size_t n = 1; w.roomy(); n = n * 3 % 8191 + 1) {
    CHECK(sum + n <= w.kRoom);
    put(w, d, std::string(n, 'd'));
    sum += n;
  }
  CHECK(sum + w.kLargest > w.kRoom && sum <= w.kRoom);
}

int main() {
  sizes();
  fast();
  waits();
  late();
  slow();
  account();
  overdrawn();
  edges();
  held();
  if (failures) {
    std::printf("%d of %d checks failed\n", failures, checks);
    return 1;
  }
  std::printf("turn-batch: %d checks passed\n", checks);
  return 0;
}
