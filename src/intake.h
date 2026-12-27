// What the client of one HTTP/2 or HTTP/3 connection may put upon the server:
// how many frames that cost it nothing, and how much of the bodies it is
// sending at once; and the steps a body's buffer grows in. The two sessions
// (http2.h, http3.h) keep the same rules, and keep them here.
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>

namespace moro {
namespace engine {

// What to reserve for `need` bytes in a string that has room for `room`: a
// power of two, so that a body ends in a buffer of the same size whatever
// pieces it came in, and at least twice what there was.
//
// That last is not only for the sake of growing seldom. libstdc++ takes
// reserve() for a wish and makes it twice what there was whatever it is asked
// for, so that from the size of a first piece it would go on doubling that and
// never come to a power of two. (The other libraries give a few bytes more
// than they are asked for, to a multiple of sixteen. Those are left out of the
// count: twice a little more than a megabyte would be taken for a need of four.)
inline size_t bodyRoom(size_t room, size_t need) {
  return std::bit_ceil(std::max(need, 2 * (room - room % 64)));
}

// The budget for frames that make the server work for nothing. It refills at
// kRate a second up to kBurst; a client that outruns it is told so and
// disconnected.
//
// What a client has reason to send does not draw on it. That is counted, in
// what the server has done for it:
//  - A PING, for each piece of a response the application has written, each
//    stream, and each kPingBytes sent. Clients of gRPC measure the connection
//    with one in every round trip in which something came (on a local network
//    that is thousands a second), and with none when nothing did.
//  - A WINDOW_UPDATE, two for each such piece and each stream (one of them for
//    the connection), and one for each kWindowBytes sent.
//  - A request it gives up, when that is no attack. Opening streams only to
//    reset them gets a client past the number it may have open (CVE-2023-
//    44487). One that was open for kRapidMs has kept its place among those,
//    and so has the time it was given to run out (a deadline of the client's);
//    and a client may give up as many at once as it has let the server answer,
//    kEarned of them at the most (the slower half of requests sent twice).
//
// The pieces are the ones the application gave, not the frames they went out
// in: a client that opens its window a byte at a time gets a frame for each
// byte, and would have earned itself the next.
class Calm {
 public:
  static constexpr uint32_t kBurst = 2000;
  static constexpr uint32_t kRate = 200;       // per second
  static constexpr uint32_t kCostControl = 1;  // PING, SETTINGS, PRIORITY, an empty DATA frame
  static constexpr uint32_t kCostReset = 4;    // a request given up
  static constexpr uint64_t kRapidMs = 100;
  static constexpr uint32_t kEarned = 1000;
  static constexpr uint64_t kPingBytes = 16 * 1024;
  static constexpr uint64_t kWindowBytes = 1024;  // (no client sends them more often than once per four kilobytes it takes in)
  static constexpr uint64_t kWindowFree = 16;     // before any stream or DATA: a client opens its connection window with one

  // False: the budget is spent.
  bool spend(uint32_t cost, uint64_t now) {
    if (now > at_) {
      const uint64_t gained = (now - at_) * kRate / 1000;
      if (gained > 0) {
        left_ = static_cast<uint32_t>(std::min<uint64_t>(kBurst, left_ + gained));
        at_ = now;
      }
    }
    if (left_ < cost) return false;
    left_ -= cost;
    return true;
  }

  // The application wrote a piece of a response; and one is complete.
  void wrote() { written_++; }
  void answered() {
    if (earned_ < kEarned) earned_++;
  }

  // The client gives up a request it opened at `since`.
  bool gaveUp(uint64_t since, uint64_t now) {
    if (now >= since + kRapidMs) return true;
    if (earned_ != 0) {
      earned_--;
      return true;
    }
    return spend(kCostReset, now);
  }
  // ...or resets a stream that is over already, which it does once for each
  // that ended before it had ended its side.
  bool resetLate(uint64_t streams, uint64_t now) { return late_ < streams ? (late_++, true) : spend(kCostControl, now); }

  // `streams`: how many it has opened. `sent`: the DATA bytes it was sent.
  bool ping(uint64_t streams, uint64_t sent, uint64_t now) {
    return pings_ < written_ + streams + sent / kPingBytes ? (pings_++, true) : spend(kCostControl, now);
  }
  bool windowUpdate(uint64_t streams, uint64_t sent, uint64_t now) {
    return windows_ < kWindowFree + 2 * (written_ + streams) + sent / kWindowBytes ? (windows_++, true) : spend(kCostControl, now);
  }

 private:
  uint32_t left_ = kBurst;
  uint32_t earned_ = 0;
  uint64_t at_ = 0;
  uint64_t written_ = 0;
  // Taken free of charge.
  uint64_t pings_ = 0;
  uint64_t windows_ = 0;
  uint64_t late_ = 0;
};

// The bodies that are arriving on a connection, and which of them the client
// may send more of.
//
// A client is given back what it has used of a stream's window as its bytes
// arrive. Left at that, one that sends many long bodies side by side sends a
// part of each and completes none: at the bound of what a connection may have
// waiting (`bound`) no more is taken, nothing of what is there is of use to
// anybody, and some have to be given up for the others to go on. So what has
// been promised is added up: what the windows still let in, on all the streams
// together, and what is there already. A stream is given more while that
// leaves room for a whole body beside it (`longest`). Past that point only one
// is, until it is whole - which is what the room was left for - and then the
// next, in the order they were opened.
//
// (The windows the streams begin with are not held back. With so many streams
// that those alone are more than the bound, what is left is to give some up:
// the sessions' shedBuffered().)
class Turns {
 public:
  Turns(uint64_t window, size_t bound, size_t longest) : window_(window), room_(bound - std::min(bound, longest)) {}

  // A stream has a body to come; it is all there, or no more of it is wanted:
  // `used` is what it had used of its window and not been given back.
  void began() { streams_++; }
  void ended(int64_t id, uint64_t used) {
    streams_--;
    used_ -= used;
    eased_ = true;
    pass(id);
  }
  // Bytes of one arrived.
  void came(int64_t id, uint64_t n, uint64_t now) {
    used_ += n;
    if (id == turn_) heard_ = now;
  }
  // Whether stream `id` is given `due` bytes back now, with `waiting` bytes of
  // unfinished bodies there. (Counted as given when it is.)
  bool give(int64_t id, uint64_t due, size_t waiting, uint64_t now) {
    if (streams_ * window_ - used_ + waiting + due > room_ && turn_ != id) {
      // One that has stopped sending does not keep the others waiting.
      if (turn_ != kNobody && now < heard_ + kTurnMs) {
        waiting_ = true;
        return false;
      }
      turn_ = id;
      heard_ = now;
    }
    used_ -= due;
    return true;
  }
  // The stream's turn is over: one of the messages it consists of is whole.
  void pass(int64_t id) {
    if (turn_ != id) return;
    turn_ = kNobody;
    eased_ = true;
  }
  // Something there was has gone.
  void eased() { eased_ = true; }

  // Whether the streams that were not given more are to be looked at again
  // (each with give()): something has changed, or time has passed (`late`).
  bool again(bool late = false) {
    if (!waiting_ || !(eased_ || late)) return false;
    waiting_ = eased_ = false;
    return true;
  }
  bool waiting() const { return waiting_; }

 private:
  static constexpr int64_t kNobody = -1;
  static constexpr uint64_t kTurnMs = 1000;

  const uint64_t window_;
  const uint64_t room_;
  uint64_t streams_ = 0;  // with a body to come
  uint64_t used_ = 0;     // of their windows
  int64_t turn_ = kNobody;
  uint64_t heard_ = 0;    // when the stream whose turn it is last sent something
  bool waiting_ = false;  // a stream was not given more
  bool eased_ = false;
};

}  // namespace engine
}  // namespace moro
