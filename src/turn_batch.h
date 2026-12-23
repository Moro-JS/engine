// Serving the sockets of a loop turn in batches (1.4.0; the epoll transport).
//
// A turn has a list of sockets with something to read, and serving one of
// them is three jobs: taking its bytes from the kernel, the request itself
// (the parser, the application's handler, the framing of its response), and
// giving the response to the kernel. The last is the longest: a send runs
// the whole of the network stack's way out, and to a peer on the same host -
// a proxy, a sidecar - the peer's way in and its wake-up as well. The jobs
// have no code in common, and together they are several times what a
// processor's first-level caches hold. Done one after another, socket by
// socket, each starts with the caches full of the other two, once for every
// request.
//
// So the responses of a batch - a part of the turn's sockets - are held as
// their handlers return and sent together once the last socket of the batch
// has been served: the handlers run one after another, and then the sends
// do. The system calls are the same, and so are the bytes and their order on
// every connection.
//
// What it costs is a wait: a response is ready and is not sent. That is what
// this file is about. The wait is bounded in three ways.
//
//  - A batch is at most half of what the turn began with, and at most
//    kMost. (Holding a whole turn's responses was measured in 1.1.10 and
//    lost 3 to 13%: every peer then waits at once, and the server for them.
//    With half of its work still in hand it has something to do while the
//    peers of the first half answer.) A turn of fewer than kLeast sockets is
//    not batched at all: a loop with that little to do has time to spare,
//    and answers each request as soon as it can.
//  - What is held goes once the next socket, taking as long as the last one
//    did, would keep it for longer than kWaitEach for each socket the turn
//    began with, kWaitMost at the most. The clock is read after every socket
//    served. After one that took longer than that by itself, what is held
//    goes at once.
//  - The clock is read between handlers, not during one. A handler that
//    takes longer than the ones before it - a page rendered, a file read
//    synchronously, a garbage collection in the middle of it - is found out
//    when it returns, and what was held when it began has waited all that
//    time. Nothing says in advance which handler that will be, so an account
//    is kept: a batch pays in what holding it saves the requests behind it,
//    and a handler that takes the held responses past their time takes out
//    what they waited for it. While the account is overdrawn turns are
//    served one socket at a time, as they were before there were batches,
//    and pay in as if they had been batched. So over time held responses
//    wait past their time no more than batching saves; an application whose
//    handlers are all long never has one waiting, and a collector's pause
//    every few thousand requests changes nothing.
//    (Over time, and not to the last one: the account may hold kAccountMost,
//    and a debt deeper than kDebtMost, a pause of a third of a second with
//    all sixteen waiting, is not carried further than that.)
//
// No sockets, no clock and no server here: the two classes below are given
// what they need, and test/turn-batch-unit.cpp gives it to them. What is done
// with them is EpollLoop's (server.h, "Batches").
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

namespace moro {
namespace engine {

// When to batch, how many sockets at a time, and when what is held has to go.
// Times are in nanoseconds, of any clock that does not go back.
class TurnBatches {
 public:
  static constexpr size_t kLeast = 16;              // the fewest sockets a turn is batched with
  static constexpr size_t kMost = 16;               // the most sockets in a batch
  static constexpr uint64_t kWaitEach = 2000;       // the wait, for each socket of the turn ...
  static constexpr uint64_t kWaitMost = 100 * 1000; // ... and at the most
  // What a batched response saves the loop, for the account. (Measured: 270
  // to 470 ns a request on an M2, whose first-level instruction cache is six
  // times that of most servers' processors.)
  static constexpr int64_t kSaves = 500;
  // The most the account holds, in nanoseconds waited by one response: what
  // a pause may cost before batching stops for it. 16 responses held up for
  // a millisecond and a quarter.
  static constexpr int64_t kAccountMost = 20 * 1000 * 1000;

  // No turn is batched from here on.
  void turnOff() { least_ = SIZE_MAX; }

  // How many sockets each batch of a turn takes that has `ready` of them to
  // serve; 0 when the turn is to be served a socket at a time. Asked once a
  // turn.
  size_t part(size_t ready) {
    if (ready < least_) return 0;
    if (account_ < 0) {
      payIn(ready, ready);
      return 0;
    }
    const size_t half = ready / 2;
    return half < kMost ? half : kMost;
  }

  // A batch of a turn that began with `ready` sockets starts at `now`.
  void begin(size_t ready, uint64_t now) {
    ready_ = ready;
    wait_ = ready < kWaitMost / kWaitEach ? ready * kWaitEach : kWaitMost;
    at_ = now;
    since_ = 0;
  }

  // A socket of the batch has been served, and it is `now`. `waited`: how
  // many held writes waited for it; `held`: how many are held now. True when
  // they have to go.
  bool served(uint64_t now, size_t waited, size_t held) {
    const uint64_t took = now - at_;
    at_ = now;
    const bool longOne = took > wait_;
    if (waited != 0 && (longOne || (since_ != 0 && now - since_ > wait_))) payOut(waited, took);
    if (held == 0) {
      since_ = 0;
      return false;
    }
    if (since_ == 0) since_ = now;
    return longOne || now - since_ + took > wait_;
  }

  // `count` held writes have been sent.
  void sent(size_t count) {
    since_ = 0;
    payIn(count, ready_);
  }
  // The batch goes on after something other than a service took time (the
  // sending of what was held): the next service begins `now`.
  void resume(uint64_t now) { at_ = now; }

  // The clock as it was last read: after the last socket served.
  uint64_t at() const { return at_; }
  int64_t account() const { return account_; }

 private:
  // Each of `count` responses saved the loop kSaves, and with it the
  // requests that were still to be served: half of the turn, on average.
  void payIn(size_t count, size_t ready) {
    const uint64_t sum = static_cast<uint64_t>(count) * ready * static_cast<uint64_t>(kSaves / 2);
    const uint64_t room = static_cast<uint64_t>(kAccountMost - account_);
    account_ = sum < room ? account_ + static_cast<int64_t>(sum) : kAccountMost;
  }
  void payOut(size_t count, uint64_t took) {
    // (A second is the most one pause is charged for each response: a process
    // stopped in a debugger or a suspended machine is not a slow handler.)
    const uint64_t each = took < 1000000000u ? took : 1000000000u;
    account_ -= static_cast<int64_t>(each) * static_cast<int64_t>(count);
    if (account_ < -kDebtMost) account_ = -kDebtMost;
  }
  // The deepest the account goes: what a turn of 64 sockets, coming round
  // every third of a millisecond, pays back in a second and a half. After
  // that long without batches it is time to look again, whatever happened.
  static constexpr int64_t kDebtMost = 5ll * 1000 * 1000 * 1000;

  int64_t account_ = kAccountMost / 4;
  size_t least_ = kLeast;
  size_t ready_ = 0;
  uint64_t wait_ = 0;
  uint64_t at_ = 0;     // the clock after the last socket served
  uint64_t since_ = 0;  // ... when the oldest write now held was given; 0: none is
};

// Writes that wait to be sent, one behind another in one buffer, at most one
// for each connection. `Conn` is whatever a write is for; the place add()
// gives is kept with it, and is how its write is found again.
template <class Conn>
class HeldWrites {
 public:
  static constexpr size_t kRoom = 64 * 1024;  // for all of them
  // The largest write that is held: one more copy of a few kilobytes costs
  // less than the batch saves, one of a page or two more does not.
  static constexpr size_t kLargest = 8 * 1024;

  struct Piece {
    Conn* to;  // null once it has been taken
    uint32_t at;
    uint32_t len;
  };

  static bool holds(size_t n) { return n != 0 && n <= kLargest; }
  // Whether the largest there can be still goes in. What has been taken
  // gives no room back: that comes with clear(), once everything has been.
  bool roomy() const { return used_ + kLargest <= kRoom; }

  // `p` is kept for `to`. Its place: never 0, which says that it did not go
  // in and is not kept.
  uint32_t add(Conn* to, const char* p, size_t n) {
    if (n > kRoom - used_) return 0;
    if (!room_) room_.reset(new char[kRoom]);
    std::memcpy(room_.get() + used_, p, n);
    pieces_.push_back({to, static_cast<uint32_t>(used_), static_cast<uint32_t>(n)});
    used_ += n;
    waiting_++;
    return static_cast<uint32_t>(pieces_.size());
  }

  // Writes held and not yet taken.
  size_t waiting() const { return waiting_; }
  // Every piece added since the last clear(), taken or not, in order.
  size_t pieces() const { return pieces_.size(); }
  const Piece& piece(size_t i) const { return pieces_[i]; }
  const char* bytes(const Piece& p) const { return room_.get() + p.at; }
  // The write at `place` is taken, to be sent. Its bytes stay where they are
  // until clear().
  Piece take(uint32_t place) {
    const Piece p = pieces_[place - 1];
    pieces_[place - 1].to = nullptr;
    waiting_--;
    return p;
  }
  void clear() {
    pieces_.clear();
    used_ = 0;
    waiting_ = 0;
  }

 private:
  std::unique_ptr<char[]> room_;  // made for the first write that is held
  size_t used_ = 0;
  size_t waiting_ = 0;
  std::vector<Piece> pieces_;
};

}  // namespace engine
}  // namespace moro
