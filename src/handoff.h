// Connections handed from one thread's server to another's (1.3.0).
//
// Servers that listen on the same address with reusePort, one per thread,
// share its connections as the kernel deals them out: by a hash of the
// peer's address and port, once, when the connection is made. That spreads
// connections evenly and says nothing about the work they bring. A proxy
// that keeps a pool of eight connections to a server of thirty-two threads
// has all its requests on eight threads at best, and on fewer whenever the
// hash puts two on one; the clients of a rolling restart all reconnect in
// the same second and stay where they landed; and one busy caller among a
// thousand quiet ones has its thread to itself only by luck. The thread
// that got the work runs flat out, its requests wait on one another, and
// the threads beside it have nothing to do.
//
// So the servers of one address keep each other told how much they have to
// do, and a thread that is busy while others are not hands some of its
// connections over. What is handed over is the descriptor of a connection
// at rest - plain HTTP/1.1, between requests, nothing read and unanswered,
// nothing written and unsent - which is the whole of such a connection:
// the thread that takes it makes a connection of it as it would of one it
// had accepted, and the next request is read there. Nothing an application
// can see belongs to a connection between requests (the engine gives JS
// request ids, never a connection), and any connection of the address
// could have been dealt to any of its threads in the first place.
//
// This file is the part every thread sees: the group of an address, each
// member's last word on its load, and each member's inbox. Everything else
// is the owner's and stays on its thread (Server, "Handing connections
// over"). The only locks in the engine are here, and none is taken on the
// way of a request: a thread takes its group's when it joins, leaves, or is
// busy enough to look at the others (ten times a second at most), and a
// member's when a descriptor is put in or taken out.
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#if !defined(_WIN32)

#include <uv.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace moro {
namespace handoff {

// A connection on its way to another server: its descriptor, and what its
// giver had read from it by then and handed to nobody. (Only io_uring reads
// before it is asked to: Server::uringHandDone.)
struct Parcel {
  int fd;
  std::string read;
};

// One server of a group, as the others see it.
struct Member {
  // What the owner said of itself at the end of its last interval. Read by
  // the others without the lock: each figure stands on its own, and one that
  // is an interval old changes nothing a later look does not put right.
  std::atomic<uint32_t> active{0};  // connections something was read from in that interval
  std::atomic<uint32_t> busy{0};    // the part of the interval its loop was not waiting, in 1024ths
  std::atomic<uint32_t> room{UINT32_MAX};  // connections it would still take (maxConnections)
  std::atomic<uint64_t> stamp{0};   // when it said so, in milliseconds of uv_hrtime

  // Descriptors handed to the owner and not yet taken, and the handle that
  // wakes its loop for them. `open` is cleared by the owner, under the lock,
  // before it closes the handle: whoever holds the lock and finds it set may
  // send. `takesRead`: the owner has a place for what was read already.
  std::mutex lock;
  std::vector<Parcel> inbox;
  bool open = false;
  bool takesRead = false;
  uv_async_t wake;
};

// The servers of one address.
struct Group {
  std::mutex lock;
  std::vector<std::shared_ptr<Member>> members;
};

struct Hub {
  std::mutex lock;
  std::unordered_map<std::string, std::shared_ptr<Group>> groups;
};
inline Hub& hub() {
  static Hub* h = new Hub();  // never destroyed: a thread may leave after main() has returned
  return *h;
}

// Whether servers hand connections over at all in this process:
// MORO_ENGINE_HANDOFF=0 turns it off for every server, whatever its options
// say.
inline bool allowed() {
  static const bool on = [] {
    const char* e = getenv("MORO_ENGINE_HANDOFF");
    return !(e && (e[0] == '0' || e[0] == 'n' || e[0] == 'N' || e[0] == 'f' || e[0] == 'F'));
  }();
  return on;
}

inline std::shared_ptr<Group> join(const std::string& key, const std::shared_ptr<Member>& me) {
  std::shared_ptr<Group> g;
  {
    Hub& h = hub();
    std::lock_guard<std::mutex> hold(h.lock);
    std::shared_ptr<Group>& slot = h.groups[key];
    if (!slot) slot = std::make_shared<Group>();
    g = slot;
    // Under the hub's lock, so that a group found here cannot be dropped by
    // its last member leaving before this one is in it.
    std::lock_guard<std::mutex> in(g->lock);
    g->members.push_back(me);
  }
  return g;
}

inline void leave(const std::string& key, const std::shared_ptr<Group>& g, const std::shared_ptr<Member>& me) {
  Hub& h = hub();
  std::lock_guard<std::mutex> hold(h.lock);
  std::lock_guard<std::mutex> in(g->lock);
  for (size_t i = 0; i < g->members.size(); i++) {
    if (g->members[i] == me) {
      g->members[i] = g->members.back();
      g->members.pop_back();
      break;
    }
  }
  if (g->members.empty()) {
    auto it = h.groups.find(key);
    if (it != h.groups.end() && it->second == g) h.groups.erase(it);
  }
}

// Hands `fd` to a member, with `read` if something was read from it. False
// when its owner has stopped taking, or has no place for that: both are still
// the caller's.
inline bool post(Member& to, int fd, std::string* read = nullptr) {
  std::lock_guard<std::mutex> hold(to.lock);
  if (!to.open || (read != nullptr && !to.takesRead)) return false;
  to.inbox.push_back(Parcel{fd, read != nullptr ? std::move(*read) : std::string()});
  uv_async_send(&to.wake);
  return true;
}

}  // namespace handoff
}  // namespace moro

#endif  // !_WIN32
