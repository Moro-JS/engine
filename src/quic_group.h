// The QUIC endpoints of one address, one per thread, as the others see them.
//
// A TCP connection has a socket of its own, so whichever thread accepted it
// gets every byte of it. QUIC connections share the socket of their port, and
// with one such socket per thread (reusePort) the kernel picks which of them
// a datagram goes to by a hash of the addresses and ports on it. That is the
// same thread every time for as long as the client keeps its address - and
// another one the moment it does not, which is what QUIC was made to survive:
// a phone that changes networks, a NAT that gives the client a new port after
// a quiet minute. The datagram then arrives at a thread that has never heard
// of the connection.
//
// So a connection id says whose it is. Every id an endpoint gives out carries
// its slot, and a datagram with another endpoint's slot on it is handed to
// that endpoint. The same path lets a new connection be given to the thread
// that has fewest: the kernel's hash deals out sixty-four connections to
// sixty-four threads like dice, and a third of the threads get none.
//
// This is the part every thread sees. Nothing is locked on the way of a
// datagram that arrived where it belongs. Within one process: the processes of
// a cluster share a port the same way and nothing else, so there a client that
// changes its address may reach one that does not know it, and has to connect
// again.
//
// Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <uv.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "udp_socket.h"

namespace moro {
namespace engine {
namespace quic {

// Datagrams of one peer on their way to the endpoint they belong to.
struct Parcel {
  UdpAddr peer;
  UdpAddr local;
  uint8_t ecn = 0;
  // The first of a connection that was given to this endpoint: it has been
  // counted there already (Member::conns).
  bool placed = false;
  size_t segment = 0;
  std::string data;
};

struct Member {
  uint16_t slot = 0;
  // Connections it has or has been given: what a new one is placed by.
  std::atomic<uint32_t> conns{0};
  // Whether it takes new ones; and whether it is closed, and has none left.
  std::atomic<bool> taking{false};
  std::atomic<bool> gone{false};
  // Parcels for it, and the handle that wakes its loop for them. `open` is
  // cleared by the owner, under the lock, before it closes the handle.
  std::mutex lock;
  std::vector<Parcel> inbox;
  size_t inboxBytes = 0;
  bool open = false;
  uv_async_t wake;
};

struct Group {
  std::mutex lock;
  std::vector<std::shared_ptr<Member>> members;
  std::atomic<uint32_t> version{0};  // changes whenever `members` does
  // What tokens are sealed with and stateless resets derived from: random,
  // and nobody else's. A stateless reset ends a connection, so the token in it
  // must not be had by asking somebody who does not have that connection (RFC
  // 9000 21.11): a server at another port or on another host that made the same
  // tokens - from the certificate's key, say, which a whole fleet shares -
  // would give it to anyone who sent it a packet with that connection's id.
  // The endpoints of one group can share it because a packet always finds the
  // one its connection is at.
  uint8_t secret[32] = {};
};

struct Hub {
  // QUIC connections of the process, and how many of them are handshakes of
  // clients that have not shown that they are at their address.
  std::atomic<uint32_t> conns{0};
  std::atomic<uint32_t> unproven{0};
  std::mutex lock;
  std::unordered_map<std::string, std::shared_ptr<Group>> groups;
  std::vector<bool> slots;
};
inline Hub& hub() {
  static Hub* h = new Hub();  // never destroyed: a thread may leave after main() has returned
  return *h;
}

// Puts `me` in the group of an address and gives it a slot no other endpoint
// of the process has. Null when there is no slot left. `random` makes a new
// group's secret.
inline std::shared_ptr<Group> join(const std::string& key, const std::shared_ptr<Member>& me, bool (*random)(uint8_t*, size_t)) {
  Hub& h = hub();
  std::lock_guard<std::mutex> hold(h.lock);
  size_t slot = 0;
  while (slot < h.slots.size() && h.slots[slot]) slot++;
  if (slot > UINT16_MAX) return nullptr;
  std::shared_ptr<Group>& g = h.groups[key];
  if (!g) {
    g = std::make_shared<Group>();
    if (!random(g->secret, sizeof(g->secret))) {
      h.groups.erase(key);
      return nullptr;
    }
  }
  if (slot == h.slots.size()) h.slots.push_back(true);
  else h.slots[slot] = true;
  me->slot = static_cast<uint16_t>(slot);
  std::lock_guard<std::mutex> in(g->lock);
  g->members.push_back(me);
  g->version.fetch_add(1, std::memory_order_release);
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
  g->version.fetch_add(1, std::memory_order_release);
  h.slots[me->slot] = false;
  if (g->members.empty()) {
    auto it = h.groups.find(key);
    if (it != h.groups.end() && it->second == g) h.groups.erase(it);
  }
}

// Hands parcels to a member. False when it has stopped taking them. An
// endpoint that does not get to its parcels loses the ones past these bounds,
// as a socket whose buffer is full does.
inline constexpr size_t kMaxInbox = 1024;
inline constexpr size_t kMaxInboxBytes = 4u << 20;
inline bool post(Member& to, std::vector<Parcel>& parcels) {
  std::lock_guard<std::mutex> hold(to.lock);
  if (!to.open) return false;
  const bool wake = to.inbox.empty();
  for (Parcel& p : parcels) {
    if (to.inbox.size() >= kMaxInbox || to.inboxBytes + p.data.size() > kMaxInboxBytes) {
      if (p.placed) to.conns.fetch_sub(1, std::memory_order_relaxed);
      continue;
    }
    to.inboxBytes += p.data.size();
    to.inbox.push_back(std::move(p));
  }
  if (wake) uv_async_send(&to.wake);
  return true;
}

}  // namespace quic
}  // namespace engine
}  // namespace moro
