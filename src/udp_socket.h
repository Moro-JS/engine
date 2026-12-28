// A UDP socket on a libuv loop, for QUIC (quic.h): datagrams in and out in as
// few system calls as the platform has a way to.
//
// Linux: the engine's own non-blocking socket, watched by a libuv poll
// handle. One recvmmsg() brings up to kBatch receives, and with UDP_GRO each
// of those can be a train of datagrams from one peer, put together by the
// kernel. One sendmsg() with UDP_SEGMENT sends a train the other way. A QUIC
// server spends more of its time in these calls than in anything else it does
// when it makes one per datagram.
// Elsewhere: libuv's uv_udp_t, a datagram at a time.
//
// It carries what QUIC needs to know of a datagram and an ordinary socket
// does not say: which of the machine's addresses it was sent to (a reply has
// to come from there, and a socket bound to every address would pick one by
// itself) and its ECN mark.
//
// No QUIC, no V8. Original-code policy applies (CONTRIBUTING.md).

#pragma once

#include <uv.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#if defined(__APPLE__) && !defined(IPV6_DONTFRAG)
#define IPV6_DONTFRAG 62  // (netinet6/in6.h has it for those who ask for RFC 3542 before anything includes it)
#endif
#if defined(__linux__)
#include <netinet/ip.h>
#include <netinet/udp.h>
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#endif

namespace moro {
namespace engine {

// An IPv4 or IPv6 address with its port.
struct UdpAddr {
  union {
    sockaddr sa;
    sockaddr_in in4;
    sockaddr_in6 in6;
  };
  uint32_t len = 0;

  UdpAddr() { std::memset(&in6, 0, sizeof(in6)); }
  void set(const sockaddr* from) {
    len = from->sa_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    std::memcpy(&in6, from, len);
  }
  bool v6() const { return sa.sa_family == AF_INET6; }
  bool mapped() const {  // an IPv4 peer on an IPv6 socket, ::ffff:a.b.c.d
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return v6() && std::memcmp(&in6.sin6_addr, prefix, 12) == 0;
  }
  bool wildcard() const {
    static const uint8_t none[16] = {};
    return v6() ? std::memcmp(&in6.sin6_addr, none, 16) == 0 : in4.sin_addr.s_addr == 0;
  }
  int port() const {
    uint8_t b[2];
    std::memcpy(b, v6() ? &in6.sin6_port : &in4.sin_port, 2);
    return b[0] << 8 | b[1];
  }
};

// A port number that nobody has on `addr`, on TCP or on UDP: for a server that
// is on both and was told to take any (port 0). The system gives out numbers
// for one of them at a time, and the one it gives for TCP may be some client's
// on UDP. Or it may be nobody's to have: Windows sets aside a hundred UDP ports
// in a row for its virtual networks, and gives out numbers in order, so that one
// attempt after the other can end there. So the two take turns in being asked.
// Found by binding both and letting go; 0 when that keeps failing.
inline uint16_t portFreeOnBoth(const sockaddr* addr) {
#if defined(_WIN32)
  using Fd = SOCKET;
  constexpr Fd none = INVALID_SOCKET;
  const auto drop = [](Fd s) { ::closesocket(s); };
#else
  using Fd = int;
  constexpr Fd none = -1;
  const auto drop = [](Fd s) { ::close(s); };
#endif
#if defined(MORO_ENGINE_TEST_FAULTS)
  if (std::getenv("MORO_ENGINE_TEST_NO_COMMON_PORT")) return 0;
#endif
  UdpAddr at;
  const auto take = [&](int type) {
    const Fd s = ::socket(addr->sa_family, type, 0);
    if (s == none) return none;
#if defined(_WIN32)
    // Otherwise a socket on every address gets a number that another one has on
    // one of them, and what is sent there is the other's. (And every address is
    // those of IPv4 as well, as it is for the server.)
    const int on = 1, off = 0;
    ::setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&on), sizeof(on));
    if (addr->sa_family == AF_INET6) ::setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&off), sizeof(off));
#endif
    if (::bind(s, &at.sa, at.len) == 0) return s;
    drop(s);
    return none;
  };
  for (int attempt = 0; attempt < 64; attempt++) {
    at.set(addr);
    const bool tcpFirst = attempt % 2 == 0;
    const Fd one = take(tcpFirst ? SOCK_STREAM : SOCK_DGRAM);
    if (one == none) continue;
    socklen_t len = sizeof(at.in6);
    Fd other = none;
    if (::getsockname(one, &at.sa, &len) == 0) other = take(tcpFirst ? SOCK_DGRAM : SOCK_STREAM);
    drop(one);
    if (other == none) continue;
    drop(other);
    return at.v6() ? at.in6.sin6_port : at.in4.sin_port;  // (in network order, as it goes back in)
  }
  return 0;
}

class UdpSocket {
 public:
  struct Host {
    void* user = nullptr;
    // One receive: `size` bytes that are datagrams of `segment` bytes each, the
    // last of them possibly shorter. The memory is the socket's and is good
    // for the call.
    void (*datagrams)(void* user, const uint8_t* data, size_t size, size_t segment, uint8_t ecn,
                      const UdpAddr& peer, const UdpAddr& local) = nullptr;
    // What was there to read has been read (for this turn of the loop).
    void (*readDone)(void* user) = nullptr;
    // A send that could not be made has been made: there is room again.
    void (*writable)(void* user) = nullptr;
    // close() is complete: the socket may be freed.
    void (*closed)(void* user) = nullptr;
  };

  // The most one send can carry: what fits in an IPv4 datagram, and as many
  // segments as every kernel that has UDP_SEGMENT takes.
  static constexpr size_t kMaxSend = 65535 - 20 - 8;
  static constexpr size_t kMaxSegments = 64;

  UdpSocket() = default;
  UdpSocket(const UdpSocket&) = delete;
  UdpSocket& operator=(const UdpSocket&) = delete;

  ~UdpSocket() { drop(); }

  // Takes the port: a socket, set up and bound, with nothing on a loop yet. A
  // server that is on TCP as well does this first, so that a port it cannot
  // have on UDP is found out before anybody can connect. 0, or a libuv error
  // code. Followed by open(), or by drop() - or by nothing, and the port is
  // given back with the object. `buffer`: what is asked for as the kernel's
  // receive and send buffers (the system's limit decides what is given).
  int claim(const sockaddr* addr, bool reusePort, size_t buffer) {
    bound_.set(addr);
    anyAddress_ = bound_.wildcard();
    const int family = addr->sa_family;
#if defined(__linux__)
    fd_ = ::socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
#else
    fd_ = ::socket(family, SOCK_DGRAM, 0);
#endif
    if (fd_ == kNone) return lastError();
#if !defined(__linux__) && !defined(_WIN32)
    ::fcntl(fd_, F_SETFD, FD_CLOEXEC);
#endif
    const int on = 1;
#if !defined(_WIN32)
    if (reusePort) set(SOL_SOCKET, SO_REUSEPORT, on);
#else
    (void)reusePort;
#endif
    // One bound to every IPv6 address takes IPv4 clients too, as the TCP
    // listener does.
    if (family == AF_INET6) set(IPPROTO_IPV6, IPV6_V6ONLY, 0);
    const int size = static_cast<int>(std::min<size_t>(buffer, 1u << 30));
    set(SOL_SOCKET, SO_RCVBUF, size);
    set(SOL_SOCKET, SO_SNDBUF, size);
    // A datagram must not be cut up on its way (RFC 9000 14): one that is too
    // large for the path is to be lost, which is how QUIC finds out. (On Linux
    // the kernel is also not to act on what an ICMP message says the path
    // takes.)
#if defined(__linux__)
    set(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE);
    set(IPPROTO_IP, IP_RECVTOS, on);
    if (family == AF_INET6) {
      set(IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE);
      set(IPPROTO_IPV6, IPV6_RECVTCLASS, on);
      if (anyAddress_) set(IPPROTO_IPV6, IPV6_RECVPKTINFO, on);
    } else if (anyAddress_) {
      set(IPPROTO_IP, IP_PKTINFO, on);
    }
    // Given up quietly where the kernel does not have it.
    set(IPPROTO_UDP, UDP_GRO, on);
#elif defined(_WIN32)
    set(IPPROTO_IP, IP_DONTFRAGMENT, on);
    if (family == AF_INET6) set(IPPROTO_IPV6, IPV6_DONTFRAG, on);
#else
#if defined(IP_DONTFRAG)
    set(IPPROTO_IP, IP_DONTFRAG, on);
#endif
#if defined(IPV6_DONTFRAG)
    if (family == AF_INET6) set(IPPROTO_IPV6, IPV6_DONTFRAG, on);
#endif
#endif
    if (::bind(fd_, addr, static_cast<socklen_t>(bound_.len)) != 0) {
      const int err = lastError();
      drop();
      return err;
    }
    sockaddr_storage at;
    socklen_t len = sizeof(at);
    if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&at), &len) == 0) bound_.set(reinterpret_cast<sockaddr*>(&at));
    return 0;
  }

  // Gives the port back. (Not after open(): close() then.)
  void drop() {
    if (open_ || fd_ == kNone) return;
    closeFd(fd_);
    fd_ = kNone;
  }

  // Starts reading what arrives on the claimed port. 0, or a libuv error code:
  // the object is then to be closed if isOpen() says there is something to
  // close, and may be freed at once if not.
  int open(uv_loop_t* loop, Host host) {
    host_ = host;
#if defined(__linux__)
    poll_.data = this;
    int r = uv_poll_init(loop, &poll_, fd_);
    if (r != 0) return r;
    open_ = true;  // from here on close() is what undoes it
    rx_ = std::make_unique<Receive>();
    return uv_poll_start(&poll_, UV_READABLE, onPoll);
#else
    uv_udp_init(loop, &udp_);
    udp_.data = this;
    const int r = uv_udp_open(&udp_, fd_);
    open_ = true;  // from here on close() is what undoes it, whichever way it went
    if (r != 0) {
      closeFd(fd_);
      return r;
    }
    rx_.resize(64 * 1024);
    return uv_udp_recv_start(&udp_, onAlloc, onRecv);
#endif
  }

  // The address it is bound to, with the port the system chose for port 0.
  const UdpAddr& bound() const { return bound_; }
  // Whether the port is taken, and whether there is a handle to close.
  bool isClaimed() const { return fd_ != kNone; }
  bool isOpen() const { return open_; }

  // Sends `size` bytes to `peer` as datagrams of `segment` bytes, from
  // `local` (the address the peer's own were sent to). True when it is out,
  // or lost, which is the same to a sender of datagrams. False when the
  // socket had no room: what is left is kept and sent as soon as there is
  // (Host::writable), and until then nothing more should be brought.
  bool send(const UdpAddr& peer, const UdpAddr& local, uint8_t ecn, const uint8_t* data, size_t size, size_t segment) {
    if (!open_ || closing_) return true;
    if (blocked()) {
      keep(peer, local, ecn, data, size, segment);
      return false;
    }
    const size_t sent = trySend(peer, local, ecn, data, size, segment);
    if (sent >= size) return true;
    keep(peer, local, ecn, data + sent, size - sent, segment);
    waitWritable();
    return false;
  }
  bool blocked() const { return !kept_.empty() || queued_ != 0; }

  // The port is free again when this returns; what could not be sent before
  // is given one last chance, and is lost otherwise.
  void close() {
    if (!open_ || closing_) return;
    if (!kept_.empty()) flushKept();
    closing_ = true;
    kept_.clear();
#if defined(__linux__)
    uv_close(reinterpret_cast<uv_handle_t*>(&poll_), onClosed);
    closeFd(fd_);  // (libuv has let go of it by now)
#else
    uv_close(reinterpret_cast<uv_handle_t*>(&udp_), onClosed);  // (closes it)
#endif
    fd_ = kNone;
  }

  bool segmentsSends() const { return gso_; }
  // Sends that wait for room.
  size_t kept() const { return kept_.size() + queued_; }

 private:
  struct Kept {
    UdpAddr peer;
    UdpAddr local;
    uint8_t ecn;
    size_t segment;
    std::string data;
  };
  void keep(const UdpAddr& peer, const UdpAddr& local, uint8_t ecn, const uint8_t* data, size_t size, size_t segment) {
    kept_.push_back(Kept{peer, local, ecn, segment, std::string(reinterpret_cast<const char*>(data), size)});
  }

  void flushKept() {
    while (!kept_.empty()) {
      Kept& k = kept_.front();
      const size_t sent = trySend(k.peer, k.local, k.ecn, reinterpret_cast<const uint8_t*>(k.data.data()), k.data.size(), k.segment);
      if (sent < k.data.size()) {
        k.data.erase(0, sent);
        return;
      }
      kept_.pop_front();
    }
  }

  int lastError() const {
#if defined(_WIN32)
    return uv_translate_sys_error(WSAGetLastError());
#else
    return uv_translate_sys_error(errno);
#endif
  }
#if defined(_WIN32)
  using Fd = SOCKET;
  static constexpr Fd kNone = INVALID_SOCKET;
  static void closeFd(Fd fd) { ::closesocket(fd); }
#else
  using Fd = int;
  static constexpr Fd kNone = -1;
  static void closeFd(Fd fd) { ::close(fd); }
#endif
  // An option that is not there, or not allowed, is done without.
  void set(int level, int name, int value) {
    ::setsockopt(fd_, level, name, reinterpret_cast<const char*>(&value), sizeof(value));
  }

#if defined(__linux__)
  // ---- Linux ----

  static constexpr size_t kBatch = 16;          // receives per system call
  static constexpr size_t kReceive = 64 * 1024;  // the most one receive can bring (GRO)
  static constexpr int kRounds = 4;              // ...and calls per turn of the loop

  // Room for one recvmmsg(). A receive of small datagrams touches the first
  // pages of its buffer only.
  struct Receive {
    mmsghdr msgs[kBatch];
    iovec iov[kBatch];
    UdpAddr from[kBatch];
    alignas(cmsghdr) char control[kBatch][128];
    std::unique_ptr<uint8_t[]> data{new uint8_t[kBatch * kReceive]};
  };

  static void onPoll(uv_poll_t* h, int status, int events) {
    UdpSocket* s = static_cast<UdpSocket*>(h->data);
    if (s->closing_) return;
    if (status < 0) {
      // An error, for which libuv has stopped watching. It is read off the
      // socket like a datagram.
      uv_poll_start(&s->poll_, UV_READABLE | (s->kept_.empty() ? 0 : UV_WRITABLE), onPoll);
      events = UV_READABLE;
    }
    if (events & UV_WRITABLE) {
      s->flushKept();
      if (s->kept_.empty()) {
        uv_poll_start(&s->poll_, UV_READABLE, onPoll);
        if (s->host_.writable) s->host_.writable(s->host_.user);
        if (s->closing_) return;
      }
    }
    if (events & UV_READABLE) s->receive();
  }
  void waitWritable() { uv_poll_start(&poll_, UV_READABLE | UV_WRITABLE, onPoll); }

  void receive() {
    Receive& rx = *rx_;
    for (int round = 0; round < kRounds; round++) {
      for (size_t i = 0; i < kBatch; i++) {
        rx.iov[i].iov_base = rx.data.get() + i * kReceive;
        rx.iov[i].iov_len = kReceive;
        msghdr& m = rx.msgs[i].msg_hdr;
        m.msg_name = &rx.from[i].in6;
        m.msg_namelen = sizeof(sockaddr_in6);
        m.msg_iov = &rx.iov[i];
        m.msg_iovlen = 1;
        m.msg_control = rx.control[i];
        m.msg_controllen = sizeof(rx.control[i]);
        m.msg_flags = 0;
      }
      const int n = ::recvmmsg(fd_, rx.msgs, kBatch, MSG_DONTWAIT, nullptr);
      if (n <= 0) {
        if (n < 0 && errno == EINTR) continue;
        break;
      }
      for (int i = 0; i < n; i++) {
        msghdr& m = rx.msgs[i].msg_hdr;
        const size_t size = rx.msgs[i].msg_len;
        rx.from[i].len = m.msg_namelen;
        // (Port 0: nobody who could be answered. RFC 768.)
        if (size == 0 || (m.msg_flags & MSG_TRUNC) || rx.from[i].port() == 0) continue;
        size_t segment = size;
        uint8_t ecn = 0;
        UdpAddr local = bound_;
        for (cmsghdr* c = CMSG_FIRSTHDR(&m); c != nullptr; c = CMSG_NXTHDR(&m, c)) {
          if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO) {
            int gso;
            std::memcpy(&gso, CMSG_DATA(c), sizeof(gso));
            if (gso > 0) segment = static_cast<size_t>(gso);
          } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS) {
            ecn = *CMSG_DATA(c) & 0x3;
          } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS) {
            int tclass;
            std::memcpy(&tclass, CMSG_DATA(c), sizeof(tclass));
            ecn = static_cast<uint8_t>(tclass & 0x3);
          } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
            in_pktinfo info;
            std::memcpy(&info, CMSG_DATA(c), sizeof(info));
            local.in4.sin_addr = info.ipi_addr;
          } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
            in6_pktinfo info;
            std::memcpy(&info, CMSG_DATA(c), sizeof(info));
            local.in6.sin6_addr = info.ipi6_addr;
            if (IN6_IS_ADDR_LINKLOCAL(&info.ipi6_addr)) local.in6.sin6_scope_id = info.ipi6_ifindex;
          }
        }
        host_.datagrams(host_.user, static_cast<const uint8_t*>(rx.iov[i].iov_base), size, segment, ecn, rx.from[i], local);
        if (closing_) return;
      }
      if (n < static_cast<int>(kBatch)) break;
    }
    host_.readDone(host_.user);
  }

  // How much of it went: everything, unless the socket has no room. In steps
  // of a segment.
  size_t trySend(const UdpAddr& peer, const UdpAddr& local, uint8_t ecn, const uint8_t* data, size_t size, size_t segment) {
#if defined(MORO_ENGINE_TEST_FAULTS)
    // Test builds only: a socket without room, for as long as the variable is set.
    if (std::getenv("MORO_ENGINE_TEST_UDP_FULL")) return 0;
#endif
    if (size <= segment) return sendOne(peer, local, ecn, data, size, segment) == Sent::NoRoom ? 0 : size;
    if (gso_) {
      const Sent r = sendOne(peer, local, ecn, data, size, segment);
      if (r != Sent::NotSegmented) return r == Sent::NoRoom ? 0 : size;
    }
    size_t off = 0;
    bool any = false;
    while (off < size) {
      const size_t n = std::min(segment, size - off);
      const Sent r = sendOne(peer, local, ecn, data + off, n, n);
      if (r == Sent::NoRoom) break;
      any = any || r == Sent::Yes;
      off += n;
    }
    // Refused as a train and sent one by one: the kernel, or the device behind
    // this route, does not segment. (Refused both ways, it was the address.)
    // The next trains are sent so at once - and not for good, because it may
    // have been this route alone: a try in a thousand costs nothing.
    if (gso_) gso_ = !any;
    else if (++apart_ == kApart) gso_ = true;
    if (gso_) apart_ = 0;
    return off;
  }

  enum class Sent : uint8_t { Yes, NoRoom, NotSegmented, Lost };
  Sent sendOne(const UdpAddr& peer, const UdpAddr& local, uint8_t ecn, const uint8_t* data, size_t size, size_t segment) {
    iovec iov{const_cast<uint8_t*>(data), size};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(in6_pktinfo)) + CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(uint16_t))];
    msghdr m{};
    m.msg_name = const_cast<sockaddr_in6*>(&peer.in6);
    m.msg_namelen = peer.len;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    size_t used = 0;
    const auto put = [&](int level, int type, const void* v, size_t n) {
      cmsghdr* c = reinterpret_cast<cmsghdr*>(control + used);
      c->cmsg_level = level;
      c->cmsg_type = type;
      c->cmsg_len = CMSG_LEN(n);
      std::memcpy(CMSG_DATA(c), v, n);
      used += CMSG_SPACE(n);
    };
    if (anyAddress_) {
      if (local.v6()) {
        in6_pktinfo info{};
        info.ipi6_addr = local.in6.sin6_addr;
        info.ipi6_ifindex = local.in6.sin6_scope_id;
        put(IPPROTO_IPV6, IPV6_PKTINFO, &info, sizeof(info));
      } else {
        in_pktinfo info{};
        info.ipi_spec_dst = local.in4.sin_addr;
        put(IPPROTO_IP, IP_PKTINFO, &info, sizeof(info));
      }
    }
    if (ecn != 0) {
      const int tos = ecn;
      if (peer.v6() && !peer.mapped()) put(IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos));
      else put(IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
    }
    if (size > segment) {
      const uint16_t gso = static_cast<uint16_t>(segment);
      put(SOL_UDP, UDP_SEGMENT, &gso, sizeof(gso));
    }
    if (used != 0) {
      m.msg_control = control;
      m.msg_controllen = used;
    }
    for (;;) {
      if (::sendmsg(fd_, &m, MSG_DONTWAIT | MSG_NOSIGNAL) >= 0) return Sent::Yes;
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) return Sent::NoRoom;
      if (size > segment && (errno == EIO || errno == EINVAL || errno == EOPNOTSUPP)) return Sent::NotSegmented;
      // Too large for the path, no route, refused by a filter: a datagram
      // that did not arrive.
      return Sent::Lost;
    }
  }

  static void onClosed(uv_handle_t* h) {
    UdpSocket* s = static_cast<UdpSocket*>(h->data);
    s->open_ = false;
    if (s->host_.closed) s->host_.closed(s->host_.user);
  }

  uv_poll_t poll_;
  std::unique_ptr<Receive> rx_;
  bool gso_ = true;
  uint32_t apart_ = 0;  // trains sent one datagram at a time since it was last tried
  static constexpr uint32_t kApart = 1024;
#else
  // ---- libuv ----

  static void onAlloc(uv_handle_t* h, size_t, uv_buf_t* buf) {
    UdpSocket* s = static_cast<UdpSocket*>(h->data);
    *buf = uv_buf_init(reinterpret_cast<char*>(s->rx_.data()), static_cast<unsigned>(s->rx_.size()));
  }
  static void onRecv(uv_udp_t* h, ssize_t nread, const uv_buf_t* buf, const sockaddr* from, unsigned flags) {
    UdpSocket* s = static_cast<UdpSocket*>(h->data);
    if (s->closing_) return;
    if (nread < 0) {
      // Something was wrong with one receive. On Windows libuv has stopped
      // reading for it; elsewhere this changes nothing.
      uv_udp_recv_start(h, onAlloc, onRecv);
      return;
    }
    if (nread > 0 && from != nullptr && (flags & UV_UDP_PARTIAL) == 0) {
      UdpAddr peer;
      peer.set(from);
      if (peer.port() == 0) return;  // nobody who could be answered (RFC 768)
      s->host_.datagrams(s->host_.user, reinterpret_cast<const uint8_t*>(buf->base), static_cast<size_t>(nread),
                         static_cast<size_t>(nread), 0, peer, s->bound_);
    } else if (nread == 0 && from == nullptr) {
      s->host_.readDone(s->host_.user);
    }
  }
  struct SendReq {
    uv_udp_send_t req;
    UdpSocket* socket;
    std::string data;
  };
  size_t trySend(const UdpAddr& peer, const UdpAddr&, uint8_t, const uint8_t* data, size_t size, size_t segment) {
    size_t off = 0;
    while (off < size) {
      const size_t n = std::min(segment, size - off);
      uv_buf_t b = uv_buf_init(reinterpret_cast<char*>(const_cast<uint8_t*>(data + off)), static_cast<unsigned>(n));
      const int r = uv_udp_try_send(&udp_, &b, 1, &peer.sa);
      if (r == UV_EAGAIN) break;
      off += n;  // sent, or lost
    }
    return off;
  }
  // The rest goes through libuv's own queue, and there is room when the last
  // of it has gone. (What comes meanwhile is kept, and follows it.)
  void waitWritable() {
    while (!kept_.empty()) {
      Kept k = std::move(kept_.front());
      kept_.pop_front();
      for (size_t off = 0; off < k.data.size(); off += k.segment) {
        SendReq* r = new SendReq{{}, this, k.data.substr(off, k.segment)};
        r->req.data = r;
        uv_buf_t b = uv_buf_init(&r->data[0], static_cast<unsigned>(r->data.size()));
        if (uv_udp_send(&r->req, &udp_, &b, 1, &k.peer.sa, onSent) != 0) delete r;
        else queued_++;
      }
    }
  }
  static void onSent(uv_udp_send_t* req, int) {
    SendReq* r = static_cast<SendReq*>(req->data);
    UdpSocket* s = r->socket;
    delete r;
    if (--s->queued_ != 0 || s->closing_) return;
    s->waitWritable();
    if (!s->blocked() && s->host_.writable) s->host_.writable(s->host_.user);
  }
  static void onClosed(uv_handle_t* h) {
    UdpSocket* s = static_cast<UdpSocket*>(h->data);
    s->open_ = false;
    if (s->host_.closed) s->host_.closed(s->host_.user);
  }

  uv_udp_t udp_;
  std::vector<uint8_t> rx_;
  bool gso_ = false;
#endif

  Fd fd_ = kNone;
  Host host_;
  UdpAddr bound_;
  bool anyAddress_ = false;
  std::deque<Kept> kept_;
  size_t queued_ = 0;  // sends libuv has in a queue of its own (never on Linux)
  bool open_ = false;
  bool closing_ = false;
};

}  // namespace engine
}  // namespace moro
