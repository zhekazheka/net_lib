#pragma once

#include <cstdint>
#include <net_lib/endpoint.hpp>
#include <net_lib/error.hpp>
#include <net_lib/types.hpp>

namespace net
{

// Monotonic wall-independent clock in seconds. Convenience for callers only:
// the net_lib core never reads clocks itself (every time-dependent call takes
// `double now`), which is what keeps simulator tests deterministic.
[[nodiscard]] auto monotonic_seconds() -> double;

// The entire OS surface of the foundation. Non-blocking UDP; src/socket.cpp
// is the only file with platform includes. The handle is a std::uint64_t so a
// Windows SOCKET fits behind the same seam later.
class UdpSocket
{
  public:
    UdpSocket() = default;

    UdpSocket(const UdpSocket&) = delete;
    auto operator=(const UdpSocket&) -> UdpSocket& = delete;
    UdpSocket(UdpSocket&& other) noexcept;
    auto operator=(UdpSocket&& other) noexcept -> UdpSocket&;
    ~UdpSocket();

    // Non-blocking socket bound to bind_address (port 0 = ephemeral, resolved
    // in local_endpoint()). v6 sockets are opened dual-stack.
    [[nodiscard]] static auto open(const Endpoint& bind_address) -> NetResult<UdpSocket>;

    [[nodiscard]] auto send_to(const Endpoint& to, ConstByteSpan datagram) -> NetResult<void>;

    // Returns 0 when no datagram is pending (EWOULDBLOCK). Zero-length
    // datagrams are indistinguishable from "nothing pending" and are thereby
    // dropped by design.
    [[nodiscard]] auto recv_from(ByteSpan buffer, Endpoint& out_from) -> NetResult<std::size_t>;

    [[nodiscard]] auto local_endpoint() const -> Endpoint { return m_local; }
    [[nodiscard]] auto is_open() const -> bool { return m_handle != k_invalid_handle; }
    void close();

  private:
    static constexpr std::uint64_t k_invalid_handle = ~0ull;

    std::uint64_t m_handle = k_invalid_handle;
    Endpoint m_local;
};

} // namespace net
