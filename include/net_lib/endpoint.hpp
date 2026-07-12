#pragma once

#include <array>
#include <cstdint>
#include <net_lib/error.hpp>
#include <span>
#include <string_view>

namespace net
{

enum class AddressFamily : std::uint8_t
{
    ipv4,
    ipv6,
};

// Opaque, trivially copyable address value. No OS headers in this header and
// no sockaddr anywhere in the public API: addresses stay swappable handles so
// relays, host migration, and QUIC connection ids can slot in later.
// sockaddr conversion lives file-local in src/socket.cpp.
class Endpoint
{
  public:
    Endpoint() = default;

    // "ip:port" for v4, "[ip]:port" for v6 (e.g. "127.0.0.1:40000", "[::1]:40000").
    [[nodiscard]] static auto parse(std::string_view text) -> NetResult<Endpoint>;

    [[nodiscard]] static auto from_ipv4(std::span<const std::uint8_t, 4> address,
                                        std::uint16_t port) -> Endpoint;
    [[nodiscard]] static auto from_ipv6(std::span<const std::uint8_t, 16> address,
                                        std::uint16_t port) -> Endpoint;

    // Formats into caller storage (>= k_format_capacity); no allocation.
    [[nodiscard]] auto format(std::span<char> out) const -> std::string_view;

    [[nodiscard]] auto family() const -> AddressFamily { return m_family; }
    [[nodiscard]] auto port() const -> std::uint16_t { return m_port; }
    void set_port(std::uint16_t port) { m_port = port; }

    // 4 bytes for v4, 16 for v6 (network byte order).
    [[nodiscard]] auto address_bytes() const -> std::span<const std::uint8_t>
    {
        return {m_address.data(),
                m_family == AddressFamily::ipv4 ? std::size_t{4} : std::size_t{16}};
    }

    // FNV-1a over family, address bytes, and port (AddressIndex key).
    [[nodiscard]] auto hash() const -> std::uint64_t;

    [[nodiscard]] auto operator==(const Endpoint& other) const -> bool = default;

    static constexpr std::size_t k_format_capacity = 54; // "[<45 v6 chars>]:65535"

  private:
    std::array<std::uint8_t, 16> m_address{}; // v4 uses the first 4 bytes, rest zero
    std::uint16_t m_port = 0;
    AddressFamily m_family = AddressFamily::ipv4;
};

} // namespace net
