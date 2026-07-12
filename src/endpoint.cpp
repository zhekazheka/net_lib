#include <arpa/inet.h>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <net_lib/endpoint.hpp>

namespace net
{

namespace
{

// inet_pton needs a null-terminated string; addresses are bounded so a stack
// copy suffices (max v6 textual form is 45 chars).
constexpr std::size_t k_max_address_chars = 45;

} // namespace

auto Endpoint::parse(std::string_view text) -> NetResult<Endpoint>
{
    const std::size_t colon = text.rfind(':');
    if (colon == std::string_view::npos || colon + 1 >= text.size())
    {
        return make_error(NetErrorCode::parse_failed);
    }

    const std::string_view port_text = text.substr(colon + 1);
    std::uint16_t port = 0;
    const auto [ptr, ec] =
        std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
    if (ec != std::errc{} || ptr != port_text.data() + port_text.size())
    {
        return make_error(NetErrorCode::parse_failed);
    }

    std::string_view address_text = text.substr(0, colon);
    const bool bracketed = address_text.starts_with('[');
    if (bracketed)
    {
        if (!address_text.ends_with(']') || address_text.size() < 3)
        {
            return make_error(NetErrorCode::parse_failed);
        }
        address_text = address_text.substr(1, address_text.size() - 2);
    }
    if (address_text.empty() || address_text.size() > k_max_address_chars)
    {
        return make_error(NetErrorCode::parse_failed);
    }

    char buffer[k_max_address_chars + 1];
    std::memcpy(buffer, address_text.data(), address_text.size());
    buffer[address_text.size()] = '\0';

    Endpoint endpoint;
    endpoint.m_port = port;
    if (bracketed || address_text.find(':') != std::string_view::npos)
    {
        endpoint.m_family = AddressFamily::ipv6;
        if (inet_pton(AF_INET6, buffer, endpoint.m_address.data()) != 1)
        {
            return make_error(NetErrorCode::parse_failed);
        }
    }
    else
    {
        endpoint.m_family = AddressFamily::ipv4;
        if (inet_pton(AF_INET, buffer, endpoint.m_address.data()) != 1)
        {
            return make_error(NetErrorCode::parse_failed);
        }
    }
    return endpoint;
}

auto Endpoint::from_ipv4(std::span<const std::uint8_t, 4> address, std::uint16_t port) -> Endpoint
{
    Endpoint endpoint;
    endpoint.m_family = AddressFamily::ipv4;
    endpoint.m_port = port;
    std::memcpy(endpoint.m_address.data(), address.data(), 4);
    return endpoint;
}

auto Endpoint::from_ipv6(std::span<const std::uint8_t, 16> address, std::uint16_t port) -> Endpoint
{
    Endpoint endpoint;
    endpoint.m_family = AddressFamily::ipv6;
    endpoint.m_port = port;
    std::memcpy(endpoint.m_address.data(), address.data(), 16);
    return endpoint;
}

auto Endpoint::format(std::span<char> out) const -> std::string_view
{
    if (out.size() < k_format_capacity)
    {
        return {};
    }

    char address_text[INET6_ADDRSTRLEN] = {};
    int written = 0;
    if (m_family == AddressFamily::ipv4)
    {
        inet_ntop(AF_INET, m_address.data(), address_text, sizeof(address_text));
        written = std::snprintf(out.data(), out.size(), "%s:%u", address_text, m_port);
    }
    else
    {
        inet_ntop(AF_INET6, m_address.data(), address_text, sizeof(address_text));
        written = std::snprintf(out.data(), out.size(), "[%s]:%u", address_text, m_port);
    }
    return {out.data(), static_cast<std::size_t>(written)};
}

auto Endpoint::hash() const -> std::uint64_t
{
    std::uint64_t hash = 0xcbf29ce484222325ull; // FNV offset basis
    constexpr std::uint64_t k_prime = 0x100000001b3ull;

    auto mix = [&hash](std::uint8_t byte)
    {
        hash ^= byte;
        hash *= k_prime;
    };

    mix(static_cast<std::uint8_t>(m_family));
    for (const std::uint8_t byte : address_bytes())
    {
        mix(byte);
    }
    mix(static_cast<std::uint8_t>(m_port & 0xFF));
    mix(static_cast<std::uint8_t>(m_port >> 8));
    return hash;
}

} // namespace net
