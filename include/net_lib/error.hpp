#pragma once

#include <cstdint>
#include <expected>
#include <string_view>
#include <type_traits>

namespace net
{

// One public error vocabulary at the API surface. Hot-path internals use
// bool/nullptr discipline (bit streams poison-and-abort, pool exhaustion is
// backpressure); everything that crosses the public API returns NetResult.
enum class NetErrorCode : std::uint8_t
{
    // generic
    invalid_argument,
    invalid_handle,
    not_initialized,
    // socket (detail = errno)
    socket_open_failed,
    socket_bind_failed,
    socket_send_failed,
    socket_recv_failed,
    // endpoint
    parse_failed,
    unsupported_address_family,
    // crypto / handshake (hostile-input branches, never asserts)
    crypto_init_failed,
    decrypt_failed,
    handshake_malformed,
    handshake_wrong_protocol,
    handshake_replayed,
    handshake_timeout,
    // connection
    connect_failed,
    connection_denied,
    connection_timed_out,
    peer_table_full,
    already_connected,
    not_connected,
    disconnected_by_peer,
    // data path
    message_too_large,
    send_queue_full,
    receive_queue_full,
    serialization_overflow,
    packet_malformed,
    packet_replayed,
    fragment_overflow,
};

// detail carries errno for socket_*, the channel id for *_queue_full, etc.
struct NetError
{
    NetErrorCode code;
    std::int32_t detail = 0;
};

static_assert(sizeof(NetError) == 8);
static_assert(std::is_trivially_copyable_v<NetError>);

template <typename T> using NetResult = std::expected<T, NetError>;

[[nodiscard]] constexpr auto to_string(NetErrorCode code) noexcept -> std::string_view
{
    switch (code)
    {
    case NetErrorCode::invalid_argument:
        return "invalid_argument";
    case NetErrorCode::invalid_handle:
        return "invalid_handle";
    case NetErrorCode::not_initialized:
        return "not_initialized";
    case NetErrorCode::socket_open_failed:
        return "socket_open_failed";
    case NetErrorCode::socket_bind_failed:
        return "socket_bind_failed";
    case NetErrorCode::socket_send_failed:
        return "socket_send_failed";
    case NetErrorCode::socket_recv_failed:
        return "socket_recv_failed";
    case NetErrorCode::parse_failed:
        return "parse_failed";
    case NetErrorCode::unsupported_address_family:
        return "unsupported_address_family";
    case NetErrorCode::crypto_init_failed:
        return "crypto_init_failed";
    case NetErrorCode::decrypt_failed:
        return "decrypt_failed";
    case NetErrorCode::handshake_malformed:
        return "handshake_malformed";
    case NetErrorCode::handshake_wrong_protocol:
        return "handshake_wrong_protocol";
    case NetErrorCode::handshake_replayed:
        return "handshake_replayed";
    case NetErrorCode::handshake_timeout:
        return "handshake_timeout";
    case NetErrorCode::connect_failed:
        return "connect_failed";
    case NetErrorCode::connection_denied:
        return "connection_denied";
    case NetErrorCode::connection_timed_out:
        return "connection_timed_out";
    case NetErrorCode::peer_table_full:
        return "peer_table_full";
    case NetErrorCode::already_connected:
        return "already_connected";
    case NetErrorCode::not_connected:
        return "not_connected";
    case NetErrorCode::disconnected_by_peer:
        return "disconnected_by_peer";
    case NetErrorCode::message_too_large:
        return "message_too_large";
    case NetErrorCode::send_queue_full:
        return "send_queue_full";
    case NetErrorCode::receive_queue_full:
        return "receive_queue_full";
    case NetErrorCode::serialization_overflow:
        return "serialization_overflow";
    case NetErrorCode::packet_malformed:
        return "packet_malformed";
    case NetErrorCode::packet_replayed:
        return "packet_replayed";
    case NetErrorCode::fragment_overflow:
        return "fragment_overflow";
    }
    return "unknown";
}

[[nodiscard]] constexpr auto make_error(NetErrorCode code, std::int32_t detail = 0) noexcept
    -> std::unexpected<NetError>
{
    return std::unexpected(NetError{code, detail});
}

} // namespace net
