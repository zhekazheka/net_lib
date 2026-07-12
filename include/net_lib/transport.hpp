#pragma once

#include <cstdint>
#include <net_lib/crypto.hpp>
#include <net_lib/endpoint.hpp>
#include <net_lib/error.hpp>
#include <net_lib/types.hpp>

namespace net
{

enum class NetEventType : std::uint8_t
{
    peer_connected,
    peer_disconnected,
    connect_failed,
    message_received,
};

struct NetEvent
{
    NetEventType type = NetEventType::peer_connected;
    PeerHandle peer = PeerHandle::null();
    ChannelId channel = 0;
    ConstByteSpan message; // message_received only; valid until next update()
    NetErrorCode reason = NetErrorCode::not_connected; // disconnect / failure detail
};

// A datagram the transport wants sent. bytes span the scratch arena and are
// valid until the next update().
struct DatagramOut
{
    Endpoint to;
    ConstByteSpan bytes;
};

struct PeerStats
{
    double rtt_seconds = 0.0;
    float packet_loss = 0.0f;
    std::uint64_t bytes_sent = 0;
    std::uint64_t bytes_received = 0;
    std::uint32_t dropped_hostile = 0;
};

// Sans-I/O transport seam: bytes + clock in, events + datagrams out. The
// transport owns framing, encryption, reliability, congestion, and
// fragmentation; it never touches a socket or a clock. This is the boundary a
// QUIC backend implements identically later (addresses are opaque, so relays
// and connection migration slot in without upper-layer changes).
class Transport
{
  public:
    virtual ~Transport() = default;

    [[nodiscard]] virtual auto connect(const Endpoint& remote, const PublicKey& remote_static,
                                       double now) -> NetResult<PeerHandle> = 0;
    virtual void disconnect(PeerHandle peer, double now) = 0;
    [[nodiscard]] virtual auto send(PeerHandle peer, ChannelId channel, ConstByteSpan message,
                                    double now) -> NetResult<void> = 0;

    virtual void handle_datagram(const Endpoint& from, ConstByteSpan bytes, double now) = 0;
    virtual void update(double now) = 0;

    [[nodiscard]] virtual auto poll_event(NetEvent& out) -> bool = 0;
    [[nodiscard]] virtual auto poll_datagram(DatagramOut& out) -> bool = 0;

    // Reliability packet_sequences acked during the last update(): the hook
    // the future delta-snapshot layer consumes. Empty for an invalid handle.
    [[nodiscard]] virtual auto acked_packets(PeerHandle peer) const
        -> std::span<const std::uint16_t> = 0;
    [[nodiscard]] virtual auto peer_stats(PeerHandle peer) const -> NetResult<PeerStats> = 0;
};

} // namespace net
