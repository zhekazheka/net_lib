#pragma once

#include <array>
#include <cstdint>
#include <net_lib/address_index.hpp>
#include <net_lib/arena.hpp>
#include <net_lib/channel.hpp>
#include <net_lib/congestion.hpp>
#include <net_lib/crypto.hpp>
#include <net_lib/endpoint.hpp>
#include <net_lib/fragmentation.hpp>
#include <net_lib/handshake.hpp>
#include <net_lib/pool.hpp>
#include <net_lib/replay.hpp>
#include <net_lib/ring.hpp>
#include <net_lib/sequence_buffer.hpp>
#include <net_lib/transport.hpp>
#include <net_lib/types.hpp>
#include <net_lib/wire.hpp>

// Per-peer state is dod_core components; heavy storage (sequence buffers,
// channel pools, fragment buffers, queues) lives in the arena and is
// referenced by pointer, so components stay small and trivially movable and
// EnTT's packed arrays stay cache-friendly. Component granularity follows
// system access (see the plan): state written by different systems in the
// same phase lives in different components.

namespace net
{

enum class ConnectionState : std::uint8_t
{
    disconnected, // slot free (reused without structural mutation)
    connecting,   // initiator: m1 sent, awaiting m2
    pending,      // responder: m2 sent, awaiting first valid encrypted packet
    connected,
};

enum class DisconnectReason : std::uint8_t
{
    none,
    local_request,
    remote_request,
    timeout,
    denied,
};

// Per-packet sent record: the packet_sequence -> message-ids map that
// decouples packet acks from message reliability.
struct SentPacketRecord
{
    double send_time = 0.0;
    bool acked = false;
    std::uint8_t message_count = 0;
    std::array<std::uint16_t, k_max_messages_per_packet> channel_ids{};
    std::array<std::uint16_t, k_max_messages_per_packet> message_ids{};
};

struct ReceivedPacketRecord
{
    // Presence in the SequenceBuffer is the only bit needed (ack generation).
    std::uint8_t unused = 0;
};

// ── Per-peer components ──────────────────────────────────────

struct PeerAddress
{
    Endpoint remote;
};

struct ConnectionLifecycle
{
    ConnectionState state = ConnectionState::disconnected;
    PublicKey remote_static;
    double last_recv_time = 0.0;
    double last_send_time = 0.0;
    double connect_deadline = 0.0; // connecting: fail past this
    double next_retransmit = 0.0;  // connecting: resend m1 at/after this
    DisconnectReason disconnect_reason = DisconnectReason::none;
    std::uint32_t epoch = 0; // bumped on release; guards stale PeerHandles
    // m1 bytes kept for retransmission (initiator) — arena-backed.
    std::uint8_t* request_bytes = nullptr;
};

struct CryptoRecvState
{
    SecretKey key;
    std::uint64_t latest = 0;
    ReplayWindow replay;
};

struct CryptoSendState
{
    SecretKey key;
    std::uint64_t sequence = 0;
};

// Ingress datagram indices waiting to be decrypted (into IngressQueue's pool).
struct PeerInbox
{
    RingBuffer<std::uint32_t> datagram_indices;
};

// This tick's decrypted payloads (scratch-arena spans, valid until next tick).
struct PlaintextPacket
{
    const std::uint8_t* data = nullptr;
    std::uint32_t size = 0;
    std::uint16_t packet_sequence = 0;
};

struct PlaintextQueue
{
    RingBuffer<PlaintextPacket> packets;
};

struct ReliabilityState
{
    SequenceBuffer<SentPacketRecord>* sent = nullptr;
    SequenceBuffer<ReceivedPacketRecord>* received = nullptr;
    std::uint16_t next_packet_sequence = 0;
    double smoothed_rtt = 0.0;
    bool has_rtt = false;
    // This tick's acked reliability sequences (delta-layer hook: acked_packets).
    std::uint16_t* acked_this_tick = nullptr;
    std::uint32_t acked_count = 0;
};

struct FragmentState
{
    FragmentAssembler* assembler = nullptr;
};

struct ChannelSet
{
    Channel* channels = nullptr; // array, count from HostConfig
    std::uint8_t count = 0;
};

struct GovernorState
{
    CongestionGovernor* governor = nullptr; // per-peer BinaryRttGovernor or user-supplied
    ByteBudget budget;
};

// This tick's outbound logical packets (scratch-arena spans).
struct OutboundPacket
{
    const std::uint8_t* data = nullptr;
    std::uint32_t size = 0;
    std::uint16_t packet_sequence = 0;
};

struct OutboundStage
{
    RingBuffer<OutboundPacket> packets;
};

// ── Context (singleton) components ───────────────────────────

struct TickContext
{
    double now = 0.0;
    double dt = 0.0;
    Arena* scratch = nullptr;
};

struct IngressDatagram
{
    Endpoint from;
    std::uint32_t size = 0;
    // bytes live in IngressQueue's pool slab, indexed by pool index
};

struct IngressQueue
{
    Pool<IngressDatagram>* pool = nullptr;
    std::uint8_t* slab = nullptr; // pool.capacity * k_max_datagram_size
    RingBuffer<std::uint32_t> indices;
};

// Staged outbound datagram: bytes live in the scratch arena.
struct StagedDatagram
{
    Endpoint to;
    const std::uint8_t* data = nullptr;
    std::uint32_t size = 0;
};

struct EgressQueue
{
    RingBuffer<StagedDatagram> datagrams;
};

// A queued event with its message bytes referencing channel/scratch storage.
struct QueuedEvent
{
    NetEventType type = NetEventType::peer_connected;
    PeerHandle peer = PeerHandle::null();
    ChannelId channel = 0;
    const std::uint8_t* message = nullptr;
    std::uint32_t message_size = 0;
    NetErrorCode reason = NetErrorCode::not_connected;
};

struct EventQueue
{
    RingBuffer<QueuedEvent> events;
};

// Handshake-typed ingress datagrams (from unknown or connecting sources).
struct HandshakeDatagram
{
    Endpoint from;
    std::uint32_t size = 0;
    const std::uint8_t* data = nullptr; // ingress pool slab
};

struct HandshakeInbox
{
    RingBuffer<HandshakeDatagram> datagrams;
};

struct HandshakeContext
{
    KeyPair local_static;
    std::uint64_t protocol_id = 0;
    bool accept_incoming = false;
    // Bounded pending table keyed by endpoint lives here in Phase 11.
};

// Singleton index component (Endpoint -> PeerHandle side table).
struct AddressIndexComponent
{
    AddressIndex index;
};

} // namespace net
