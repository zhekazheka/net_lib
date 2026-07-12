#pragma once

#include <cstdint>
#include <net_lib/arena.hpp>
#include <net_lib/bit_reader.hpp>
#include <net_lib/bit_writer.hpp>
#include <net_lib/error.hpp>
#include <net_lib/ring.hpp>
#include <net_lib/types.hpp>

namespace net
{

enum class ChannelType : std::uint8_t
{
    unreliable,           // fire once, deliver on arrival
    unreliable_sequenced, // fire once, drop anything older than the newest (inputs, snapshots)
    reliable_ordered,     // resend until acked, deliver in order (events, chat, spawns)
    reliable_unordered,   // resend until acked, deliver on first arrival (independent events)
};

struct ChannelConfig
{
    ChannelType type = ChannelType::reliable_ordered;
    std::uint32_t max_message_size = 1024;
    std::uint32_t message_capacity = 256; // send-window/pool size AND receive buffer depth
    float resend_time = 0.1f;             // reliable: re-include when unacked this long
};

// One lane of one peer. Independent sequencing and reliability per channel is
// what kills head-of-line blocking between traffic classes.
//
// Wire record (packed into the payload by pack(), byte-aligned throughout):
//   u8 channel_id | [u16 message_id, all types except unreliable]
//   | varint length | bytes
// The end-of-records sentinel (0xFF) is written by the transport.
//
// Reliability contract: packet-level acks are decoupled from messages. The
// transport records which (channel, message_id) pairs each packet carried;
// when a packet is acked it calls on_message_acked, which retires the message
// from the resend walk. The in-flight window never exceeds message_capacity,
// so the sender cannot outrun the receiver's buffer.
class Channel
{
  public:
    struct PackResult
    {
        std::uint32_t bytes_written = 0;
        std::uint8_t message_count = 0; // ids written to out_message_ids (reliable only)
    };

    Channel() = default;
    Channel(Arena& arena, ChannelId id, const ChannelConfig& config);

    // Queue a message. send_queue_full is USER-VISIBLE backpressure (bounded
    // memory: the caller must yield and retry next tick).
    [[nodiscard]] auto send(ConstByteSpan message, double now) -> NetResult<void>;

    // Pack queued/resend-due messages into the writer, spending at most
    // max_bytes. Reliable channels report the packed ids via out_message_ids
    // (the packet -> message map lives in the transport's sent records).
    [[nodiscard]] auto pack(BitWriter& writer, std::uint32_t max_bytes, double now,
                            std::span<std::uint16_t> out_message_ids) -> PackResult;

    // Retire a reliable message when a packet that carried it is acked.
    void on_message_acked(std::uint16_t message_id);

    // Consume one wire record (the transport has already read the channel
    // id). Hostile input returns false and poisons nothing outside the
    // reader. Duplicates and stale messages are silently consumed.
    [[nodiscard]] auto unpack(BitReader& reader) -> bool;

    // Drain received messages; spans point into channel storage and stay
    // valid until the slot is reused (>= one full update cycle).
    [[nodiscard]] auto poll_receive(ConstByteSpan& out_message) -> bool;

    [[nodiscard]] auto has_sendable(double now) const -> bool;
    [[nodiscard]] auto type() const -> ChannelType { return m_config.type; }
    [[nodiscard]] auto config() const -> const ChannelConfig& { return m_config; }

    // Peer-facing counters (aggregated into PeerStats).
    [[nodiscard]] auto dropped_receives() const -> std::uint32_t { return m_dropped_receives; }

  private:
    struct SendEntry
    {
        double last_send_time;
        std::uint32_t size;
        bool queued;
        bool ever_sent;
    };

    struct DeliveryRecord
    {
        std::uint32_t slot;
        std::uint32_t size;
    };

    [[nodiscard]] auto is_typed() const -> bool { return m_config.type != ChannelType::unreliable; }
    [[nodiscard]] auto record_overhead() const -> std::uint32_t
    {
        return 1 + (is_typed() ? 2u : 0u);
    }
    [[nodiscard]] static auto varint_size(std::uint64_t value) -> std::uint32_t;
    [[nodiscard]] auto reliable() const -> bool
    {
        return m_config.type == ChannelType::reliable_ordered ||
               m_config.type == ChannelType::reliable_unordered;
    }

    void deliver(std::uint16_t id, ConstByteSpan bytes);

    ChannelConfig m_config;
    ChannelId m_id = 0;

    // ── Send side: slab ring indexed message_id % capacity ──
    std::uint8_t* m_send_slab = nullptr; // capacity * max_message_size
    SendEntry* m_send_entries = nullptr; // capacity
    std::uint16_t m_next_send_id = 0;
    std::uint16_t m_send_cursor = 0; // reliable: oldest unacked; unreliable: oldest unsent

    // ── Receive side ──
    std::uint8_t* m_recv_slab = nullptr; // capacity * max_message_size
    std::uint32_t* m_recv_ids = nullptr; // capacity, sentinel 0xFFFFFFFF (ordered store / dedup)
    std::uint32_t* m_recv_sizes = nullptr;
    std::uint16_t m_next_receive_id = 0; // reliable_ordered delivery cursor
    std::uint16_t m_newest_received = 0; // sequenced newest / unordered dedup window edge
    bool m_received_any = false;
    std::uint32_t m_recv_write_slot = 0;   // ring cursor (immediate-delivery types)
    RingBuffer<DeliveryRecord> m_delivery; // immediate-delivery queue
    std::uint8_t* m_discard = nullptr;     // 1 * max_message_size (consume-and-drop)
    std::uint32_t m_dropped_receives = 0;
};

} // namespace net
