#pragma once

#include <cstdint>
#include <net_lib/arena.hpp>
#include <net_lib/types.hpp>
#include <net_lib/wire.hpp>

namespace net
{

// Fragmentation applies to the assembled logical packet (acks + channel
// records packed once per tick per peer), not to messages. Each fragment
// ships as its own independently sealed datagram (own crypto sequence)
// sharing the packet_sequence + index/count.

[[nodiscard]] constexpr auto fragment_count_for(std::size_t packet_size) -> std::uint32_t
{
    return packet_size == 0
               ? 1u
               : static_cast<std::uint32_t>((packet_size + k_fragment_size - 1) / k_fragment_size);
}

// Invokes emit(index, count, ConstByteSpan fragment_bytes) for each fragment.
template <typename Fn> void split_into_fragments(ConstByteSpan packet, Fn&& emit)
{
    const std::uint32_t count = fragment_count_for(packet.size());
    NET_ASSERT(count <= k_max_fragments, "split_into_fragments: packet too large");
    for (std::uint32_t index = 0; index < count; ++index)
    {
        const std::size_t offset = static_cast<std::size_t>(index) * k_fragment_size;
        const std::size_t size = index + 1 == count ? packet.size() - offset : k_fragment_size;
        emit(static_cast<std::uint8_t>(index), static_cast<std::uint8_t>(count),
             packet.subspan(offset, size));
    }
}

// Per-peer reassembly over a small window of in-flight fragmented packets.
// Arena-bounded: slots * max_packet_size bytes, fixed at construction.
// Incomplete packets are abandoned on slot eviction: unreliable data is lost,
// reliable messages resend later — correct by design.
//
// Hostile-input hardening (all silent drop branches, counted):
// fragment_count changing across fragments of one packet, duplicate indices,
// non-full non-last fragments, and totals over max_packet_size.
class FragmentAssembler
{
  public:
    FragmentAssembler() = default;
    FragmentAssembler(Arena& arena, std::uint32_t slots, std::uint32_t max_packet_size);

    // Feed one fragment; returns the completed logical packet (a span into
    // internal storage, valid until the slot is reused) or empty.
    [[nodiscard]] auto on_fragment(std::uint16_t packet_sequence, std::uint8_t index,
                                   std::uint8_t count, ConstByteSpan bytes) -> ConstByteSpan;

    [[nodiscard]] auto dropped() const -> std::uint32_t { return m_dropped; }

  private:
    struct Slot
    {
        std::uint32_t sequence; // 0xFFFFFFFF empty
        std::uint32_t received_mask;
        std::uint8_t fragment_count;
        std::uint8_t received_count;
        std::uint32_t last_fragment_size; // valid once the last fragment arrived
        bool has_last;
    };

    std::span<Slot> m_slots;
    std::uint8_t* m_data = nullptr; // slots * max_packet_size
    std::uint32_t m_max_packet_size = 0;
    std::uint32_t m_max_fragment_count = 0; // derived: <= 32 (received_mask width)
    std::uint32_t m_dropped = 0;
};

} // namespace net
