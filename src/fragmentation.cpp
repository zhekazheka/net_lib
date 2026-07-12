#include <cstring>
#include <net_lib/assert.hpp>
#include <net_lib/fragmentation.hpp>

namespace net
{

namespace
{

constexpr std::uint32_t k_slot_empty = 0xFFFFFFFF;

} // namespace

FragmentAssembler::FragmentAssembler(Arena& arena, std::uint32_t slots,
                                     std::uint32_t max_packet_size)
    : m_slots{arena.allocate_array<Slot>(slots)},
      m_data{arena.allocate_array<std::uint8_t>(static_cast<std::size_t>(slots) * max_packet_size)
                 .data()},
      m_max_packet_size{max_packet_size}, m_max_fragment_count{fragment_count_for(max_packet_size)}
{
    NET_ASSERT(slots > 0, "FragmentAssembler: zero slots");
    NET_ASSERT(m_max_fragment_count <= 32,
               "FragmentAssembler: max_packet_size implies > 32 fragments (mask width)");
    for (Slot& slot : m_slots)
    {
        slot.sequence = k_slot_empty;
    }
}

auto FragmentAssembler::on_fragment(std::uint16_t packet_sequence, std::uint8_t index,
                                    std::uint8_t count, ConstByteSpan bytes) -> ConstByteSpan
{
    // Hostile metadata: impossible shapes are silent counted drops.
    if (count == 0 || index >= count || count > m_max_fragment_count)
    {
        ++m_dropped;
        return {};
    }
    const bool is_last = index + 1 == count;
    if ((!is_last && bytes.size() != k_fragment_size) ||
        (is_last && (bytes.empty() || bytes.size() > k_fragment_size)) ||
        (count > 1 && is_last && bytes.size() == 0))
    {
        ++m_dropped;
        return {};
    }

    const std::uint32_t slot_index = packet_sequence % m_slots.size();
    Slot& slot = m_slots[slot_index];

    if (slot.sequence != packet_sequence)
    {
        // Claim (or evict) the slot for this packet.
        slot.sequence = packet_sequence;
        slot.received_mask = 0;
        slot.fragment_count = count;
        slot.received_count = 0;
        slot.has_last = false;
        slot.last_fragment_size = 0;
    }
    else if (slot.fragment_count != count)
    {
        // Same packet claiming a different shape: hostile. Drop the fragment
        // AND the poisoned slot.
        slot.sequence = k_slot_empty;
        ++m_dropped;
        return {};
    }

    const std::uint32_t bit = 1u << index;
    if ((slot.received_mask & bit) != 0)
    {
        return {}; // duplicate fragment (normal under duplication)
    }

    std::uint8_t* base = m_data + static_cast<std::size_t>(slot_index) * m_max_packet_size;
    std::memcpy(base + static_cast<std::size_t>(index) * k_fragment_size, bytes.data(),
                bytes.size());
    slot.received_mask |= bit;
    ++slot.received_count;
    if (is_last)
    {
        slot.has_last = true;
        slot.last_fragment_size = static_cast<std::uint32_t>(bytes.size());
    }

    if (slot.received_count != slot.fragment_count || !slot.has_last)
    {
        return {};
    }

    const std::size_t total = static_cast<std::size_t>(slot.fragment_count - 1) * k_fragment_size +
                              slot.last_fragment_size;
    slot.sequence = k_slot_empty; // consumed
    return {base, total};
}

} // namespace net
