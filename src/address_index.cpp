#include <bit>
#include <net_lib/address_index.hpp>
#include <net_lib/assert.hpp>

namespace net
{

AddressIndex::AddressIndex(Arena& arena, std::uint16_t max_peers)
{
    const std::uint32_t capacity = std::bit_ceil(static_cast<std::uint32_t>(max_peers) * 2u);
    m_entries = arena.allocate_array<Entry>(capacity);
    NET_ASSERT(m_entries.data() != nullptr, "AddressIndex: arena exhausted during construction");
    m_mask = capacity - 1;
    for (Entry& entry : m_entries)
    {
        entry.used = false;
    }
}

auto AddressIndex::slot_for(const Endpoint& endpoint) const -> std::uint32_t
{
    return static_cast<std::uint32_t>(endpoint.hash()) & m_mask;
}

void AddressIndex::insert(const Endpoint& endpoint, PeerHandle peer)
{
    NET_ASSERT(m_count <= m_mask, "AddressIndex: full (load factor exceeded max_peers sizing)");
    std::uint32_t slot = slot_for(endpoint);
    while (m_entries[slot].used)
    {
        if (m_entries[slot].key == endpoint)
        {
            m_entries[slot].value = peer; // update in place
            return;
        }
        slot = (slot + 1) & m_mask;
    }
    m_entries[slot] = Entry{endpoint, peer, true};
    ++m_count;
}

auto AddressIndex::find(const Endpoint& endpoint) const -> PeerHandle
{
    std::uint32_t slot = slot_for(endpoint);
    while (m_entries[slot].used)
    {
        if (m_entries[slot].key == endpoint)
        {
            return m_entries[slot].value;
        }
        slot = (slot + 1) & m_mask;
    }
    return PeerHandle::null();
}

void AddressIndex::remove(const Endpoint& endpoint)
{
    std::uint32_t slot = slot_for(endpoint);
    while (m_entries[slot].used && m_entries[slot].key != endpoint)
    {
        slot = (slot + 1) & m_mask;
    }
    if (!m_entries[slot].used)
    {
        return; // absent
    }

    // Backward-shift deletion: pull up any following entry whose ideal slot is
    // at or before the hole, keeping every probe chain contiguous.
    std::uint32_t hole = slot;
    std::uint32_t scan = (slot + 1) & m_mask;
    while (m_entries[scan].used)
    {
        const std::uint32_t ideal = slot_for(m_entries[scan].key);
        // Is `ideal` cyclically within (hole, scan]? If not, moving it up
        // would break its probe chain.
        const bool can_move =
            (hole <= scan) ? (ideal <= hole || ideal > scan) : (ideal <= hole && ideal > scan);
        if (can_move)
        {
            m_entries[hole] = m_entries[scan];
            hole = scan;
        }
        scan = (scan + 1) & m_mask;
    }
    m_entries[hole].used = false;
    --m_count;
}

} // namespace net
