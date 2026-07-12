#pragma once

#include <cstdint>
#include <net_lib/arena.hpp>
#include <net_lib/endpoint.hpp>
#include <net_lib/types.hpp>

namespace net
{

// Fixed-capacity open-addressing map Endpoint -> PeerHandle. EnTT has no
// secondary index and per-datagram routing must not scan the peer table.
// Linear probing with backward-shift deletion (no tombstones); capacity is a
// power of two >= 2 * max_peers, so the load factor stays <= 0.5. Zero
// allocation after construction; updated only on connection promotion and
// release. On a hit the caller still compares the stored PeerAddress to the
// actual source (hash-collision guard).
class AddressIndex
{
  public:
    AddressIndex() = default;
    AddressIndex(Arena& arena, std::uint16_t max_peers);

    void insert(const Endpoint& endpoint, PeerHandle peer);
    void remove(const Endpoint& endpoint);
    [[nodiscard]] auto find(const Endpoint& endpoint) const -> PeerHandle; // invalid if absent

    [[nodiscard]] auto size() const -> std::uint32_t { return m_count; }

  private:
    struct Entry
    {
        Endpoint key;
        PeerHandle value;
        bool used;
    };

    [[nodiscard]] auto slot_for(const Endpoint& endpoint) const -> std::uint32_t;

    std::span<Entry> m_entries;
    std::uint32_t m_mask = 0;
    std::uint32_t m_count = 0;
};

} // namespace net
