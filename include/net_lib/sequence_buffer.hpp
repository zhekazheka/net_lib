#pragma once

#include <array>
#include <cstdint>
#include <net_lib/assert.hpp>

namespace net
{

// Wrap-aware u16 sequence comparison (Fiedler): a is "after" b when the
// forward distance is shorter than the backward one.
[[nodiscard]] constexpr auto sequence_greater_than(std::uint16_t a, std::uint16_t b) -> bool
{
    return ((a > b) && (a - b <= 32768)) || ((a < b) && (b - a > 32768));
}

// Signed shortest distance a - b in sequence space (positive when a is newer).
[[nodiscard]] constexpr auto sequence_difference(std::uint16_t a, std::uint16_t b) -> std::int32_t
{
    const auto raw = static_cast<std::int32_t>(a) - static_cast<std::int32_t>(b);
    if (raw > 32768)
    {
        return raw - 65536;
    }
    if (raw < -32768)
    {
        return raw + 65536;
    }
    return raw;
}

// Fixed-array rolling store indexed sequence % N: O(1) insert/find/remove,
// bounded memory, stale slots overwritten as the window advances (the stored
// sequence value guards against false hits). The workhorse of the reliability
// layer: sent-packet records, received flags, fragment reassembly slots.
template <typename T, std::uint32_t N = 1024> class SequenceBuffer
{
    static_assert(N > 0);

  public:
    SequenceBuffer() { m_sequence.fill(k_empty); }

    // Rejects entries older than the tracked window (their slot may hold a
    // newer entry that must not be evicted by stale data).
    [[nodiscard]] auto insert(std::uint16_t sequence) -> T*
    {
        if (m_seen_any)
        {
            const std::int32_t distance = sequence_difference(sequence, m_newest);
            if (distance > 0)
            {
                m_newest = sequence;
            }
            else if (-distance >= static_cast<std::int32_t>(N))
            {
                return nullptr; // too old for the window
            }
        }
        else
        {
            m_seen_any = true;
            m_newest = sequence;
        }

        const std::uint32_t index = sequence % N;
        m_sequence[index] = sequence;
        m_entries[index] = T{};
        return &m_entries[index];
    }

    [[nodiscard]] auto find(std::uint16_t sequence) -> T*
    {
        const std::uint32_t index = sequence % N;
        return m_sequence[index] == sequence ? &m_entries[index] : nullptr;
    }

    [[nodiscard]] auto find(std::uint16_t sequence) const -> const T*
    {
        const std::uint32_t index = sequence % N;
        return m_sequence[index] == sequence ? &m_entries[index] : nullptr;
    }

    [[nodiscard]] auto exists(std::uint16_t sequence) const -> bool
    {
        return m_sequence[sequence % N] == sequence;
    }

    void remove(std::uint16_t sequence)
    {
        const std::uint32_t index = sequence % N;
        if (m_sequence[index] == sequence)
        {
            m_sequence[index] = k_empty;
        }
    }

    // Highest sequence ever inserted (wrap-aware); only meaningful when
    // has_entries().
    [[nodiscard]] auto newest() const -> std::uint16_t { return m_newest; }
    [[nodiscard]] auto has_entries() const -> bool { return m_seen_any; }

    void reset()
    {
        m_sequence.fill(k_empty);
        m_seen_any = false;
        m_newest = 0;
    }

    static constexpr std::uint32_t k_capacity = N;

  private:
    static constexpr std::uint32_t k_empty = 0xFFFFFFFF;

    std::array<std::uint32_t, N> m_sequence;
    std::array<T, N> m_entries{};
    std::uint16_t m_newest = 0;
    bool m_seen_any = false;
};

} // namespace net
