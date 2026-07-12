#include <net_lib/replay.hpp>

namespace net
{

auto ReplayWindow::bit_ref(std::uint64_t sequence) -> std::uint64_t&
{
    return m_bitmap[(sequence >> 6) & 3];
}

auto ReplayWindow::bit_mask(std::uint64_t sequence) const -> std::uint64_t
{
    return 1ull << (sequence & 63);
}

auto ReplayWindow::check_and_update(std::uint64_t sequence) -> bool
{
    if (!m_seen_any)
    {
        m_seen_any = true;
        m_latest = sequence;
        m_bitmap = {};
        bit_ref(sequence) |= bit_mask(sequence);
        return true;
    }

    if (sequence > m_latest)
    {
        // Advance the window, clearing every bit slot that now maps to a
        // not-yet-seen sequence in (latest, sequence].
        const std::uint64_t advance = sequence - m_latest;
        if (advance >= k_window_size)
        {
            m_bitmap = {};
        }
        else
        {
            for (std::uint64_t s = m_latest + 1; s <= sequence; ++s)
            {
                bit_ref(s) &= ~bit_mask(s);
            }
        }
        m_latest = sequence;
        bit_ref(sequence) |= bit_mask(sequence);
        return true;
    }

    const std::uint64_t age = m_latest - sequence;
    if (age >= k_window_size)
    {
        return false; // too old to track: drop
    }
    if ((bit_ref(sequence) & bit_mask(sequence)) != 0)
    {
        return false; // replay
    }
    bit_ref(sequence) |= bit_mask(sequence);
    return true;
}

void ReplayWindow::reset()
{
    m_latest = 0;
    m_bitmap = {};
    m_seen_any = false;
}

auto reconstruct_sequence(std::uint64_t last_full, std::uint16_t wire) -> std::uint64_t
{
    constexpr std::uint64_t k_window = 1ull << 16;
    constexpr std::uint64_t k_half = k_window / 2;
    constexpr std::uint64_t k_mask = k_window - 1;

    const std::uint64_t expected = last_full + 1;
    std::uint64_t candidate = (expected & ~k_mask) | wire;

    if (candidate + k_half <= expected)
    {
        candidate += k_window;
    }
    else if (candidate > expected + k_half && candidate >= k_window)
    {
        candidate -= k_window;
    }
    return candidate;
}

} // namespace net
