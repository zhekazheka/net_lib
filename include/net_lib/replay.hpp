#pragma once

#include <array>
#include <cstdint>

namespace net
{

// 256-entry sliding bitmask over the 64-bit crypto sequence. One window per
// peer per direction; checked immediately after aead_open succeeds. Returning
// false (too old or already seen) is a normal drop branch, never an assert.
class ReplayWindow
{
  public:
    [[nodiscard]] auto check_and_update(std::uint64_t sequence) -> bool;
    void reset();

    static constexpr std::uint64_t k_window_size = 256;

  private:
    [[nodiscard]] auto bit_ref(std::uint64_t sequence) -> std::uint64_t&;
    [[nodiscard]] auto bit_mask(std::uint64_t sequence) const -> std::uint64_t;

    std::uint64_t m_latest = 0;
    std::array<std::uint64_t, 4> m_bitmap{};
    bool m_seen_any = false;
};

// Reconstructs the full 64-bit sequence from its 16-bit wire truncation:
// the value closest to (last_full + 1) congruent to `wire` mod 2^16
// (RFC 9000 Appendix A, fixed 16-bit window).
[[nodiscard]] auto reconstruct_sequence(std::uint64_t last_full, std::uint16_t wire)
    -> std::uint64_t;

} // namespace net
