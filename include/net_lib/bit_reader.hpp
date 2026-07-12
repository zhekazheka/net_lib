#pragma once

#include <cstdint>
#include <cstring>
#include <net_lib/assert.hpp>
#include <net_lib/types.hpp>

namespace net
{

// Mirror of BitWriter with a hard over-read guard: regardless of hostile
// input, no read ever touches memory past the buffer (the tail is loaded
// byte-wise, so no padding requirement on the input span). Once any read
// fails the reader is poisoned (ok() == false) and every later read fails.
class BitReader
{
  public:
    explicit BitReader(ConstByteSpan buffer) : m_buffer{buffer.data()}, m_num_bytes{buffer.size()}
    {
    }

    [[nodiscard]] auto read_bits(std::uint32_t& out, int bits) -> bool
    {
        NET_ASSERT(bits >= 0 && bits <= 32, "BitReader: bits out of [0,32]");
        if (bits == 0)
        {
            out = 0;
            return !m_poisoned;
        }
        if (m_poisoned || !refill(bits))
        {
            m_poisoned = true;
            return false;
        }

        out = static_cast<std::uint32_t>(m_scratch &
                                         ((bits == 32) ? 0xFFFFFFFFull : ((1ull << bits) - 1)));
        m_scratch >>= bits;
        m_scratch_bits -= bits;
        m_bits_read += static_cast<std::uint32_t>(bits);
        return true;
    }

    // Skips to the next byte boundary; non-zero padding bits mean corrupt or
    // hostile input and poison the reader.
    [[nodiscard]] auto align() -> bool
    {
        const int pad = static_cast<int>((8 - m_bits_read % 8) % 8);
        std::uint32_t padding = 0;
        if (!read_bits(padding, pad))
        {
            return false;
        }
        if (padding != 0)
        {
            m_poisoned = true;
            return false;
        }
        return true;
    }

    // Bulk byte read; aligns first. Drains pre-loaded scratch bytes, then
    // memcpys the remainder straight from the buffer.
    [[nodiscard]] auto read_bytes(ByteSpan out) -> bool
    {
        if (!align())
        {
            return false;
        }
        if (remaining_bits() < out.size() * 8)
        {
            m_poisoned = true;
            return false;
        }

        std::size_t i = 0;
        while (i < out.size() && m_scratch_bits > 0)
        {
            std::uint32_t byte = 0;
            if (!read_bits(byte, 8))
            {
                return false;
            }
            out[i++] = static_cast<std::uint8_t>(byte);
        }
        const std::size_t rest = out.size() - i;
        if (rest > 0)
        {
            std::memcpy(out.data() + i, m_buffer + m_byte_index, rest);
            m_byte_index += rest;
            m_bits_read += static_cast<std::uint32_t>(rest * 8);
        }
        return true;
    }

    [[nodiscard]] auto ok() const -> bool { return !m_poisoned; }
    [[nodiscard]] auto bits_read() const -> std::uint32_t { return m_bits_read; }

    [[nodiscard]] auto remaining_bits() const -> std::size_t
    {
        return (m_num_bytes - m_byte_index) * 8 + m_scratch_bits;
    }

  private:
    // Ensures at least `bits` are available in scratch, loading up to 4 bytes
    // at a time; the final partial word is loaded byte-exact (no over-read).
    [[nodiscard]] auto refill(int bits) -> bool
    {
        while (m_scratch_bits < static_cast<std::uint32_t>(bits))
        {
            const std::size_t available = m_num_bytes - m_byte_index;
            if (available == 0)
            {
                return false;
            }
            const std::size_t n = available < 4 ? available : 4;
            std::uint32_t word = 0;
            std::memcpy(&word, m_buffer + m_byte_index, n);
            m_scratch |= static_cast<std::uint64_t>(word) << m_scratch_bits;
            m_scratch_bits += static_cast<std::uint32_t>(n * 8);
            m_byte_index += n;
        }
        return true;
    }

    const std::uint8_t* m_buffer;
    std::size_t m_num_bytes;
    std::size_t m_byte_index = 0;
    std::uint64_t m_scratch = 0;
    std::uint32_t m_scratch_bits = 0;
    std::uint32_t m_bits_read = 0;
    bool m_poisoned = false;
};

} // namespace net
