#pragma once

#include <bit>
#include <cstdint>
#include <cstring>
#include <net_lib/assert.hpp>
#include <net_lib/types.hpp>

namespace net
{

// The wire is little-endian; the packer stores 32-bit words with memcpy.
// Revisit with explicit byte-order conversion if a big-endian port ever lands.
static_assert(std::endian::native == std::endian::little,
              "net_lib wire format assumes a little-endian host");

// Packs bits into a 64-bit scratch word, flushing 32-bit words to the buffer.
// Buffer size must be a multiple of 4 (flush stores whole words; the logical
// wire size is bytes_written(), which is ceil(bits/8)).
//
// Failure discipline: any overflow poisons the writer (ok() == false) and all
// further writes fail — callers check once at the end, not per call.
class BitWriter
{
  public:
    explicit BitWriter(ByteSpan buffer)
        : m_buffer{buffer.data()}, m_num_bits{static_cast<std::uint32_t>(buffer.size() * 8)}
    {
        NET_ASSERT(buffer.size() % 4 == 0, "BitWriter: buffer size must be a multiple of 4");
    }

    [[nodiscard]] auto write_bits(std::uint32_t value, int bits) -> bool
    {
        NET_ASSERT(bits >= 0 && bits <= 32, "BitWriter: bits out of [0,32]");
        if (bits == 0)
        {
            return !m_overflow;
        }
        NET_ASSERT(bits == 32 || value < (1u << bits), "BitWriter: value wider than bit count");

        if (m_overflow || m_bits_written + static_cast<std::uint32_t>(bits) > m_num_bits)
        {
            m_overflow = true;
            return false;
        }

        m_scratch |= static_cast<std::uint64_t>(value) << m_scratch_bits;
        m_scratch_bits += bits;
        m_bits_written += static_cast<std::uint32_t>(bits);

        if (m_scratch_bits >= 32)
        {
            flush_word(static_cast<std::uint32_t>(m_scratch));
            m_scratch >>= 32;
            m_scratch_bits -= 32;
        }
        return true;
    }

    // Zero-pads to the next byte boundary (no-op when already aligned).
    [[nodiscard]] auto align() -> bool
    {
        const int pad = static_cast<int>((8 - m_bits_written % 8) % 8);
        return write_bits(0, pad);
    }

    // Bulk byte write; aligns first. Word-aligned middle goes through memcpy.
    [[nodiscard]] auto write_bytes(ConstByteSpan data) -> bool
    {
        if (!align())
        {
            return false;
        }
        if (m_bits_written + data.size() * 8 > m_num_bits)
        {
            m_overflow = true;
            return false;
        }

        std::size_t i = 0;
        while (i < data.size() && m_bits_written % 32 != 0)
        {
            if (!write_bits(data[i], 8))
            {
                return false;
            }
            ++i;
        }
        // Invariant: scratch_bits == bits_written % 32, so scratch is empty here.
        const std::size_t words = (data.size() - i) / 4;
        if (words > 0)
        {
            std::memcpy(m_buffer + m_bits_written / 8, data.data() + i, words * 4);
            m_bits_written += static_cast<std::uint32_t>(words * 32);
            i += words * 4;
        }
        while (i < data.size())
        {
            if (!write_bits(data[i], 8))
            {
                return false;
            }
            ++i;
        }
        return true;
    }

    // Stores the final partial word. Call exactly once, after the last write.
    void flush()
    {
        if (m_scratch_bits > 0)
        {
            flush_word(static_cast<std::uint32_t>(m_scratch));
            m_scratch = 0;
            m_scratch_bits = 0;
        }
    }

    [[nodiscard]] auto ok() const -> bool { return !m_overflow; }
    [[nodiscard]] auto bits_written() const -> std::uint32_t { return m_bits_written; }
    [[nodiscard]] auto bytes_written() const -> std::uint32_t { return (m_bits_written + 7) / 8; }

  private:
    void flush_word(std::uint32_t word)
    {
        // bits_written already counts the scratch content; the word slot to
        // store is the one *before* the current logical position.
        const std::uint32_t byte_offset = (m_bits_written - m_scratch_bits) / 32 * 4;
        std::memcpy(m_buffer + byte_offset, &word, 4);
    }

    std::uint8_t* m_buffer;
    std::uint64_t m_scratch = 0;
    std::uint32_t m_scratch_bits = 0;
    std::uint32_t m_bits_written = 0;
    std::uint32_t m_num_bits;
    bool m_overflow = false;
};

} // namespace net
