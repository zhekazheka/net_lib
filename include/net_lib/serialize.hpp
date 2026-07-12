#pragma once

#include <bit>
#include <cmath>
#include <cstdint>
#include <net_lib/assert.hpp>
#include <net_lib/bit_reader.hpp>
#include <net_lib/bit_writer.hpp>
#include <net_lib/error.hpp>
#include <net_lib/types.hpp>

// Unified serialization: one templated serialize function compiles into
// write, read, AND measure (exact fits-in-packet checks with zero copying).
//
//   template <typename Stream> bool serialize(Stream& s, FireEvent& event)
//   {
//       if (!serialize_int(s, event.weapon, 0, 15)) return false;
//       if (!serialize_bool(s, event.critical)) return false;
//       return true;
//   }
//
// Internals use the bool-abort discipline (hot path); std::expected appears
// where user code meets the API (WriteStream::finish()). On read, every value
// is range-checked: violations poison the stream — hostile input is a normal
// data-path branch, never an assert.

namespace net
{

// Bits needed to encode [Min, Max] (0 when the range is a single value).
template <std::int64_t Min, std::int64_t Max> [[nodiscard]] consteval auto bits_required() -> int
{
    static_assert(Min <= Max, "bits_required: empty range");
    static_assert(Max - Min <= 0xFFFFFFFFll, "bits_required: range wider than 32 bits");
    if constexpr (Min == Max)
    {
        return 0;
    }
    else
    {
        return std::bit_width(static_cast<std::uint64_t>(Max - Min));
    }
}

[[nodiscard]] constexpr auto bits_required_for_range(std::uint32_t range) -> int
{
    return range == 0 ? 0 : std::bit_width(range);
}

class WriteStream
{
  public:
    static constexpr bool is_writing = true;
    static constexpr bool is_reading = false;
    static constexpr bool is_measuring = false;

    explicit WriteStream(ByteSpan buffer) : m_writer{buffer}, m_buffer_start{buffer.data()} {}

    [[nodiscard]] auto bits(std::uint32_t& value, int count) -> bool
    {
        return m_writer.write_bits(value, count);
    }
    [[nodiscard]] auto align() -> bool { return m_writer.align(); }
    [[nodiscard]] auto bytes(ByteSpan data) -> bool { return m_writer.write_bytes(data); }

    // Flush and hand back the wire bytes; the only expected-returning edge.
    [[nodiscard]] auto finish() -> NetResult<ConstByteSpan>
    {
        if (!m_writer.ok())
        {
            return make_error(NetErrorCode::serialization_overflow);
        }
        m_writer.flush();
        return ConstByteSpan{m_buffer_start, m_writer.bytes_written()};
    }

    [[nodiscard]] auto ok() const -> bool { return m_writer.ok(); }
    [[nodiscard]] auto bits_processed() const -> std::uint32_t { return m_writer.bits_written(); }

  private:
    BitWriter m_writer;
    const std::uint8_t* m_buffer_start;
};

class ReadStream
{
  public:
    static constexpr bool is_writing = false;
    static constexpr bool is_reading = true;
    static constexpr bool is_measuring = false;

    explicit ReadStream(ConstByteSpan buffer) : m_reader{buffer} {}

    [[nodiscard]] auto bits(std::uint32_t& value, int count) -> bool
    {
        return m_reader.read_bits(value, count);
    }
    [[nodiscard]] auto align() -> bool { return m_reader.align(); }
    [[nodiscard]] auto bytes(ByteSpan data) -> bool { return m_reader.read_bytes(data); }

    [[nodiscard]] auto ok() const -> bool { return m_reader.ok(); }
    [[nodiscard]] auto bits_processed() const -> std::uint32_t { return m_reader.bits_read(); }
    [[nodiscard]] auto remaining_bits() const -> std::size_t { return m_reader.remaining_bits(); }

  private:
    BitReader m_reader;
};

class MeasureStream
{
  public:
    static constexpr bool is_writing = false;
    static constexpr bool is_reading = false;
    static constexpr bool is_measuring = true;

    [[nodiscard]] auto bits(std::uint32_t& /*value*/, int count) -> bool
    {
        m_bits += static_cast<std::uint32_t>(count);
        return true;
    }
    [[nodiscard]] auto align() -> bool
    {
        m_bits = (m_bits + 7) / 8 * 8;
        return true;
    }
    [[nodiscard]] auto bytes(ByteSpan data) -> bool
    {
        (void)align();
        m_bits += static_cast<std::uint32_t>(data.size() * 8);
        return true;
    }

    [[nodiscard]] auto ok() const -> bool { return true; }
    [[nodiscard]] auto bits_processed() const -> std::uint32_t { return m_bits; }
    [[nodiscard]] auto bytes_required() const -> std::uint32_t { return (m_bits + 7) / 8; }

  private:
    std::uint32_t m_bits = 0;
};

// ── Primitives ───────────────────────────────────────────────

template <typename Stream>
[[nodiscard]] auto serialize_bits(Stream& stream, std::uint32_t& value, int bits) -> bool
{
    return stream.bits(value, bits);
}

template <typename Stream>
[[nodiscard]] auto serialize_int(Stream& stream, std::int32_t& value, std::int32_t min,
                                 std::int32_t max) -> bool
{
    NET_ASSERT(min <= max, "serialize_int: empty range");
    const auto range =
        static_cast<std::uint32_t>(static_cast<std::int64_t>(max) - static_cast<std::int64_t>(min));
    const int bits = bits_required_for_range(range);

    std::uint32_t unsigned_value = 0;
    if constexpr (Stream::is_writing)
    {
        NET_ASSERT(value >= min && value <= max, "serialize_int: value out of range");
        if (value < min || value > max)
        {
            return false;
        }
        unsigned_value = static_cast<std::uint32_t>(static_cast<std::int64_t>(value) - min);
    }
    if (!stream.bits(unsigned_value, bits))
    {
        return false;
    }
    if constexpr (Stream::is_reading)
    {
        if (unsigned_value > range)
        {
            return false; // hostile: wire value outside the declared range
        }
        value = static_cast<std::int32_t>(static_cast<std::int64_t>(min) + unsigned_value);
    }
    return true;
}

template <typename Stream> [[nodiscard]] auto serialize_bool(Stream& stream, bool& value) -> bool
{
    std::uint32_t bit = 0;
    if constexpr (Stream::is_writing)
    {
        bit = value ? 1 : 0;
    }
    if (!stream.bits(bit, 1))
    {
        return false;
    }
    if constexpr (Stream::is_reading)
    {
        value = bit != 0;
    }
    return true;
}

template <typename Stream> [[nodiscard]] auto serialize_float(Stream& stream, float& value) -> bool
{
    std::uint32_t raw = 0;
    if constexpr (Stream::is_writing)
    {
        raw = std::bit_cast<std::uint32_t>(value);
    }
    if (!stream.bits(raw, 32))
    {
        return false;
    }
    if constexpr (Stream::is_reading)
    {
        value = std::bit_cast<float>(raw);
    }
    return true;
}

template <typename Stream>
[[nodiscard]] auto serialize_double(Stream& stream, double& value) -> bool
{
    std::uint64_t raw = 0;
    if constexpr (Stream::is_writing)
    {
        raw = std::bit_cast<std::uint64_t>(value);
    }
    auto low = static_cast<std::uint32_t>(raw & 0xFFFFFFFFull);
    auto high = static_cast<std::uint32_t>(raw >> 32);
    if (!stream.bits(low, 32) || !stream.bits(high, 32))
    {
        return false;
    }
    if constexpr (Stream::is_reading)
    {
        value = std::bit_cast<double>(static_cast<std::uint64_t>(high) << 32 | low);
    }
    return true;
}

// Quantized float over [min, max] at `resolution` steps per unit.
// Example: position in [-256, 255] m at 512 steps/m (~2 mm) -> 18 bits.
template <typename Stream>
[[nodiscard]] auto serialize_quantized_float(Stream& stream, float& value, float min, float max,
                                             float resolution) -> bool
{
    NET_ASSERT(min < max && resolution > 0.0f, "serialize_quantized_float: bad parameters");
    const auto range = static_cast<std::uint32_t>(std::ceil((max - min) * resolution));
    const int bits = bits_required_for_range(range);

    std::uint32_t steps = 0;
    if constexpr (Stream::is_writing)
    {
        const float clamped = value < min ? min : (value > max ? max : value);
        const auto quantized =
            static_cast<std::uint32_t>(std::lround((clamped - min) * resolution));
        steps = quantized > range ? range : quantized;
    }
    if (!stream.bits(steps, bits))
    {
        return false;
    }
    if constexpr (Stream::is_reading)
    {
        if (steps > range)
        {
            return false; // hostile
        }
        value = min + static_cast<float>(steps) / resolution;
    }
    return true;
}

// Raw byte block (fixed size known to both sides); aligns to a byte boundary.
template <typename Stream> [[nodiscard]] auto serialize_bytes(Stream& stream, ByteSpan data) -> bool
{
    return stream.bytes(data);
}

// LEB128-style varint: 7 bits + continuation per group, up to 10 groups.
// Use ONLY for genuinely open-ended values; prefer serialize_int when the
// range is known (no wasted continuation bits).
template <typename Stream>
[[nodiscard]] auto serialize_varint(Stream& stream, std::uint64_t& value) -> bool
{
    if constexpr (Stream::is_reading)
    {
        std::uint64_t result = 0;
        for (int group = 0; group < 10; ++group)
        {
            std::uint32_t byte = 0;
            if (!stream.bits(byte, 8))
            {
                return false;
            }
            // Group 9 (bits 63..70) may only carry the final single bit.
            if (group == 9 && byte > 1)
            {
                return false; // hostile: value wider than 64 bits
            }
            result |= static_cast<std::uint64_t>(byte & 0x7F) << (group * 7);
            if ((byte & 0x80) == 0)
            {
                value = result;
                return true;
            }
        }
        return false; // hostile: unterminated varint
    }
    else
    {
        std::uint64_t remaining = value;
        do
        {
            std::uint32_t byte = static_cast<std::uint32_t>(remaining & 0x7F);
            remaining >>= 7;
            if (remaining != 0)
            {
                byte |= 0x80;
            }
            if (!stream.bits(byte, 8))
            {
                return false;
            }
        } while (remaining != 0);
        return true;
    }
}

} // namespace net
