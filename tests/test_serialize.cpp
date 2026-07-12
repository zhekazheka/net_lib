#include <array>
#include <cstdint>
#include <gtest/gtest.h>
#include <limits>
#include <net_lib/serialize.hpp>
#include <vector>

namespace
{

// A user-style struct with a single serialize function compiling to write,
// read, and measure.
struct PlayerState
{
    std::int32_t health;
    bool alive;
    float x;
    float heading;
    std::uint64_t score;
};

template <typename Stream> [[nodiscard]] auto serialize(Stream& s, PlayerState& p) -> bool
{
    if (!net::serialize_int(s, p.health, 0, 100))
    {
        return false;
    }
    if (!net::serialize_bool(s, p.alive))
    {
        return false;
    }
    if (!net::serialize_float(s, p.x))
    {
        return false;
    }
    if (!net::serialize_quantized_float(s, p.heading, 0.0f, 360.0f, 100.0f))
    {
        return false;
    }
    return net::serialize_varint(s, p.score);
}

TEST(Serialize, BitsRequiredBoundaries)
{
    static_assert(net::bits_required<0, 0>() == 0);
    static_assert(net::bits_required<5, 5>() == 0);
    static_assert(net::bits_required<0, 1>() == 1);
    static_assert(net::bits_required<0, 100>() == 7);
    static_assert(net::bits_required<0, 127>() == 7);
    static_assert(net::bits_required<0, 128>() == 8);
    static_assert(net::bits_required<-128, 127>() == 8);
    static_assert(net::bits_required<0, 2047>() == 11);
    static_assert(net::bits_required<std::numeric_limits<std::int32_t>::min(),
                                     std::numeric_limits<std::int32_t>::max()>() == 32);
    SUCCEED();
}

TEST(Serialize, StructRoundTripAndMeasureMatches)
{
    PlayerState original{.health = 73,
                         .alive = true,
                         .x = -12.75f,
                         .heading = 271.33f,
                         .score = 1'234'567'890'123ull};

    std::array<std::uint8_t, 64> buffer{};
    net::WriteStream writer{buffer};
    ASSERT_TRUE(serialize(writer, original));

    net::MeasureStream measure;
    PlayerState copy = original;
    ASSERT_TRUE(serialize(measure, copy));
    EXPECT_EQ(measure.bits_processed(), writer.bits_processed());

    const auto wire = writer.finish();
    ASSERT_TRUE(wire.has_value());
    EXPECT_EQ(wire->size(), measure.bytes_required());

    PlayerState decoded{};
    net::ReadStream reader{*wire};
    ASSERT_TRUE(serialize(reader, decoded));
    EXPECT_EQ(decoded.health, original.health);
    EXPECT_EQ(decoded.alive, original.alive);
    EXPECT_FLOAT_EQ(decoded.x, original.x);
    EXPECT_NEAR(decoded.heading, original.heading, 1.0f / 100.0f);
    EXPECT_EQ(decoded.score, original.score);
}

TEST(Serialize, IntRangeViolationOnReadFails)
{
    // Write 7 raw bits of 127, then read them as an int declared [0, 100]:
    // 127 > range -> hostile input -> false.
    std::array<std::uint8_t, 4> buffer{};
    net::WriteStream writer{buffer};
    std::uint32_t raw = 127;
    ASSERT_TRUE(net::serialize_bits(writer, raw, 7));
    const auto wire = writer.finish();
    ASSERT_TRUE(wire.has_value());

    net::ReadStream reader{*wire};
    std::int32_t value = 0;
    EXPECT_FALSE(net::serialize_int(reader, value, 0, 100));
}

TEST(Serialize, IntNegativeRangesRoundTrip)
{
    std::array<std::uint8_t, 8> buffer{};
    net::WriteStream writer{buffer};
    std::int32_t a = -100;
    std::int32_t b = std::numeric_limits<std::int32_t>::min();
    std::int32_t c = 42; // single-value range costs zero bits
    ASSERT_TRUE(net::serialize_int(writer, a, -128, 127));
    ASSERT_TRUE(net::serialize_int(writer, b, std::numeric_limits<std::int32_t>::min(),
                                   std::numeric_limits<std::int32_t>::max()));
    ASSERT_TRUE(net::serialize_int(writer, c, 42, 42));
    EXPECT_EQ(writer.bits_processed(), 8u + 32u + 0u);

    const auto wire = writer.finish();
    ASSERT_TRUE(wire.has_value());
    net::ReadStream reader{*wire};
    std::int32_t ra = 0;
    std::int32_t rb = 0;
    std::int32_t rc = 0;
    ASSERT_TRUE(net::serialize_int(reader, ra, -128, 127));
    ASSERT_TRUE(net::serialize_int(reader, rb, std::numeric_limits<std::int32_t>::min(),
                                   std::numeric_limits<std::int32_t>::max()));
    ASSERT_TRUE(net::serialize_int(reader, rc, 42, 42));
    EXPECT_EQ(ra, -100);
    EXPECT_EQ(rb, std::numeric_limits<std::int32_t>::min());
    EXPECT_EQ(rc, 42);
}

TEST(Serialize, QuantizedFloatPrecision)
{
    // Position bounds from the plan: [-256, 255] at 512 steps/m -> 18 bits.
    net::MeasureStream measure;
    float value = 0.0f;
    ASSERT_TRUE(net::serialize_quantized_float(measure, value, -256.0f, 255.0f, 512.0f));
    EXPECT_EQ(measure.bits_processed(), 18u);

    std::array<std::uint8_t, 8> buffer{};
    net::WriteStream writer{buffer};
    float original = 13.3712f;
    ASSERT_TRUE(net::serialize_quantized_float(writer, original, -256.0f, 255.0f, 512.0f));
    const auto wire = writer.finish();
    ASSERT_TRUE(wire.has_value());

    net::ReadStream reader{*wire};
    float decoded = 0.0f;
    ASSERT_TRUE(net::serialize_quantized_float(reader, decoded, -256.0f, 255.0f, 512.0f));
    EXPECT_NEAR(decoded, original, 1.0f / 512.0f);
}

TEST(Serialize, QuantizedFloatClampsOutOfBoundsOnWrite)
{
    std::array<std::uint8_t, 8> buffer{};
    net::WriteStream writer{buffer};
    float too_big = 10'000.0f;
    ASSERT_TRUE(net::serialize_quantized_float(writer, too_big, 0.0f, 100.0f, 10.0f));
    const auto wire = writer.finish();
    ASSERT_TRUE(wire.has_value());

    net::ReadStream reader{*wire};
    float decoded = 0.0f;
    ASSERT_TRUE(net::serialize_quantized_float(reader, decoded, 0.0f, 100.0f, 10.0f));
    EXPECT_FLOAT_EQ(decoded, 100.0f);
}

TEST(Serialize, VarintEdges)
{
    const std::uint64_t cases[] = {
        0, 1, 127, 128, 16'383, 16'384, 0xFFFF'FFFFull, std::numeric_limits<std::uint64_t>::max()};
    for (const std::uint64_t original : cases)
    {
        std::array<std::uint8_t, 12> buffer{};
        net::WriteStream writer{buffer};
        std::uint64_t value = original;
        ASSERT_TRUE(net::serialize_varint(writer, value));
        const auto wire = writer.finish();
        ASSERT_TRUE(wire.has_value());

        net::ReadStream reader{*wire};
        std::uint64_t decoded = 0;
        ASSERT_TRUE(net::serialize_varint(reader, decoded));
        EXPECT_EQ(decoded, original);
    }
}

TEST(Serialize, VarintHostileUnterminatedFails)
{
    // Ten continuation groups with no terminator: wider than 64 bits.
    std::vector<std::uint8_t> hostile(12, 0xFF);
    net::ReadStream reader{{hostile.data(), hostile.size()}};
    std::uint64_t value = 0;
    EXPECT_FALSE(net::serialize_varint(reader, value));
}

TEST(Serialize, TruncatedBufferPoisonsRead)
{
    PlayerState original{.health = 50, .alive = true, .x = 1.0f, .heading = 90.0f, .score = 99};
    std::array<std::uint8_t, 64> buffer{};
    net::WriteStream writer{buffer};
    ASSERT_TRUE(serialize(writer, original));
    const auto wire = writer.finish();
    ASSERT_TRUE(wire.has_value());

    // Chop the wire short at every possible length: reads must fail cleanly,
    // never crash, never over-read.
    for (std::size_t len = 0; len < wire->size(); ++len)
    {
        net::ReadStream reader{wire->first(len)};
        PlayerState decoded{};
        EXPECT_FALSE(serialize(reader, decoded));
    }
}

TEST(Serialize, WriteOverflowSurfacesAtFinish)
{
    std::array<std::uint8_t, 4> tiny{};
    net::WriteStream writer{tiny};
    float value = 1.0f;
    ASSERT_TRUE(net::serialize_float(writer, value));
    EXPECT_FALSE(net::serialize_float(writer, value)); // does not fit

    const auto wire = writer.finish();
    ASSERT_FALSE(wire.has_value());
    EXPECT_EQ(wire.error().code, net::NetErrorCode::serialization_overflow);
}

} // namespace
