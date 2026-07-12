#include <array>
#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/bit_reader.hpp>
#include <net_lib/bit_writer.hpp>
#include <vector>

namespace
{

TEST(BitStream, RoundTripMixedWidths)
{
    std::array<std::uint8_t, 64> buffer{};
    net::BitWriter writer{buffer};

    EXPECT_TRUE(writer.write_bits(1, 1));
    EXPECT_TRUE(writer.write_bits(0x2A, 7));
    EXPECT_TRUE(writer.write_bits(0xBEEF, 16));
    EXPECT_TRUE(writer.write_bits(0xDEADBEEF, 32));
    EXPECT_TRUE(writer.write_bits(5, 3));
    writer.flush();
    ASSERT_TRUE(writer.ok());

    net::BitReader reader{{buffer.data(), writer.bytes_written()}};
    std::uint32_t value = 0;
    EXPECT_TRUE(reader.read_bits(value, 1));
    EXPECT_EQ(value, 1u);
    EXPECT_TRUE(reader.read_bits(value, 7));
    EXPECT_EQ(value, 0x2Au);
    EXPECT_TRUE(reader.read_bits(value, 16));
    EXPECT_EQ(value, 0xBEEFu);
    EXPECT_TRUE(reader.read_bits(value, 32));
    EXPECT_EQ(value, 0xDEADBEEFu);
    EXPECT_TRUE(reader.read_bits(value, 3));
    EXPECT_EQ(value, 5u);
    EXPECT_TRUE(reader.ok());
}

TEST(BitStream, SeededRandomizedRoundTrip)
{
    std::uint32_t rng = 0x12345678;
    auto next = [&rng]
    {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        return rng;
    };

    for (int iteration = 0; iteration < 100; ++iteration)
    {
        std::vector<std::pair<std::uint32_t, int>> values;
        std::vector<std::uint8_t> buffer(1024);
        net::BitWriter writer{buffer};

        for (int i = 0; i < 200; ++i)
        {
            const int bits = 1 + static_cast<int>(next() % 32);
            const std::uint32_t value = bits == 32 ? next() : (next() & ((1u << bits) - 1));
            values.emplace_back(value, bits);
            ASSERT_TRUE(writer.write_bits(value, bits));
        }
        writer.flush();
        ASSERT_TRUE(writer.ok());

        net::BitReader reader{{buffer.data(), writer.bytes_written()}};
        for (const auto& [expected, bits] : values)
        {
            std::uint32_t value = 0;
            ASSERT_TRUE(reader.read_bits(value, bits));
            ASSERT_EQ(value, expected);
        }
    }
}

TEST(BitStream, WriterOverflowPoisons)
{
    std::array<std::uint8_t, 4> buffer{};
    net::BitWriter writer{buffer};

    EXPECT_TRUE(writer.write_bits(0xFFFFFFFF, 32));
    EXPECT_FALSE(writer.write_bits(1, 1)); // 33rd bit does not fit
    EXPECT_FALSE(writer.ok());
    EXPECT_FALSE(writer.write_bits(0, 5)); // sticky
}

TEST(BitStream, ReaderOverReadGuard)
{
    std::array<std::uint8_t, 4> buffer{0xAA, 0xBB, 0xCC, 0xDD};
    net::BitReader reader{buffer};

    std::uint32_t value = 0;
    EXPECT_TRUE(reader.read_bits(value, 32));
    EXPECT_FALSE(reader.read_bits(value, 1)); // past the end
    EXPECT_FALSE(reader.ok());
    EXPECT_FALSE(reader.read_bits(value, 8)); // poisoned stays poisoned
}

TEST(BitStream, ReaderHandlesNonWordSizedTail)
{
    // Wire sizes are byte-exact, not word-padded: a 5-byte buffer must be
    // fully readable with no over-read.
    std::array<std::uint8_t, 8> storage{};
    net::BitWriter writer{storage};
    EXPECT_TRUE(writer.write_bits(0x1234567, 28));
    EXPECT_TRUE(writer.write_bits(0x3FF, 10));
    writer.flush();
    EXPECT_EQ(writer.bytes_written(), 5u);

    net::BitReader reader{{storage.data(), 5}};
    std::uint32_t value = 0;
    EXPECT_TRUE(reader.read_bits(value, 28));
    EXPECT_EQ(value, 0x1234567u);
    EXPECT_TRUE(reader.read_bits(value, 10));
    EXPECT_EQ(value, 0x3FFu);
}

TEST(BitStream, AlignRoundTripAndPaddingCheck)
{
    std::array<std::uint8_t, 16> buffer{};
    net::BitWriter writer{buffer};
    EXPECT_TRUE(writer.write_bits(3, 2));
    EXPECT_TRUE(writer.align());
    EXPECT_TRUE(writer.write_bits(0x42, 8));
    writer.flush();

    net::BitReader reader{{buffer.data(), writer.bytes_written()}};
    std::uint32_t value = 0;
    EXPECT_TRUE(reader.read_bits(value, 2));
    EXPECT_TRUE(reader.align());
    EXPECT_TRUE(reader.read_bits(value, 8));
    EXPECT_EQ(value, 0x42u);

    // Non-zero padding is hostile input: poison.
    std::array<std::uint8_t, 4> corrupt{0b1111'1111, 0, 0, 0};
    net::BitReader hostile{corrupt};
    EXPECT_TRUE(hostile.read_bits(value, 2));
    EXPECT_FALSE(hostile.align());
    EXPECT_FALSE(hostile.ok());
}

TEST(BitStream, ByteBlocksRoundTrip)
{
    std::vector<std::uint8_t> payload(333);
    for (std::size_t i = 0; i < payload.size(); ++i)
    {
        payload[i] = static_cast<std::uint8_t>(i * 7 + 1);
    }

    std::vector<std::uint8_t> buffer(512);
    net::BitWriter writer{buffer};
    EXPECT_TRUE(writer.write_bits(5, 3)); // force unaligned start
    EXPECT_TRUE(writer.write_bytes(payload));
    EXPECT_TRUE(writer.write_bits(2, 2));
    writer.flush();
    ASSERT_TRUE(writer.ok());

    net::BitReader reader{{buffer.data(), writer.bytes_written()}};
    std::uint32_t value = 0;
    EXPECT_TRUE(reader.read_bits(value, 3));
    std::vector<std::uint8_t> read_back(payload.size());
    EXPECT_TRUE(reader.read_bytes(read_back));
    EXPECT_EQ(read_back, payload);
    EXPECT_TRUE(reader.read_bits(value, 2));
    EXPECT_EQ(value, 2u);
}

TEST(BitStream, ReadBytesOverReadFails)
{
    std::array<std::uint8_t, 4> buffer{1, 2, 3, 4};
    net::BitReader reader{buffer};

    std::array<std::uint8_t, 8> out{};
    EXPECT_FALSE(reader.read_bytes(out));
    EXPECT_FALSE(reader.ok());
}

} // namespace
