#include <array>
#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/wire.hpp>
#include <vector>

namespace
{

TEST(Wire, DatagramHeaderRoundTrip)
{
    for (std::uint8_t type = 0; type <= net::k_max_packet_type; ++type)
    {
        std::array<std::uint8_t, net::k_datagram_header_size> buffer{};
        const net::DatagramHeader header{static_cast<net::PacketType>(type), 0xABCD};
        EXPECT_EQ(net::encode_datagram_header(buffer, header), net::k_datagram_header_size);

        const auto decoded = net::decode_datagram_header(buffer);
        ASSERT_TRUE(decoded.has_value());
        EXPECT_EQ(decoded->type, header.type);
        EXPECT_EQ(decoded->sequence, header.sequence);

        const auto peeked = net::peek_packet_type(buffer);
        ASSERT_TRUE(peeked.has_value());
        EXPECT_EQ(*peeked, header.type);
    }
}

TEST(Wire, DecodeRejectsHostileHeaders)
{
    // Too short.
    std::array<std::uint8_t, 2> tiny{3, 0};
    EXPECT_FALSE(net::decode_datagram_header(tiny).has_value());
    EXPECT_FALSE(net::peek_packet_type({tiny.data(), 0}).has_value());

    // Unknown packet type.
    std::array<std::uint8_t, 3> unknown{5, 0, 0};
    EXPECT_FALSE(net::decode_datagram_header(unknown).has_value());

    // Reserved high nibble set.
    std::array<std::uint8_t, 3> reserved{0x13, 0, 0};
    EXPECT_FALSE(net::decode_datagram_header(reserved).has_value());
    EXPECT_FALSE(net::peek_packet_type(reserved).has_value());
}

TEST(Wire, AadBindsProtocolAndPrefix)
{
    const auto a = net::make_datagram_aad(0x1234, 3);
    const auto same = net::make_datagram_aad(0x1234, 3);
    const auto other_protocol = net::make_datagram_aad(0x9999, 3);
    const auto other_prefix = net::make_datagram_aad(0x1234, 4);

    EXPECT_EQ(a.bytes, same.bytes);
    EXPECT_NE(a.bytes, other_protocol.bytes);
    EXPECT_NE(a.bytes, other_prefix.bytes);
}

TEST(Wire, PayloadHeaderRoundTripAllShapes)
{
    net::PayloadHeader shapes[] = {
        {.is_fragment = false, .has_acks = false, .packet_sequence = 7},
        {.is_fragment = false,
         .has_acks = true,
         .ack = 0xFFFF,
         .ack_bits = 0xA5A5A5A5,
         .packet_sequence = 42},
        {.is_fragment = true,
         .has_acks = false,
         .packet_sequence = 1,
         .fragment_index = 3,
         .fragment_count = 4},
        {.is_fragment = true,
         .has_acks = true,
         .ack = 100,
         .ack_bits = 1,
         .packet_sequence = 0xFFFF,
         .fragment_index = 0,
         .fragment_count = 255},
    };

    for (auto& original : shapes)
    {
        std::array<std::uint8_t, 16> buffer{};
        net::WriteStream writer{buffer};
        ASSERT_TRUE(net::serialize_payload_header(writer, original));

        net::MeasureStream measure;
        net::PayloadHeader copy = original;
        ASSERT_TRUE(net::serialize_payload_header(measure, copy));
        EXPECT_EQ(measure.bits_processed(), writer.bits_processed());

        const auto wire = writer.finish();
        ASSERT_TRUE(wire.has_value());

        net::ReadStream reader{*wire};
        net::PayloadHeader decoded;
        ASSERT_TRUE(net::serialize_payload_header(reader, decoded));
        EXPECT_EQ(decoded.is_fragment, original.is_fragment);
        EXPECT_EQ(decoded.has_acks, original.has_acks);
        EXPECT_EQ(decoded.ack, original.ack);
        EXPECT_EQ(decoded.ack_bits, original.ack_bits);
        EXPECT_EQ(decoded.packet_sequence, original.packet_sequence);
        EXPECT_EQ(decoded.fragment_index, original.fragment_index);
        EXPECT_EQ(decoded.fragment_count, original.fragment_count);
    }
}

TEST(Wire, PayloadHeaderRejectsHostileInput)
{
    // Reserved flag bits set.
    {
        std::array<std::uint8_t, 8> raw{0xFC, 0, 0, 0, 0, 0, 0, 0};
        net::ReadStream reader{raw};
        net::PayloadHeader header;
        EXPECT_FALSE(net::serialize_payload_header(reader, header));
    }
    // Fragment with count 0 (flags=1, then seq u16, then index=0, count=0).
    {
        std::array<std::uint8_t, 8> raw{0x01, 0x07, 0x00, 0x00, 0x00, 0, 0, 0};
        net::ReadStream reader{raw};
        net::PayloadHeader header;
        EXPECT_FALSE(net::serialize_payload_header(reader, header));
    }
    // Truncated at every length of a full-featured header.
    {
        net::PayloadHeader full{.is_fragment = true,
                                .has_acks = true,
                                .ack = 9,
                                .ack_bits = 0xF,
                                .packet_sequence = 5,
                                .fragment_index = 1,
                                .fragment_count = 2};
        std::array<std::uint8_t, 16> buffer{};
        net::WriteStream writer{buffer};
        ASSERT_TRUE(net::serialize_payload_header(writer, full));
        const auto wire = writer.finish();
        ASSERT_TRUE(wire.has_value());
        for (std::size_t len = 0; len < wire->size(); ++len)
        {
            net::ReadStream reader{wire->first(len)};
            net::PayloadHeader header;
            EXPECT_FALSE(net::serialize_payload_header(reader, header)) << len;
        }
    }
}

TEST(Wire, DecodeSurvivesGarbageFuzz)
{
    // Seeded xorshift garbage of every small size: decode must never crash
    // and must return value-or-error, never UB (ASan/valgrind would flag).
    std::uint32_t rng = 0xFEEDFACE;
    auto next = [&rng]
    {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        return rng;
    };

    for (int iteration = 0; iteration < 2000; ++iteration)
    {
        std::vector<std::uint8_t> garbage(next() % 64);
        for (auto& byte : garbage)
        {
            byte = static_cast<std::uint8_t>(next());
        }
        (void)net::decode_datagram_header(garbage);
        (void)net::peek_packet_type(garbage);

        net::ReadStream reader{{garbage.data(), garbage.size()}};
        net::PayloadHeader header;
        (void)net::serialize_payload_header(reader, header);
    }
    SUCCEED();
}

TEST(Wire, AckGenerationAgainstScriptedLoss)
{
    struct Received
    {
    };
    net::SequenceBuffer<Received, 256> received;

    // Receive 0..99 but drop every sequence divisible by 7.
    for (std::uint16_t seq = 0; seq < 100; ++seq)
    {
        if (seq % 7 == 0)
        {
            continue;
        }
        ASSERT_NE(received.insert(seq), nullptr);
    }

    const net::AckRange range = net::generate_acks(received);
    EXPECT_EQ(range.ack, 99);

    // bit i acknowledges (ack - 1 - i); sequences divisible by 7 must be 0.
    for (int i = 0; i < 32; ++i)
    {
        const auto seq = static_cast<std::uint16_t>(99 - 1 - i);
        const bool acked = (range.ack_bits & (1u << i)) != 0;
        EXPECT_EQ(acked, seq % 7 != 0) << "sequence " << seq;
    }

    // Consumption: for_each_acked visits exactly the received set.
    int visited = 0;
    net::for_each_acked(range,
                        [&](std::uint16_t seq)
                        {
                            EXPECT_TRUE(received.exists(seq)) << seq;
                            ++visited;
                        });
    EXPECT_EQ(visited, 1 + 32 - 5); // ack + 32 bits minus the five dropped in range
}

} // namespace
