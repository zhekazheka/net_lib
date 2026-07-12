#include <array>
#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/channel.hpp>
#include <string_view>
#include <vector>

namespace
{

constexpr std::size_t k_arena_bytes = 8u << 20;

auto make_message(std::string_view text) -> net::ConstByteSpan
{
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

auto as_text(net::ConstByteSpan span) -> std::string_view
{
    return {reinterpret_cast<const char*>(span.data()), span.size()};
}

// Packs sender's pending records and feeds them into the receiver, simulating
// one delivered packet. Returns packed reliable ids.
auto transfer(net::Channel& sender, net::Channel& receiver, double now,
              std::uint32_t max_bytes = 1200) -> std::vector<std::uint16_t>
{
    std::vector<std::uint8_t> buffer(1204);
    net::BitWriter writer{buffer};
    std::array<std::uint16_t, 64> ids{};
    const auto result = sender.pack(writer, max_bytes, now, ids);
    writer.flush();

    std::vector<std::uint16_t> packed(ids.begin(), ids.begin() + result.message_count);

    if (result.bytes_written == 0)
    {
        return packed;
    }

    net::BitReader reader{{buffer.data(), writer.bytes_written()}};
    // Each record starts with the channel id (transport's routing byte).
    while (reader.remaining_bits() >= 8)
    {
        std::uint32_t channel_id = 0;
        EXPECT_TRUE(reader.read_bits(channel_id, 8)) << "corrupt channel id";
        EXPECT_EQ(channel_id, 0u);
        if (!receiver.unpack(reader))
        {
            ADD_FAILURE() << "unpack failed";
            break;
        }
    }
    return packed;
}

auto drain(net::Channel& channel) -> std::vector<std::string>
{
    std::vector<std::string> messages;
    net::ConstByteSpan span;
    while (channel.poll_receive(span))
    {
        messages.emplace_back(as_text(span));
    }
    return messages;
}

class ChannelTest : public ::testing::Test
{
  protected:
    ChannelTest() : m_backing(k_arena_bytes), m_arena{m_backing} {}

    auto make_pair(net::ChannelType type, std::uint32_t capacity = 8, std::uint32_t max_size = 64)
        -> std::pair<net::Channel, net::Channel>
    {
        const net::ChannelConfig config{
            .type = type, .max_message_size = max_size, .message_capacity = capacity};
        return {net::Channel{m_arena, 0, config}, net::Channel{m_arena, 0, config}};
    }

    std::vector<std::uint8_t> m_backing;
    net::Arena m_arena;
};

TEST_F(ChannelTest, UnreliableDeliversOnceNoResend)
{
    auto [sender, receiver] = make_pair(net::ChannelType::unreliable);
    ASSERT_TRUE(sender.send(make_message("hello"), 0.0).has_value());
    ASSERT_TRUE(sender.send(make_message("world"), 0.0).has_value());

    transfer(sender, receiver, 0.0);
    EXPECT_EQ(drain(receiver), (std::vector<std::string>{"hello", "world"}));

    // Fire once: nothing left to pack even without acks.
    EXPECT_FALSE(sender.has_sendable(1.0));
}

TEST_F(ChannelTest, UnreliableSequencedDropsStale)
{
    auto [sender, receiver] = make_pair(net::ChannelType::unreliable_sequenced);

    // Deliver id 0 and id 1 out of order by packing them into two packets and
    // feeding the second first.
    ASSERT_TRUE(sender.send(make_message("old"), 0.0).has_value());
    std::vector<std::uint8_t> first(1204);
    net::BitWriter first_writer{first};
    std::array<std::uint16_t, 64> ids{};
    (void)sender.pack(first_writer, 1200, 0.0, ids);
    first_writer.flush();

    ASSERT_TRUE(sender.send(make_message("new"), 0.0).has_value());
    std::vector<std::uint8_t> second(1204);
    net::BitWriter second_writer{second};
    (void)sender.pack(second_writer, 1200, 0.0, ids);
    second_writer.flush();

    auto feed = [&receiver](const std::vector<std::uint8_t>& bytes, std::uint32_t size)
    {
        net::BitReader reader{{bytes.data(), size}};
        std::uint32_t channel_id = 0;
        ASSERT_TRUE(reader.read_bits(channel_id, 8));
        ASSERT_TRUE(receiver.unpack(reader));
    };
    feed(second, second_writer.bytes_written()); // "new" (id 1) arrives first
    feed(first, first_writer.bytes_written());   // "old" (id 0) is now stale

    EXPECT_EQ(drain(receiver), (std::vector<std::string>{"new"}));
    EXPECT_EQ(receiver.dropped_receives(), 1u);
}

TEST_F(ChannelTest, ReliableOrderedDeliversInOrderAcrossLossAndReorder)
{
    auto [sender, receiver] = make_pair(net::ChannelType::reliable_ordered, 64);

    for (int i = 0; i < 10; ++i)
    {
        char text[8];
        std::snprintf(text, sizeof(text), "m%d", i);
        ASSERT_TRUE(sender.send(make_message(text), 0.0).has_value());
    }

    // Packet 1 (m0..m9) is LOST: pack into the void (marks sent).
    {
        std::vector<std::uint8_t> lost(1204);
        net::BitWriter writer{lost};
        std::array<std::uint16_t, 64> ids{};
        (void)sender.pack(writer, 1200, 0.0, ids);
    }
    EXPECT_TRUE(drain(receiver).empty());

    // After resend_time everything is due again and delivers in order.
    transfer(sender, receiver, 0.2);
    const auto messages = drain(receiver);
    ASSERT_EQ(messages.size(), 10u);
    for (int i = 0; i < 10; ++i)
    {
        char text[8];
        std::snprintf(text, sizeof(text), "m%d", i);
        EXPECT_EQ(messages[i], text);
    }
}

TEST_F(ChannelTest, ReliableResendStopsAfterAck)
{
    auto [sender, receiver] = make_pair(net::ChannelType::reliable_ordered);
    ASSERT_TRUE(sender.send(make_message("payload"), 0.0).has_value());

    const auto ids = transfer(sender, receiver, 0.0);
    ASSERT_EQ(ids.size(), 1u);
    EXPECT_FALSE(sender.has_sendable(0.05)); // in flight, not due
    EXPECT_TRUE(sender.has_sendable(0.2));   // due for resend

    sender.on_message_acked(ids[0]);
    EXPECT_FALSE(sender.has_sendable(10.0)); // retired
}

TEST_F(ChannelTest, InFlightWindowBackpressure)
{
    auto [sender, receiver] = make_pair(net::ChannelType::reliable_ordered, 4);
    (void)receiver;

    for (int i = 0; i < 4; ++i)
    {
        ASSERT_TRUE(sender.send(make_message("x"), 0.0).has_value());
    }
    const auto full = sender.send(make_message("x"), 0.0);
    ASSERT_FALSE(full.has_value());
    EXPECT_EQ(full.error().code, net::NetErrorCode::send_queue_full);

    // Acking the oldest opens exactly one slot.
    sender.on_message_acked(0);
    EXPECT_TRUE(sender.send(make_message("x"), 0.0).has_value());
    EXPECT_FALSE(sender.send(make_message("x"), 0.0).has_value());
}

TEST_F(ChannelTest, MessageTooLargeRejected)
{
    auto [sender, receiver] = make_pair(net::ChannelType::reliable_ordered, 8, 16);
    (void)receiver;
    std::array<std::uint8_t, 17> big{};
    const auto result = sender.send(big, 0.0);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error().code, net::NetErrorCode::message_too_large);
}

TEST_F(ChannelTest, ReliableUnorderedDeliversOnFirstArrivalAndDedups)
{
    auto [sender, receiver] = make_pair(net::ChannelType::reliable_unordered);
    ASSERT_TRUE(sender.send(make_message("solo"), 0.0).has_value());

    // Pack the same unacked message twice (resend after resend_time) and
    // deliver BOTH packets: exactly one delivery.
    std::vector<std::uint8_t> first(1204);
    std::vector<std::uint8_t> second(1204);
    std::array<std::uint16_t, 64> ids{};
    net::BitWriter first_writer{first};
    (void)sender.pack(first_writer, 1200, 0.0, ids);
    first_writer.flush();
    net::BitWriter second_writer{second};
    (void)sender.pack(second_writer, 1200, 0.5, ids);
    second_writer.flush();

    for (auto* bytes : {&first, &second})
    {
        net::BitReader reader{{bytes->data(), bytes == &first ? first_writer.bytes_written()
                                                              : second_writer.bytes_written()}};
        std::uint32_t channel_id = 0;
        ASSERT_TRUE(reader.read_bits(channel_id, 8));
        ASSERT_TRUE(receiver.unpack(reader));
    }
    EXPECT_EQ(drain(receiver), (std::vector<std::string>{"solo"}));
}

TEST_F(ChannelTest, PackRespectsByteBudget)
{
    auto [sender, receiver] = make_pair(net::ChannelType::reliable_ordered, 64);
    for (int i = 0; i < 20; ++i)
    {
        std::array<std::uint8_t, 20> payload{};
        ASSERT_TRUE(sender.send(payload, 0.0).has_value());
    }

    // Record cost: 1 (channel) + 2 (id) + 1 (varint) + 20 = 24 bytes. A
    // 100-byte budget fits exactly 4 records.
    std::vector<std::uint8_t> buffer(1204);
    net::BitWriter writer{buffer};
    std::array<std::uint16_t, 64> ids{};
    const auto result = sender.pack(writer, 100, 0.0, ids);
    EXPECT_EQ(result.message_count, 4u);
    EXPECT_EQ(result.bytes_written, 96u);
    EXPECT_EQ(writer.bytes_written(), 96u); // exact accounting, no drift
}

TEST_F(ChannelTest, HostileRecordsRejected)
{
    auto [sender, receiver] = make_pair(net::ChannelType::reliable_ordered, 8, 32);
    (void)sender;

    // Length larger than the channel's max_message_size.
    {
        std::array<std::uint8_t, 8> raw{0x00, 0x00, 0x40, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA};
        // id=0 (2 bytes), varint 0x40 = 64 > 32.
        net::BitReader reader{raw};
        EXPECT_FALSE(receiver.unpack(reader));
    }
    // Truncated payload (claims 10 bytes, has 2).
    {
        std::array<std::uint8_t, 5> raw{0x00, 0x00, 0x0A, 0x01, 0x02};
        net::BitReader reader{raw};
        EXPECT_FALSE(receiver.unpack(reader));
    }
    // Unterminated varint.
    {
        std::array<std::uint8_t, 14> raw{};
        raw.fill(0xFF);
        raw[0] = 0x00;
        raw[1] = 0x00;
        net::BitReader reader{raw};
        EXPECT_FALSE(receiver.unpack(reader));
    }
}

TEST_F(ChannelTest, SequencedWindowWrapsCleanly)
{
    // Push the sequenced channel through > 65536 ids to cross the u16 wrap;
    // newest-wins must keep working (wrap-aware comparison).
    auto [sender, receiver] = make_pair(net::ChannelType::unreliable_sequenced, 4);
    double now = 0.0;
    for (int cycle = 0; cycle < 70'000; cycle += 1000)
    {
        ASSERT_TRUE(sender.send(make_message("tick"), now).has_value());
        transfer(sender, receiver, now);
        const auto delivered = drain(receiver);
        ASSERT_EQ(delivered.size(), 1u) << "cycle " << cycle;
        now += 0.1;
        // Advance sender ids by 999 send+pack-into-the-void cycles (the
        // window is 4 deep, so ids must drain as they are produced).
        std::vector<std::uint8_t> void_buffer(64);
        std::array<std::uint16_t, 64> ids{};
        for (int i = 0; i < 999; ++i)
        {
            ASSERT_TRUE(sender.send(make_message("x"), now).has_value());
            net::BitWriter writer{void_buffer};
            (void)sender.pack(writer, 60, now, ids);
        }
    }
}

} // namespace
