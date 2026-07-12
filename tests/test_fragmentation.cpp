#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/fragmentation.hpp>
#include <vector>

namespace
{

auto make_packet(std::size_t size, std::uint8_t seed = 1) -> std::vector<std::uint8_t>
{
    std::vector<std::uint8_t> packet(size);
    for (std::size_t i = 0; i < size; ++i)
    {
        packet[i] = static_cast<std::uint8_t>(i * 31 + seed);
    }
    return packet;
}

TEST(Fragmentation, FragmentCountMath)
{
    EXPECT_EQ(net::fragment_count_for(0), 1u);
    EXPECT_EQ(net::fragment_count_for(1), 1u);
    EXPECT_EQ(net::fragment_count_for(net::k_fragment_size), 1u);
    EXPECT_EQ(net::fragment_count_for(net::k_fragment_size + 1), 2u);
    EXPECT_EQ(net::fragment_count_for(4096), 4u);
}

TEST(Fragmentation, SplitAndReassembleRoundTrip)
{
    std::vector<std::uint8_t> backing(1u << 20);
    net::Arena arena{backing};
    net::FragmentAssembler assembler{arena, 4, 4096};

    for (const std::size_t size : {1uz, 100uz, 1024uz, 1025uz, 2048uz, 4000uz, 4096uz})
    {
        const auto packet = make_packet(size, static_cast<std::uint8_t>(size));
        net::ConstByteSpan completed;
        net::split_into_fragments(
            net::ConstByteSpan{packet.data(), packet.size()},
            [&](std::uint8_t index, std::uint8_t count, net::ConstByteSpan bytes)
            {
                const auto result =
                    assembler.on_fragment(static_cast<std::uint16_t>(size), index, count, bytes);
                if (!result.empty())
                {
                    completed = result;
                }
            });
        ASSERT_EQ(completed.size(), packet.size()) << size;
        EXPECT_EQ(std::memcmp(completed.data(), packet.data(), packet.size()), 0) << size;
    }
    EXPECT_EQ(assembler.dropped(), 0u);
}

TEST(Fragmentation, OutOfOrderAndDuplicateFragments)
{
    std::vector<std::uint8_t> backing(1u << 20);
    net::Arena arena{backing};
    net::FragmentAssembler assembler{arena, 4, 4096};

    const auto packet = make_packet(3000);
    struct Piece
    {
        std::uint8_t index;
        std::uint8_t count;
        std::vector<std::uint8_t> bytes;
    };
    std::vector<Piece> pieces;
    net::split_into_fragments(net::ConstByteSpan{packet.data(), packet.size()},
                              [&](std::uint8_t index, std::uint8_t count, net::ConstByteSpan b)
                              { pieces.push_back({index, count, {b.begin(), b.end()}}); });
    ASSERT_EQ(pieces.size(), 3u);

    // Deliver last-first, duplicate the middle, then the rest.
    EXPECT_TRUE(
        assembler.on_fragment(7, pieces[2].index, pieces[2].count, pieces[2].bytes).empty());
    EXPECT_TRUE(
        assembler.on_fragment(7, pieces[1].index, pieces[1].count, pieces[1].bytes).empty());
    EXPECT_TRUE(assembler.on_fragment(7, pieces[1].index, pieces[1].count, pieces[1].bytes)
                    .empty()); // duplicate: ignored
    const auto completed =
        assembler.on_fragment(7, pieces[0].index, pieces[0].count, pieces[0].bytes);
    ASSERT_EQ(completed.size(), packet.size());
    EXPECT_EQ(std::memcmp(completed.data(), packet.data(), packet.size()), 0);
}

TEST(Fragmentation, SlotEvictionAbandonsIncompletePacket)
{
    std::vector<std::uint8_t> backing(1u << 20);
    net::Arena arena{backing};
    net::FragmentAssembler assembler{arena, 2, 4096}; // 2 slots

    const auto packet = make_packet(2048);
    std::vector<std::vector<std::uint8_t>> pieces;
    net::split_into_fragments(net::ConstByteSpan{packet.data(), packet.size()},
                              [&](std::uint8_t, std::uint8_t, net::ConstByteSpan b)
                              { pieces.emplace_back(b.begin(), b.end()); });

    // Half-deliver packet seq 0, then claim its slot with seq 2 (2 % 2 == 0).
    EXPECT_TRUE(assembler.on_fragment(0, 0, 2, pieces[0]).empty());
    EXPECT_TRUE(assembler.on_fragment(2, 0, 2, pieces[0]).empty());

    // Late second fragment of the evicted packet 0: claims the slot afresh;
    // no completion, no crash, no cross-packet contamination.
    EXPECT_TRUE(assembler.on_fragment(0, 1, 2, pieces[1]).empty());

    // Packet 2 completes cleanly after re-sending its first fragment.
    EXPECT_TRUE(assembler.on_fragment(2, 0, 2, pieces[0]).empty());
    EXPECT_EQ(assembler.on_fragment(2, 1, 2, pieces[1]).size(), packet.size());
}

TEST(Fragmentation, HostileMetadataDropped)
{
    std::vector<std::uint8_t> backing(1u << 20);
    net::Arena arena{backing};
    net::FragmentAssembler assembler{arena, 4, 4096};

    std::vector<std::uint8_t> full(net::k_fragment_size, 0xAB);
    std::vector<std::uint8_t> partial(100, 0xCD);

    // count == 0 (encoded as index >= count too).
    EXPECT_TRUE(assembler.on_fragment(1, 0, 0, full).empty());
    // index >= count.
    EXPECT_TRUE(assembler.on_fragment(1, 3, 2, full).empty());
    // count exceeding what max_packet_size allows (4096 -> 4).
    EXPECT_TRUE(assembler.on_fragment(1, 0, 5, full).empty());
    // Non-last fragment that is not exactly k_fragment_size.
    EXPECT_TRUE(assembler.on_fragment(1, 0, 3, partial).empty());
    // Empty last fragment of a multi-fragment packet.
    EXPECT_TRUE(assembler.on_fragment(1, 1, 2, net::ConstByteSpan{}).empty());
    EXPECT_EQ(assembler.dropped(), 5u);

    // count mismatch across fragments of one packet: fragment dropped AND the
    // slot poisoned entry evicted.
    EXPECT_TRUE(assembler.on_fragment(9, 0, 3, full).empty());
    EXPECT_TRUE(assembler.on_fragment(9, 0, 2, full).empty()); // mismatch
    EXPECT_EQ(assembler.dropped(), 6u);

    // The honest packet still assembles afterwards.
    const auto packet = make_packet(1500);
    net::ConstByteSpan completed;
    net::split_into_fragments(net::ConstByteSpan{packet.data(), packet.size()},
                              [&](std::uint8_t index, std::uint8_t count, net::ConstByteSpan b)
                              {
                                  const auto result = assembler.on_fragment(9, index, count, b);
                                  if (!result.empty())
                                  {
                                      completed = result;
                                  }
                              });
    EXPECT_EQ(completed.size(), packet.size());
}

} // namespace
