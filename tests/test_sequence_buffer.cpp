#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/sequence_buffer.hpp>

namespace
{

struct Entry
{
    std::uint32_t tag;
};

TEST(SequenceMath, GreaterThanWrapAware)
{
    EXPECT_TRUE(net::sequence_greater_than(1, 0));
    EXPECT_FALSE(net::sequence_greater_than(0, 1));
    EXPECT_TRUE(net::sequence_greater_than(0, 0xFFFF)); // wrap: 0 comes after 65535
    EXPECT_FALSE(net::sequence_greater_than(0xFFFF, 0));
    EXPECT_TRUE(net::sequence_greater_than(100, 0xFF00));
    EXPECT_FALSE(net::sequence_greater_than(0, 0));
    // Half-window boundary.
    EXPECT_TRUE(net::sequence_greater_than(32768, 0));
    EXPECT_FALSE(net::sequence_greater_than(32769, 0));
}

TEST(SequenceMath, DifferenceWrapAware)
{
    EXPECT_EQ(net::sequence_difference(5, 3), 2);
    EXPECT_EQ(net::sequence_difference(3, 5), -2);
    EXPECT_EQ(net::sequence_difference(0, 0xFFFF), 1);
    EXPECT_EQ(net::sequence_difference(0xFFFF, 0), -1);
    EXPECT_EQ(net::sequence_difference(10, 0xFFF0), 26);
    EXPECT_EQ(net::sequence_difference(7, 7), 0);
}

TEST(SequenceBuffer, InsertFindRemove)
{
    net::SequenceBuffer<Entry, 64> buffer;
    EXPECT_FALSE(buffer.has_entries());

    Entry* entry = buffer.insert(10);
    ASSERT_NE(entry, nullptr);
    entry->tag = 42;
    EXPECT_TRUE(buffer.has_entries());
    EXPECT_EQ(buffer.newest(), 10);

    Entry* found = buffer.find(10);
    ASSERT_NE(found, nullptr);
    EXPECT_EQ(found->tag, 42u);
    EXPECT_TRUE(buffer.exists(10));
    EXPECT_FALSE(buffer.exists(11));

    buffer.remove(10);
    EXPECT_FALSE(buffer.exists(10));
    EXPECT_EQ(buffer.find(10), nullptr);
}

TEST(SequenceBuffer, InsertValueInitializesEntry)
{
    net::SequenceBuffer<Entry, 8> buffer;
    buffer.insert(0)->tag = 99;
    // Same slot reused by sequence 8 (8 % 8 == 0): fresh entry, no stale tag.
    Entry* reused = buffer.insert(8);
    ASSERT_NE(reused, nullptr);
    EXPECT_EQ(reused->tag, 0u);
    EXPECT_FALSE(buffer.exists(0)); // evicted by slot reuse
}

TEST(SequenceBuffer, StaleInsertRejected)
{
    net::SequenceBuffer<Entry, 64> buffer;
    ASSERT_NE(buffer.insert(1000), nullptr);
    // Older than newest - capacity: rejected, must not evict newer slots.
    EXPECT_EQ(buffer.insert(1000 - 64), nullptr);
    EXPECT_EQ(buffer.insert(0), nullptr);
    // Just inside the window: accepted.
    EXPECT_NE(buffer.insert(1000 - 63), nullptr);
    EXPECT_EQ(buffer.newest(), 1000);
}

TEST(SequenceBuffer, WrapAroundSequences)
{
    net::SequenceBuffer<Entry, 32> buffer;
    ASSERT_NE(buffer.insert(0xFFFE), nullptr);
    ASSERT_NE(buffer.insert(0xFFFF), nullptr);
    ASSERT_NE(buffer.insert(0), nullptr); // wraps
    ASSERT_NE(buffer.insert(1), nullptr);
    EXPECT_EQ(buffer.newest(), 1);
    EXPECT_TRUE(buffer.exists(0xFFFE));
    EXPECT_TRUE(buffer.exists(0));

    // Old pre-wrap sequence now out of window once we advance far enough.
    for (std::uint16_t seq = 2; seq < 40; ++seq)
    {
        ASSERT_NE(buffer.insert(seq), nullptr);
    }
    EXPECT_EQ(buffer.insert(0xFFF0), nullptr);
}

TEST(SequenceBuffer, ResetClears)
{
    net::SequenceBuffer<Entry, 16> buffer;
    ASSERT_NE(buffer.insert(5), nullptr);
    buffer.reset();
    EXPECT_FALSE(buffer.has_entries());
    EXPECT_FALSE(buffer.exists(5));
    ASSERT_NE(buffer.insert(2), nullptr); // usable after reset
}

} // namespace
