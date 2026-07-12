#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/arena.hpp>
#include <net_lib/ring.hpp>
#include <vector>

namespace
{

TEST(RingBuffer, CapacityRoundsUpToPowerOfTwo)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};

    net::RingBuffer<int> ring{arena, 5};
    EXPECT_EQ(ring.capacity(), 8u);

    net::RingBuffer<int> exact{arena, 16};
    EXPECT_EQ(exact.capacity(), 16u);
}

TEST(RingBuffer, FifoOrder)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::RingBuffer<int> ring{arena, 8};

    for (int i = 0; i < 5; ++i)
    {
        EXPECT_TRUE(ring.push(i));
    }
    for (int i = 0; i < 5; ++i)
    {
        int out = -1;
        EXPECT_TRUE(ring.pop(out));
        EXPECT_EQ(out, i);
    }
    EXPECT_TRUE(ring.empty());
}

TEST(RingBuffer, PushFailsWhenFullPopFailsWhenEmpty)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::RingBuffer<int> ring{arena, 2};

    EXPECT_TRUE(ring.push(1));
    EXPECT_TRUE(ring.push(2));
    EXPECT_TRUE(ring.full());
    EXPECT_FALSE(ring.push(3)); // bounded backpressure

    int out = 0;
    EXPECT_TRUE(ring.pop(out));
    EXPECT_TRUE(ring.pop(out));
    EXPECT_FALSE(ring.pop(out));
}

TEST(RingBuffer, WrapAroundPreservesOrder)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::RingBuffer<std::uint32_t> ring{arena, 4};

    // Push/pop across many times the capacity so head/tail wrap the storage
    // repeatedly (and exercise the mask indexing).
    std::uint32_t produced = 0;
    std::uint32_t consumed = 0;
    for (int round = 0; round < 1000; ++round)
    {
        while (!ring.full())
        {
            ASSERT_TRUE(ring.push(produced++));
        }
        std::uint32_t out = 0;
        while (!ring.empty())
        {
            ASSERT_TRUE(ring.pop(out));
            EXPECT_EQ(out, consumed++);
        }
    }
    EXPECT_EQ(produced, consumed);
}

TEST(RingBuffer, PeekDoesNotConsume)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::RingBuffer<int> ring{arena, 4};

    EXPECT_EQ(ring.peek(), nullptr);
    EXPECT_TRUE(ring.push(42));

    int* front = ring.peek();
    ASSERT_NE(front, nullptr);
    EXPECT_EQ(*front, 42);
    EXPECT_EQ(ring.size(), 1u);

    int out = 0;
    EXPECT_TRUE(ring.pop(out));
    EXPECT_EQ(out, 42);
}

TEST(RingBuffer, ClearEmptiesWithoutPopping)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::RingBuffer<int> ring{arena, 4};

    EXPECT_TRUE(ring.push(1));
    EXPECT_TRUE(ring.push(2));
    ring.clear();
    EXPECT_TRUE(ring.empty());
    EXPECT_EQ(ring.size(), 0u);
}

} // namespace
