#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/arena.hpp>
#include <net_lib/pool.hpp>
#include <vector>

namespace
{

struct Record
{
    std::uint32_t value;
    std::uint32_t generation;
};

TEST(Pool, AcquireUntilExhaustionThenNullptr)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::Pool<Record> pool{arena, 4};

    EXPECT_EQ(pool.capacity(), 4u);
    for (int i = 0; i < 4; ++i)
    {
        EXPECT_NE(pool.acquire(), nullptr);
    }
    EXPECT_EQ(pool.available(), 0u);

    // Exhaustion is backpressure, not a bug: nullptr, no assert.
    EXPECT_EQ(pool.acquire(), nullptr);
}

TEST(Pool, ReleaseMakesSlotReusable)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::Pool<Record> pool{arena, 2};

    Record* a = pool.acquire();
    Record* b = pool.acquire();
    ASSERT_EQ(pool.acquire(), nullptr);

    pool.release(a);
    Record* c = pool.acquire();
    EXPECT_EQ(c, a); // LIFO free list reuses the slot
    EXPECT_NE(c, b);
}

TEST(Pool, AcquireValueInitializes)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::Pool<Record> pool{arena, 1};

    Record* record = pool.acquire();
    record->value = 0xDEADBEEF;
    pool.release(record);

    Record* again = pool.acquire();
    EXPECT_EQ(again->value, 0u); // recycled slot is re-initialized
}

TEST(Pool, IndexRoundTrip)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::Pool<Record> pool{arena, 8};

    Record* record = pool.acquire();
    const std::uint32_t index = pool.index_of(record);
    EXPECT_LT(index, 8u);
    EXPECT_EQ(pool.at(index), record);
}

TEST(Pool, FreeListIntegrityUnderChurn)
{
    std::vector<std::uint8_t> backing(1 << 16);
    net::Arena arena{backing};
    constexpr std::uint32_t k_capacity = 64;
    net::Pool<Record> pool{arena, k_capacity};

    // Seeded xorshift-driven acquire/release churn; every live record keeps a
    // unique tag and must never be aliased by another acquisition.
    std::vector<Record*> live;
    std::uint32_t rng = 0xC0FFEE01;
    std::uint32_t next_tag = 1;
    auto next = [&rng]
    {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        return rng;
    };

    for (int step = 0; step < 10000; ++step)
    {
        if (!live.empty() && (next() % 2 == 0 || live.size() == k_capacity))
        {
            const std::size_t victim = next() % live.size();
            // Tag must be intact at release time (no aliasing happened).
            EXPECT_NE(live[victim]->value, 0u);
            pool.release(live[victim]);
            live[victim] = live.back();
            live.pop_back();
        }
        else
        {
            Record* record = pool.acquire();
            ASSERT_NE(record, nullptr);
            EXPECT_EQ(record->value, 0u); // fresh slot
            record->value = next_tag++;
            live.push_back(record);
        }
        EXPECT_EQ(pool.active(), live.size());
    }
}

#ifndef NDEBUG
TEST(Pool, DoubleReleaseAssertsInDebug)
{
    std::vector<std::uint8_t> backing(4096);
    net::Arena arena{backing};
    net::Pool<Record> pool{arena, 1};

    Record* record = pool.acquire();
    pool.release(record);
    EXPECT_DEATH(pool.release(record), "double release");
}
#endif

} // namespace
