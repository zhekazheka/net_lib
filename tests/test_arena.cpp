#include <array>
#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>
#include <net_lib/allocator.hpp>
#include <net_lib/arena.hpp>
#include <span>
#include <vector>

namespace
{

auto make_backing(std::size_t size) -> std::vector<std::uint8_t>
{
    // std::vector data is max_align_t-aligned via operator new.
    return std::vector<std::uint8_t>(size);
}

TEST(Arena, AllocationsAreAligned)
{
    auto backing = make_backing(1024);
    net::Arena arena{backing};

    for (const std::size_t align : {1uz, 2uz, 4uz, 8uz, 16uz})
    {
        void* ptr = arena.allocate(3, align);
        ASSERT_NE(ptr, nullptr);
        EXPECT_EQ(reinterpret_cast<std::uintptr_t>(ptr) % align, 0u);
    }
}

TEST(Arena, UsedAndRemainingAccounting)
{
    auto backing = make_backing(64);
    net::Arena arena{backing};

    EXPECT_EQ(arena.capacity(), 64u);
    EXPECT_EQ(arena.used(), 0u);

    (void)arena.allocate(10, 1);
    EXPECT_EQ(arena.used(), 10u);
    EXPECT_EQ(arena.remaining(), 54u);

    // Alignment padding counts as used.
    (void)arena.allocate(1, 8);
    EXPECT_EQ(arena.used(), 17u);
}

TEST(Arena, ExhaustionIsFatalInDebugNullptrInRelease)
{
    auto backing = make_backing(16);
    net::Arena arena{backing};
#ifdef NDEBUG
    EXPECT_EQ(arena.allocate(17, 1), nullptr);
#else
    EXPECT_DEATH((void)arena.allocate(17, 1), "exhausted");
#endif
}

TEST(Arena, ResetReusesMemory)
{
    auto backing = make_backing(32);
    net::Arena arena{backing};

    void* first = arena.allocate(32, 1);
    ASSERT_NE(first, nullptr);
    EXPECT_EQ(arena.remaining(), 0u);

    arena.reset();
    EXPECT_EQ(arena.used(), 0u);

    void* second = arena.allocate(32, 1);
    EXPECT_EQ(second, first);
}

TEST(Arena, AllocateArrayValueInitializes)
{
    auto backing = make_backing(256);
    net::Arena arena{backing};

    const std::span<std::uint32_t> values = arena.allocate_array<std::uint32_t>(16);
    ASSERT_EQ(values.size(), 16u);
    for (const std::uint32_t v : values)
    {
        EXPECT_EQ(v, 0u);
    }
}

TEST(Arena, CreatePlacesObject)
{
    struct Config
    {
        int a;
        float b;
    };

    auto backing = make_backing(64);
    net::Arena arena{backing};

    const Config* config = arena.create<Config>(7, 2.5f);
    ASSERT_NE(config, nullptr);
    EXPECT_EQ(config->a, 7);
    EXPECT_FLOAT_EQ(config->b, 2.5f);
}

TEST(AllocatorCallbacks, DefaultRoundTrips)
{
    const net::AllocatorCallbacks alloc = net::AllocatorCallbacks::default_callbacks();

    void* block = alloc.allocate(128, 64, alloc.user);
    ASSERT_NE(block, nullptr);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(block) % 64, 0u);

    std::memset(block, 0xAB, 128);
    alloc.deallocate(block, alloc.user);
}

TEST(AllocatorCallbacks, CountingHookPlumbsThrough)
{
    struct Counters
    {
        int allocs = 0;
        int frees = 0;
    } counters;

    // A user-supplied counting allocator: verifies the hook signature carries
    // user state and that an Arena can be carved from hook-provided memory.
    static std::array<std::uint8_t, 4096> backing alignas(net::Arena::k_max_align);
    const net::AllocatorCallbacks alloc{
        [](std::size_t, std::size_t, void* user) -> void*
        {
            ++static_cast<Counters*>(user)->allocs;
            return backing.data();
        },
        [](void*, void* user) { ++static_cast<Counters*>(user)->frees; },
        &counters,
    };

    void* block = alloc.allocate(4096, net::Arena::k_max_align, alloc.user);
    net::Arena arena{{static_cast<std::uint8_t*>(block), 4096}};
    EXPECT_NE(arena.allocate(100, 8), nullptr);
    alloc.deallocate(block, alloc.user);

    EXPECT_EQ(counters.allocs, 1);
    EXPECT_EQ(counters.frees, 1);
}

} // namespace
