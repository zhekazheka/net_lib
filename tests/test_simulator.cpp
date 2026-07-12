#include <array>
#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/network_simulator.hpp>
#include <vector>

namespace
{

constexpr std::size_t k_sim_arena_bytes = 8u << 20;

auto endpoint_a() -> net::Endpoint
{
    return net::Endpoint::parse("10.0.0.1:1000").value();
}
auto endpoint_b() -> net::Endpoint
{
    return net::Endpoint::parse("10.0.0.2:2000").value();
}

TEST(NetworkSimulator, PerfectLinkDeliversInOrder)
{
    std::vector<std::uint8_t> backing(k_sim_arena_bytes);
    net::Arena arena{backing};
    net::NetworkSimulator sim{arena, {.capacity = 64}};

    for (std::uint8_t i = 0; i < 10; ++i)
    {
        const std::array<std::uint8_t, 1> payload{i};
        sim.submit(endpoint_a(), endpoint_b(), payload, 0.0);
    }

    std::array<std::uint8_t, net::k_max_datagram_size> buffer{};
    net::Endpoint from;
    net::Endpoint to;
    for (std::uint8_t i = 0; i < 10; ++i)
    {
        const std::size_t size = sim.poll(from, to, buffer, 0.0);
        ASSERT_EQ(size, 1u);
        EXPECT_EQ(buffer[0], i);
        EXPECT_EQ(from, endpoint_a());
        EXPECT_EQ(to, endpoint_b());
    }
    EXPECT_EQ(sim.poll(from, to, buffer, 100.0), 0u);
}

TEST(NetworkSimulator, LatencyHoldsDelivery)
{
    std::vector<std::uint8_t> backing(k_sim_arena_bytes);
    net::Arena arena{backing};
    net::NetworkSimulator sim{arena, {.latency_seconds = 0.1f, .capacity = 16}};

    const std::array<std::uint8_t, 3> payload{1, 2, 3};
    sim.submit(endpoint_a(), endpoint_b(), payload, 1.0);

    std::array<std::uint8_t, net::k_max_datagram_size> buffer{};
    net::Endpoint from;
    net::Endpoint to;
    EXPECT_EQ(sim.poll(from, to, buffer, 1.05), 0u); // not due yet
    EXPECT_EQ(sim.poll(from, to, buffer, 1.11), 3u); // due
    EXPECT_EQ(sim.poll(from, to, buffer, 99.0), 0u); // consumed
}

TEST(NetworkSimulator, DeterministicPerSeed)
{
    // Two simulators with identical seeds and submissions behave identically;
    // a different seed diverges.
    auto run = [](std::uint64_t seed)
    {
        std::vector<std::uint8_t> backing(k_sim_arena_bytes);
        net::Arena arena{backing};
        net::NetworkSimulator sim{arena,
                                  {.latency_seconds = 0.05f,
                                   .jitter_seconds = 0.04f,
                                   .loss_percent = 25.0f,
                                   .duplicate_percent = 10.0f,
                                   .reorder = true,
                                   .seed = seed,
                                   .capacity = 2048}};

        for (std::uint32_t i = 0; i < 500; ++i)
        {
            std::array<std::uint8_t, 4> payload{};
            std::memcpy(payload.data(), &i, 4);
            sim.submit(endpoint_a(), endpoint_b(), payload, static_cast<double>(i) * 0.001);
        }

        std::vector<std::uint32_t> delivered;
        std::array<std::uint8_t, net::k_max_datagram_size> buffer{};
        net::Endpoint from;
        net::Endpoint to;
        for (double t = 0.0; t < 2.0; t += 0.01)
        {
            while (true)
            {
                const std::size_t size = sim.poll(from, to, buffer, t);
                if (size == 0)
                {
                    break;
                }
                std::uint32_t value = 0;
                std::memcpy(&value, buffer.data(), 4);
                delivered.push_back(value);
            }
        }
        return delivered;
    };

    const auto first = run(42);
    const auto second = run(42);
    const auto different = run(43);
    EXPECT_EQ(first, second);
    EXPECT_NE(first, different);
    EXPECT_FALSE(first.empty());
}

TEST(NetworkSimulator, LossAndDuplicateRatesWithinTolerance)
{
    std::vector<std::uint8_t> backing(32u << 20);
    net::Arena arena{backing};
    net::NetworkSimulator sim{
        arena, {.loss_percent = 25.0f, .duplicate_percent = 10.0f, .seed = 7, .capacity = 16384}};

    constexpr std::uint32_t k_count = 10'000;
    for (std::uint32_t i = 0; i < k_count; ++i)
    {
        const std::array<std::uint8_t, 4> payload{1, 2, 3, 4};
        sim.submit(endpoint_a(), endpoint_b(), payload, 0.0);
    }

    std::uint32_t received = 0;
    std::array<std::uint8_t, net::k_max_datagram_size> buffer{};
    net::Endpoint from;
    net::Endpoint to;
    while (sim.poll(from, to, buffer, 0.0) != 0)
    {
        ++received;
    }

    // Expected: 10k * 75% survival * 110% duplication ~= 8250.
    const double expected = k_count * 0.75 * 1.10;
    EXPECT_NEAR(received, expected, expected * 0.05);
}

TEST(NetworkSimulator, JitterWithoutReorderStaysFifo)
{
    std::vector<std::uint8_t> backing(k_sim_arena_bytes);
    net::Arena arena{backing};
    net::NetworkSimulator sim{arena,
                              {.latency_seconds = 0.05f,
                               .jitter_seconds = 0.05f,
                               .reorder = false,
                               .seed = 3,
                               .capacity = 1024}};

    for (std::uint32_t i = 0; i < 200; ++i)
    {
        std::array<std::uint8_t, 4> payload{};
        std::memcpy(payload.data(), &i, 4);
        sim.submit(endpoint_a(), endpoint_b(), payload, static_cast<double>(i) * 0.001);
    }

    std::uint32_t expected = 0;
    std::array<std::uint8_t, net::k_max_datagram_size> buffer{};
    net::Endpoint from;
    net::Endpoint to;
    for (double t = 0.0; t < 2.0; t += 0.005)
    {
        while (sim.poll(from, to, buffer, t) != 0)
        {
            std::uint32_t value = 0;
            std::memcpy(&value, buffer.data(), 4);
            EXPECT_EQ(value, expected);
            ++expected;
        }
    }
    EXPECT_EQ(expected, 200u);
}

TEST(NetworkSimulator, ReorderProducesInversions)
{
    std::vector<std::uint8_t> backing(k_sim_arena_bytes);
    net::Arena arena{backing};
    net::NetworkSimulator sim{arena,
                              {.latency_seconds = 0.05f,
                               .jitter_seconds = 0.05f,
                               .reorder = true,
                               .seed = 3,
                               .capacity = 1024}};

    for (std::uint32_t i = 0; i < 200; ++i)
    {
        std::array<std::uint8_t, 4> payload{};
        std::memcpy(payload.data(), &i, 4);
        sim.submit(endpoint_a(), endpoint_b(), payload, static_cast<double>(i) * 0.001);
    }

    std::vector<std::uint32_t> order;
    std::array<std::uint8_t, net::k_max_datagram_size> buffer{};
    net::Endpoint from;
    net::Endpoint to;
    for (double t = 0.0; t < 2.0; t += 0.005)
    {
        while (sim.poll(from, to, buffer, t) != 0)
        {
            std::uint32_t value = 0;
            std::memcpy(&value, buffer.data(), 4);
            order.push_back(value);
        }
    }
    ASSERT_EQ(order.size(), 200u);

    bool inversion = false;
    for (std::size_t i = 1; i < order.size(); ++i)
    {
        inversion |= order[i] < order[i - 1];
    }
    EXPECT_TRUE(inversion);
}

TEST(NetworkSimulator, BoundedCapacityDropsExcess)
{
    std::vector<std::uint8_t> backing(k_sim_arena_bytes);
    net::Arena arena{backing};
    net::NetworkSimulator sim{arena, {.latency_seconds = 1.0f, .capacity = 4}};

    const std::array<std::uint8_t, 1> payload{9};
    for (int i = 0; i < 10; ++i)
    {
        sim.submit(endpoint_a(), endpoint_b(), payload, 0.0);
    }
    EXPECT_EQ(sim.in_flight(), 4u);
    EXPECT_EQ(sim.dropped(), 6u);
}

} // namespace
