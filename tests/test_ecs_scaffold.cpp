#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <dod_core/phase.hpp>
#include <dod_core/query.hpp>
#include <dod_core/scheduler.hpp>
#include <dod_core/system.hpp>
#include <dod_core/system_graph.hpp>
#include <dod_core/world.hpp>
#include <gtest/gtest.h>
#include <net_lib/address_index.hpp>
#include <net_lib/components.hpp>
#include <net_lib/systems.hpp>
#include <thread>
#include <vector>

// A counting global operator new/delete: the zero-allocation invariant is
// observed here, including EnTT's registry and dod_core's std machinery — not
// just net_lib's own AllocatorCallbacks.
namespace
{
std::atomic<std::uint64_t> g_alloc_count{0};
std::atomic<bool> g_count_enabled{false};
} // namespace

void* operator new(std::size_t size)
{
    if (g_count_enabled.load(std::memory_order_relaxed))
    {
        g_alloc_count.fetch_add(1, std::memory_order_relaxed);
    }
    void* ptr = std::malloc(size == 0 ? 1 : size);
    if (ptr == nullptr)
    {
        std::abort(); // OOM aborts (exceptions disabled solution-wide)
    }
    return ptr;
}

void operator delete(void* ptr) noexcept
{
    std::free(ptr);
}
void operator delete(void* ptr, std::size_t) noexcept
{
    std::free(ptr);
}

namespace
{

TEST(EcsScaffold, ScheduleBuildsAllPhases)
{
    dod::Schedule schedule{0}; // single-threaded, zero-alloc dispatch
    net::add_transport_phases(schedule);
    ASSERT_EQ(schedule.phase_count(), 3u);
    EXPECT_EQ(schedule.phase(0).name(), "ingress");
    EXPECT_EQ(schedule.phase(1).name(), "process");
    EXPECT_EQ(schedule.phase(2).name(), "egress");
}

// The egress phase's graph must leave update_governors and check_timeouts
// unordered (disjoint writes) while pack_packets depends on both.
TEST(EcsScaffold, EgressGraphConflictEdges)
{
    dod::SystemGraph graph;
    // Recreate the egress phase to inspect its derived edges. Systems declared
    // with the same access as systems.cpp.
    const dod::NodeId governors = graph.add_system(dod::System{
        "update_governors", [](dod::View<net::GovernorState, const net::ReliabilityState>) {}});
    const dod::NodeId timeouts =
        graph.add_system(dod::System{"check_timeouts", [](dod::View<net::ConnectionLifecycle>,
                                                          dod::View<net::AddressIndexComponent>,
                                                          dod::View<net::EventQueue>) {}});
    const dod::NodeId pack = graph.add_system(
        dod::System{"pack_packets",
                    [](dod::View<net::ChannelSet, net::ReliabilityState, net::OutboundStage,
                                 const net::GovernorState, const net::ConnectionLifecycle>) {}});
    ASSERT_TRUE(graph.build());

    auto depends_on = [&graph](dod::NodeId node, dod::NodeId dependency)
    {
        const auto& deps = graph.dependencies(node);
        return std::find(deps.begin(), deps.end(), dependency) != deps.end();
    };

    // 5 || 6: neither orders the other.
    EXPECT_FALSE(depends_on(governors, timeouts));
    EXPECT_FALSE(depends_on(timeouts, governors));
    // pack depends on both (GovernorState read after write, ConnectionLifecycle
    // read after write).
    EXPECT_TRUE(depends_on(pack, governors));
    EXPECT_TRUE(depends_on(pack, timeouts));
}

TEST(EcsScaffold, PrespawnThenConnectDisconnectDoesNotAllocate)
{
    dod::World world;
    net::create_context_entity(world);
    net::prespawn_peer_entities(world, 64);

    // Warm-up run: the first pass creates every EnTT pool the systems touch
    // on this thread, so subsequent ticks allocate nothing. worker_count 0 =
    // dod_core's inline, allocation-free dispatch.
    dod::Schedule schedule{0};
    net::add_transport_phases(schedule);
    schedule.run(world);

    // Steady state: 10k connect/disconnect cycles as pure state flips over the
    // pre-spawned entities. No entity/component creation, no registry growth.
    std::vector<net::PeerHandle> peers;
    world.view<net::ConnectionLifecycle>().each([&](auto entity, auto&)
                                                { peers.emplace_back(entity); });
    ASSERT_EQ(peers.size(), 64u);

    g_alloc_count.store(0);
    g_count_enabled.store(true);
    for (int cycle = 0; cycle < 10'000; ++cycle)
    {
        auto& lifecycle = world.get<net::ConnectionLifecycle>(peers[cycle % peers.size()]);
        lifecycle.state = net::ConnectionState::connected;
        schedule.run(world);
        lifecycle.state = net::ConnectionState::disconnected;
        ++lifecycle.epoch;
    }
    g_count_enabled.store(false);

    EXPECT_EQ(g_alloc_count.load(), 0u);
}

TEST(EcsScaffold, ZeroWorkerScheduleRunsOnCallingThread)
{
    // net_lib's default execution is single-threaded: a worker_count 0
    // schedule runs every system inline on the caller (dod_core's zero-worker
    // dispatch), which is what makes the per-tick path allocation-free.
    std::thread::id observed;
    dod::SystemGraph graph;
    graph.add_system(dod::System{"record_thread", [&observed](dod::View<net::TickContext>)
                                 { observed = std::this_thread::get_id(); }});
    ASSERT_TRUE(graph.build());

    dod::Schedule schedule{0};
    EXPECT_EQ(schedule.worker_count(), 0u);
    schedule.add_phase(dod::Phase{"probe", std::move(graph)});

    dod::World world;
    net::create_context_entity(world);
    schedule.run(world);
    EXPECT_EQ(observed, std::this_thread::get_id());
}

TEST(EcsScaffold, AddressIndexRoundTrips)
{
    std::vector<std::uint8_t> backing(1u << 16);
    net::Arena arena{backing};
    net::AddressIndex index{arena, 64};

    std::vector<net::Endpoint> endpoints;
    for (int i = 0; i < 64; ++i)
    {
        char text[32];
        std::snprintf(text, sizeof(text), "10.0.%d.%d:%d", i / 256, i % 256, 1000 + i);
        endpoints.push_back(net::Endpoint::parse(text).value());
        index.insert(endpoints.back(),
                     net::PeerHandle{entt::entity{static_cast<std::uint32_t>(i)}});
    }
    EXPECT_EQ(index.size(), 64u);
    for (int i = 0; i < 64; ++i)
    {
        const net::PeerHandle handle = index.find(endpoints[i]);
        ASSERT_TRUE(handle.valid()) << i;
        EXPECT_EQ(handle.raw(), static_cast<std::uint32_t>(i));
    }

    // Absent lookup.
    EXPECT_FALSE(index.find(net::Endpoint::parse("192.168.0.1:9999").value()).valid());

    // Remove half (exercises backward-shift deletion), survivors still found.
    for (int i = 0; i < 64; i += 2)
    {
        index.remove(endpoints[i]);
    }
    EXPECT_EQ(index.size(), 32u);
    for (int i = 0; i < 64; ++i)
    {
        const bool present = index.find(endpoints[i]).valid();
        EXPECT_EQ(present, i % 2 == 1) << i;
    }

    // Re-insert removed keys: probe chains stayed intact.
    for (int i = 0; i < 64; i += 2)
    {
        index.insert(endpoints[i], net::PeerHandle{entt::entity{static_cast<std::uint32_t>(i)}});
    }
    EXPECT_EQ(index.size(), 64u);
    for (int i = 0; i < 64; ++i)
    {
        EXPECT_TRUE(index.find(endpoints[i]).valid()) << i;
    }
}

TEST(EcsScaffold, AddressIndexCollisionProbing)
{
    // Force probing by inserting many keys into a small table.
    std::vector<std::uint8_t> backing(1u << 16);
    net::Arena arena{backing};
    net::AddressIndex index{arena, 8}; // capacity 16

    std::vector<net::Endpoint> endpoints;
    for (int i = 0; i < 8; ++i)
    {
        char text[32];
        std::snprintf(text, sizeof(text), "127.0.0.1:%d", 5000 + i);
        endpoints.push_back(net::Endpoint::parse(text).value());
        index.insert(endpoints.back(),
                     net::PeerHandle{entt::entity{static_cast<std::uint32_t>(i)}});
    }
    for (int i = 0; i < 8; ++i)
    {
        EXPECT_EQ(index.find(endpoints[i]).raw(), static_cast<std::uint32_t>(i));
    }

    // Remove a middle key, ensure the rest remain reachable through their
    // shifted probe chains.
    index.remove(endpoints[3]);
    EXPECT_FALSE(index.find(endpoints[3]).valid());
    for (int i = 0; i < 8; ++i)
    {
        if (i != 3)
        {
            EXPECT_TRUE(index.find(endpoints[i]).valid()) << i;
        }
    }
}

} // namespace
