#pragma once

#include <cstdint>
#include <dod_core/system_graph.hpp>
#include <dod_core/world.hpp>
#include <net_lib/types.hpp>
#include <string>
#include <vector>

namespace net
{

// Zero-allocation, single-threaded runner for a set of built SystemGraphs.
//
// It reuses dod_core's SystemGraph for what net_lib actually needs from the
// ECS — compile-time access declaration and conflict-derived ordering — but
// NOT dod_core's Schedule/ThreadPool: that pool always spawns >= 1 background
// thread (ThreadPool clamps to max(1, n)) and dispatch submits std::function
// tasks that allocate every run, which breaks net_lib's single-threaded,
// zero-allocation-per-tick contract. TickSchedule precomputes a topological
// order once (at add_phase) and runs each phase's systems directly on the
// calling thread, allocating nothing per run.
//
// Intra-phase parallelism (running conflict-disjoint systems on worker
// threads) is deferred: it needs a zero-allocation parallel dispatcher that
// dod_core does not yet provide (a dod_core-side item, see plan M6).
class TickSchedule
{
  public:
    TickSchedule() = default;

    // The graph must be built(). Its topological order is computed now.
    void add_phase(std::string name, dod::SystemGraph graph);

    // Runs every phase in order; within a phase, systems run in topological
    // order on this thread. No allocation (steady state).
    void run(dod::World& world);

    [[nodiscard]] auto phase_count() const -> std::size_t { return m_phases.size(); }
    [[nodiscard]] auto phase_name(std::size_t index) const -> const std::string&;

  private:
    struct PhaseEntry
    {
        std::string name;
        dod::SystemGraph graph;
        std::vector<dod::NodeId> order; // precomputed topological order
    };

    std::vector<PhaseEntry> m_phases;
};

// Adds the transport tick's three phases (ingress -> process -> egress). All
// systems are capture-free functions declaring access through dod::View
// parameters, so the SystemGraph derives ordering from conflicts.
void add_transport_phases(TickSchedule& schedule);

// Emplaces every context (singleton) component on a fresh entity. Returned
// entity is the one every context system's single-entity view resolves to.
auto create_context_entity(dod::World& world) -> dod::Entity;

// Pre-spawns `count` peer entities with every per-peer component emplaced, all
// in the disconnected state. After this, connect/disconnect performs no
// structural registry mutation (state flips only) — the zero-allocation
// steady-state invariant.
void prespawn_peer_entities(dod::World& world, std::uint16_t count);

} // namespace net
