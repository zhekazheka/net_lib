#pragma once

#include <cstdint>
#include <dod_core/phase.hpp>
#include <dod_core/world.hpp>
#include <net_lib/types.hpp>

namespace net
{

// Adds the transport tick's three phases (ingress -> process -> egress) to a
// schedule. All systems are capture-free functions declaring access through
// dod::View parameters, so the SystemGraph derives ordering from conflicts.
//
// Construct the schedule with worker_count == 0 for net_lib's default
// single-threaded, zero-allocation-per-tick execution: dod_core's zero-worker
// dispatch runs each phase's systems inline on the calling thread in cached
// topological order, allocating nothing per run. (A worker_count > 0 schedule
// runs conflict-disjoint systems in parallel but allocates per dispatch — a
// later opt-in, see plan M6.) dod::Schedule is non-movable, so it lives where
// it is owned (a ReliableUdpTransport member) and is passed here by reference.
void add_transport_phases(dod::Schedule& schedule);

// Emplaces every context (singleton) component on a fresh entity. Returned
// entity is the one every context system's single-entity view resolves to.
auto create_context_entity(dod::World& world) -> dod::Entity;

// Pre-spawns `count` peer entities with every per-peer component emplaced, all
// in the disconnected state. After this, connect/disconnect performs no
// structural registry mutation (state flips only) — the zero-allocation
// steady-state invariant.
void prespawn_peer_entities(dod::World& world, std::uint16_t count);

} // namespace net
