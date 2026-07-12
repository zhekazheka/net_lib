#include <dod_core/query.hpp>
#include <dod_core/system.hpp>
#include <dod_core/system_graph.hpp>
#include <net_lib/assert.hpp>
#include <net_lib/components.hpp>
#include <net_lib/systems.hpp>
#include <utility>

// Phase 10 scaffolding: the system bodies are no-ops that only touch their
// declared components so the SystemGraph conflict analysis produces the
// pipeline's intended edges. Phase 11 fills in the real protocol logic; the
// signatures (and therefore the graph structure) stay fixed.

namespace net
{

namespace
{

using dod::View;

// ── Phase "ingress" (connection rare-path) ──
void route_datagrams(View<IngressQueue> ingress, View<AddressIndexComponent> /*index*/,
                     View<PeerInbox> /*inboxes*/, View<HandshakeInbox> /*handshakes*/)
{
    (void)ingress;
}

// Broad exclusive access: connection mutation is the rare path.
void process_handshakes(View<HandshakeInbox> /*handshakes*/, View<HandshakeContext> /*ctx*/,
                        View<AddressIndexComponent> /*index*/,
                        View<ConnectionLifecycle, PeerAddress, CryptoRecvState, CryptoSendState>
                        /*peers*/,
                        View<EgressQueue> /*egress*/, View<EventQueue> /*events*/)
{
}

// ── Phase "process" (per-peer packet work) ──
// Writes PlaintextQueue; process_payloads reads it -> edge decrypt -> payloads.
void decrypt_packets(
    View<PeerInbox, CryptoRecvState, PlaintextQueue, const ConnectionLifecycle> peers)
{
    (void)peers;
}

void process_payloads(
    View<const PlaintextQueue, ReliabilityState, FragmentState, ChannelSet, ConnectionLifecycle>
        peers,
    View<EventQueue> /*events*/)
{
    (void)peers;
}

// ── Phase "egress" (budget, pack, seal, stage) ──
// update_governors and check_timeouts have disjoint writes -> run in parallel.
void update_governors(View<GovernorState, const ReliabilityState> peers)
{
    (void)peers;
}

void check_timeouts(View<ConnectionLifecycle> /*peers*/, View<AddressIndexComponent> /*index*/,
                    View<EventQueue> /*events*/)
{
}

// Reads GovernorState (after update_governors) and ConnectionLifecycle (after
// check_timeouts); writes OutboundStage that encrypt_and_stage then reads.
void pack_packets(View<ChannelSet, ReliabilityState, OutboundStage, const GovernorState,
                       const ConnectionLifecycle>
                      peers)
{
    (void)peers;
}

void encrypt_and_stage(View<const OutboundStage, CryptoSendState> peers,
                       View<EgressQueue> /*egress*/)
{
    (void)peers;
}

} // namespace

void TickSchedule::add_phase(std::string name, dod::SystemGraph graph)
{
    NET_ASSERT(graph.built(), "TickSchedule::add_phase: graph must be built()");

    // Precompute a topological order once (Kahn) so run() is allocation-free.
    const std::size_t count = graph.size();
    std::vector<dod::NodeId> order;
    order.reserve(count);
    std::vector<std::size_t> remaining(count);
    for (dod::NodeId id = 0; id < count; ++id)
    {
        remaining[id] = graph.dependency_count(id);
    }
    std::vector<dod::NodeId> ready = graph.roots();
    while (!ready.empty())
    {
        const dod::NodeId id = ready.back();
        ready.pop_back();
        order.push_back(id);
        for (const dod::NodeId dependent : graph.dependents(id))
        {
            if (--remaining[dependent] == 0)
            {
                ready.push_back(dependent);
            }
        }
    }
    NET_ASSERT(order.size() == count, "TickSchedule::add_phase: graph is not acyclic");

    m_phases.push_back(PhaseEntry{std::move(name), std::move(graph), std::move(order)});
}

void TickSchedule::run(dod::World& world)
{
    for (PhaseEntry& entry : m_phases)
    {
        for (const dod::NodeId id : entry.order)
        {
            entry.graph.system(id)(world);
        }
    }
}

auto TickSchedule::phase_name(std::size_t index) const -> const std::string&
{
    NET_ASSERT(index < m_phases.size(), "TickSchedule::phase_name: invalid index");
    return m_phases[index].name;
}

void add_transport_phases(TickSchedule& schedule)
{
    {
        dod::SystemGraph graph;
        graph.add_system(dod::System{"route_datagrams", &route_datagrams});
        graph.add_system(dod::System{"process_handshakes", &process_handshakes});
        const bool built = graph.build();
        NET_ASSERT(built, "add_transport_phases: ingress graph has a cycle");
        schedule.add_phase("ingress", std::move(graph));
    }
    {
        dod::SystemGraph graph;
        graph.add_system(dod::System{"decrypt_packets", &decrypt_packets});
        graph.add_system(dod::System{"process_payloads", &process_payloads});
        const bool built = graph.build();
        NET_ASSERT(built, "add_transport_phases: process graph has a cycle");
        schedule.add_phase("process", std::move(graph));
    }
    {
        dod::SystemGraph graph;
        graph.add_system(dod::System{"update_governors", &update_governors});
        graph.add_system(dod::System{"check_timeouts", &check_timeouts});
        graph.add_system(dod::System{"pack_packets", &pack_packets});
        graph.add_system(dod::System{"encrypt_and_stage", &encrypt_and_stage});
        const bool built = graph.build();
        NET_ASSERT(built, "add_transport_phases: egress graph has a cycle");
        schedule.add_phase("egress", std::move(graph));
    }
}

auto create_context_entity(dod::World& world) -> dod::Entity
{
    const dod::Entity entity = world.create();
    world.emplace<TickContext>(entity);
    world.emplace<IngressQueue>(entity);
    world.emplace<HandshakeInbox>(entity);
    world.emplace<HandshakeContext>(entity);
    world.emplace<AddressIndexComponent>(entity);
    world.emplace<EgressQueue>(entity);
    world.emplace<EventQueue>(entity);
    return entity;
}

void prespawn_peer_entities(dod::World& world, std::uint16_t count)
{
    for (std::uint16_t i = 0; i < count; ++i)
    {
        const dod::Entity entity = world.create();
        world.emplace<PeerAddress>(entity);
        world.emplace<ConnectionLifecycle>(entity);
        world.emplace<CryptoRecvState>(entity);
        world.emplace<CryptoSendState>(entity);
        world.emplace<PeerInbox>(entity);
        world.emplace<PlaintextQueue>(entity);
        world.emplace<ReliabilityState>(entity);
        world.emplace<FragmentState>(entity);
        world.emplace<ChannelSet>(entity);
        world.emplace<GovernorState>(entity);
        world.emplace<OutboundStage>(entity);
    }
}

} // namespace net
