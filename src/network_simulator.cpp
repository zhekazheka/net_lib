#include <cstring>
#include <net_lib/assert.hpp>
#include <net_lib/network_simulator.hpp>

namespace net
{

NetworkSimulator::NetworkSimulator(Arena& arena, const SimulatorConfig& config)
    : m_config{config}, m_rng{config.seed}, m_slots{arena.allocate_array<Slot>(config.capacity)},
      m_data{arena
                 .allocate_array<std::uint8_t>(static_cast<std::size_t>(config.capacity) *
                                               k_max_datagram_size)
                 .data()}
{
    NET_ASSERT(config.capacity > 0, "NetworkSimulator: zero capacity");
    NET_ASSERT(m_slots.data() != nullptr && m_data != nullptr,
               "NetworkSimulator: arena exhausted during construction");
}

void NetworkSimulator::submit(const Endpoint& from, const Endpoint& to, ConstByteSpan bytes,
                              double now)
{
    NET_ASSERT(bytes.size() <= k_max_datagram_size, "NetworkSimulator: datagram exceeds MTU");
    ++m_submitted;

    if (m_rng.next_float() * 100.0f < m_config.loss_percent)
    {
        ++m_dropped;
        return;
    }

    auto roll_delay = [this]
    {
        const float jitter = m_config.jitter_seconds * (m_rng.next_float() * 2.0f - 1.0f);
        return static_cast<double>(m_config.latency_seconds) + static_cast<double>(jitter);
    };

    double delivery = now + roll_delay();
    const bool duplicate = m_rng.next_float() * 100.0f < m_config.duplicate_percent;
    double duplicate_delivery = duplicate ? now + roll_delay() : 0.0;

    if (!m_config.reorder)
    {
        delivery = delivery > m_last_delivery_time ? delivery : m_last_delivery_time;
        m_last_delivery_time = delivery;
        if (duplicate)
        {
            duplicate_delivery = duplicate_delivery > m_last_delivery_time ? duplicate_delivery
                                                                           : m_last_delivery_time;
            m_last_delivery_time = duplicate_delivery;
        }
    }

    enqueue(from, to, bytes, delivery);
    if (duplicate)
    {
        enqueue(from, to, bytes, duplicate_delivery);
    }
}

void NetworkSimulator::enqueue(const Endpoint& from, const Endpoint& to, ConstByteSpan bytes,
                               double delivery_time)
{
    for (std::size_t i = 0; i < m_slots.size(); ++i)
    {
        Slot& slot = m_slots[i];
        if (slot.used)
        {
            continue;
        }
        slot.used = true;
        slot.from = from;
        slot.to = to;
        slot.delivery_time = delivery_time;
        slot.submit_id = m_next_submit_id++;
        slot.size = static_cast<std::uint32_t>(bytes.size());
        std::memcpy(m_data + i * k_max_datagram_size, bytes.data(), bytes.size());
        ++m_in_flight;
        return;
    }
    ++m_dropped; // queue full: behaves like a saturated real link
}

auto NetworkSimulator::poll(Endpoint& out_from, Endpoint& out_to, ByteSpan buffer, double now)
    -> std::size_t
{
    std::size_t best = m_slots.size();
    for (std::size_t i = 0; i < m_slots.size(); ++i)
    {
        const Slot& slot = m_slots[i];
        if (!slot.used || slot.delivery_time > now)
        {
            continue;
        }
        if (best == m_slots.size() || slot.delivery_time < m_slots[best].delivery_time ||
            (slot.delivery_time == m_slots[best].delivery_time &&
             slot.submit_id < m_slots[best].submit_id))
        {
            best = i;
        }
    }
    if (best == m_slots.size())
    {
        return 0;
    }

    Slot& slot = m_slots[best];
    NET_ASSERT(buffer.size() >= slot.size, "NetworkSimulator: poll buffer too small");
    std::memcpy(buffer.data(), m_data + best * k_max_datagram_size, slot.size);
    out_from = slot.from;
    out_to = slot.to;
    slot.used = false;
    --m_in_flight;
    return slot.size;
}

void NetworkSimulator::set_config(const SimulatorConfig& config)
{
    // Seed/capacity are fixed at construction; conditions are live-tunable.
    m_config.latency_seconds = config.latency_seconds;
    m_config.jitter_seconds = config.jitter_seconds;
    m_config.loss_percent = config.loss_percent;
    m_config.duplicate_percent = config.duplicate_percent;
    m_config.reorder = config.reorder;
}

} // namespace net
