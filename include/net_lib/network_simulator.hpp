#pragma once

#include <cstdint>
#include <net_lib/arena.hpp>
#include <net_lib/endpoint.hpp>
#include <net_lib/types.hpp>
#include <net_lib/wire.hpp>

namespace net
{

// Minimal PCG32: identical streams on every platform (std::mt19937 and
// distributions are not guaranteed bit-stable across standard libraries).
class Pcg32
{
  public:
    explicit Pcg32(std::uint64_t seed)
    {
        (void)next();
        m_state += seed;
        (void)next();
    }

    [[nodiscard]] auto next() -> std::uint32_t
    {
        const std::uint64_t old = m_state;
        m_state = old * 6364136223846793005ull + 1442695040888963407ull;
        const auto xorshifted = static_cast<std::uint32_t>(((old >> 18) ^ old) >> 27);
        const auto rot = static_cast<std::uint32_t>(old >> 59);
        return (xorshifted >> rot) | (xorshifted << ((32 - rot) & 31));
    }

    // Uniform [0, 1).
    [[nodiscard]] auto next_float() -> float
    {
        return static_cast<float>(next() >> 8) * (1.0f / 16777216.0f);
    }

  private:
    std::uint64_t m_state = 0;
};

struct SimulatorConfig
{
    float latency_seconds = 0.0f;
    float jitter_seconds = 0.0f;    // uniform in [-jitter, +jitter]
    float loss_percent = 0.0f;      // 0..100
    float duplicate_percent = 0.0f; // 0..100
    bool reorder = false;           // false: delivery order == submit order (FIFO clamp)
    std::uint64_t seed = 1;
    std::uint32_t capacity = 1024; // in-flight datagram slots (full -> drop, like a real queue)
};

// Deterministic in-memory "wire" between sans-I/O transports. The test
// harness pumps: transport A poll_datagram -> submit, poll -> transport B
// handle_datagram, with a virtual clock. Whole-stack tests run with zero real
// sockets and zero real time.
class NetworkSimulator
{
  public:
    NetworkSimulator(Arena& arena, const SimulatorConfig& config);

    // Copies the datagram into an internal slot (dropped on loss roll or when
    // all slots are busy). Datagrams larger than k_max_datagram_size assert:
    // the simulator models the same MTU as the real path.
    void submit(const Endpoint& from, const Endpoint& to, ConstByteSpan bytes, double now);

    // Returns the earliest due datagram (0 = none due at `now`). Ties break
    // by submission order, so runs are bit-reproducible per seed.
    [[nodiscard]] auto poll(Endpoint& out_from, Endpoint& out_to, ByteSpan buffer, double now)
        -> std::size_t;

    // Conditions can change mid-test; the RNG stream continues (no rewind).
    void set_config(const SimulatorConfig& config);

    [[nodiscard]] auto in_flight() const -> std::uint32_t { return m_in_flight; }
    [[nodiscard]] auto submitted() const -> std::uint64_t { return m_submitted; }
    [[nodiscard]] auto dropped() const -> std::uint64_t { return m_dropped; }

  private:
    struct Slot
    {
        Endpoint from;
        Endpoint to;
        double delivery_time;
        std::uint64_t submit_id;
        std::uint32_t size;
        bool used;
    };

    void enqueue(const Endpoint& from, const Endpoint& to, ConstByteSpan bytes,
                 double delivery_time);

    SimulatorConfig m_config;
    Pcg32 m_rng;
    std::span<Slot> m_slots;
    std::uint8_t* m_data = nullptr; // capacity * k_max_datagram_size slab
    std::uint32_t m_in_flight = 0;
    std::uint64_t m_next_submit_id = 0;
    std::uint64_t m_submitted = 0;
    std::uint64_t m_dropped = 0;
    double m_last_delivery_time = 0.0; // FIFO clamp when reorder is off
};

} // namespace net
