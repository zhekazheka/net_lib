#pragma once

#include <cstdint>
#include <net_lib/types.hpp>

namespace net
{

// Pluggable congestion seam: called per tick and per ack, never per byte.
// The transport converts packets_per_second() into a per-tick byte budget
// (ByteBudget below) that caps channel packing.
class CongestionGovernor
{
  public:
    virtual ~CongestionGovernor() = default;
    virtual void on_rtt_sample(double rtt_seconds, double now) = 0;
    virtual void on_update(double now) = 0;
    [[nodiscard]] virtual auto packets_per_second() const -> float = 0;
};

struct BinaryRttGovernorConfig
{
    float good_pps = 30.0f;
    float bad_pps = 10.0f;
    double rtt_threshold = 0.25;     // bad when smoothed RTT exceeds this
    double rtt_smoothing = 0.1;      // EWMA weight per sample
    double min_good_duration = 1.0;  // conditions must hold this long to recover...
    double max_good_duration = 60.0; // ...doubling up to this on rapid relapse
    double relapse_window = 10.0;    // relapse within this window doubles the requirement
};

// Fiedler's binary good/bad mode: crude, shipped, effective for <=64-player
// games. Drop to bad is immediate; recovery requires sustained good
// conditions with doubling/halving hysteresis that punishes flapping links.
class BinaryRttGovernor final : public CongestionGovernor
{
  public:
    BinaryRttGovernor() = default;
    explicit BinaryRttGovernor(const BinaryRttGovernorConfig& config) : m_config{config} {}

    void on_rtt_sample(double rtt_seconds, double now) override;
    void on_update(double now) override;
    [[nodiscard]] auto packets_per_second() const -> float override;

    [[nodiscard]] auto smoothed_rtt() const -> double { return m_smoothed_rtt; }
    [[nodiscard]] auto in_good_mode() const -> bool { return m_good; }

  private:
    BinaryRttGovernorConfig m_config;
    double m_smoothed_rtt = 0.0;
    bool m_has_sample = false;
    bool m_good = true;
    double m_required_good_duration = 1.0;
    double m_conditions_good_since = -1.0; // bad mode: when conditions turned good (-1 = not yet)
    double m_last_drop_time = -1.0e9;      // last good->bad transition
    double m_last_halve_time = 0.0;        // good mode: last hysteresis halving
};

// Accumulating per-tick byte budget: budget += pps * datagram_size * dt,
// clamped to a burst limit so low rates still work at high tick rates without
// unbounded bursts after idle gaps.
class ByteBudget
{
  public:
    explicit ByteBudget(std::uint32_t burst_limit_bytes = 4 * 1200)
        : m_burst_limit{burst_limit_bytes}
    {
    }

    void accumulate(float packets_per_second, std::uint32_t datagram_size, double dt)
    {
        m_budget += static_cast<double>(packets_per_second) * datagram_size * dt;
        if (m_budget > static_cast<double>(m_burst_limit))
        {
            m_budget = static_cast<double>(m_burst_limit);
        }
    }

    [[nodiscard]] auto available() const -> std::uint32_t
    {
        return m_budget > 0.0 ? static_cast<std::uint32_t>(m_budget) : 0;
    }

    void spend(std::uint32_t bytes) { m_budget -= static_cast<double>(bytes); }

  private:
    double m_budget = 0.0;
    std::uint32_t m_burst_limit;
};

} // namespace net
