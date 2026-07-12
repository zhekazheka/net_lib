#include <net_lib/congestion.hpp>

namespace net
{

void BinaryRttGovernor::on_rtt_sample(double rtt_seconds, double now)
{
    (void)now;
    if (!m_has_sample)
    {
        m_smoothed_rtt = rtt_seconds;
        m_has_sample = true;
        return;
    }
    m_smoothed_rtt += (rtt_seconds - m_smoothed_rtt) * m_config.rtt_smoothing;
}

void BinaryRttGovernor::on_update(double now)
{
    const bool conditions_good = !m_has_sample || m_smoothed_rtt <= m_config.rtt_threshold;

    if (m_good)
    {
        if (!conditions_good)
        {
            // Immediate drop; relapsing quickly after a recovery doubles the
            // time the link must behave before we trust it again.
            m_good = false;
            m_conditions_good_since = -1.0;
            if (now - m_last_drop_time < m_config.relapse_window)
            {
                m_required_good_duration *= 2.0;
                if (m_required_good_duration > m_config.max_good_duration)
                {
                    m_required_good_duration = m_config.max_good_duration;
                }
            }
            m_last_drop_time = now;
            return;
        }
        // Sustained good behavior halves the requirement back down.
        if (now - m_last_halve_time >= m_config.relapse_window)
        {
            m_required_good_duration /= 2.0;
            if (m_required_good_duration < m_config.min_good_duration)
            {
                m_required_good_duration = m_config.min_good_duration;
            }
            m_last_halve_time = now;
        }
        return;
    }

    if (!conditions_good)
    {
        m_conditions_good_since = -1.0;
        return;
    }
    if (m_conditions_good_since < 0.0)
    {
        m_conditions_good_since = now;
    }
    if (now - m_conditions_good_since >= m_required_good_duration)
    {
        m_good = true;
        m_last_halve_time = now;
    }
}

auto BinaryRttGovernor::packets_per_second() const -> float
{
    return m_good ? m_config.good_pps : m_config.bad_pps;
}

} // namespace net
