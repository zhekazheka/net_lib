#include <gtest/gtest.h>
#include <net_lib/congestion.hpp>

namespace
{

TEST(BinaryRttGovernor, StartsGoodDropsImmediatelyOnBadRtt)
{
    net::BinaryRttGovernor governor;
    EXPECT_TRUE(governor.in_good_mode());
    EXPECT_FLOAT_EQ(governor.packets_per_second(), 30.0f);

    // First sample initializes the EWMA directly.
    governor.on_rtt_sample(0.5, 0.0);
    governor.on_update(0.0);
    EXPECT_FALSE(governor.in_good_mode());
    EXPECT_FLOAT_EQ(governor.packets_per_second(), 10.0f);
}

TEST(BinaryRttGovernor, EwmaSmoothsSamples)
{
    net::BinaryRttGovernor governor;
    governor.on_rtt_sample(0.1, 0.0);
    EXPECT_DOUBLE_EQ(governor.smoothed_rtt(), 0.1);

    // One spike moves the estimate by 10% of the difference.
    governor.on_rtt_sample(1.1, 0.1);
    EXPECT_NEAR(governor.smoothed_rtt(), 0.2, 1e-9);
    governor.on_update(0.1);
    EXPECT_TRUE(governor.in_good_mode()); // 0.2 < 0.25 threshold
}

TEST(BinaryRttGovernor, RecoveryRequiresSustainedGoodConditions)
{
    net::BinaryRttGovernor governor;
    governor.on_rtt_sample(0.5, 0.0);
    governor.on_update(0.0);
    ASSERT_FALSE(governor.in_good_mode());

    // RTT recovers instantly, but the governor waits min_good_duration (1s).
    governor.on_rtt_sample(0.05, 0.1); // pulls EWMA below threshold over samples
    for (int i = 0; i < 40; ++i)
    {
        governor.on_rtt_sample(0.05, 0.1);
    }
    governor.on_update(0.2);
    EXPECT_FALSE(governor.in_good_mode()); // conditions good, timer running
    governor.on_update(0.7);
    EXPECT_FALSE(governor.in_good_mode());
    governor.on_update(1.3); // >= 1s of good conditions since 0.2
    EXPECT_TRUE(governor.in_good_mode());
}

TEST(BinaryRttGovernor, RapidRelapseDoublesRequirement)
{
    net::BinaryRttGovernor governor;

    auto force_bad = [&](double now)
    {
        for (int i = 0; i < 60; ++i)
        {
            governor.on_rtt_sample(0.6, now);
        }
        governor.on_update(now);
    };
    auto force_good_conditions = [&](double now)
    {
        for (int i = 0; i < 60; ++i)
        {
            governor.on_rtt_sample(0.01, now);
        }
    };

    force_bad(0.0);
    ASSERT_FALSE(governor.in_good_mode());

    // Recover after 1s of good conditions.
    force_good_conditions(0.1);
    governor.on_update(0.1);
    governor.on_update(1.2);
    ASSERT_TRUE(governor.in_good_mode());

    // Relapse within 10s: requirement doubles to 2s.
    force_bad(2.0);
    ASSERT_FALSE(governor.in_good_mode());
    force_good_conditions(2.1);
    governor.on_update(2.1);
    governor.on_update(3.5); // only 1.4s of good conditions: not enough now
    EXPECT_FALSE(governor.in_good_mode());
    governor.on_update(4.2); // 2.1s elapsed >= 2s requirement
    EXPECT_TRUE(governor.in_good_mode());
}

TEST(BinaryRttGovernor, InterruptedRecoveryRestartsTimer)
{
    net::BinaryRttGovernor governor;
    for (int i = 0; i < 60; ++i)
    {
        governor.on_rtt_sample(0.6, 0.0);
    }
    governor.on_update(0.0);
    ASSERT_FALSE(governor.in_good_mode());

    // Good for 0.6s, then a bad blip, then good again: timer restarts.
    for (int i = 0; i < 60; ++i)
    {
        governor.on_rtt_sample(0.01, 0.1);
    }
    governor.on_update(0.1);
    governor.on_update(0.7);
    for (int i = 0; i < 60; ++i)
    {
        governor.on_rtt_sample(0.9, 0.8); // blip
    }
    governor.on_update(0.8);
    for (int i = 0; i < 60; ++i)
    {
        governor.on_rtt_sample(0.01, 0.9);
    }
    governor.on_update(0.9);
    governor.on_update(1.5); // only 0.6s since the restart at 0.9
    EXPECT_FALSE(governor.in_good_mode());
    governor.on_update(2.0);
    EXPECT_TRUE(governor.in_good_mode());
}

TEST(ByteBudget, AccumulatesAtMismatchedTickRates)
{
    // 30 pps * 1200 B at 120 Hz ticks: 300 B per tick; a 1200 B datagram is
    // affordable every 4th tick.
    net::ByteBudget budget;
    int sent = 0;
    for (int tick = 0; tick < 120; ++tick)
    {
        budget.accumulate(30.0f, 1200, 1.0 / 120.0);
        if (budget.available() >= 1200)
        {
            budget.spend(1200);
            ++sent;
        }
    }
    EXPECT_EQ(sent, 30); // one second at 30 pps
}

TEST(ByteBudget, BurstClampBoundsIdleAccumulation)
{
    net::ByteBudget budget{4 * 1200};
    budget.accumulate(30.0f, 1200, 100.0); // long idle gap
    EXPECT_EQ(budget.available(), 4u * 1200u);
}

TEST(ByteBudget, SpendGoesNegativeThenRecovers)
{
    net::ByteBudget budget{4 * 1200};
    budget.accumulate(30.0f, 1200, 1.0);
    const std::uint32_t before = budget.available();
    budget.spend(before);
    EXPECT_EQ(budget.available(), 0u);
    budget.accumulate(30.0f, 1200, 0.1);
    EXPECT_GT(budget.available(), 0u);
}

} // namespace
