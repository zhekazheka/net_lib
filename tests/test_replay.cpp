#include <cstdint>
#include <gtest/gtest.h>
#include <net_lib/replay.hpp>

namespace
{

TEST(ReplayWindow, FreshSequencesAccepted)
{
    net::ReplayWindow window;
    for (std::uint64_t seq = 0; seq < 1000; ++seq)
    {
        EXPECT_TRUE(window.check_and_update(seq)) << seq;
    }
}

TEST(ReplayWindow, DuplicatesRejected)
{
    net::ReplayWindow window;
    EXPECT_TRUE(window.check_and_update(0));
    EXPECT_FALSE(window.check_and_update(0));

    EXPECT_TRUE(window.check_and_update(5));
    EXPECT_FALSE(window.check_and_update(5));
    EXPECT_FALSE(window.check_and_update(0));
}

TEST(ReplayWindow, OutOfOrderWithinWindowAcceptedOnce)
{
    net::ReplayWindow window;
    EXPECT_TRUE(window.check_and_update(100));
    // Late arrivals inside the 256 window: accepted exactly once.
    EXPECT_TRUE(window.check_and_update(50));
    EXPECT_FALSE(window.check_and_update(50));
    EXPECT_TRUE(window.check_and_update(99));
    EXPECT_FALSE(window.check_and_update(99));
}

TEST(ReplayWindow, TooOldRejected)
{
    net::ReplayWindow window;
    EXPECT_TRUE(window.check_and_update(1000));
    EXPECT_FALSE(window.check_and_update(1000 - 256)); // exactly window size behind
    EXPECT_FALSE(window.check_and_update(0));
    EXPECT_TRUE(window.check_and_update(1000 - 255)); // just inside
}

TEST(ReplayWindow, LargeJumpClearsHistory)
{
    net::ReplayWindow window;
    for (std::uint64_t seq = 0; seq < 10; ++seq)
    {
        EXPECT_TRUE(window.check_and_update(seq));
    }
    // Jump far ahead (>= window size): everything old falls out.
    EXPECT_TRUE(window.check_and_update(10'000));
    EXPECT_FALSE(window.check_and_update(5)); // now too old
    EXPECT_TRUE(window.check_and_update(9'999));
    EXPECT_FALSE(window.check_and_update(9'999));
}

TEST(ReplayWindow, WindowSlideDoesNotResurrectSeenBits)
{
    net::ReplayWindow window;
    // Fill 0..255, slide by one: bit slot of 256 is the old slot of 0 and
    // must be cleared for 256, while 1..255 remain marked as seen.
    for (std::uint64_t seq = 0; seq < 256; ++seq)
    {
        EXPECT_TRUE(window.check_and_update(seq));
    }
    EXPECT_TRUE(window.check_and_update(256));
    EXPECT_FALSE(window.check_and_update(256));
    EXPECT_FALSE(window.check_and_update(1));   // still marked seen
    EXPECT_FALSE(window.check_and_update(0));   // now out of window
    EXPECT_FALSE(window.check_and_update(255)); // seen before the slide
}

TEST(ReplayWindow, ResetForgetsEverything)
{
    net::ReplayWindow window;
    EXPECT_TRUE(window.check_and_update(42));
    window.reset();
    EXPECT_TRUE(window.check_and_update(42));
    EXPECT_TRUE(window.check_and_update(0)); // fresh window accepts any first value...
}

TEST(ReconstructSequence, InOrderAdvance)
{
    for (std::uint64_t last = 0; last < 200'000; last += 7'777)
    {
        const std::uint64_t next = last + 1;
        const auto wire = static_cast<std::uint16_t>(next & 0xFFFF);
        EXPECT_EQ(net::reconstruct_sequence(last, wire), next);
    }
}

TEST(ReconstructSequence, WrapBoundaries)
{
    // Just before a 16-bit boundary: wire wraps to small values.
    EXPECT_EQ(net::reconstruct_sequence(0xFFFF, 0x0000), 0x10000u);
    EXPECT_EQ(net::reconstruct_sequence(0xFFFE, 0xFFFF), 0xFFFFu);
    EXPECT_EQ(net::reconstruct_sequence(0x1FFFE, 0x0005), 0x20005u);

    // Late (out of order) packets resolve backward, not a window ahead.
    EXPECT_EQ(net::reconstruct_sequence(0x10005, 0xFFFF), 0xFFFFu);
    EXPECT_EQ(net::reconstruct_sequence(0x10000, 0xFFF0), 0xFFF0u);
}

TEST(ReconstructSequence, EarlyValuesNoUnderflow)
{
    EXPECT_EQ(net::reconstruct_sequence(0, 1), 1u);
    EXPECT_EQ(net::reconstruct_sequence(0, 0xFFF0), 0xFFF0u);
    EXPECT_EQ(net::reconstruct_sequence(5, 3), 3u);
}

TEST(ReconstructSequence, RoundTripAgainstTruncationNearBoundaries)
{
    // For any true sequence within +-half-window of expected, truncate then
    // reconstruct must return the original.
    const std::uint64_t bases[] = {0x0000, 0xFF00, 0xFFFF, 0x10000, 0x1FF00, 0xABCDE0, 0xFFFFFF00};
    for (const std::uint64_t last : bases)
    {
        for (std::int64_t delta = -100; delta <= 100; ++delta)
        {
            const std::int64_t true_seq = static_cast<std::int64_t>(last) + 1 + delta;
            if (true_seq < 0)
            {
                continue;
            }
            const auto sequence = static_cast<std::uint64_t>(true_seq);
            const auto wire = static_cast<std::uint16_t>(sequence & 0xFFFF);
            EXPECT_EQ(net::reconstruct_sequence(last, wire), sequence)
                << "last=" << last << " delta=" << delta;
        }
    }
}

} // namespace
