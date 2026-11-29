#include <chrono>

#include <gtest/gtest.h>

#include <tailgate/netcheck/DerpNetcheck.h>

TEST(Given_DerpNetcheck, When_PreviousIsReachableAndComparable_Then_ItIsRetained)
{
    const std::vector<tailgate::netcheck::DerpProbeResult> results{
        {.Region = 13, .Host = "derp13c", .Latency = std::chrono::milliseconds(40)},
        {.Region = 26, .Host = "derp26c", .Latency = std::chrono::milliseconds(45)}};

    EXPECT_EQ(tailgate::netcheck::SelectPreferredDerp(results, 26), 26);
}

TEST(Given_DerpNetcheck, When_PreviousIsUnreachable_Then_BestReachableRegionIsSelected)
{
    const std::vector<tailgate::netcheck::DerpProbeResult> results{
        {.Region = 13, .Host = "derp13c", .Latency = std::chrono::milliseconds(40)},
        {.Region = 10, .Host = "derp10c", .Latency = std::chrono::milliseconds(90)}};

    EXPECT_EQ(tailgate::netcheck::SelectPreferredDerp(results, 26), 13);
}

TEST(Given_DerpNetcheck, When_AllProbesFail_Then_NoRegionIsSelected)
{
    EXPECT_EQ(tailgate::netcheck::SelectPreferredDerp({}, 26), 0);
}
