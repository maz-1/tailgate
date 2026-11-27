#include <chrono>
#include <unordered_set>

#include <gtest/gtest.h>

#include <tailgate/wgengine/magicsock/BirthdayProber.h>

using tailgate::base::TimeProvider;
using tailgate::net::Ipv4Address;
using tailgate::wgengine::magicsock::BirthdayProber;

TEST(Given_BirthdayProber, When_ProbingSymmetricNat_Then_BurstsRespectDeduplicationAndCooldown)
{
    BirthdayProber prober;
    const Ipv4Address peer = Ipv4Address::FromOctets(198, 51, 100, 10);
    const TimeProvider::TimePoint start{};

    const auto first = prober.NextBurst(peer, start, 16, std::chrono::seconds(15));
    ASSERT_EQ(first.size(), 16U);
    EXPECT_EQ(prober.TriedPortCount(), 16U);

    std::unordered_set<std::uint16_t> seen;
    for (const auto& endpoint : first)
    {
        EXPECT_EQ(endpoint.Address(), peer);
        EXPECT_GE(endpoint.Port(), 1024U);
        EXPECT_TRUE(seen.insert(endpoint.Port()).second);
    }

    // Within cooldown: returns nothing
    EXPECT_TRUE(
        prober.NextBurst(peer, start + std::chrono::seconds(5), 16, std::chrono::seconds(15))
            .empty());

    // After cooldown: generates 16 new unique ports
    const auto second =
        prober.NextBurst(peer, start + std::chrono::seconds(16), 16, std::chrono::seconds(15));
    ASSERT_EQ(second.size(), 16U);
    EXPECT_EQ(prober.TriedPortCount(), 32U);
    for (const auto& endpoint : second)
    {
        EXPECT_TRUE(seen.insert(endpoint.Port()).second);
    }

    prober.MarkSucceeded();
    EXPECT_TRUE(prober.Succeeded());
    EXPECT_TRUE(
        prober.NextBurst(peer, start + std::chrono::seconds(40), 16, std::chrono::seconds(15))
            .empty());

    prober.Reset();
    EXPECT_FALSE(prober.Succeeded());
    EXPECT_EQ(prober.TriedPortCount(), 0U);
}
