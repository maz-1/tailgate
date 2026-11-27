#include <gtest/gtest.h>

#include "Netcheck.h"

namespace
{

using tailgate::linux_frontend::BuildNetcheckReport;
using tailgate::linux_frontend::ClassifyMappingVariance;
using tailgate::linux_frontend::StunProbeObservation;
using tailgate::net::Endpoint;
using tailgate::platform::DerpLatencyReport;

TEST(Given_Netcheck, When_FewerThanTwoStunEndpoints_Then_MappingVarianceIsUnknown)
{
    EXPECT_FALSE(ClassifyMappingVariance({}).has_value());

    const std::vector<StunProbeObservation> single{
        {.Host = "derp1.tailscale.com",
         .RegionId = 1,
         .RegionCode = "nyc",
         .Mapped = Endpoint::Parse("203.0.113.1:41641"),
         .LatencyMs = 20},
    };
    EXPECT_FALSE(ClassifyMappingVariance(single).has_value());
}

TEST(Given_Netcheck, When_MultipleStunEndpointsRespond_Then_SymmetricVsEndpointIndependentClassified)
{
    const std::vector<StunProbeObservation> consistent{
        {.Host = "derp1.tailscale.com",
         .RegionId = 1,
         .RegionCode = "nyc",
         .Mapped = Endpoint::Parse("203.0.113.1:41641"),
         .LatencyMs = 20},
        {.Host = "derp2.tailscale.com",
         .RegionId = 2,
         .RegionCode = "sfo",
         .Mapped = Endpoint::Parse("203.0.113.1:41641"),
         .LatencyMs = 45},
    };
    EXPECT_EQ(ClassifyMappingVariance(consistent), false);

    const std::vector<StunProbeObservation> symmetric{
        {.Host = "derp1.tailscale.com",
         .RegionId = 1,
         .RegionCode = "nyc",
         .Mapped = Endpoint::Parse("203.0.113.1:41641"),
         .LatencyMs = 20},
        {.Host = "derp2.tailscale.com",
         .RegionId = 2,
         .RegionCode = "sfo",
         .Mapped = Endpoint::Parse("203.0.113.1:52000"),
         .LatencyMs = 45},
    };
    EXPECT_EQ(ClassifyMappingVariance(symmetric), true);
}

TEST(Given_Netcheck, When_BuildingReport_Then_LowestReachableDerpIsPreferred)
{
    const std::vector<StunProbeObservation> stuns{
        {.Host = "derp1.tailscale.com",
         .RegionId = 1,
         .RegionCode = "nyc",
         .Mapped = Endpoint::Parse("198.51.100.2:41641"),
         .LatencyMs = 35},
        {.Host = "derp2.tailscale.com",
         .RegionId = 2,
         .RegionCode = "sfo",
         .Mapped = Endpoint::Parse("198.51.100.2:41641"),
         .LatencyMs = 15},
    };
    const std::vector<DerpLatencyReport> derps{
        {.RegionId = 1,
         .RegionCode = "nyc",
         .RegionName = "New York City",
         .Host = "derp1.tailscale.com",
         .LatencyMs = 40,
         .Reachable = true},
        {.RegionId = 2,
         .RegionCode = "sfo",
         .RegionName = "San Francisco",
         .Host = "derp2.tailscale.com",
         .LatencyMs = 18,
         .Reachable = true},
    };

    const auto report = BuildNetcheckReport(true, false, stuns, derps);
    EXPECT_TRUE(report.Udp);
    EXPECT_TRUE(report.Ipv4);
    EXPECT_FALSE(report.Ipv6);
    EXPECT_EQ(report.MappingVariesByDestIp, false);
    EXPECT_EQ(report.GlobalV4, "198.51.100.2:41641");
    EXPECT_EQ(report.PreferredDerp, 2);
    EXPECT_EQ(report.PreferredDerpCode, "sfo");
}

} // namespace
