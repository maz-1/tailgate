#include <array>
#include <chrono>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/ipn/ipnlocal/PacketFilter.h>
#include <tailgate/net/IpRange.h>

namespace tailgate::tests
{
namespace
{

using namespace std::chrono_literals;
using ipn::ipnlocal::FilterVerdict;
using ipn::ipnlocal::PacketFilter;
using types::netmap::NetPortRange;
using types::netmap::NetworkConfig;
using types::netmap::PacketFilterRule;
using types::netmap::PortRange;

std::vector<std::uint8_t> BuildIpv4Packet(std::uint8_t protocol,
                                          std::array<std::uint8_t, 4> src,
                                          std::array<std::uint8_t, 4> dst,
                                          std::uint16_t srcPort,
                                          std::uint16_t dstPort,
                                          std::uint16_t fragOffsetWords = 0)
{
    std::vector<std::uint8_t> packet(40, 0);
    packet[0] = 0x45; // IPv4, IHL=5
    packet[2] = 0;
    packet[3] = static_cast<std::uint8_t>(packet.size());
    packet[6] = static_cast<std::uint8_t>((fragOffsetWords >> 8U) & 0x1FU);
    packet[7] = static_cast<std::uint8_t>(fragOffsetWords & 0xFFU);
    packet[8] = 64;
    packet[9] = protocol;
    for (int i = 0; i < 4; ++i)
    {
        packet[12 + i] = src[i];
        packet[16 + i] = dst[i];
    }
    if (fragOffsetWords == 0)
    {
        if (protocol == 1 || protocol == 58)
        {
            // ICMP type / id in bytes 24..25
            packet[20] = 8; // Echo
            packet[24] = static_cast<std::uint8_t>(srcPort >> 8U);
            packet[25] = static_cast<std::uint8_t>(srcPort & 0xFFU);
        }
        else
        {
            packet[20] = static_cast<std::uint8_t>(srcPort >> 8U);
            packet[21] = static_cast<std::uint8_t>(srcPort & 0xFFU);
            packet[22] = static_cast<std::uint8_t>(dstPort >> 8U);
            packet[23] = static_cast<std::uint8_t>(dstPort & 0xFFU);
        }
    }
    return packet;
}

std::vector<std::uint8_t> BuildIpv6Packet(std::uint8_t nextHeader,
                                          std::array<std::uint8_t, 16> src,
                                          std::array<std::uint8_t, 16> dst,
                                          std::uint16_t srcPort,
                                          std::uint16_t dstPort)
{
    std::vector<std::uint8_t> packet(60, 0);
    packet[0] = 0x60; // IPv6
    packet[4] = 0;
    packet[5] = 20;
    packet[6] = nextHeader;
    packet[7] = 64;
    for (int i = 0; i < 16; ++i)
    {
        packet[8 + i] = src[i];
        packet[24 + i] = dst[i];
    }
    packet[40] = static_cast<std::uint8_t>(srcPort >> 8U);
    packet[41] = static_cast<std::uint8_t>(srcPort & 0xFFU);
    packet[42] = static_cast<std::uint8_t>(dstPort >> 8U);
    packet[43] = static_cast<std::uint8_t>(dstPort & 0xFFU);
    return packet;
}

TEST(Given_PacketFilter, When_FilterNotPresent_Then_InboundAllowedUnlessShieldsUp)
{
    PacketFilter filter;
    NetworkConfig config;
    config.HasPacketFilter(false);
    filter.SetNetworkConfig(config);

    const auto packet = BuildIpv4Packet(6, {100, 64, 0, 2}, {100, 64, 0, 1}, 50000, 80);
    const auto now = base::TimeProvider::TimePoint(1s);

    EXPECT_EQ(filter.CheckInbound(packet, now), FilterVerdict::Accept);

    filter.SetShieldsUp(true);
    EXPECT_EQ(filter.CheckInbound(packet, now), FilterVerdict::Drop);
}

TEST(Given_PacketFilter, When_EmptyFilterPresent_Then_DefaultDenyBlocksInbound)
{
    PacketFilter filter;
    NetworkConfig config;
    config.HasPacketFilter(true);
    filter.SetNetworkConfig(config);

    const auto packet = BuildIpv4Packet(6, {100, 64, 0, 2}, {100, 64, 0, 1}, 50000, 22);
    EXPECT_EQ(filter.CheckInbound(packet, base::TimeProvider::TimePoint(1s)), FilterVerdict::Drop);
}

TEST(Given_PacketFilter, When_AclRuleMatchesCidrPortAndProtocol_Then_InboundIsAccepted)
{
    PacketFilter filter;
    NetworkConfig config;
    config.HasPacketFilter(true);

    PacketFilterRule rule;
    rule.Sources = {*net::IpRange::TryParse("100.64.0.0/24")};
    rule.Destinations = {
        NetPortRange{.Addresses = *net::IpRange::TryParse("100.64.0.1/32"),
                     .Ports = PortRange{.First = 8000, .Last = 8099}}};
    rule.IpProtocols = {6};
    config.PacketFilters({{"base", {rule}}});
    filter.SetNetworkConfig(config);

    const auto now = base::TimeProvider::TimePoint(1s);
    EXPECT_EQ(
        filter.CheckInbound(BuildIpv4Packet(6, {100, 64, 0, 2}, {100, 64, 0, 1}, 40000, 8080),
                            now),
        FilterVerdict::Accept);
    EXPECT_EQ(
        filter.CheckInbound(BuildIpv4Packet(6, {100, 64, 0, 2}, {100, 64, 0, 1}, 40000, 9000),
                            now),
        FilterVerdict::Drop);
    EXPECT_EQ(
        filter.CheckInbound(BuildIpv4Packet(17, {100, 64, 0, 2}, {100, 64, 0, 1}, 40000, 8080),
                            now),
        FilterVerdict::Drop);
    EXPECT_EQ(
        filter.CheckInbound(BuildIpv4Packet(6, {100, 64, 1, 2}, {100, 64, 0, 1}, 40000, 8080),
                            now),
        FilterVerdict::Drop);
}

TEST(Given_PacketFilter, When_Ipv6RuleAndWildcardPortsConfigured_Then_OnlyMatchingIpv6Accepted)
{
    PacketFilter filter;
    NetworkConfig config;
    config.HasPacketFilter(true);

    PacketFilterRule rule;
    rule.Sources = {*net::IpRange::TryParse("fd7a:115c:a1e0::2/128")};
    rule.Destinations = {
        NetPortRange{.Addresses = *net::IpRange::TryParse("fd7a:115c:a1e0::1/128"),
                     .Ports = PortRange{.First = 0, .Last = 65535}}};
    config.PacketFilters({{"v6", {rule}}});
    filter.SetNetworkConfig(config);

    const std::array<std::uint8_t, 16> self{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const std::array<std::uint8_t, 16> peer{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    const std::array<std::uint8_t, 16> other{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9};

    const auto now = base::TimeProvider::TimePoint(1s);
    EXPECT_EQ(filter.CheckInbound(BuildIpv6Packet(6, peer, self, 50000, 443), now),
              FilterVerdict::Accept);
    EXPECT_EQ(filter.CheckInbound(BuildIpv6Packet(6, other, self, 50000, 443), now),
              FilterVerdict::Drop);
}

TEST(Given_PacketFilter, When_NonInitialFragmentArrives_Then_PortSpecificRuleRejectsIt)
{
    PacketFilter filter;
    NetworkConfig config;
    config.HasPacketFilter(true);

    PacketFilterRule narrowRule;
    narrowRule.Sources = {*net::IpRange::TryParse("100.64.0.2/32")};
    narrowRule.Destinations = {
        NetPortRange{.Addresses = *net::IpRange::TryParse("100.64.0.1/32"),
                     .Ports = PortRange{.First = 80, .Last = 80}}};
    config.PacketFilters({{"narrow", {narrowRule}}});
    filter.SetNetworkConfig(config);

    const auto frag = BuildIpv4Packet(6, {100, 64, 0, 2}, {100, 64, 0, 1}, 0, 0, 4);
    EXPECT_EQ(filter.CheckInbound(frag, base::TimeProvider::TimePoint(1s)), FilterVerdict::Drop);

    narrowRule.Destinations.front().Ports = PortRange{.First = 0, .Last = 65535};
    config.PacketFilters({{"wide", {narrowRule}}});
    filter.SetNetworkConfig(config);
    EXPECT_EQ(filter.CheckInbound(frag, base::TimeProvider::TimePoint(1s)), FilterVerdict::Accept);
}

TEST(Given_PacketFilter, When_OutboundFlowTracked_Then_ReturnTrafficBypassesShieldsUpUntilExpiry)
{
    PacketFilter filter;
    NetworkConfig config;
    config.HasPacketFilter(true);
    filter.SetNetworkConfig(config);
    filter.SetShieldsUp(true);

    const auto t0 = base::TimeProvider::TimePoint(10s);
    const auto outbound = BuildIpv4Packet(17, {100, 64, 0, 1}, {100, 64, 0, 2}, 41000, 5353);
    const auto reply = BuildIpv4Packet(17, {100, 64, 0, 2}, {100, 64, 0, 1}, 5353, 41000);
    const auto unrelated = BuildIpv4Packet(17, {100, 64, 0, 2}, {100, 64, 0, 1}, 5353, 41001);

    filter.RecordOutbound(outbound, t0);
    EXPECT_EQ(filter.CheckInbound(reply, t0 + 5s), FilterVerdict::Accept);
    EXPECT_EQ(filter.CheckInbound(unrelated, t0 + 5s), FilterVerdict::Drop);
    // Default 60s UDP conntrack idle TTL expires at t0 + 65s after last packet at t0 + 5s
    EXPECT_EQ(filter.CheckInbound(reply, t0 + 65s), FilterVerdict::Drop);
}

} // namespace
} // namespace tailgate::tests
