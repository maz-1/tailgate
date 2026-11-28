#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "GatewayForwarding.h"

using tailgate::linux_frontend::BuildIptablesSnatCommands;
using tailgate::linux_frontend::BuildNftablesSnatScript;

TEST(Given_GatewayForwarding, When_GeneratingNftablesSnatScript_Then_MatchesRequestedModes)
{
    const std::string disabled = BuildNftablesSnatScript("tailscale0", false, false);
    EXPECT_NE(disabled.find("delete table inet tailgate"), std::string::npos);

    const std::string subnetSnat = BuildNftablesSnatScript("tailscale0", true, false);
    EXPECT_NE(subnetSnat.find("iifname \"tailscale0\" accept"), std::string::npos);
    EXPECT_NE(subnetSnat.find("iifname \"tailscale0\" oifname != \"tailscale0\" masquerade"),
              std::string::npos);

    const std::string exitOnly = BuildNftablesSnatScript("tailscale0", false, true);
    EXPECT_NE(exitOnly.find("iifname \"tailscale0\" accept"), std::string::npos);
    EXPECT_NE(exitOnly.find("iifname \"tailscale0\" oifname != \"tailscale0\" masquerade"),
              std::string::npos);

    const std::vector<std::string> subnets{"192.168.50.0/24", "fd00:50::/64"};
    const std::string exitWithoutSubnetSnat =
        BuildNftablesSnatScript("tailscale0", false, true, subnets);
    EXPECT_NE(exitWithoutSubnetSnat.find("iifname \"tailscale0\" ip daddr 192.168.50.0/24 return"),
              std::string::npos);
    EXPECT_NE(exitWithoutSubnetSnat.find("iifname \"tailscale0\" ip6 daddr fd00:50::/64 return"),
              std::string::npos);
    EXPECT_NE(
        exitWithoutSubnetSnat.find("iifname \"tailscale0\" oifname != \"tailscale0\" masquerade"),
        std::string::npos);
}

TEST(Given_GatewayForwarding, When_GeneratingIptablesCommands_Then_IncludesForwardAndNatRules)
{
    EXPECT_TRUE(BuildIptablesSnatCommands("tailscale0", false, false).empty());

    const auto cmds = BuildIptablesSnatCommands("tailscale0", true, true);
    ASSERT_EQ(cmds.size(), 6U);
    EXPECT_EQ(cmds[0],
              (std::vector<std::string>{
                  "iptables", "-C", "FORWARD", "-i", "tailscale0", "-j", "ACCEPT"}));
    EXPECT_EQ(cmds[2],
              (std::vector<std::string>{"iptables", "-t", "nat", "-C", "POSTROUTING", "-i",
                                        "tailscale0", "!", "-o", "tailscale0", "-j",
                                        "MASQUERADE"}));
    EXPECT_EQ(cmds[4],
              (std::vector<std::string>{"ip6tables", "-t", "nat", "-C", "POSTROUTING", "-i",
                                        "tailscale0", "!", "-o", "tailscale0", "-j",
                                        "MASQUERADE"}));

    const std::vector<std::string> subnets{"192.168.50.0/24"};
    const auto exitNoSubnetSnat = BuildIptablesSnatCommands("tailscale0", false, true, subnets);
    ASSERT_EQ(exitNoSubnetSnat.size(), 8U);
    EXPECT_EQ(exitNoSubnetSnat[2],
              (std::vector<std::string>{"iptables", "-t", "nat", "-C", "POSTROUTING", "-i",
                                        "tailscale0", "-d", "192.168.50.0/24", "-j", "RETURN"}));
}
