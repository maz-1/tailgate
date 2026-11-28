#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <unistd.h>

#include <gtest/gtest.h>

#include "SystemDnsBridge.h"

using namespace tailgate::linux_frontend;

namespace
{

struct TempDirGuard
{
    std::filesystem::path Path;

    TempDirGuard()
    {
        std::string templ = "/tmp/tailgate-dnsbridge-XXXXXX";
        char* created = mkdtemp(templ.data());
        if (created != nullptr)
        {
            Path = created;
        }
    }

    ~TempDirGuard()
    {
        if (!Path.empty())
        {
            std::error_code ignored;
            std::filesystem::remove_all(Path, ignored);
        }
    }
};

} // namespace

TEST(Given_SystemDnsBridge, When_BuildingConfigStrings_Then_SplitDnsAndResolvedFormatsAreValid)
{
    const std::string dnsmasq = BuildDnsmasqSplitDnsConfig({"corp.ts.net", "internal.example"});
    EXPECT_NE(dnsmasq.find("server=/corp.ts.net/100.100.100.100\n"), std::string::npos);
    EXPECT_NE(dnsmasq.find("server=/internal.example/100.100.100.100\n"), std::string::npos);

    const std::string resolved = BuildSystemdResolvedDropIn({"corp.ts.net", "internal.example"});
    EXPECT_NE(resolved.find("[Resolve]\n"), std::string::npos);
    EXPECT_NE(resolved.find("DNS=100.100.100.100\n"), std::string::npos);
    EXPECT_NE(resolved.find("Domains=~corp.ts.net ~internal.example\n"), std::string::npos);
}

TEST(Given_SystemDnsBridge, When_NoBridgeDirectoryExists_Then_ApplyReturnsFalseAndDnsmasqAppliesCleanly)
{
    TempDirGuard root;
    ASSERT_FALSE(root.Path.empty());

    SystemDnsBridge noBridge({
        .DnsmasqDir = (root.Path / "missing-dnsmasq").string(),
        .SystemdResolvedDir = (root.Path / "resolved.conf.d").string(),
        .SystemdResolvedDetectDir = (root.Path / "missing-resolve").string(),
        .DropInFileName = "99-tailgate.conf",
    });
    EXPECT_FALSE(noBridge.Apply({"corp.ts.net"}));

    const auto detectDir = root.Path / "resolve";
    std::filesystem::create_directories(detectDir);
    SystemDnsBridge resolvedBridge(
        {
            .DnsmasqDir = (root.Path / "missing-dnsmasq").string(),
            .SystemdResolvedDir = (root.Path / "resolved.conf.d").string(),
            .SystemdResolvedDetectDir = detectDir.string(),
            .DropInFileName = "99-tailgate.conf",
        },
        [](DnsBridgeKind) {});
    ASSERT_TRUE(resolvedBridge.Apply({"corp.ts.net"}));
    EXPECT_TRUE(std::filesystem::exists(root.Path / "resolved.conf.d" / "99-tailgate.conf"));
    resolvedBridge.Cleanup();
    EXPECT_FALSE(std::filesystem::exists(root.Path / "resolved.conf.d" / "99-tailgate.conf"));

    const auto dnsmasqDir = root.Path / "dnsmasq.d";
    std::filesystem::create_directories(dnsmasqDir);
    int reloads = 0;
    DnsBridgeKind lastKind = DnsBridgeKind::None;
    SystemDnsBridge bridge(
        {
            .DnsmasqDir = dnsmasqDir.string(),
            .SystemdResolvedDir = (root.Path / "missing-resolved").string(),
            .SystemdResolvedDetectDir = (root.Path / "missing-resolve").string(),
            .DropInFileName = "99-tailgate.conf",
        },
        [&](DnsBridgeKind kind)
        {
            ++reloads;
            lastKind = kind;
        });
    ASSERT_TRUE(bridge.Apply({"corp.ts.net"}));
    EXPECT_EQ(reloads, 1);
    EXPECT_EQ(lastKind, DnsBridgeKind::Dnsmasq);

    // Re-applying identical domains must not bounce dnsmasq.
    ASSERT_TRUE(bridge.Apply({"corp.ts.net"}));
    EXPECT_EQ(reloads, 1);

    const auto writtenPath = dnsmasqDir / "99-tailgate.conf";
    ASSERT_TRUE(std::filesystem::exists(writtenPath));
    std::ifstream in(writtenPath);
    std::string contents((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    EXPECT_NE(contents.find("server=/corp.ts.net/100.100.100.100\n"), std::string::npos);

    // Empty domains remove the drop-in while keeping bridge ownership so /etc/resolv.conf stays intact.
    ASSERT_TRUE(bridge.Apply({}));
    EXPECT_FALSE(std::filesystem::exists(writtenPath));
    EXPECT_EQ(reloads, 2);

    bridge.Cleanup();
    EXPECT_FALSE(std::filesystem::exists(writtenPath));
    EXPECT_EQ(reloads, 2);
}

TEST(Given_SystemDnsBridge, When_BuildingEffectiveSplitDnsDomains_Then_CombinesMagicAndRouteDomains)
{
    tailgate::types::netmap::NetworkConfig network;
    network.DnsDomains({"example.internal.", "CORP.ts.net"});
    network.MagicDnsDomain("alice.example.internal.");
    network.DnsRoutes({
        {.Suffix = "corp.ts.net.", .Resolvers = {"100.64.0.10"}},
        {.Suffix = ".dev.internal.", .Resolvers = {"100.64.0.11"}},
    });

    const std::vector<std::string> domains = BuildEffectiveSplitDnsDomains(network);
    EXPECT_EQ(domains,
              (std::vector<std::string>{
                  "example.internal", "corp.ts.net", "alice.example.internal", "dev.internal"}));
}
