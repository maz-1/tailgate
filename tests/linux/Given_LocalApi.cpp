#include <atomic>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <thread>

#include <gtest/gtest.h>

#include "Lifecycle.h"
#include "LocalApiServer.h"
#include "State.h"
#include "event/EventRegistry.h"

#include "LinuxTestEnvironment.h"

namespace
{

class ScopedStorageReset final
{
public:
    ~ScopedStorageReset()
    {
        tailgate::linux_frontend::ResetStorageForTesting();
        tailgate::linux_frontend::Lifecycle::ClearStop();
        tailgate::linux_frontend::Lifecycle::ClearReload();
    }
};

} // namespace

TEST(Given_LocalApiServer, When_StatusDownAndReloadRequestedOverUnixSocket_Then_DaemonRespondsAndSignals)
{
    tailgate::test::LinuxTestHome home("linux-localapi");
    ScopedStorageReset cleanup;
    const auto runDir = home.Path() / "run";
    std::filesystem::create_directories(runDir);
    const std::string socketPath = (runDir / "tailgated.sock").string();
    tailgate::linux_frontend::ConfigureStorage(tailgate::linux_frontend::StorageConfig{
        .StateDir = (home.Path() / "state").string(),
        .RunDir = runDir.string(),
        .SocketPath = socketPath,
        .MemoryState = false,
    });

    auto events = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::DaemonStatus status;
    status.BackendState = "Running";
    status.NodeId = 1;
    status.Hostname = "embedded-gw";
    status.DnsName = "embedded-gw.example.ts.net";
    status.Address = "100.64.0.12";
    status.Addresses = {"100.64.0.12", "fd7a:115c:a1e0::12"};
    status.Owner = "ops@example.com";
    status.Key = "nodekey:self";
    tailgate::PeerStatus peer;
    peer.NodeId = 2;
    peer.Address = "100.64.0.25";
    peer.Addresses = {"100.64.0.25", "fd7a:115c:a1e0::25"};
    peer.Hostname = "peer-node";
    peer.DnsName = "peer-node.example.ts.net";
    peer.Owner = "alice@example.com";
    peer.Key = "nodekey:peer";
    peer.Capabilities = {"https://tailscale.com/cap/funnel"};
    peer.Online = true;
    status.Peers = {peer};

    tailgate::linux_frontend::LocalApiServer server(*events, status, socketPath);
    std::atomic<bool> stopWorker = false;
    std::jthread worker(
        [&]()
        {
            while (!stopWorker.load())
            {
                const auto result = events->Wait(std::nullopt, 8);
                for (const auto& event : result.Events)
                {
                    server.ProcessEvent(event);
                }
            }
        });

    const auto readStatus = tailgate::linux_frontend::TryReadLocalApiStatus();
    ASSERT_TRUE(readStatus.has_value());
    EXPECT_EQ(readStatus->BackendState, "Running");
    EXPECT_EQ(readStatus->Hostname, "embedded-gw");
    EXPECT_EQ(readStatus->Address, "100.64.0.12");

    const auto selfWhoIs = tailgate::linux_frontend::TryReadLocalApiWhoIs("100.64.0.12");
    ASSERT_TRUE(selfWhoIs.has_value());
    EXPECT_TRUE(selfWhoIs->Self);
    EXPECT_EQ(selfWhoIs->Node.Owner, "ops@example.com");

    const auto peerWhoIs = tailgate::linux_frontend::TryReadLocalApiWhoIs("100.64.0.25:443");
    ASSERT_TRUE(peerWhoIs.has_value());
    EXPECT_FALSE(peerWhoIs->Self);
    EXPECT_EQ(peerWhoIs->Node.NodeId, 2U);
    EXPECT_EQ(peerWhoIs->Node.DnsName, "peer-node.example.ts.net");
    EXPECT_EQ(peerWhoIs->Node.Capabilities,
              (std::vector<std::string>{"https://tailscale.com/cap/funnel"}));

    const auto peerV6WhoIs = tailgate::linux_frontend::TryReadLocalApiWhoIs("[fd7a:115c:a1e0::25]:8080");
    ASSERT_TRUE(peerV6WhoIs.has_value());
    EXPECT_EQ(peerV6WhoIs->Node.Key, "nodekey:peer");

    EXPECT_FALSE(tailgate::linux_frontend::TryReadLocalApiWhoIs("100.64.0.99").has_value());

    EXPECT_TRUE(tailgate::linux_frontend::TryRequestLocalApiReload());
    EXPECT_TRUE(tailgate::linux_frontend::Lifecycle::Reloading());
    tailgate::linux_frontend::Lifecycle::ClearReload();

    EXPECT_TRUE(tailgate::linux_frontend::TryRequestLocalApiDown());
    EXPECT_TRUE(tailgate::linux_frontend::Lifecycle::Stopping());
    tailgate::linux_frontend::Lifecycle::ClearStop();

    stopWorker.store(true);
    events->Wake();
}
