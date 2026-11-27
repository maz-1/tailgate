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
    status.Hostname = "embedded-gw";
    status.Address = "100.64.0.12";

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

    EXPECT_TRUE(tailgate::linux_frontend::TryRequestLocalApiReload());
    EXPECT_TRUE(tailgate::linux_frontend::Lifecycle::Reloading());
    tailgate::linux_frontend::Lifecycle::ClearReload();

    EXPECT_TRUE(tailgate::linux_frontend::TryRequestLocalApiDown());
    EXPECT_TRUE(tailgate::linux_frontend::Lifecycle::Stopping());
    tailgate::linux_frontend::Lifecycle::ClearStop();

    stopWorker.store(true);
    events->Wake();
}
