#include <filesystem>
#include <fstream>
#include <string>

#include <unistd.h>

#include <gtest/gtest.h>

#include "State.h"

#include "LinuxTestEnvironment.h"

TEST(Given_State, When_IdentityWithDiscoKeyAndPersisting_Then_AllClientKeysRoundTrip)
{
    tailgate::test::LinuxTestHome home("linux-state");
    tailgate::linux_frontend::IdentityState identity;
    identity.MachinePrivateKey.fill(1);
    identity.NodePrivateKey.fill(2);
    identity.DiscoPrivateKey.fill(3);
    identity.Hostname = "host";
    identity.RegistrationComplete = true;
    const std::filesystem::path state = home.Path() / ".tailgate";

    tailgate::linux_frontend::WriteIdentity(identity);
    std::ofstream(state / "hosted-profiles.json") << R"({"MachinePrivateKey":"secret"})";
    const auto restored = tailgate::linux_frontend::ReadIdentity();
    tailgate::linux_frontend::RemoveLegacyHostedProfiles();

    EXPECT_TRUE(restored.has_value());
    EXPECT_EQ(restored->MachinePrivateKey, identity.MachinePrivateKey);
    EXPECT_EQ(restored->NodePrivateKey, identity.NodePrivateKey);
    EXPECT_EQ(restored->DiscoPrivateKey, identity.DiscoPrivateKey);
    EXPECT_EQ(restored->Hostname, identity.Hostname);
    EXPECT_TRUE(restored->RegistrationComplete);
    EXPECT_FALSE(std::filesystem::exists(state / "hosted-profiles.json"));
}

TEST(Given_State, When_PersistedProfileAndRemovingProfile_Then_IdentityBoundStateIsDeleted)
{
    tailgate::test::LinuxTestHome home("linux-logout");
    tailgate::linux_frontend::IdentityState identity;
    identity.MachinePrivateKey.fill(1);
    identity.NodePrivateKey.fill(2);
    identity.DiscoPrivateKey.fill(3);
    identity.Hostname = "host";
    tailgate::linux_frontend::SettingsState settings;
    settings.Hostname = "host";
#if TAILGATE_ENABLE_FUNNEL
    tailgate::serve::acme::CertificateState acme;
    acme.Domain = "host.example.ts.net";
#endif
#if TAILGATE_ENABLE_HOSTED
    tailgate::linux_frontend::RelaySessionState relay;
    relay.ServerUrl = "https://relay.example.ts.net:10000";
#endif
    const std::filesystem::path state = home.Path() / ".tailgate";
    tailgate::linux_frontend::WriteIdentity(identity);
    tailgate::linux_frontend::WriteSettings(settings);
#if TAILGATE_ENABLE_FUNNEL
    tailgate::linux_frontend::WriteAcmeState(acme);
#endif
#if TAILGATE_ENABLE_HOSTED
    tailgate::linux_frontend::WriteRelaySession(relay);
#endif

    tailgate::linux_frontend::RemoveProfileState();
    const bool identityExists = std::filesystem::exists(state / "identity.json");
    const bool settingsExist = std::filesystem::exists(state / "settings.json");
#if TAILGATE_ENABLE_FUNNEL
    const bool acmeExists = std::filesystem::exists(state / "acme.json");
#endif
#if TAILGATE_ENABLE_HOSTED
    const bool relaySessionExists = std::filesystem::exists(state / "relay-session.json");
#endif

    EXPECT_FALSE(identityExists);
    EXPECT_FALSE(settingsExist);
#if TAILGATE_ENABLE_FUNNEL
    EXPECT_FALSE(acmeExists);
#endif
#if TAILGATE_ENABLE_HOSTED
    EXPECT_FALSE(relaySessionExists);
#endif
}

TEST(Given_State, When_PendingLoginAndPersistingDaemonStatus_Then_AuthorizationUrlRoundTrips)
{
    tailgate::test::LinuxTestHome home("linux-auth-status");
    tailgate::linux_frontend::DaemonStatus status;
    status.ProcessId = getpid();
    status.BackendState = "NeedsLogin";
    status.AuthorizationUrl = "https://login.tailscale.com/a/fake-login-code";

    tailgate::linux_frontend::WriteDaemonStatus(status);
    const auto restored = tailgate::linux_frontend::ReadDaemonStatus();

    ASSERT_TRUE(restored.has_value());
    EXPECT_EQ(restored->BackendState, "NeedsLogin");
    EXPECT_EQ(restored->AuthorizationUrl, status.AuthorizationUrl);
}

TEST(Given_State, When_StorageConfiguredWithSeparateStateAndRunDirs_Then_PathsRespectSplit)
{
    tailgate::test::LinuxTestHome home("linux-split-storage");
    const auto stateDir = (home.Path() / "persist").string();
    const auto runDir = (home.Path() / "volatile").string();
    const auto socketPath = (home.Path() / "volatile" / "custom.sock").string();

    tailgate::linux_frontend::ConfigureStorage(tailgate::linux_frontend::StorageConfig{
        .StateDir = stateDir,
        .RunDir = runDir,
        .SocketPath = socketPath,
        .MemoryState = false,
    });

    EXPECT_EQ(tailgate::linux_frontend::StateDirectory(), stateDir);
    EXPECT_EQ(tailgate::linux_frontend::RuntimeDirectory(), runDir);
    EXPECT_EQ(tailgate::linux_frontend::LocalApiSocketPath(), socketPath);
    EXPECT_FALSE(tailgate::linux_frontend::IsMemoryStateEnabled());

    tailgate::linux_frontend::DaemonStatus status;
    status.BackendState = "Running";
    tailgate::linux_frontend::WriteDaemonStatus(status);
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(runDir) / "state.json"));
    EXPECT_FALSE(std::filesystem::exists(std::filesystem::path(stateDir) / "state.json"));

    tailgate::linux_frontend::ResetStorageForTesting();
}

TEST(Given_State, When_MemoryStateIsEnabled_Then_StateAndSettingsDoNotWriteToDisk)
{
    tailgate::test::LinuxTestHome home("linux-mem-state");
    const auto stateDir = home.Path() / "readonly-flash";
    const auto runDir = home.Path() / "tmpfs-run";

    tailgate::linux_frontend::ConfigureStorage(tailgate::linux_frontend::StorageConfig{
        .StateDir = stateDir.string(),
        .RunDir = runDir.string(),
        .SocketPath = {},
        .MemoryState = true,
    });

    EXPECT_TRUE(tailgate::linux_frontend::IsMemoryStateEnabled());

    tailgate::linux_frontend::IdentityState identity;
    identity.MachinePrivateKey.fill(7);
    identity.NodePrivateKey.fill(8);
    identity.DiscoPrivateKey.fill(9);
    identity.Hostname = "ram-node";
    identity.RegistrationComplete = true;
    tailgate::linux_frontend::WriteIdentity(identity);

    tailgate::linux_frontend::SettingsState settings;
    settings.Hostname = "ram-node";
    settings.AcceptDns = false;
    tailgate::linux_frontend::WriteSettings(settings);

    const auto restoredIdentity = tailgate::linux_frontend::ReadIdentity();
    const auto restoredSettings = tailgate::linux_frontend::ReadSettings();
    ASSERT_TRUE(restoredIdentity.has_value());
    ASSERT_TRUE(restoredSettings.has_value());
    EXPECT_EQ(restoredIdentity->Hostname, "ram-node");
    EXPECT_EQ(restoredIdentity->MachinePrivateKey, identity.MachinePrivateKey);
    EXPECT_FALSE(restoredSettings->AcceptDns);
    EXPECT_FALSE(std::filesystem::exists(stateDir));

    tailgate::linux_frontend::RemoveProfileState();
    EXPECT_FALSE(tailgate::linux_frontend::ReadIdentity().has_value());
    EXPECT_FALSE(tailgate::linux_frontend::ReadSettings().has_value());

    tailgate::linux_frontend::ResetStorageForTesting();
}
