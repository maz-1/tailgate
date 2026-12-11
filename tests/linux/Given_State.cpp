#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "State.h"

#include "LinuxTestEnvironment.h"

namespace
{

void WriteRawFile(const std::filesystem::path& path, const std::string& contents)
{
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << contents;
}

std::size_t CountFilesWithPrefix(const std::filesystem::path& directory, const std::string& prefix)
{
    std::size_t count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(directory))
    {
        if (entry.path().filename().string().starts_with(prefix))
        {
            ++count;
        }
    }
    return count;
}

// Returns a pid that is guaranteed to be unused: fork, exit, and reap the child.
pid_t DeadProcessId()
{
    const pid_t child = fork();
    if (child == 0)
    {
        _exit(0);
    }
    if (child > 0)
    {
        (void)waitpid(child, nullptr, 0);
    }
    return child;
}

} // namespace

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

TEST(Given_State, When_IdentityStateIsCorrupt_Then_ItIsQuarantinedAndRecovered)
{
    tailgate::test::LinuxTestHome home("linux-corrupt-identity");
    const std::filesystem::path state = home.Path() / ".tailgate";
    std::filesystem::create_directories(state);
    WriteRawFile(state / "identity.json", "{ this is not valid json");

    const auto restored = tailgate::linux_frontend::ReadIdentity();

    EXPECT_FALSE(restored.has_value());
    EXPECT_FALSE(std::filesystem::exists(state / "identity.json"));
    EXPECT_EQ(CountFilesWithPrefix(state, "identity.json.corrupt."), 1U);

    tailgate::linux_frontend::IdentityState identity;
    identity.MachinePrivateKey.fill(4);
    identity.NodePrivateKey.fill(5);
    identity.DiscoPrivateKey.fill(6);
    identity.Hostname = "recovered";
    identity.RegistrationComplete = true;
    tailgate::linux_frontend::WriteIdentity(identity);

    const auto recovered = tailgate::linux_frontend::ReadIdentity();
    ASSERT_TRUE(recovered.has_value());
    EXPECT_EQ(recovered->Hostname, "recovered");
    EXPECT_EQ(recovered->MachinePrivateKey, identity.MachinePrivateKey);
}

TEST(Given_State, When_IdentityKeysAreInvalid_Then_StateIsQuarantined)
{
    tailgate::test::LinuxTestHome home("linux-invalid-identity-keys");
    const std::filesystem::path state = home.Path() / ".tailgate";
    std::filesystem::create_directories(state);
    WriteRawFile(state / "identity.json",
                 R"({"MachinePrivateKey":"00","NodePrivateKey":"00","Hostname":"broken"})");

    EXPECT_FALSE(tailgate::linux_frontend::ReadIdentity().has_value());
    EXPECT_FALSE(std::filesystem::exists(state / "identity.json"));
    EXPECT_EQ(CountFilesWithPrefix(state, "identity.json.corrupt."), 1U);
}

TEST(Given_State, When_SettingsStateIsCorrupt_Then_DefaultsAreUsedAndFileQuarantined)
{
    tailgate::test::LinuxTestHome home("linux-corrupt-settings");
    const std::filesystem::path state = home.Path() / ".tailgate";
    std::filesystem::create_directories(state);
    WriteRawFile(state / "settings.json", R"({"Hostname": "truncated",)");

    const auto settings = tailgate::linux_frontend::ReadSettings();

    EXPECT_FALSE(settings.has_value());
    EXPECT_FALSE(std::filesystem::exists(state / "settings.json"));
    EXPECT_EQ(CountFilesWithPrefix(state, "settings.json.corrupt."), 1U);
}

TEST(Given_State, When_QuarantinedFilesAccumulate_Then_OnlyNewestAreRetained)
{
    tailgate::test::LinuxTestHome home("linux-quarantine-prune");
    const std::filesystem::path state = home.Path() / ".tailgate";
    std::filesystem::create_directories(state);
    for (int suffix = 0; suffix < 6; ++suffix)
    {
        WriteRawFile(state / ("identity.json.corrupt.100000000" + std::to_string(suffix)), "{}");
    }
    WriteRawFile(state / "identity.json", "not json at all");

    EXPECT_FALSE(tailgate::linux_frontend::ReadIdentity().has_value());
    EXPECT_EQ(CountFilesWithPrefix(state, "identity.json.corrupt."), 3U);
}

TEST(Given_State, When_CrashedWriterLeftTemporaryFiles_Then_OnlyDeadOnesAreRemoved)
{
    tailgate::test::LinuxTestHome home("linux-stale-temp");
    const std::filesystem::path state = home.Path() / ".tailgate";
    std::filesystem::create_directories(state);
    const pid_t deadPid = DeadProcessId();
    ASSERT_GT(deadPid, 0);
    const std::string deadLeftover = "identity.json.tmp." + std::to_string(deadPid) + ".1";
    const std::string liveLeftover =
        "identity.json.tmp." + std::to_string(static_cast<long>(getpid())) + ".1";
    WriteRawFile(state / deadLeftover, "{\"partial\":");
    WriteRawFile(state / liveLeftover, "{\"partial\":");
    WriteRawFile(state / "settings.json", "{}");

    const std::size_t removed = tailgate::linux_frontend::RemoveStaleTemporaryFiles();

    EXPECT_EQ(removed, 1U);
    EXPECT_FALSE(std::filesystem::exists(state / deadLeftover));
    EXPECT_TRUE(std::filesystem::exists(state / liveLeftover));
    EXPECT_TRUE(std::filesystem::exists(state / "settings.json"));
}

TEST(Given_State, When_PowerLossLeftPartialWrite_Then_ReadsRecoverAndNextWriteSucceeds)
{
    tailgate::test::LinuxTestHome home("linux-power-loss");
    const std::filesystem::path state = home.Path() / ".tailgate";
    std::filesystem::create_directories(state);
    const pid_t deadPid = DeadProcessId();
    ASSERT_GT(deadPid, 0);
    WriteRawFile(state / ("identity.json.tmp." + std::to_string(deadPid) + ".1"),
                 R"({"MachinePrivateKey":"truncated")");

    EXPECT_FALSE(tailgate::linux_frontend::ReadIdentity().has_value());
    EXPECT_EQ(tailgate::linux_frontend::RemoveStaleTemporaryFiles(), 1U);

    tailgate::linux_frontend::IdentityState identity;
    identity.MachinePrivateKey.fill(7);
    identity.NodePrivateKey.fill(8);
    identity.DiscoPrivateKey.fill(9);
    identity.Hostname = "after-power-loss";
    identity.RegistrationComplete = true;
    tailgate::linux_frontend::WriteIdentity(identity);

    const auto restored = tailgate::linux_frontend::ReadIdentity();
    ASSERT_TRUE(restored.has_value());
    EXPECT_EQ(restored->Hostname, "after-power-loss");
    EXPECT_EQ(CountFilesWithPrefix(state, "identity.json.tmp."), 0U);
}

TEST(Given_State, When_SteadyStateStatusUpdates_Then_NoDurableFlashWrites)
{
    tailgate::test::LinuxTestHome home("linux-write-budget");
    const auto stateDir = (home.Path() / "persist").string();
    const auto runDir = (home.Path() / "volatile").string();
    tailgate::linux_frontend::ConfigureStorage(tailgate::linux_frontend::StorageConfig{
        .StateDir = stateDir,
        .RunDir = runDir,
        .SocketPath = {},
        .MemoryState = false,
    });
    tailgate::linux_frontend::ResetWriteCountersForTesting();

    tailgate::linux_frontend::DaemonStatus status;
    status.BackendState = "Running";
    status.Online = true;
    for (int iteration = 0; iteration < 5; ++iteration)
    {
        tailgate::linux_frontend::WriteDaemonStatus(status);
    }

    EXPECT_EQ(tailgate::linux_frontend::DurableWriteCount(), 0U);
    EXPECT_GE(tailgate::linux_frontend::VolatileWriteCount(), 1U);

    tailgate::linux_frontend::IdentityState identity;
    identity.MachinePrivateKey.fill(1);
    identity.NodePrivateKey.fill(2);
    identity.DiscoPrivateKey.fill(3);
    identity.Hostname = "budget";
    tailgate::linux_frontend::WriteIdentity(identity);
    const std::uint64_t durableAfterFirstWrite = tailgate::linux_frontend::DurableWriteCount();
    EXPECT_EQ(durableAfterFirstWrite, 1U);

    // Unchanged state must be deduplicated instead of rewriting flash.
    tailgate::linux_frontend::WriteIdentity(identity);
    EXPECT_EQ(tailgate::linux_frontend::DurableWriteCount(), durableAfterFirstWrite);

    tailgate::linux_frontend::ResetStorageForTesting();
    tailgate::linux_frontend::ResetWriteCountersForTesting();
}

TEST(Given_State, When_SwitchingBetweenNamedProfiles_Then_IdentitiesAndSettingsAreIsolated)
{
    tailgate::test::LinuxTestHome home("linux-profile-switch");
    const auto baseDir = (home.Path() / "state").string();
    tailgate::linux_frontend::ConfigureStorage(tailgate::linux_frontend::StorageConfig{
        .StateDir = baseDir,
        .RunDir = (home.Path() / "run").string(),
        .SocketPath = {},
        .MemoryState = false,
    });

    EXPECT_EQ(tailgate::linux_frontend::ActiveProfileName(), "default");
    EXPECT_EQ(tailgate::linux_frontend::ListProfiles(), (std::vector<std::string>{"default"}));

    tailgate::linux_frontend::SettingsState defaultSettings;
    defaultSettings.Hostname = "home-gw";
    tailgate::linux_frontend::WriteSettings(defaultSettings);

    tailgate::linux_frontend::SwitchProfile("work");
    EXPECT_EQ(tailgate::linux_frontend::ActiveProfileName(), "work");
    EXPECT_FALSE(tailgate::linux_frontend::ReadSettings().has_value());
    tailgate::linux_frontend::SettingsState workSettings;
    workSettings.Hostname = "work-node";
    tailgate::linux_frontend::WriteSettings(workSettings);

    const auto profiles = tailgate::linux_frontend::ListProfiles();
    EXPECT_EQ(profiles, (std::vector<std::string>{"default", "work"}));

    tailgate::linux_frontend::SwitchProfile("default");
    ASSERT_TRUE(tailgate::linux_frontend::ReadSettings().has_value());
    EXPECT_EQ(tailgate::linux_frontend::ReadSettings()->Hostname, "home-gw");

    tailgate::linux_frontend::SwitchProfile("work");
    ASSERT_TRUE(tailgate::linux_frontend::ReadSettings().has_value());
    EXPECT_EQ(tailgate::linux_frontend::ReadSettings()->Hostname, "work-node");

    EXPECT_THROW(tailgate::linux_frontend::SwitchProfile("../escape"), std::invalid_argument);
    tailgate::linux_frontend::ResetStorageForTesting();
}

TEST(Given_State, When_SessionProtocolIsKnown_Then_LocalApiAndCacheRoundTripOnlyKnownValues)
{
    tailgate::linux_frontend::DaemonStatus status;
    status.Online = true;
    status.Peers.resize(3);
    status.Peers[0].SetSessionProtocol(true);
    status.Peers[1].SetSessionProtocol(false);

    const auto json = tailgate::linux_frontend::EncodeDaemonStatusJson(status);
    const auto peers = nlohmann::json::parse(json).at("Peer");
    EXPECT_EQ(peers.at(0).at("Protocol"), "wg-v1-ts-pqh-v1");
    EXPECT_EQ(peers.at(1).at("Protocol"), "wg-v1");
    EXPECT_FALSE(peers.at(2).contains("Protocol")); // Also the format of older snapshots.
    const auto restored = tailgate::linux_frontend::DecodeDaemonStatusJson(json);
    ASSERT_TRUE(restored);
    EXPECT_EQ(restored->Peers, status.Peers);

    status.Online = false;
    const auto stopped =
        nlohmann::json::parse(tailgate::linux_frontend::EncodeDaemonStatusJson(status));
    EXPECT_FALSE(stopped.at("Peer").at(0).contains("Protocol"));
}

TEST(Given_State, When_DaemonStatusHasCertDomains_Then_JsonRoundTrips)
{
    tailgate::linux_frontend::DaemonStatus status;
    status.ProcessId = 4242;
    status.Online = true;
    status.Hostname = "nanokvm";
    status.Domain = "tail1234.ts.net";
    status.Addresses = {"100.64.0.10", "fd7a:115c:a1e0::10"};
    status.CertDomains = {"node.example.ts.net", "alias.example.ts.net"};

    const std::string json = tailgate::linux_frontend::EncodeDaemonStatusJson(status);
    const nlohmann::json parsed = nlohmann::json::parse(json);
    EXPECT_EQ(parsed["CurrentTailnet"]["Name"], "tail1234.ts.net");
    ASSERT_TRUE(parsed["Self"]["TailscaleIPs"].is_array());
    EXPECT_EQ(parsed["Self"]["TailscaleIPs"],
              (nlohmann::json::array({"100.64.0.10", "fd7a:115c:a1e0::10"})));
    const std::optional<tailgate::linux_frontend::DaemonStatus> decoded =
        tailgate::linux_frontend::DecodeDaemonStatusJson(json);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->CertDomains, status.CertDomains);
}

#if TAILGATE_ENABLE_FUNNEL
TEST(Given_State, When_WritingCertificateFiles_Then_CertAndRestrictedKeyAreWritten)
{
    tailgate::test::LinuxTestHome home("linux-cert-files");
    const std::filesystem::path certPath = home.Path() / "certs" / "node.crt";
    const std::filesystem::path keyPath = home.Path() / "certs" / "node.key";

    tailgate::linux_frontend::WriteCertificateFiles(certPath.string(),
                                                    keyPath.string(),
                                                    "-----BEGIN CERTIFICATE-----\nABC",
                                                    "-----BEGIN PRIVATE KEY-----\nXYZ");

    std::ifstream certIn(certPath);
    std::ifstream keyIn(keyPath);
    ASSERT_TRUE(certIn.good());
    ASSERT_TRUE(keyIn.good());
    std::string certContent((std::istreambuf_iterator<char>(certIn)), {});
    std::string keyContent((std::istreambuf_iterator<char>(keyIn)), {});
    EXPECT_EQ(certContent, "-----BEGIN CERTIFICATE-----\nABC\n");
    EXPECT_EQ(keyContent, "-----BEGIN PRIVATE KEY-----\nXYZ\n");

    const auto keyPerms = std::filesystem::status(keyPath).permissions();
    EXPECT_EQ(keyPerms & std::filesystem::perms::group_all, std::filesystem::perms::none);
    EXPECT_EQ(keyPerms & std::filesystem::perms::others_all, std::filesystem::perms::none);
}
#endif
