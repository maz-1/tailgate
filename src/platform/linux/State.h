#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <sys/types.h>

#include <tailgate/Status.h>
#include <tailgate/crypto/Crypto.h>
#if TAILGATE_ENABLE_FUNNEL
#include <tailgate/serve/acme/CertificateState.h>
#endif

namespace tailgate::linux_frontend
{

inline constexpr const char* DaemonStatusFileName = "state.json";

using PeerStatus = tailgate::PeerStatus;
using DaemonStatus = tailgate::Status;

struct StorageConfig
{
    std::string StateDir;
    std::string RunDir;
    std::string SocketPath;
    bool MemoryState = false;
};

struct ProxyRuntimeConfig
{
    // OpenWrt's LuCI app discovers the interface by name (`ifconfig | grep tailscale`) and creates
    // uci entries from it, so the default must stay in the tailscale family even when the binary is
    // called tailgate. --tun still overrides it.
    std::string TunInterface = "tailscale0";
    std::string Socks5Server;
    std::string OutboundHttpProxyListen;
    std::uint16_t Port = 0;
};

struct IdentityState
{
    tailgate::crypto::Bytes32 MachinePrivateKey{};
    tailgate::crypto::Bytes32 NodePrivateKey{};
    tailgate::crypto::Bytes32 DiscoPrivateKey{};
    std::string Hostname;
    bool RegistrationComplete = false;
};

struct SettingsState
{
    std::string Hostname;
    std::string ExitNode;
    bool AcceptDns = true;
    bool ShieldsUp = false;
    std::string LoginServer;
    std::vector<std::string> AdvertiseTags;
    std::vector<std::string> AdvertiseRoutes;
    bool AdvertiseExitNode = false;
    bool AcceptRoutes = false;
    bool SnatSubnetRoutes = true;
    bool ExitNodeAllowLanAccess = false;
    bool Ssh = false;
    int FunnelPort = 0;
    int FunnelLocalPort = 0;
    int ServePort = 0;
    std::string ServeTarget;
    bool ServeTls = false;
    int ExposePort = 0;
    std::string TailgateUrl;
    std::uint64_t Revision = 0;
};

#if TAILGATE_ENABLE_HOSTED
struct RelaySessionState
{
    std::string ServerUrl;
    std::string Tailnet;
    tailgate::crypto::Bytes32 RelayPublicKey{};
};
#endif

void ConfigureStorage(StorageConfig config);
void ConfigureProxyRuntime(ProxyRuntimeConfig config);
[[nodiscard]] ProxyRuntimeConfig CurrentProxyRuntime();
void ResetStorageForTesting();

[[nodiscard]] std::string StateDirectory();
[[nodiscard]] std::string RuntimeDirectory();
[[nodiscard]] std::string LocalApiSocketPath();
[[nodiscard]] bool IsMemoryStateEnabled();
[[nodiscard]] bool IsValidProfileName(std::string_view name) noexcept;
[[nodiscard]] std::string ActiveProfileName();
[[nodiscard]] std::vector<std::string> ListProfiles();
void SwitchProfile(std::string_view name);

[[nodiscard]] std::string EncodeDaemonStatusJson(const DaemonStatus& status);
[[nodiscard]] std::optional<DaemonStatus> DecodeDaemonStatusJson(const std::string& encoded);
[[nodiscard]] std::optional<DaemonStatus> ReadDaemonStatus();
void WriteDaemonStatus(const DaemonStatus& status);
void RemoveDaemonStatus();

[[nodiscard]] std::optional<IdentityState> ReadIdentity();
void WriteIdentity(const IdentityState& identity);
void RemoveProfileState();

[[nodiscard]] std::optional<SettingsState> ReadSettings();
void WriteSettings(const SettingsState& settings);

#if TAILGATE_ENABLE_FUNNEL
[[nodiscard]] std::optional<tailgate::serve::acme::CertificateState> ReadAcmeState();
void WriteAcmeState(const tailgate::serve::acme::CertificateState& state);
void WriteCertificateFiles(const std::string& certPath,
                           const std::string& keyPath,
                           const std::string& certificatePem,
                           const std::string& privateKeyPem);
#endif

#if TAILGATE_ENABLE_HOSTED
[[nodiscard]] std::optional<RelaySessionState> ReadRelaySession();
void WriteRelaySession(const RelaySessionState& state);
void RemoveRelaySession();
#endif

void RemoveLegacyHostedProfiles();
[[nodiscard]] bool IsProcessRunning(pid_t pid);

// Flash-wear instrumentation. Durable writes target the persistent state directory (fsync +
// atomic rename); volatile writes target the runtime directory or best-effort files.
[[nodiscard]] std::uint64_t DurableWriteCount();
[[nodiscard]] std::uint64_t VolatileWriteCount();
void ResetWriteCountersForTesting();

// Removes ".tmp.<pid>.<seq>" leftovers of writers that died mid-write. Returns the count.
[[nodiscard]] std::size_t RemoveStaleTemporaryFiles();

void SaveResolverConfiguration();
void RestoreResolverConfiguration();
void RemoveResolverBackup();

} // namespace tailgate::linux_frontend
