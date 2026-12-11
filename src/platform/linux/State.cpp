#include "State.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <ranges>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include <tailgate/base/Logging.h>
#include <tailgate/base/Strings.h>
#include <tailgate/crypto/Crypto.h>
#include <tailgate/net/dns/ResolverConfig.h>

namespace tailgate::linux_frontend
{
namespace
{

// Flash-wear instrumentation: durable writes go to the persistent state directory, volatile
// writes to the runtime directory (or other best-effort files such as /etc/resolv.conf).
std::atomic<std::uint64_t> DurableWrites{0};
std::atomic<std::uint64_t> VolatileWrites{0};

struct InMemoryProfileState
{
    std::optional<IdentityState> Identity;
    std::optional<SettingsState> Settings;
#if TAILGATE_ENABLE_FUNNEL
    std::optional<tailgate::serve::acme::CertificateState> Acme;
#endif
#if TAILGATE_ENABLE_HOSTED
    std::optional<RelaySessionState> RelaySession;
#endif
};

struct InMemoryProfileStore
{
    std::mutex Mutex;
    std::string ActiveProfile = "default";
    std::map<std::string, InMemoryProfileState> Profiles;
};

InMemoryProfileStore& MemoryStore()
{
    static InMemoryProfileStore store;
    return store;
}

std::string ActiveMemoryProfileLocked(InMemoryProfileStore& store)
{
    if (store.ActiveProfile.empty())
    {
        store.ActiveProfile = "default";
    }
    return store.ActiveProfile;
}

class LockedMemoryProfile final
{
public:
    LockedMemoryProfile() : m_lock(MemoryStore().Mutex)
    {
        m_profile = &MemoryStore().Profiles[ActiveMemoryProfileLocked(MemoryStore())];
    }

    InMemoryProfileState* operator->() noexcept
    {
        return m_profile;
    }

private:
    std::lock_guard<std::mutex> m_lock;
    InMemoryProfileState* m_profile = nullptr;
};

std::mutex& StorageConfigMutex()
{
    static std::mutex mutex;
    return mutex;
}

StorageConfig& ActiveStorageConfig()
{
    static StorageConfig config;
    return config;
}

ProxyRuntimeConfig& ActiveProxyRuntime()
{
    static ProxyRuntimeConfig config;
    return config;
}

InMemoryProfileStore& MemoryStoreRef()
{
    return MemoryStore();
}

std::string EnvOrEmpty(const char* name)
{
    const char* value = std::getenv(name);
    return (value != nullptr && value[0] != '\0') ? std::string(value) : std::string{};
}

std::string OwnBaseStateDirectory()
{
    {
        std::lock_guard lock(StorageConfigMutex());
        if (!ActiveStorageConfig().StateDir.empty())
        {
            return ActiveStorageConfig().StateDir;
        }
    }
    if (const std::string envDir = EnvOrEmpty("TAILGATE_STATE_DIR"); !envDir.empty())
    {
        return envDir;
    }
    if (const std::string home = EnvOrEmpty("HOME"); !home.empty())
    {
        return home + "/.tailgate";
    }
    return "/var/lib/tailgate";
}

bool HasConfiguredStateOverride()
{
    {
        std::lock_guard lock(StorageConfigMutex());
        if (!ActiveStorageConfig().StateDir.empty() || !ActiveStorageConfig().RunDir.empty() ||
            ActiveStorageConfig().MemoryState)
        {
            return true;
        }
    }
    return !EnvOrEmpty("TAILGATE_STATE_DIR").empty() || !EnvOrEmpty("TAILGATE_RUN_DIR").empty() ||
           EnvOrEmpty("TAILGATE_STATE") == "mem:";
}

std::string DefaultRuntimeSubdir();
std::optional<std::string> TryReadFile(const std::string& path);
bool ProcessIsAlive(pid_t pid);

struct RunningDaemonHint
{
    std::string RunDir;
    std::string StateDir;
};

std::optional<RunningDaemonHint> DiscoverRunningSystemDaemon()
{
    if (HasConfiguredStateOverride())
    {
        return std::nullopt;
    }
    const std::string home = EnvOrEmpty("HOME");
    if (!home.empty())
    {
        std::error_code ignored;
        if (std::filesystem::exists(home + "/.tailgate/" + DaemonStatusFileName, ignored))
        {
            return std::nullopt;
        }
    }
    const std::string systemRunDir = DefaultRuntimeSubdir();
    const std::optional<std::string> raw =
        TryReadFile(systemRunDir + "/" + DaemonStatusFileName);
    if (!raw)
    {
        return std::nullopt;
    }
    const nlohmann::json json = nlohmann::json::parse(*raw, nullptr, false);
    if (!json.is_object())
    {
        return std::nullopt;
    }
    const pid_t pid = json.value("pid", 0);
    if (!ProcessIsAlive(pid))
    {
        return std::nullopt;
    }
    return RunningDaemonHint{
        .RunDir = systemRunDir,
        .StateDir = json.value("StateDir", std::string{}),
    };
}

std::string BaseStateDirectory()
{
    if (const auto hint = DiscoverRunningSystemDaemon(); hint && !hint->StateDir.empty())
    {
        return hint->StateDir;
    }
    return OwnBaseStateDirectory();
}

std::string ActiveProfilePath()
{
    return BaseStateDirectory() + "/active-profile";
}

std::string ProfilesRootDirectory()
{
    return BaseStateDirectory() + "/profiles";
}

std::string DefaultRuntimeSubdir()
{
    std::error_code ignored;
    if (std::filesystem::is_directory("/run", ignored) && access("/run", W_OK) == 0)
    {
        return "/run/tailgate";
    }
    return std::format("/tmp/tailgate-{}", static_cast<unsigned long>(getuid()));
}

std::string StatePath()
{
    return RuntimeDirectory() + "/" + DaemonStatusFileName;
}

std::string ResolverBackupPath()
{
    return StateDirectory() + "/resolv.conf.backup";
}

std::string IdentityPath()
{
    return StateDirectory() + "/identity.json";
}

std::string SettingsPath()
{
    return StateDirectory() + "/settings.json";
}

#if TAILGATE_ENABLE_FUNNEL
std::string AcmePath()
{
    return StateDirectory() + "/acme.json";
}
#endif

#if TAILGATE_ENABLE_HOSTED
std::string RelaySessionPath()
{
    return StateDirectory() + "/relay-session.json";
}

tailgate::crypto::Bytes32 DecodeStoredKey(const nlohmann::json& json, const char* name)
{
    const std::vector<std::uint8_t> bytes = tailgate::crypto::HexToBytes(json.value(name, ""));
    if (bytes.size() != tailgate::crypto::Bytes32{}.size())
    {
        throw std::runtime_error(std::string("invalid stored key ") + name);
    }
    tailgate::crypto::Bytes32 result{};
    std::copy(bytes.begin(), bytes.end(), result.begin());
    return result;
}
#endif

std::string LegacyHostedProfilesPath()
{
    return StateDirectory() + "/hosted-profiles.json";
}

std::optional<std::string> TryReadFile(const std::string& path)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream)
    {
        return std::nullopt;
    }
    return std::string{
        std::istreambuf_iterator<char>(stream),
        std::istreambuf_iterator<char>(),
    };
}

void WriteAllBytes(int fd, const std::string& contents, const std::string& path)
{
    std::size_t offset = 0;
    while (offset < contents.size())
    {
        const ssize_t written = write(fd, contents.data() + offset, contents.size() - offset);
        if (written < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            throw std::system_error(errno, std::generic_category(), "failed to write " + path);
        }
        offset += static_cast<std::size_t>(written);
    }
}

void SyncParentDirectory(const std::filesystem::path& path)
{
    const std::filesystem::path parent = path.parent_path();
    if (parent.empty())
    {
        return;
    }
    const int dirFd = open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirFd >= 0)
    {
        (void)fsync(dirFd);
        close(dirFd);
    }
}

std::string QuarantinePathFor(const std::string& path)
{
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
    std::string candidate = std::format("{}.corrupt.{}", path, seconds);
    std::error_code ignored;
    for (unsigned suffix = 1; std::filesystem::exists(candidate, ignored); ++suffix)
    {
        candidate = std::format("{}.corrupt.{}.{}", path, seconds, suffix);
    }
    return candidate;
}

void PruneQuarantinedFiles(const std::string& path, std::size_t keep)
{
    const std::filesystem::path target(path);
    const std::filesystem::path parent = target.parent_path();
    if (parent.empty())
    {
        return;
    }
    const std::string prefix = target.filename().string() + ".corrupt.";
    std::vector<std::filesystem::path> quarantined;
    std::error_code ignored;
    for (const auto& entry : std::filesystem::directory_iterator(parent, ignored))
    {
        const std::string name = entry.path().filename().string();
        if (name.starts_with(prefix))
        {
            quarantined.push_back(entry.path());
        }
    }
    if (quarantined.size() <= keep)
    {
        return;
    }
    std::ranges::sort(quarantined);
    for (std::size_t index = 0; index + keep < quarantined.size(); ++index)
    {
        std::filesystem::remove(quarantined[index], ignored);
    }
}

void QuarantineCorruptFile(const std::string& path, std::string_view reason)
{
    const std::string destination = QuarantinePathFor(path);
    std::error_code error;
    std::filesystem::rename(path, destination, error);
    if (error)
    {
        tailgate::base::Log(tailgate::base::LogLevel::Warning,
                            "state",
                            std::format("failed to quarantine corrupt state {}: {}",
                                        path,
                                        error.message()));
        return;
    }
    tailgate::base::Log(tailgate::base::LogLevel::Warning,
                        "state",
                        std::format("quarantined corrupt state {} as {} ({})",
                                    path,
                                    destination,
                                    reason));
    PruneQuarantinedFiles(path, 3);
}

bool ProcessIsAlive(pid_t pid)
{
    return pid > 0 && (kill(pid, 0) == 0 || errno == EPERM);
}

void WriteFileAtomic(const std::string& path,
                     const std::string& contents,
                     mode_t mode,
                     bool syncToDisk)
{
    if (const std::optional<std::string> existing = TryReadFile(path);
        existing && *existing == contents)
    {
        std::error_code ignored;
        std::filesystem::permissions(
            path, static_cast<std::filesystem::perms>(mode), std::filesystem::perm_options::replace, ignored);
        return;
    }

    static std::atomic<std::uint64_t> sequence = 0;
    const std::string tempPath =
        std::format("{}.tmp.{}.{}", path, static_cast<long>(getpid()), ++sequence);
    const int fd = open(tempPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
    {
        throw std::system_error(errno, std::generic_category(), "failed to open " + tempPath);
    }
    try
    {
        WriteAllBytes(fd, contents, tempPath);
        if (fchmod(fd, mode) != 0)
        {
            throw std::system_error(errno, std::generic_category(), "failed to chmod " + tempPath);
        }
        if (syncToDisk && fsync(fd) != 0)
        {
            throw std::system_error(errno, std::generic_category(), "failed to fsync " + tempPath);
        }
    }
    catch (...)
    {
        close(fd);
        std::error_code ignored;
        std::filesystem::remove(tempPath, ignored);
        throw;
    }
    if (close(fd) != 0)
    {
        std::error_code ignored;
        std::filesystem::remove(tempPath, ignored);
        throw std::system_error(errno, std::generic_category(), "failed to close " + tempPath);
    }
    std::filesystem::rename(tempPath, path);
    if (syncToDisk)
    {
        SyncParentDirectory(path);
        DurableWrites.fetch_add(1, std::memory_order_relaxed);
    }
    else
    {
        VolatileWrites.fetch_add(1, std::memory_order_relaxed);
    }
}

void EnsureDirectoryWithMode(const std::string& directory)
{
    std::filesystem::create_directories(directory);
    std::filesystem::permissions(
        directory, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);
}

void EnsureStateDirectory()
{
    EnsureDirectoryWithMode(StateDirectory());
}

void EnsureRuntimeDirectory()
{
    EnsureDirectoryWithMode(RuntimeDirectory());
}

} // namespace

void ConfigureStorage(StorageConfig config)
{
    std::lock_guard lock(StorageConfigMutex());
    ActiveStorageConfig() = std::move(config);
}

void ConfigureProxyRuntime(ProxyRuntimeConfig config)
{
    std::lock_guard lock(StorageConfigMutex());
    if (config.TunInterface.empty())
    {
        config.TunInterface = "tailscale0";
    }
    ActiveProxyRuntime() = std::move(config);
}

ProxyRuntimeConfig CurrentProxyRuntime()
{
    std::lock_guard lock(StorageConfigMutex());
    return ActiveProxyRuntime();
}

void ResetStorageForTesting()
{
    {
        std::lock_guard lock(StorageConfigMutex());
        ActiveStorageConfig() = StorageConfig{};
        ActiveProxyRuntime() = ProxyRuntimeConfig{};
    }
    {
        auto& store = MemoryStoreRef();
        std::lock_guard lock(store.Mutex);
        store.ActiveProfile = "default";
        store.Profiles.clear();
    }
}

bool IsMemoryStateEnabled()
{
    {
        std::lock_guard lock(StorageConfigMutex());
        if (ActiveStorageConfig().MemoryState)
        {
            return true;
        }
    }
    return EnvOrEmpty("TAILGATE_STATE") == "mem:";
}

bool IsValidProfileName(std::string_view name) noexcept
{
    if (name.empty() || name.size() > 64 || name == "." || name == "..")
    {
        return false;
    }
    return std::ranges::all_of(name,
                               [](unsigned char ch)
                               {
                                   return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                          (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
                                          ch == '.';
                               });
}

std::string ActiveProfileName()
{
    if (IsMemoryStateEnabled())
    {
        auto& store = MemoryStoreRef();
        std::lock_guard lock(store.Mutex);
        return ActiveMemoryProfileLocked(store);
    }
    const std::optional<std::string> stored = TryReadFile(ActiveProfilePath());
    if (!stored)
    {
        return "default";
    }
    const std::string trimmed = std::string(tailgate::base::Trim(*stored));
    return IsValidProfileName(trimmed) ? trimmed : std::string("default");
}

std::vector<std::string> ListProfiles()
{
    std::vector<std::string> profiles{"default"};
    if (IsMemoryStateEnabled())
    {
        auto& store = MemoryStoreRef();
        std::lock_guard lock(store.Mutex);
        for (const auto& [name, _] : store.Profiles)
        {
            if (name != "default" && IsValidProfileName(name))
            {
                profiles.push_back(name);
            }
        }
        std::sort(profiles.begin() + 1, profiles.end());
        return profiles;
    }
    std::error_code ignored;
    if (std::filesystem::is_directory(ProfilesRootDirectory(), ignored))
    {
        for (const auto& entry : std::filesystem::directory_iterator(ProfilesRootDirectory(), ignored))
        {
            if (!entry.is_directory(ignored))
            {
                continue;
            }
            const std::string name = entry.path().filename().string();
            if (name != "default" && IsValidProfileName(name))
            {
                profiles.push_back(name);
            }
        }
    }
    std::sort(profiles.begin() + 1, profiles.end());
    return profiles;
}

void SwitchProfile(std::string_view name)
{
    const std::string_view normalized = tailgate::base::Trim(name);
    if (!IsValidProfileName(normalized))
    {
        throw std::invalid_argument("invalid Tailgate profile name");
    }
    if (IsMemoryStateEnabled())
    {
        auto& store = MemoryStoreRef();
        std::lock_guard lock(store.Mutex);
        store.ActiveProfile = std::string(normalized);
        (void)store.Profiles[store.ActiveProfile];
        return;
    }
    EnsureDirectoryWithMode(BaseStateDirectory());
    WriteFileAtomic(ActiveProfilePath(), std::string(normalized) + "\n", 0600, true);
    if (normalized != "default")
    {
        EnsureDirectoryWithMode(ProfilesRootDirectory() + "/" + std::string(normalized));
    }
}

std::string StateDirectory()
{
    const std::string baseDir = BaseStateDirectory();
    const std::string profile = ActiveProfileName();
    return (profile.empty() || profile == "default") ? baseDir : baseDir + "/profiles/" + profile;
}

std::string RuntimeDirectory()
{
    bool explicitStateOrMem = false;
    {
        std::lock_guard lock(StorageConfigMutex());
        if (!ActiveStorageConfig().RunDir.empty())
        {
            return ActiveStorageConfig().RunDir;
        }
        explicitStateOrMem =
            !ActiveStorageConfig().StateDir.empty() || ActiveStorageConfig().MemoryState;
    }
    if (const std::string envRunDir = EnvOrEmpty("TAILGATE_RUN_DIR"); !envRunDir.empty())
    {
        return envRunDir;
    }
    if (explicitStateOrMem || !EnvOrEmpty("TAILGATE_STATE_DIR").empty() ||
        EnvOrEmpty("TAILGATE_STATE") == "mem:")
    {
        return DefaultRuntimeSubdir();
    }
    if (const auto hint = DiscoverRunningSystemDaemon())
    {
        return hint->RunDir;
    }
    if (const std::string home = EnvOrEmpty("HOME"); !home.empty())
    {
        return home + "/.tailgate";
    }
    return DefaultRuntimeSubdir();
}

std::string LocalApiSocketPath()
{
    bool explicitRunOrMem = false;
    {
        std::lock_guard lock(StorageConfigMutex());
        if (!ActiveStorageConfig().SocketPath.empty())
        {
            return ActiveStorageConfig().SocketPath;
        }
        explicitRunOrMem =
            !ActiveStorageConfig().RunDir.empty() || ActiveStorageConfig().MemoryState;
    }
    if (const std::string envSocket = EnvOrEmpty("TAILGATE_SOCKET"); !envSocket.empty())
    {
        return envSocket;
    }
    const std::string primary = RuntimeDirectory() + "/tailscaled.sock";
    if (!explicitRunOrMem && EnvOrEmpty("TAILGATE_RUN_DIR").empty() &&
        access(primary.c_str(), F_OK) != 0)
    {
        for (const char* candidate : {"/var/run/tailscale/tailscaled.sock",
                                      "/run/tailscale/tailscaled.sock",
                                      "/run/tailgate/tailscaled.sock"})
        {
            if (access(candidate, F_OK) == 0)
            {
                return candidate;
            }
        }
    }
    return primary;
}

std::optional<DaemonStatus> DecodeDaemonStatusJson(const std::string& encoded)
{
    const nlohmann::json json = nlohmann::json::parse(encoded, nullptr, false);
    if (!json.is_object())
    {
        return std::nullopt;
    }

    DaemonStatus result;
    result.ProcessId = json.value("pid", 0);
    result.DesiredMode = json.value("DesiredMode", "");
    result.EffectiveMode = json.value("EffectiveMode", "");
    result.ModeTransition = json.value("ModeTransition", 0U);
    result.ModeFailure = json.value("ModeFailure", 0U);
    result.BackendState = json.value("BackendState", "Stopped");
    result.Online = json.value("Online", false);
    result.ShieldsUp = json.value("ShieldsUp", false);
    result.NodeId = json.value("NodeId", std::uint64_t{0});
    result.Addresses = json.value("TailscaleIPs", std::vector<std::string>{});
    result.Address = result.Addresses.empty() ? "" : result.Addresses.front();
    result.Domain = json.value("Domain", "");
    result.Hostname = json.value("HostName", "");
    result.DnsName = json.value("DnsName", "");
    result.Key = json.value("Key", "");
    result.Owner = json.value("Owner", "");
    result.Socks5Server = json.value("Socks5Server", "");
    result.CertDomains = json.value("CertDomains", std::vector<std::string>{});
    result.OperatingSystem = json.value("OS", "");
    result.OperatingSystemVersion = json.value("OSVersion", "");
    result.ClientVersion = json.value("Version", "Tailgate");
    result.StunHost = json.value("StunHost", "");
    result.StunPort = json.value("StunPort", 3478);
    result.DerpHost = json.value("DerpHost", "");
    result.DerpCode = json.value("DerpCode", "");
    result.AuthorizationUrl = json.value("AuthURL", "");
    result.Error = json.value("Error", "");
    result.ConfigurationRevision = json.value("ConfigurationRevision", std::uint64_t{0});
    if (json.contains("Peer") && json.at("Peer").is_array())
    {
        for (const nlohmann::json& peer : json.at("Peer"))
        {
            PeerStatus entry{.Address = peer.value("TailscaleIP", ""),
                             .Hostname = peer.value("HostName", ""),
                             .OperatingSystem = peer.value("OS", ""),
                             .Relay = peer.value("Relay", ""),
                             .Endpoint = peer.value("CurAddr", ""),
                             .Online = peer.value("Online", false),
                             .Active = peer.value("Active", false),
                             .Direct = peer.value("Direct", false),
                             .ExitNodeOption = peer.value("ExitNodeOption", false),
                             .TxBytes = peer.value("TxBytes", std::uint64_t{0}),
                             .RxBytes = peer.value("RxBytes", std::uint64_t{0}),
                             .HandshakeAttempts =
                                 peer.value("HandshakeAttempts", std::uint32_t{0}),
                             .LastHandshake = peer.value("LastHandshake", ""),
                             .Protocol = peer.value("Protocol", ""),
                             .NodeId = peer.value("NodeId", std::uint64_t{0}),
                             .DnsName = peer.value("DnsName", ""),
                             .Owner = peer.value("Owner", ""),
                             .Key = peer.value("Key", ""),
                             .Addresses = peer.value("TailscaleIPs", std::vector<std::string>{}),
                             .Capabilities =
                                 peer.value("Capabilities", std::vector<std::string>{})};
            if (entry.Addresses.empty() && !entry.Address.empty())
            {
                entry.Addresses.push_back(entry.Address);
            }
            if (entry.Address.empty() && !entry.Addresses.empty())
            {
                entry.Address = entry.Addresses.front();
            }
            result.Peers.push_back(std::move(entry));
        }
    }
    return result;
}

std::string EncodeDaemonStatusJson(const DaemonStatus& status)
{
    nlohmann::json peers = nlohmann::json::array();
    for (const PeerStatus& peer : status.Peers)
    {
        nlohmann::json peerIps = peer.Addresses;
        if (peerIps.empty() && !peer.Address.empty())
        {
            peerIps.push_back(peer.Address);
        }
        peers.push_back({
            {"NodeId", peer.NodeId},
            {"TailscaleIP", peer.Address},
            {"TailscaleIPs", std::move(peerIps)},
            {"HostName", peer.Hostname},
            {"DnsName", peer.DnsName},
            {"Owner", peer.Owner},
            {"Key", peer.Key},
            {"Capabilities", peer.Capabilities},
            {"OS", peer.OperatingSystem},
            {"Relay", peer.Relay},
            {"CurAddr", peer.Endpoint},
            {"Online", peer.Online},
            {"Active", peer.Active},
            {"Direct", peer.Direct},
            {"ExitNodeOption", peer.ExitNodeOption},
            {"TxBytes", peer.TxBytes},
            {"RxBytes", peer.RxBytes},
            {"HandshakeAttempts", peer.HandshakeAttempts},
            {"LastHandshake", peer.LastHandshake},
        });
        if (status.Online && !peer.Protocol.empty())
        {
            peers.back()["Protocol"] = peer.Protocol;
        }
    }
    nlohmann::json selfIps = status.Addresses;
    if (selfIps.empty() && !status.Address.empty())
    {
        selfIps.push_back(status.Address);
    }
    const nlohmann::json json = {
        {"Version", status.ClientVersion},
        {"TUN", true},
        {"BackendState", status.BackendState},
        {"DesiredMode", status.DesiredMode},
        {"EffectiveMode", status.EffectiveMode},
        {"ModeTransition", status.ModeTransition},
        {"ModeFailure", status.ModeFailure},
        {"Online", status.Online},
        {"ShieldsUp", status.ShieldsUp},
        {"NodeId", status.NodeId},
        {"TailscaleIPs", selfIps},
        {"Domain", status.Domain},
        {"CurrentTailnet", {{"Name", status.Domain}}},
        {"Self",
         {{"NodeId", status.NodeId},
          {"HostName", status.Hostname},
          {"DnsName", status.DnsName},
          {"TailscaleIPs", selfIps},
          {"Owner", status.Owner},
          {"Key", status.Key},
          {"OS", status.OperatingSystem},
          {"OSVersion", status.OperatingSystemVersion}}},
        {"HostName", status.Hostname},
        {"DnsName", status.DnsName},
        {"Owner", status.Owner},
        {"Key", status.Key},
        {"Socks5Server", status.Socks5Server},
        {"CertDomains", status.CertDomains},
        {"OS", status.OperatingSystem},
        {"OSVersion", status.OperatingSystemVersion},
        {"StunHost", status.StunHost},
        {"StunPort", status.StunPort},
        {"DerpHost", status.DerpHost},
        {"DerpCode", status.DerpCode},
        {"AuthURL", status.AuthorizationUrl},
        {"Error", status.Error},
        {"ConfigurationRevision", status.ConfigurationRevision},
        {"Peer", std::move(peers)},
        {"pid", status.ProcessId},
    };
    return json.dump(2) + "\n";
}

std::optional<DaemonStatus> ReadDaemonStatus()
{
    const std::optional<std::string> contents = TryReadFile(StatePath());
    if (!contents)
    {
        return std::nullopt;
    }
    return DecodeDaemonStatusJson(*contents);
}

void WriteDaemonStatus(const DaemonStatus& status)
{
    EnsureRuntimeDirectory();
    nlohmann::json json = nlohmann::json::parse(EncodeDaemonStatusJson(status));
    json["StateDir"] = OwnBaseStateDirectory();
    WriteFileAtomic(StatePath(), json.dump(2) + "\n", 0644, false);
}

void RemoveDaemonStatus()
{
    std::error_code ignored;
    std::filesystem::remove(StatePath(), ignored);
}

std::optional<IdentityState> ReadIdentity()
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        return memory->Identity;
    }
    std::ifstream stream(IdentityPath());
    if (!stream)
    {
        return std::nullopt;
    }
    const nlohmann::json json = nlohmann::json::parse(stream, nullptr, false);
    if (json.is_discarded() || !json.is_object())
    {
        stream.close();
        QuarantineCorruptFile(IdentityPath(), "invalid JSON");
        return std::nullopt;
    }
    const std::vector<std::uint8_t> machine =
        tailgate::crypto::HexToBytes(json.value("MachinePrivateKey", ""));
    const std::vector<std::uint8_t> node =
        tailgate::crypto::HexToBytes(json.value("NodePrivateKey", ""));
    const std::vector<std::uint8_t> disco =
        tailgate::crypto::HexToBytes(json.value("DiscoPrivateKey", ""));
    if (machine.size() != tailgate::crypto::Bytes32{}.size() ||
        node.size() != tailgate::crypto::Bytes32{}.size())
    {
        stream.close();
        QuarantineCorruptFile(IdentityPath(), "invalid key material");
        return std::nullopt;
    }
    IdentityState result;
    std::copy(machine.begin(), machine.end(), result.MachinePrivateKey.begin());
    std::copy(node.begin(), node.end(), result.NodePrivateKey.begin());
    if (disco.size() == tailgate::crypto::Bytes32{}.size())
    {
        std::copy(disco.begin(), disco.end(), result.DiscoPrivateKey.begin());
    }
    result.Hostname = json.value("Hostname", "");
    result.RegistrationComplete = json.value("RegistrationComplete", true);
    return result;
}

void WriteIdentity(const IdentityState& identity)
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        memory->Identity = identity;
        return;
    }
    EnsureStateDirectory();
    const nlohmann::json json = {
        {"MachinePrivateKey",
         tailgate::crypto::BytesToHex(identity.MachinePrivateKey.data(),
                                      identity.MachinePrivateKey.size())},
        {"NodePrivateKey",
         tailgate::crypto::BytesToHex(identity.NodePrivateKey.data(),
                                      identity.NodePrivateKey.size())},
        {"DiscoPrivateKey",
         tailgate::crypto::BytesToHex(identity.DiscoPrivateKey.data(),
                                      identity.DiscoPrivateKey.size())},
        {"Hostname", identity.Hostname},
        {"RegistrationComplete", identity.RegistrationComplete},
    };
    WriteFileAtomic(IdentityPath(), json.dump(2) + "\n", 0600, true);
}

void RemoveProfileState()
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        memory->Identity.reset();
        memory->Settings.reset();
#if TAILGATE_ENABLE_FUNNEL
        memory->Acme.reset();
#endif
#if TAILGATE_ENABLE_HOSTED
        memory->RelaySession.reset();
#endif
        return;
    }
    const std::vector<std::string> paths{
        IdentityPath(),
        SettingsPath(),
#if TAILGATE_ENABLE_FUNNEL
        AcmePath(),
#endif
#if TAILGATE_ENABLE_HOSTED
        RelaySessionPath(),
#endif
    };
    for (const std::string& path : paths)
    {
        std::error_code error;
        std::filesystem::remove(path, error);
        if (error)
        {
            throw std::runtime_error("failed to remove Tailgate profile state: " + error.message());
        }
    }
}

std::optional<SettingsState> ReadSettings()
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        return memory->Settings;
    }
    std::ifstream stream(SettingsPath());
    if (!stream)
    {
        return std::nullopt;
    }
    const nlohmann::json json = nlohmann::json::parse(stream, nullptr, false);
    if (json.is_discarded() || !json.is_object())
    {
        stream.close();
        QuarantineCorruptFile(SettingsPath(), "invalid JSON");
        return std::nullopt;
    }
    return SettingsState{.Hostname = json.value("Hostname", ""),
                         .ExitNode = json.value("ExitNode", ""),
                         .AcceptDns = json.value("AcceptDns", true),
                         .ShieldsUp = json.value("ShieldsUp", false),
                         .LoginServer = json.value("LoginServer", ""),
                         .AdvertiseTags = json.value("AdvertiseTags", std::vector<std::string>{}),
                         .AdvertiseRoutes =
                             json.value("AdvertiseRoutes", std::vector<std::string>{}),
                         .AdvertiseExitNode = json.value("AdvertiseExitNode", false),
                         .AcceptRoutes = json.value("AcceptRoutes", false),
                         .SnatSubnetRoutes = json.value("SnatSubnetRoutes", true),
                         .ExitNodeAllowLanAccess = json.value("ExitNodeAllowLanAccess", false),
                         .Ssh = json.value("Ssh", false),
                         .FunnelPort = json.value("FunnelPort", 0),
                         .FunnelLocalPort = json.value("FunnelLocalPort", 0),
                         .ServePort = json.value("ServePort", 0),
                         .ServeTarget = json.value("ServeTarget", ""),
                         .ServeTls = json.value("ServeTls", false),
                         .ExposePort = json.value("ExposePort", 0),
                         .TailgateUrl = json.value("TailgateUrl", ""),
                         .Revision = json.value("Revision", std::uint64_t{0})};
}

void WriteSettings(const SettingsState& settings)
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        SettingsState next = settings;
        next.Revision = memory->Settings ? std::max(next.Revision, memory->Settings->Revision + 1)
                                         : std::max(next.Revision, std::uint64_t{1});
        memory->Settings = std::move(next);
        return;
    }
    EnsureStateDirectory();
    std::uint64_t revision = settings.Revision;
    if (const std::optional<SettingsState> current = ReadSettings())
    {
        revision = std::max(revision, current->Revision + 1);
    }
    else
    {
        revision = std::max(revision, std::uint64_t{1});
    }
    WriteFileAtomic(SettingsPath(),
                    nlohmann::json({
                                       {"Hostname", settings.Hostname},
                                       {"ExitNode", settings.ExitNode},
                                       {"AcceptDns", settings.AcceptDns},
                                       {"ShieldsUp", settings.ShieldsUp},
                                       {"LoginServer", settings.LoginServer},
                                       {"AdvertiseTags", settings.AdvertiseTags},
                                       {"AdvertiseRoutes", settings.AdvertiseRoutes},
                                       {"AdvertiseExitNode", settings.AdvertiseExitNode},
                                       {"AcceptRoutes", settings.AcceptRoutes},
                                       {"SnatSubnetRoutes", settings.SnatSubnetRoutes},
                                       {"ExitNodeAllowLanAccess", settings.ExitNodeAllowLanAccess},
                                       {"Ssh", settings.Ssh},
                                       {"FunnelPort", settings.FunnelPort},
                                       {"FunnelLocalPort", settings.FunnelLocalPort},
                                       {"ServePort", settings.ServePort},
                                       {"ServeTarget", settings.ServeTarget},
                                       {"ServeTls", settings.ServeTls},
                                       {"ExposePort", settings.ExposePort},
                                       {"TailgateUrl", settings.TailgateUrl},
                                       {"Revision", revision},
                                   })
                            .dump(2) +
                        "\n",
                    0644,
                    true);
}

#if TAILGATE_ENABLE_FUNNEL
std::optional<tailgate::serve::acme::CertificateState> ReadAcmeState()
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        return memory->Acme;
    }
    std::ifstream stream(AcmePath());
    if (!stream)
    {
        return std::nullopt;
    }
    const nlohmann::json json = nlohmann::json::parse(stream, nullptr, false);
    if (json.is_discarded() || !json.is_object())
    {
        stream.close();
        QuarantineCorruptFile(AcmePath(), "invalid JSON");
        return std::nullopt;
    }
    return tailgate::serve::acme::CertificateState{
        .Domain = json.value("Domain", ""),
        .AccountPrivateKey = json.value("AccountPrivateKey", ""),
        .CertificatePem = json.value("CertificatePem", ""),
        .PrivateKeyPem = json.value("PrivateKeyPem", "")};
}

void WriteAcmeState(const tailgate::serve::acme::CertificateState& state)
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        memory->Acme = state;
        return;
    }
    EnsureStateDirectory();
    WriteFileAtomic(AcmePath(),
                    nlohmann::json({{"Domain", state.Domain},
                                    {"AccountPrivateKey", state.AccountPrivateKey},
                                    {"CertificatePem", state.CertificatePem},
                                    {"PrivateKeyPem", state.PrivateKeyPem}})
                            .dump(2) +
                        "\n",
                    0600,
                    true);
}

void WriteCertificateFiles(const std::string& certPath,
                           const std::string& keyPath,
                           const std::string& certificatePem,
                           const std::string& privateKeyPem)
{
    if (certificatePem.empty() || privateKeyPem.empty())
    {
        throw std::runtime_error("certificate or private key PEM is empty");
    }
    const auto ensureNewline = [](const std::string& pem)
    { return (!pem.empty() && pem.back() == '\n') ? pem : pem + "\n"; };
    const auto writeTarget =
        [](const std::string& targetPath, const std::string& content, mode_t mode, bool restrictive)
    {
        if (targetPath == "-")
        {
            std::cout << content << std::flush;
            return;
        }
        const std::filesystem::path parent = std::filesystem::path(targetPath).parent_path();
        if (!parent.empty())
        {
            EnsureDirectoryWithMode(parent.string());
        }
        WriteFileAtomic(targetPath, content, mode, restrictive);
    };
    writeTarget(certPath, ensureNewline(certificatePem), 0644, false);
    writeTarget(keyPath, ensureNewline(privateKeyPem), 0600, true);
}
#endif

#if TAILGATE_ENABLE_HOSTED
std::optional<RelaySessionState> ReadRelaySession()
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        return memory->RelaySession;
    }
    std::ifstream stream(RelaySessionPath());
    if (!stream)
    {
        return std::nullopt;
    }
    const nlohmann::json json = nlohmann::json::parse(stream, nullptr, false);
    if (json.is_discarded() || !json.is_object())
    {
        stream.close();
        QuarantineCorruptFile(RelaySessionPath(), "invalid JSON");
        return std::nullopt;
    }
    try
    {
        return RelaySessionState{.ServerUrl = json.value("ServerUrl", ""),
                                 .Tailnet = json.value("Tailnet", ""),
                                 .RelayPublicKey = json.contains("RelayPublicKey")
                                                       ? DecodeStoredKey(json, "RelayPublicKey")
                                                       : tailgate::crypto::Bytes32{}};
    }
    catch (const std::exception&)
    {
        stream.close();
        QuarantineCorruptFile(RelaySessionPath(), "invalid key material");
        return std::nullopt;
    }
}

void WriteRelaySession(const RelaySessionState& state)
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        memory->RelaySession = state;
        return;
    }
    EnsureStateDirectory();
    WriteFileAtomic(RelaySessionPath(),
                    nlohmann::json({{"ServerUrl", state.ServerUrl},
                                    {"Tailnet", state.Tailnet},
                                    {"RelayPublicKey",
                                     tailgate::crypto::BytesToHex(state.RelayPublicKey.data(),
                                                                  state.RelayPublicKey.size())}})
                            .dump(2) +
                        "\n",
                    0600,
                    true);
}

void RemoveRelaySession()
{
    if (IsMemoryStateEnabled())
    {
        LockedMemoryProfile memory;
        memory->RelaySession.reset();
        return;
    }
    std::error_code error;
    std::filesystem::remove(RelaySessionPath(), error);
    if (error)
    {
        throw std::runtime_error("failed to remove Tailgate relay session: " + error.message());
    }
}
#endif

void RemoveLegacyHostedProfiles()
{
    if (IsMemoryStateEnabled())
    {
        return;
    }
    std::error_code error;
    std::filesystem::remove(LegacyHostedProfilesPath(), error);
    if (error)
    {
        throw std::runtime_error("failed to remove legacy hosted profile state: " +
                                 error.message());
    }
}

bool IsProcessRunning(pid_t pid)
{
    if (pid <= 0 || (kill(pid, 0) != 0 && errno != EPERM))
    {
        return false;
    }
    std::ifstream comm(std::format("/proc/{}/comm", pid));
    std::string name;
    std::getline(comm, name);
    return name == "tailgate" || name == "tailscaled";
}

void SaveResolverConfiguration()
{
    // Resolver ownership is represented by a managed section, not a whole-file backup.
}

void RestoreResolverConfiguration()
{
    const std::optional<std::string> current = TryReadFile("/etc/resolv.conf");
    if (!current)
    {
        return;
    }
    const std::string restored = tailgate::net::dns::RemoveResolverSection(*current);
    if (restored != *current)
    {
        try
        {
            WriteFileAtomic("/etc/resolv.conf", restored, 0644, false);
        }
        catch (const std::exception&)
        {
            // Read-only rootfs or unprivileged container; ignore during cleanup.
        }
    }
}

void RemoveResolverBackup()
{
    if (IsMemoryStateEnabled())
    {
        return;
    }
    std::error_code ignored;
    std::filesystem::remove(ResolverBackupPath(), ignored);
}

std::uint64_t DurableWriteCount()
{
    return DurableWrites.load(std::memory_order_relaxed);
}

std::uint64_t VolatileWriteCount()
{
    return VolatileWrites.load(std::memory_order_relaxed);
}

void ResetWriteCountersForTesting()
{
    DurableWrites.store(0, std::memory_order_relaxed);
    VolatileWrites.store(0, std::memory_order_relaxed);
}

std::size_t RemoveStaleTemporaryFiles()
{
    std::size_t removed = 0;
    for (const std::string& directory : {StateDirectory(), RuntimeDirectory()})
    {
        std::error_code iterationError;
        if (!std::filesystem::is_directory(directory, iterationError))
        {
            continue;
        }
        for (const auto& entry : std::filesystem::directory_iterator(directory, iterationError))
        {
            if (iterationError)
            {
                break;
            }
            const std::string name = entry.path().filename().string();
            const std::size_t marker = name.find(".tmp.");
            if (marker == std::string::npos)
            {
                continue;
            }
            const std::string pidText = name.substr(marker + 5);
            const pid_t owner =
                static_cast<pid_t>(std::strtol(pidText.substr(0, pidText.find('.')).c_str(),
                                               nullptr,
                                               10));
            if (owner == getpid() || ProcessIsAlive(owner))
            {
                // A live writer owns the temporary file; leave it alone.
                continue;
            }
            std::error_code removeError;
            if (std::filesystem::remove(entry.path(), removeError))
            {
                ++removed;
            }
        }
    }
    return removed;
}

} // namespace tailgate::linux_frontend
