#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <boost/di.hpp>

#include <tailgate/PlatformFrontend.h>
#include <tailgate/base/Logging.h>
#include <tailgate/base/Strings.h>
#include <tailgate/cli/Arguments.h>
#include <tailgate/control/base/ControlServerUrl.h>
#include <tailgate/control/client/Connection.h>
#include <tailgate/control/client/RetryBackoff.h>
#include <tailgate/crypto/Certificate.h>
#include <tailgate/crypto/Crypto.h>
#include <tailgate/ipn/ipnlocal/NodeBootstrap.h>
#include <tailgate/net/Ipv4Address.h>
#include <tailgate/net/http/Client.h>
#if TAILGATE_ENABLE_QR
#include <tailgate/qr/QrCode.h>
#endif
#if TAILGATE_ENABLE_SERVE
#include <tailgate/serve/ServeConfig.h>
#endif

#include "DI.h"
#include "DirectConnection.h"
#include "FileChangeWaiter.h"
#include "Files.h"
#if TAILGATE_ENABLE_HOSTED
#include "HostedClient.h"
#endif
#include "Lifecycle.h"
#include "LocalApiServer.h"
#include "Netcheck.h"
#include "Network.h"
#include "PeerDialer.h"
#include "PingIpc.h"
#include "ProcessWait.h"
#if TAILGATE_ENABLE_QR
#include "QrCode.h"
#endif
#include "Registration.h"
#if TAILGATE_ENABLE_SSH
#include "SshClient.h"
#include "SshServer.h"
#endif
#include "State.h"
#include "impl/CaBundle.h"
#include "impl/TcpResolver.h"

namespace
{

using tailgate::linux_frontend::Lifecycle;

void HandleStopSignal(int)
{
    Lifecycle::RequestStop();
}

void HandleReloadSignal(int)
{
    Lifecycle::RequestReload();
}

void HandleStartupSignal(int)
{
    Lifecycle::InterruptStartup();
}

using tailgate::linux_frontend::DefaultRouteInterface;

#if TAILGATE_ENABLE_HOSTED
constexpr int ExposeLocalPort = 41113;
#endif
constexpr std::chrono::minutes ReloadWaitTimeout{2};
constexpr std::chrono::minutes ProcessExitTimeout{1};

#if TAILGATE_ENABLE_FUNNEL
void PrintFunnelAvailability(const tailgate::linux_frontend::DaemonStatus& status,
                             const tailgate::cli::FunnelOptions& options,
                             bool background)
{
    const std::string magicName = status.Domain.empty()
                                      ? status.Hostname
                                      : std::format("{}.{}", status.Hostname, status.Domain);
    const std::string port = options.Port == 443 ? "" : std::format(":{}", options.Port);
    std::cout << "Available on the internet:\n\n";
    std::cout << std::format("https://{}{}/\n", magicName, port);
    std::cout << std::format("|-- proxy http://127.0.0.1:{}\n\n", options.LocalPort);
    if (background)
    {
        std::cout << "Funnel started and running in the background.\n";
        std::cout << std::format("To disable the proxy, run: tailgate funnel --https={} off\n",
                                 options.Port);
    }
    else
    {
        std::cout << "Press Ctrl+C to exit.\n";
    }
}
#endif

tailgate::linux_frontend::DaemonStatus RequireRunningDaemon()
{
    if (const auto apiStatus = tailgate::linux_frontend::TryReadLocalApiStatus())
    {
        return *apiStatus;
    }
    const auto existing = tailgate::linux_frontend::ReadDaemonStatus();
    if (!existing || !tailgate::linux_frontend::IsProcessRunning(existing->ProcessId))
    {
        throw std::runtime_error("Tailgate is not running");
    }
    return *existing;
}

void ReloadDaemon(pid_t pid)
{
    if (tailgate::linux_frontend::TryRequestLocalApiReload())
    {
        return;
    }
    if (kill(pid, SIGUSR1) != 0)
    {
        throw std::runtime_error("failed to reload Tailgate settings");
    }
}

tailgate::linux_frontend::DaemonStatus
WaitForDaemonReload(pid_t pid, const std::string& ignoredError = {}, bool interruptible = false)
{
    const std::uint64_t targetRevision = tailgate::linux_frontend::ReadSettings()
                                             .value_or(tailgate::linux_frontend::SettingsState{})
                                             .Revision;
    tailgate::linux_frontend::FileChangeWaiter changes(tailgate::linux_frontend::RuntimeDirectory());
    const auto deadline = std::chrono::steady_clock::now() + ReloadWaitTimeout;
    tailgate::linux_frontend::DaemonStatus latest;
    while (true)
    {
        if (interruptible && Lifecycle::Stopping())
        {
            throw std::runtime_error("settings update interrupted");
        }
        // A settings change is applied by letting the daemon exit so its supervisor (procd,
        // systemd, ...) starts a fresh instance with the new configuration. Follow the new process
        // instead of failing the update; only a missing daemon for the whole window is an error.
        const std::optional<tailgate::linux_frontend::DaemonStatus> current =
            tailgate::linux_frontend::ReadDaemonStatus();
        if (!current || !tailgate::linux_frontend::IsProcessRunning(current->ProcessId))
        {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            if (!changes.WaitForChange(
                    tailgate::linux_frontend::DaemonStatusFileName, remaining, interruptible))
            {
                break;
            }
            continue;
        }
        if (current->ProcessId != pid)
        {
            tailgate::base::Log(tailgate::base::LogLevel::Info,
                                "cli",
                                std::format("daemon restarted while applying settings pid={}",
                                            current->ProcessId));
            pid = current->ProcessId;
        }
        latest = *current;
        if (latest.ConfigurationRevision < targetRevision)
        {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            if (!changes.WaitForChange(
                    tailgate::linux_frontend::DaemonStatusFileName, remaining, interruptible))
            {
                break;
            }
            continue;
        }
        if (!latest.Error.empty() && latest.Error != ignoredError)
        {
            throw std::runtime_error(latest.Error);
        }
        if (latest.Online || !latest.AuthorizationUrl.empty() ||
            latest.BackendState == "NeedsLogin" || latest.BackendState == "NeedsMachineAuth")
        {
            return latest;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (!changes.WaitForChange(
                tailgate::linux_frontend::DaemonStatusFileName, remaining, interruptible))
        {
            break;
        }
    }
    if (interruptible && Lifecycle::Stopping())
    {
        throw std::runtime_error("settings update interrupted");
    }
    if (!latest.Error.empty())
    {
        throw std::runtime_error(latest.Error);
    }
    throw std::runtime_error("Tailgate daemon did not finish applying settings");
}

std::string AccidentalUpMessage(const tailgate::linux_frontend::SettingsState& settings)
{
    std::string command = "\n\n        tailgate up";
    if (!settings.ExitNode.empty())
    {
        command += std::format(" --exit-node={}", settings.ExitNode);
    }
    if (!settings.AcceptDns)
    {
        command += " --accept-dns=false";
    }
    if (settings.ShieldsUp)
    {
        command += " --shields-up";
    }
    if (!settings.LoginServer.empty())
    {
        command += std::format(" --login-server={}", settings.LoginServer);
    }
    if (!settings.AdvertiseTags.empty())
    {
        command += std::format(" --advertise-tags={}",
                               tailgate::base::Join(settings.AdvertiseTags, ","));
    }
    if (!settings.AdvertiseRoutes.empty())
    {
        command += std::format(" --advertise-routes={}",
                               tailgate::base::Join(settings.AdvertiseRoutes, ","));
    }
    if (settings.AdvertiseExitNode)
    {
        command += " --advertise-exit-node";
    }
    if (settings.AcceptRoutes)
    {
        command += " --accept-routes";
    }
    if (!settings.SnatSubnetRoutes)
    {
        command += " --snat-subnet-routes=false";
    }
    if (settings.ExitNodeAllowLanAccess)
    {
        command += " --exit-node-allow-lan-access";
    }
    if (settings.Ssh)
    {
        command += " --ssh";
    }
    if (!settings.TailgateUrl.empty())
    {
        command += std::format(" --tailgate={}", settings.TailgateUrl);
    }
    return std::format("changing settings via 'tailgate up' requires mentioning all\n"
                       "non-default flags. To proceed, either re-run your command with --reset or\n"
                       "use the command below to explicitly mention the current value of\n"
                       "all non-default settings:{}",
                       command);
}

std::vector<std::string> BuildRoutableIps(const std::vector<std::string>& advertiseRoutes,
                                          bool advertiseExitNode)
{
    std::vector<std::string> result = advertiseRoutes;
    if (advertiseExitNode)
    {
        for (const char* def : {"0.0.0.0/0", "::/0"})
        {
            if (std::find(result.begin(), result.end(), def) == result.end())
            {
                result.emplace_back(def);
            }
        }
    }
    return result;
}

tailgate::linux_frontend::SettingsState
ApplyUpOptions(const tailgate::linux_frontend::SettingsState& current,
               const tailgate::cli::UpOptions& options)
{
    const bool anyPreference = options.HostnameSet || options.AcceptDnsSet || options.ExitNodeSet ||
                               options.TailgateUrlSet || options.ShieldsUpSet ||
                               options.LoginServerSet || options.AdvertiseTagsSet ||
                               options.AdvertiseRoutesSet || options.AdvertiseExitNodeSet ||
                               options.AcceptRoutesSet || options.SnatSubnetRoutesSet ||
                               options.ExitNodeAllowLanAccessSet || options.SshSet || options.Reset;
    if (!anyPreference)
    {
        return current;
    }
    if (!options.Reset && ((!options.ExitNodeSet && !current.ExitNode.empty()) ||
                           (!options.AcceptDnsSet && !current.AcceptDns) ||
                           (!options.ShieldsUpSet && current.ShieldsUp) ||
                           (!options.LoginServerSet && !current.LoginServer.empty()) ||
                           (!options.AdvertiseTagsSet && !current.AdvertiseTags.empty()) ||
                           (!options.AdvertiseRoutesSet && !current.AdvertiseRoutes.empty()) ||
                           (!options.AdvertiseExitNodeSet && current.AdvertiseExitNode) ||
                           (!options.AcceptRoutesSet && current.AcceptRoutes) ||
                           (!options.SnatSubnetRoutesSet && !current.SnatSubnetRoutes) ||
                           (!options.ExitNodeAllowLanAccessSet && current.ExitNodeAllowLanAccess) ||
                           (!options.SshSet && current.Ssh) ||
                           (!options.TailgateUrlSet && !current.TailgateUrl.empty())))
    {
        throw std::runtime_error(AccidentalUpMessage(current));
    }
    tailgate::linux_frontend::SettingsState result = current;
    result.ExitNode = options.ExitNodeSet ? options.ExitNode : "";
    result.AcceptDns = options.AcceptDnsSet ? options.AcceptDns : true;
    result.ShieldsUp = options.ShieldsUpSet ? options.ShieldsUp : false;
    result.LoginServer =
        options.LoginServerSet && !options.LoginServer.empty()
            ? tailgate::control::base::ControlServerUrl::Parse(options.LoginServer).NormalizedUrl()
            : std::string{};
    result.AdvertiseTags =
        options.AdvertiseTagsSet ? options.AdvertiseTags : std::vector<std::string>{};
    result.AdvertiseRoutes =
        options.AdvertiseRoutesSet ? options.AdvertiseRoutes : std::vector<std::string>{};
    result.AdvertiseExitNode = options.AdvertiseExitNodeSet ? options.AdvertiseExitNode : false;
    result.AcceptRoutes = options.AcceptRoutesSet ? options.AcceptRoutes : false;
    result.SnatSubnetRoutes = options.SnatSubnetRoutesSet ? options.SnatSubnetRoutes : true;
    result.ExitNodeAllowLanAccess =
        options.ExitNodeAllowLanAccessSet ? options.ExitNodeAllowLanAccess : false;
    result.Ssh = options.SshSet ? options.Ssh : false;
    result.TailgateUrl = options.TailgateUrlSet ? options.TailgateUrl : "";
    if (options.HostnameSet)
    {
        result.Hostname = options.Hostname;
    }
    return result;
}

std::string ResolveAuthKey(const std::string& value)
{
    if (value.empty())
    {
        return {};
    }
    if (value.rfind("file:", 0) == 0)
    {
        if (value.size() == 5)
        {
            throw std::runtime_error("--auth-key=file: requires a path");
        }
        return tailgate::linux_frontend::ReadTextFile(value.substr(5));
    }
    return value;
}

#if TAILGATE_ENABLE_QR
std::string CurrentLocale()
{
    for (const char* name : {"LC_ALL", "LC_CTYPE", "LANG"})
    {
        if (const char* value = std::getenv(name); value != nullptr && value[0] != '\0')
        {
            return value;
        }
    }
    return "C";
}
#endif

void PrintAuthorizationPrompt(const std::string& authorizationUrl,
                              const std::string& backendState,
                              const tailgate::cli::UpOptions& options)
{
    if (backendState == "NeedsMachineAuth")
    {
        std::cerr << "\nTo approve your machine, visit (as admin):\n\n\t" << authorizationUrl
                  << "\n\n"
                  << std::flush;
    }
    else
    {
        std::cerr << "\nTo authenticate, visit:\n\n\t" << authorizationUrl << "\n\n"
                  << std::flush;
    }
    if (!options.Qr)
    {
        return;
    }
#if TAILGATE_ENABLE_QR
    const tailgate::qr::QrCode code = tailgate::qr::QrCode::Encode(authorizationUrl);
    const tailgate::linux_frontend::QrTextFormat format =
        tailgate::linux_frontend::ResolveQrTextFormat(options.QrFormat, CurrentLocale());
    std::cerr << tailgate::linux_frontend::RenderQrCode(code, format) << '\n';
#else
    std::cerr << "(QR code rendering is disabled in this embedded build.)\n";
#endif
}

int RunDown()
{
    const auto apiStatus = tailgate::linux_frontend::TryReadLocalApiStatus();
    const auto fileStatus = tailgate::linux_frontend::ReadDaemonStatus();
    const pid_t pid = apiStatus ? static_cast<pid_t>(apiStatus->ProcessId)
                                : (fileStatus ? static_cast<pid_t>(fileStatus->ProcessId) : 0);
    if (tailgate::linux_frontend::TryRequestLocalApiDown())
    {
        if (pid > 0 && !tailgate::linux_frontend::WaitForProcessExit(pid, ProcessExitTimeout))
        {
            throw std::runtime_error("Tailgate did not stop after LocalAPI down request");
        }
    }
    else if (pid > 0 && tailgate::linux_frontend::IsProcessRunning(pid))
    {
        if (kill(pid, SIGTERM) != 0)
        {
            throw std::runtime_error("failed to signal the Tailgate daemon");
        }
        if (!tailgate::linux_frontend::WaitForProcessExit(pid, ProcessExitTimeout))
        {
            throw std::runtime_error("Tailgate did not stop after SIGTERM");
        }
    }
    tailgate::linux_frontend::RestoreResolverConfiguration();
    tailgate::linux_frontend::RemoveResolverBackup();
    tailgate::linux_frontend::RemoveDaemonStatus();
    return 0;
}

int RunLogout()
{
    const std::optional<tailgate::linux_frontend::IdentityState> identity =
        tailgate::linux_frontend::ReadIdentity();
    const std::optional<tailgate::linux_frontend::SettingsState> settings =
        tailgate::linux_frontend::ReadSettings();
    RunDown();
    if (!identity)
    {
        tailgate::linux_frontend::RemoveProfileState();
        return 0;
    }

    tailgate::control::client::HostInfo host;
    if (!identity->Hostname.empty())
    {
        host.SetHostname(identity->Hostname);
    }
    tailgate::di::Injector injector;
    tailgate::linux_frontend::InstallBindings(injector);
    tailgate::control::client::ConnectionFactory& factory =
        injector.create<tailgate::control::client::ConnectionFactory&>();
    std::unique_ptr<tailgate::control::client::Connection> control =
        factory.CreateConnection(tailgate::control::client::SessionOptions{
            .Host = std::move(host),
            .MachinePrivateKey = identity->MachinePrivateKey,
            .NodePrivateKey = identity->NodePrivateKey,
            .ExternalNodePublicKey = std::nullopt,
            .NetworkInterface = DefaultRouteInterface(),
            .ReadinessToken = {},
            .ControlUrl = settings ? settings->LoginServer : std::string{},
        });
    control->Logout();
    tailgate::linux_frontend::RemoveProfileState();
    return 0;
}

void InstallStderrLogger()
{
    static std::mutex logMutex;
    tailgate::base::SetLogSink(
        [](tailgate::base::LogLevel level, const std::string& component, const std::string& message)
        {
            const auto now = std::chrono::system_clock::now();
            const auto seconds = std::chrono::time_point_cast<std::chrono::seconds>(now);
            const auto milliseconds =
                std::chrono::duration_cast<std::chrono::milliseconds>(now - seconds).count();
            const std::string line = std::format("{:%Y-%m-%dT%H:%M:%S}.{:03}Z [{}] {}: {}\n",
                                                 seconds,
                                                 milliseconds,
                                                 tailgate::base::LogLevelName(level),
                                                 component,
                                                 message);
            std::lock_guard lock(logMutex);
            std::cerr << line << std::flush;
        });
}

void RunDaemonLoop(const tailgate::cli::UpOptions& options,
                   tailgate::control::client::HostInfo host,
                   tailgate::linux_frontend::IdentityState identity,
                   const std::string& authKey,
                   int& readyFd)
{
    InstallStderrLogger();

    tailgate::base::Log(tailgate::base::LogLevel::Info,
                        "daemon",
                        std::format("started pid={} hostname={} state={} run={} mem={}",
                                    getpid(),
                                    host.Hostname(),
                                    tailgate::linux_frontend::StateDirectory(),
                                    tailgate::linux_frontend::RuntimeDirectory(),
                                    tailgate::linux_frontend::IsMemoryStateEnabled() ? "true"
                                                                                     : "false"));
    if (const std::size_t removed = tailgate::linux_frontend::RemoveStaleTemporaryFiles();
        removed > 0)
    {
        tailgate::base::Log(tailgate::base::LogLevel::Info,
                            "state",
                            std::format("removed {} stale temporary state files", removed));
    }

    std::signal(SIGTERM, HandleStopSignal);
    std::signal(SIGINT, HandleStopSignal);
    std::signal(SIGHUP, HandleStopSignal);
    std::signal(SIGUSR1, HandleReloadSignal);
    std::signal(SIGPIPE, SIG_IGN);

    tailgate::linux_frontend::DaemonStatus status;
    status.ProcessId = getpid();
    status.BackendState = "Starting";
    status.Hostname = host.Hostname();
    status.OperatingSystem = host.OperatingSystem();
    status.OperatingSystemVersion = host.OperatingSystemVersion();
    status.ClientVersion = host.ClientVersion();
    tailgate::linux_frontend::WriteDaemonStatus(status);

    tailgate::control::client::RetryBackoff retryBackoff(std::chrono::seconds(1),
                                                         std::chrono::seconds(30));
#if TAILGATE_ENABLE_HOSTED
    std::size_t relayAddressAttempt = 0;
#endif
    tailgate::crypto::Bytes32 machineKey = identity.MachinePrivateKey;
    tailgate::crypto::Bytes32 nodePrivateKey = identity.NodePrivateKey;
    tailgate::crypto::Bytes32 discoPrivateKey = identity.DiscoPrivateKey;
    std::string pendingAuthKey = identity.RegistrationComplete ? std::string{} : authKey;
    std::string fallbackAuthKey = identity.RegistrationComplete ? authKey : std::string{};
    std::string pendingAuthorizationUrl;
    tailgate::linux_frontend::Registration registration(
        pendingAuthKey, fallbackAuthKey, pendingAuthorizationUrl, status);
    const auto recordConnectionFailure = [&](const std::exception& error)
    {
        tailgate::linux_frontend::RestoreResolverConfiguration();
        if (status.Online)
        {
            retryBackoff.Reset();
        }
        const std::chrono::milliseconds retryDelay = retryBackoff.NextDelay();
        const auto retrySeconds =
            std::chrono::duration_cast<std::chrono::seconds>(retryDelay).count();
        if (pendingAuthorizationUrl.empty() ||
            (status.BackendState != "NeedsLogin" && status.BackendState != "NeedsMachineAuth"))
        {
            status.BackendState = "Starting";
        }
        status.Online = false;
        status.Error = error.what();
        tailgate::linux_frontend::WriteDaemonStatus(status);
        tailgate::base::Log(tailgate::base::LogLevel::Error,
                            "daemon",
                            std::format("{}; retrying in {} seconds", error.what(), retrySeconds));
        (void)Lifecycle::WaitForChange(retryDelay);
    };
    while (!Lifecycle::Stopping())
    {
        try
        {
            const auto settings = tailgate::linux_frontend::ReadSettings();
            if (const auto currentIdentity = tailgate::linux_frontend::ReadIdentity())
            {
                machineKey = currentIdentity->MachinePrivateKey;
                nodePrivateKey = currentIdentity->NodePrivateKey;
                discoPrivateKey = currentIdentity->DiscoPrivateKey;
                pendingAuthKey = currentIdentity->RegistrationComplete ? std::string{} : authKey;
            }
            else
            {
                tailgate::linux_frontend::IdentityState freshIdentity{
                    .MachinePrivateKey = tailgate::crypto::GeneratePrivateKey(),
                    .NodePrivateKey = tailgate::crypto::GeneratePrivateKey(),
                    .DiscoPrivateKey = tailgate::crypto::GeneratePrivateKey(),
                    .Hostname = settings && !settings->Hostname.empty() ? settings->Hostname
                                                                         : host.Hostname(),
                };
                tailgate::linux_frontend::WriteIdentity(freshIdentity);
                machineKey = freshIdentity.MachinePrivateKey;
                nodePrivateKey = freshIdentity.NodePrivateKey;
                discoPrivateKey = freshIdentity.DiscoPrivateKey;
                pendingAuthKey = authKey;
            }
            if (settings && !settings->Hostname.empty())
            {
                host.SetHostname(settings->Hostname);
            }
            host.SetRequestTags(settings ? settings->AdvertiseTags : options.AdvertiseTags);
            const bool advertiseExitNode =
                settings ? settings->AdvertiseExitNode : options.AdvertiseExitNode;
            const auto& advertiseRoutes =
                settings ? settings->AdvertiseRoutes : options.AdvertiseRoutes;
            host.SetRoutableIps(BuildRoutableIps(advertiseRoutes, advertiseExitNode));
            const bool shieldsUp = settings ? settings->ShieldsUp : options.ShieldsUp;
            const bool acceptRoutes = settings ? settings->AcceptRoutes : options.AcceptRoutes;
            const bool snatSubnetRoutes =
                settings ? settings->SnatSubnetRoutes : options.SnatSubnetRoutes;
            const bool allowLanAccess =
                settings ? settings->ExitNodeAllowLanAccess : options.ExitNodeAllowLanAccess;
            const bool sshEnabled = settings ? settings->Ssh : options.Ssh;
#if TAILGATE_ENABLE_SSH
            if (sshEnabled)
            {
                host.SetSshHostKeys({tailgate::linux_frontend::SshServer::LoadOrCreateSshHostKey()
                                         .AuthorizedKeyLine()});
            }
            else
            {
                host.SetSshHostKeys({});
            }
#else
            host.SetSshHostKeys({});
#endif
            const int servePort = settings ? settings->ServePort : 0;
            const std::string serveTarget = settings ? settings->ServeTarget : std::string{};
            const bool serveTls = settings ? settings->ServeTls : false;
            const std::string loginServer =
                settings ? settings->LoginServer
                         : (options.LoginServer.empty()
                                ? std::string{}
                                : tailgate::control::base::ControlServerUrl::Parse(
                                      options.LoginServer)
                                      .NormalizedUrl());
            Lifecycle::ClearReload();
            tailgate::linux_frontend::RestoreResolverConfiguration();
            const std::string selectedExitNode = settings ? settings->ExitNode : options.ExitNode;
            status.ConfigurationRevision = settings ? settings->Revision : 0;
            status.ShieldsUp = shieldsUp;
            if (pendingAuthorizationUrl.empty() ||
                (status.BackendState != "NeedsLogin" && status.BackendState != "NeedsMachineAuth"))
            {
                status.BackendState =
                    status.AuthorizationUrl.empty() ? "Starting" : "NeedsLogin";
            }
            status.Online = false;
            status.Error.clear();
            tailgate::linux_frontend::WriteDaemonStatus(status);
            tailgate::base::Log(
                tailgate::base::LogLevel::Info,
                "daemon",
                std::format("connecting hostname={} accept-dns={} shields-up={} exit-node={}",
                            host.Hostname(),
                            (settings ? settings->AcceptDns : options.AcceptDns) ? "true" : "false",
                            shieldsUp ? "true" : "false",
                            selectedExitNode.empty() ? "none" : selectedExitNode));
            const std::string tailgateUrl = settings ? settings->TailgateUrl : options.TailgateUrl;
            if (!tailgateUrl.empty())
            {
#if TAILGATE_ENABLE_HOSTED
                tailgate::linux_frontend::RunHostedClient(
                    tailgateUrl,
                    pendingAuthKey,
                    pendingAuthorizationUrl,
                    host,
                    machineKey,
                    nodePrivateKey,
                    discoPrivateKey,
                    settings ? settings->AcceptDns : options.AcceptDns,
                    settings ? settings->ExitNode : options.ExitNode,
                    status,
                    readyFd,
                    relayAddressAttempt++,
                    registration,
                    fallbackAuthKey,
                    shieldsUp,
                    loginServer,
                    acceptRoutes,
                    allowLanAccess,
                    advertiseExitNode,
                    snatSubnetRoutes,
                    sshEnabled,
                    servePort,
                    serveTarget,
                    serveTls);
#else
                throw std::runtime_error("hosted relay mode is disabled in this embedded build");
#endif
            }
            else
            {
                tailgate::linux_frontend::RunDirectConnection(
                    pendingAuthKey,
                    host,
                    machineKey,
                    nodePrivateKey,
                    discoPrivateKey,
                    settings ? settings->AcceptDns : options.AcceptDns,
                    settings ? settings->ExitNode : options.ExitNode,
                    settings ? settings->FunnelPort : 0,
                    settings ? settings->FunnelLocalPort : 0,
                    settings ? settings->ExposePort : 0,
                    status,
                    readyFd,
                    pendingAuthorizationUrl,
                    registration,
                    fallbackAuthKey,
                    shieldsUp,
                    loginServer,
                    acceptRoutes,
                    allowLanAccess,
                    advertiseExitNode,
                    snatSubnetRoutes,
                    sshEnabled,
                    servePort,
                    serveTarget,
                    serveTls);
            }
            if (Lifecycle::Reloading())
            {
                tailgate::linux_frontend::Lifecycle::NotifyServiceManager("RELOADING=1\n");
                tailgate::base::Log(tailgate::base::LogLevel::Info,
                                    "daemon",
                                    "settings changed; reconnecting data plane");
            }
            retryBackoff.Reset();
        }
        catch (const std::exception& error)
        {
            recordConnectionFailure(error);
        }
    }

    tailgate::base::Log(tailgate::base::LogLevel::Info, "daemon", "shutdown requested");
    tailgate::linux_frontend::RestoreResolverConfiguration();
    tailgate::linux_frontend::RemoveResolverBackup();
    tailgate::linux_frontend::RemoveDaemonStatus();
    if (readyFd >= 0)
    {
        close(readyFd);
        readyFd = -1;
    }
    tailgate::base::Log(tailgate::base::LogLevel::Info, "daemon", "shutdown complete");
}

void WaitForOnlineAuthorization(pid_t pid,
                                const std::string& initialError,
                                std::string printedUrl,
                                const tailgate::cli::UpOptions& options,
                                int timeoutSeconds)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSeconds);
    tailgate::linux_frontend::FileChangeWaiter changes(
        tailgate::linux_frontend::RuntimeDirectory());
    while (std::chrono::steady_clock::now() < deadline && !Lifecycle::Stopping())
    {
        const auto latest = tailgate::linux_frontend::ReadDaemonStatus();
        if (!latest || latest->ProcessId != pid)
        {
            throw std::runtime_error("Tailgate daemon is not running");
        }
        if (latest->Online)
        {
            return;
        }
        if (!latest->AuthorizationUrl.empty() && latest->AuthorizationUrl != printedUrl)
        {
            printedUrl = latest->AuthorizationUrl;
            PrintAuthorizationPrompt(printedUrl, latest->BackendState, options);
        }
        if (!latest->Error.empty() && latest->Error != initialError &&
            latest->AuthorizationUrl.empty() && latest->BackendState != "NeedsLogin" &&
            latest->BackendState != "NeedsMachineAuth")
        {
            throw std::runtime_error(latest->Error);
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining <= std::chrono::milliseconds::zero())
        {
            break;
        }
        (void)changes.WaitForChange(
            tailgate::linux_frontend::DaemonStatusFileName, remaining, true);
    }
    throw std::runtime_error("timed out waiting for Tailscale login authorization");
}

// OpenWrt's PID 1 is procd. On such a system the service manager owns tailscaled, so the CLI must
// reuse that instance instead of forking a second daemon (the LuCI app runs the init script first
// and then `tailscale up`, a few hundred milliseconds later).
bool IsInitManagedSystem() noexcept
{
    std::ifstream comm("/proc/1/comm");
    std::string name;
    return static_cast<bool>(std::getline(comm, name)) && name == "procd";
}

std::optional<tailgate::linux_frontend::DaemonStatus>
WaitForInitManagedDaemon(std::chrono::milliseconds timeout)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (true)
    {
        std::optional<tailgate::linux_frontend::DaemonStatus> status =
            tailgate::linux_frontend::ReadDaemonStatus();
        if (status && tailgate::linux_frontend::IsProcessRunning(status->ProcessId))
        {
            return status;
        }
        if (std::chrono::steady_clock::now() >= deadline)
        {
            return std::nullopt;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

tailgate::platform::UpResult RunUp(const tailgate::cli::UpOptions& options)
{
    tailgate::linux_frontend::RemoveLegacyHostedProfiles();
    const tailgate::linux_frontend::SettingsState currentSettings =
        tailgate::linux_frontend::ReadSettings().value_or(
            tailgate::linux_frontend::SettingsState{});
    tailgate::linux_frontend::SettingsState requestedSettings =
        ApplyUpOptions(currentSettings, options);
#if !TAILGATE_ENABLE_HOSTED
    if (!requestedSettings.TailgateUrl.empty())
    {
        throw std::runtime_error("hosted relay mode (--tailgate) is disabled in this embedded build");
    }
#endif
#if !TAILGATE_ENABLE_SSH
    if (requestedSettings.Ssh)
    {
        throw std::runtime_error("Tailscale SSH (--ssh) is disabled in this embedded build");
    }
#endif
    if (!requestedSettings.TailgateUrl.empty() && requestedSettings.ExposePort != 0)
    {
        throw std::runtime_error(
            "this node is running expose; stop expose before enabling --tailgate");
    }
    std::optional<tailgate::linux_frontend::DaemonStatus> existing =
        tailgate::linux_frontend::ReadDaemonStatus();
    if ((!existing || !tailgate::linux_frontend::IsProcessRunning(existing->ProcessId)) &&
        !options.Foreground && IsInitManagedSystem())
    {
        // Wait for the init script's instance instead of forking a second daemon that would fight
        // it for the LocalAPI socket and the WireGuard port. A cold start has to reach the network
        // map before it publishes its status file, which takes a few seconds on a 880 MHz router,
        // so the window has to cover procd start-up plus registration, not just a socket handshake.
        existing = WaitForInitManagedDaemon(std::chrono::seconds(60));
        if (!existing)
        {
            // A cold daemon only publishes its status file once the first network map arrives,
            // which can take longer than the init script is willing to wait. If the LocalAPI socket
            // answers, the instance is up: store the settings for its next reload instead of
            // forking a second daemon behind procd's back.
            if (tailgate::linux_frontend::TryReadLocalApiStatus().has_value())
            {
                tailgate::linux_frontend::WriteSettings(requestedSettings);
                return tailgate::platform::UpResult{.Ready = true};
            }
            tailgate::base::Log(
                tailgate::base::LogLevel::Warning,
                "cli",
                std::format(
                    "daemon not reachable: run_dir={} status={} socket={} home={}",
                    tailgate::linux_frontend::RuntimeDirectory(),
                    tailgate::linux_frontend::ReadDaemonStatus().has_value() ? "yes" : "no",
                    std::filesystem::exists(tailgate::linux_frontend::LocalApiSocketPath())
                        ? "yes"
                        : "no",
                    std::getenv("HOME") == nullptr ? "<unset>" : std::getenv("HOME")));
            throw std::runtime_error(
                "tailscaled is not running; start it with /etc/init.d/tailscale start");
        }
    }
    if (existing && tailgate::linux_frontend::IsProcessRunning(existing->ProcessId))
    {
        if (options.Foreground)
        {
            throw std::runtime_error("Tailgate daemon is already running");
        }
        const bool restartWithAuth =
            !options.AuthKey.empty() &&
            (!existing->Error.empty() || !existing->AuthorizationUrl.empty() ||
             requestedSettings.TailgateUrl != currentSettings.TailgateUrl ||
             requestedSettings.LoginServer != currentSettings.LoginServer);
        tailgate::linux_frontend::WriteSettings(requestedSettings);
        if (restartWithAuth)
        {
            tailgate::base::Log(tailgate::base::LogLevel::Info,
                                "daemon",
                                "restarting failed connection with a supplied auth key");
            if (kill(existing->ProcessId, SIGTERM) != 0)
            {
                throw std::runtime_error("failed to restart the Tailgate daemon");
            }
            if (!tailgate::linux_frontend::WaitForProcessExit(existing->ProcessId,
                                                              ProcessExitTimeout))
            {
                throw std::runtime_error("Tailgate did not stop for relay recovery");
            }
            tailgate::linux_frontend::RemoveDaemonStatus();
        }
        else
        {
            if (!existing->AuthorizationUrl.empty())
            {
                PrintAuthorizationPrompt(
                    existing->AuthorizationUrl, existing->BackendState, options);
            }
            ReloadDaemon(static_cast<pid_t>(existing->ProcessId));
            const auto reloaded = WaitForDaemonReload(
                static_cast<pid_t>(existing->ProcessId), existing->Error);
            if (!reloaded.Online && options.TimeoutSeconds > 0)
            {
                WaitForOnlineAuthorization(static_cast<pid_t>(existing->ProcessId),
                                           existing->Error,
                                           existing->AuthorizationUrl,
                                           options,
                                           options.TimeoutSeconds);
            }
            return tailgate::platform::UpResult{.Ready = true};
        }
    }

    tailgate::linux_frontend::RestoreResolverConfiguration();
    tailgate::linux_frontend::SaveResolverConfiguration();

    tailgate::control::client::HostInfo host;
    if (!requestedSettings.Hostname.empty())
    {
        host.SetHostname(requestedSettings.Hostname);
    }
    if (!requestedSettings.AdvertiseTags.empty())
    {
        host.SetRequestTags(requestedSettings.AdvertiseTags);
    }
    if (!requestedSettings.AdvertiseRoutes.empty() || requestedSettings.AdvertiseExitNode)
    {
        host.SetRoutableIps(BuildRoutableIps(requestedSettings.AdvertiseRoutes,
                                             requestedSettings.AdvertiseExitNode));
    }
#if TAILGATE_ENABLE_SSH
    if (requestedSettings.Ssh)
    {
        host.SetSshHostKeys(
            {tailgate::linux_frontend::SshServer::LoadOrCreateSshHostKey().AuthorizedKeyLine()});
    }
#endif
    const std::string authKey = ResolveAuthKey(options.AuthKey);
    std::optional<tailgate::linux_frontend::IdentityState> identity =
        tailgate::linux_frontend::ReadIdentity();
    if (identity && requestedSettings.Hostname.empty() && !identity->Hostname.empty())
    {
        host.SetHostname(identity->Hostname);
    }
    if (!identity)
    {
        identity = tailgate::linux_frontend::IdentityState{
            .MachinePrivateKey = tailgate::crypto::GeneratePrivateKey(),
            .NodePrivateKey = tailgate::crypto::GeneratePrivateKey(),
            .DiscoPrivateKey = tailgate::crypto::GeneratePrivateKey(),
            .Hostname = host.Hostname()};
        tailgate::linux_frontend::WriteIdentity(*identity);
    }
    else
    {
        bool identityChanged = false;
        if (std::all_of(identity->DiscoPrivateKey.begin(),
                        identity->DiscoPrivateKey.end(),
                        [](std::uint8_t byte)
                        {
                            return byte == 0;
                        }))
        {
            identity->DiscoPrivateKey = tailgate::crypto::GeneratePrivateKey();
            identityChanged = true;
        }
        if (!requestedSettings.Hostname.empty() && identity->Hostname != host.Hostname())
        {
            identity->Hostname = host.Hostname();
            identityChanged = true;
        }
        if (identityChanged)
        {
            tailgate::linux_frontend::WriteIdentity(*identity);
        }
    }
    requestedSettings.Hostname = host.Hostname();
    tailgate::linux_frontend::WriteSettings(requestedSettings);

    if (options.Foreground)
    {
        int readyFd = -1;
        RunDaemonLoop(options, std::move(host), *identity, authKey, readyFd);
        return tailgate::platform::UpResult{.Ready = true};
    }

    int readyPipe[2]{};
    if (pipe(readyPipe) != 0)
    {
        throw std::runtime_error("failed to create daemon readiness pipe");
    }

    const pid_t pid = fork();
    if (pid < 0)
    {
        close(readyPipe[0]);
        close(readyPipe[1]);
        throw std::runtime_error("failed to fork Tailgate daemon");
    }
    if (pid > 0)
    {
        close(readyPipe[1]);
        struct sigaction action{};
        action.sa_handler = HandleStartupSignal;
        sigemptyset(&action.sa_mask);
        struct sigaction previousInterrupt{};
        struct sigaction previousTerminate{};
        sigaction(SIGINT, &action, &previousInterrupt);
        sigaction(SIGTERM, &action, &previousTerminate);
        Lifecycle::BeginStartup(pid);
        char ready = 0;
        ssize_t bytesRead = -1;
        std::string displayedAuthorizationUrl;
        std::filesystem::create_directories(tailgate::linux_frontend::RuntimeDirectory());
        tailgate::linux_frontend::FileChangeWaiter statusChanges(
            tailgate::linux_frontend::RuntimeDirectory());
        const auto displayAuthorization = [&]()
        {
            const auto currentStatus = tailgate::linux_frontend::ReadDaemonStatus();
            if (currentStatus && !currentStatus->AuthorizationUrl.empty() &&
                currentStatus->AuthorizationUrl != displayedAuthorizationUrl)
            {
                displayedAuthorizationUrl = currentStatus->AuthorizationUrl;
                PrintAuthorizationPrompt(
                    displayedAuthorizationUrl, currentStatus->BackendState, options);
            }
        };
        displayAuthorization();
        while (!Lifecycle::StartupInterrupted() && bytesRead < 0)
        {
            std::array<pollfd, 2> readiness{
                pollfd{.fd = readyPipe[0], .events = POLLIN, .revents = 0},
                pollfd{.fd = statusChanges.Descriptor(), .events = POLLIN, .revents = 0},
            };
            const int pollResult = poll(readiness.data(), readiness.size(), -1);
            if (pollResult > 0 && (readiness[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0)
            {
                bytesRead = read(readyPipe[0], &ready, 1);
            }
            else if (pollResult < 0 && errno != EINTR)
            {
                break;
            }
            if (pollResult > 0 && (readiness[1].revents & POLLIN) != 0 &&
                statusChanges.TakeChange(tailgate::linux_frontend::DaemonStatusFileName))
            {
                displayAuthorization();
            }
        }
        Lifecycle::EndStartup();
        sigaction(SIGINT, &previousInterrupt, nullptr);
        sigaction(SIGTERM, &previousTerminate, nullptr);
        if (bytesRead != 1)
        {
            ready = 0;
        }
        close(readyPipe[0]);
        if (Lifecycle::StartupInterrupted())
        {
            (void)waitpid(pid, nullptr, 0);
            throw std::runtime_error("up interrupted; Tailgate daemon stopped");
        }
        return tailgate::platform::UpResult{.Ready = ready == '1'};
    }

    close(readyPipe[0]);
    if (setsid() < 0)
    {
        _exit(1);
    }
    umask(0077);
    std::filesystem::create_directories(tailgate::linux_frontend::RuntimeDirectory());
    const std::string logPath = tailgate::linux_frontend::RuntimeDirectory() + "/tailgate.log";
    const int logFd = open(logPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    const int nullFd = open("/dev/null", O_RDONLY);
    if (logFd >= 0)
    {
        (void)dup2(logFd, STDOUT_FILENO);
        (void)dup2(logFd, STDERR_FILENO);
        close(logFd);
    }
    if (nullFd >= 0)
    {
        (void)dup2(nullFd, STDIN_FILENO);
        close(nullFd);
    }

    int readyFd = readyPipe[1];
    RunDaemonLoop(options, std::move(host), *identity, authKey, readyFd);
    _exit(0);
}

} // namespace

namespace tailgate::platform
{
namespace
{

class Frontend final : public IPlatformFrontend
{
public:
    Frontend()
    {
        Lifecycle::Initialize();
    }

    void Configure(const cli::GlobalOptions& options) override
    {
        if (!options.StateDir.empty() || !options.RunDir.empty() || !options.SocketPath.empty() ||
            !options.State.empty())
        {
            std::string resolvedStateDir = options.StateDir;
            const bool memState = options.State == "mem:";
            if (!memState && !options.State.empty() && resolvedStateDir.empty())
            {
                std::error_code ec;
                if (std::filesystem::is_directory(options.State, ec))
                {
                    resolvedStateDir = options.State;
                }
                else
                {
                    const std::filesystem::path parent =
                        std::filesystem::path(options.State).parent_path();
                    resolvedStateDir = parent.empty() ? std::string(".") : parent.string();
                }
            }
            tailgate::linux_frontend::ConfigureStorage(tailgate::linux_frontend::StorageConfig{
                .StateDir = resolvedStateDir,
                .RunDir = options.RunDir,
                .SocketPath = options.SocketPath,
                .MemoryState = memState,
            });
        }
        if (!options.CaBundle.empty())
        {
            tailgate::linux_frontend::impl::SetCaBundlePath(options.CaBundle);
        }
        if (options.UdpBufferKb)
        {
            tailgate::linux_frontend::SetUdpSocketBufferKilobytes(*options.UdpBufferKb);
        }
        if (!options.Tun.empty() || !options.Socks5Server.empty() ||
            !options.OutboundHttpProxyListen.empty() || options.Port != 0)
        {
#if !TAILGATE_ENABLE_USERSPACE_NET
            if (options.Tun == "userspace-networking" || !options.Socks5Server.empty() ||
                !options.OutboundHttpProxyListen.empty())
            {
                throw std::runtime_error(
                    "userspace networking (--tun=userspace-networking, --socks5-server, "
                    "--outbound-http-proxy-listen) is disabled in this embedded build");
            }
#endif
            tailgate::linux_frontend::ConfigureProxyRuntime({
                .TunInterface = options.Tun.empty() ? std::string{"tailscale0"} : options.Tun,
                .Socks5Server = options.Socks5Server,
                .OutboundHttpProxyListen = options.OutboundHttpProxyListen,
                .Port = options.Port,
            });
        }
    }

    UpResult Up(const cli::UpOptions& options) override
    {
        return RunUp(options);
    }

    int Login(const cli::UpOptions& options) override
    {
        const auto currentSettings = tailgate::linux_frontend::ReadSettings().value_or(
            tailgate::linux_frontend::SettingsState{});
        const auto existing = tailgate::linux_frontend::ReadDaemonStatus();
        if (!existing || !tailgate::linux_frontend::IsProcessRunning(existing->ProcessId))
        {
            const UpResult result = RunUp(options);
            return result.Ready ? 0 : 1;
        }
        if (existing->Online)
        {
            return 0;
        }
        const tailgate::linux_frontend::SettingsState requestedSettings =
            ApplyUpOptions(currentSettings, options);
        if (requestedSettings.AcceptDns != currentSettings.AcceptDns ||
            requestedSettings.LoginServer != currentSettings.LoginServer ||
            requestedSettings.Hostname != currentSettings.Hostname ||
            requestedSettings.TailgateUrl != currentSettings.TailgateUrl)
        {
            tailgate::linux_frontend::WriteSettings(requestedSettings);
            ReloadDaemon(static_cast<pid_t>(existing->ProcessId));
        }

        const int timeoutSecs = options.TimeoutSeconds > 0 ? options.TimeoutSeconds : 600;
        WaitForOnlineAuthorization(
            static_cast<pid_t>(existing->ProcessId), existing->Error, {}, options, timeoutSecs);
        return 0;
    }

    int Daemon(const cli::UpOptions& options) override
    {
        cli::UpOptions foregroundOptions = options;
        foregroundOptions.Foreground = true;
        (void)RunUp(foregroundOptions);
        return 0;
    }

    int Cleanup() override
    {
        tailgate::linux_frontend::RestoreResolverConfiguration();
        tailgate::linux_frontend::RemoveResolverBackup();
        tailgate::linux_frontend::RemoveDaemonStatus();
        return 0;
    }

    int Down() override
    {
        return RunDown();
    }

    int Logout() override
    {
        return RunLogout();
    }

    int Set(const cli::SetOptions& options) override
    {
        const auto existing = RequireRunningDaemon();
        tailgate::linux_frontend::SettingsState settings =
            tailgate::linux_frontend::ReadSettings().value_or(
                tailgate::linux_frontend::SettingsState{});
        const tailgate::linux_frontend::SettingsState previousSettings = settings;
        if (options.Hostname)
        {
            settings.Hostname = *options.Hostname;
        }
        if (options.ExitNode)
        {
            settings.ExitNode = *options.ExitNode;
        }
        if (options.AcceptDns)
        {
            settings.AcceptDns = *options.AcceptDns;
        }
        if (options.ShieldsUp)
        {
            settings.ShieldsUp = *options.ShieldsUp;
        }
        if (options.LoginServer)
        {
            settings.LoginServer =
                options.LoginServer->empty()
                    ? std::string{}
                    : tailgate::control::base::ControlServerUrl::Parse(*options.LoginServer)
                          .NormalizedUrl();
        }
        if (options.AdvertiseTags)
        {
            settings.AdvertiseTags = *options.AdvertiseTags;
        }
        if (options.AdvertiseRoutes)
        {
            settings.AdvertiseRoutes = *options.AdvertiseRoutes;
        }
        if (options.AdvertiseExitNode)
        {
            settings.AdvertiseExitNode = *options.AdvertiseExitNode;
        }
        if (options.AcceptRoutes)
        {
            settings.AcceptRoutes = *options.AcceptRoutes;
        }
        if (options.SnatSubnetRoutes)
        {
            settings.SnatSubnetRoutes = *options.SnatSubnetRoutes;
        }
        if (options.ExitNodeAllowLanAccess)
        {
            settings.ExitNodeAllowLanAccess = *options.ExitNodeAllowLanAccess;
        }
        if (options.Ssh)
        {
#if !TAILGATE_ENABLE_SSH
            if (*options.Ssh)
            {
                throw std::runtime_error("Tailscale SSH (--ssh) is disabled in this embedded build");
            }
#endif
            settings.Ssh = *options.Ssh;
        }
        if (options.TailgateUrl)
        {
#if !TAILGATE_ENABLE_HOSTED
            if (!options.TailgateUrl->empty())
            {
                throw std::runtime_error(
                    "hosted relay mode (--tailgate) is disabled in this embedded build");
            }
#endif
            if (!options.TailgateUrl->empty() && settings.ExposePort != 0)
            {
                throw std::runtime_error(
                    "this node is running expose; stop expose before enabling --tailgate");
            }
            settings.TailgateUrl = *options.TailgateUrl;
        }
        Lifecycle::ClearStop();
        std::signal(SIGINT, HandleStopSignal);
        std::signal(SIGTERM, HandleStopSignal);
        tailgate::linux_frontend::WriteSettings(settings);
        ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
        try
        {
            (void)WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId), existing.Error, true);
        }
        catch (...)
        {
            const std::exception_ptr failure = std::current_exception();
            tailgate::linux_frontend::WriteSettings(previousSettings);
            ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
            Lifecycle::ClearStop();
            try
            {
                (void)WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId));
            }
            catch (const std::exception& rollbackError)
            {
                tailgate::base::Log(tailgate::base::LogLevel::Error,
                                    "settings",
                                    "failed to restore previous settings: " +
                                        std::string(rollbackError.what()));
            }
            std::rethrow_exception(failure);
        }
        return 0;
    }

    int Funnel(const cli::FunnelOptions& options) override
    {
#if !TAILGATE_ENABLE_FUNNEL
        (void)options;
        throw std::runtime_error("Funnel support is disabled in this embedded build");
#else
        tailgate::linux_frontend::DaemonStatus existing = RequireRunningDaemon();
        tailgate::linux_frontend::SettingsState settings =
            tailgate::linux_frontend::ReadSettings().value_or(
                tailgate::linux_frontend::SettingsState{});
        if (options.Off)
        {
            if (settings.FunnelPort == options.Port)
            {
                settings.FunnelPort = 0;
                settings.FunnelLocalPort = 0;
                tailgate::linux_frontend::WriteSettings(settings);
                ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
                WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId), existing.Error);
            }
            std::cout << "Funnel stopped.\n";
            return 0;
        }
        const tailgate::linux_frontend::SettingsState previousSettings = settings;
        settings.FunnelPort = options.Port;
        settings.FunnelLocalPort = options.LocalPort;
        tailgate::linux_frontend::WriteSettings(settings);
        ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
        try
        {
            existing = WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId), existing.Error);
        }
        catch (...)
        {
            const auto failedStatus = tailgate::linux_frontend::ReadDaemonStatus();
            const std::string failedError = failedStatus ? failedStatus->Error : "";
            tailgate::linux_frontend::WriteSettings(previousSettings);
            try
            {
                ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
                (void)WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId), failedError);
            }
            catch (const std::exception& rollbackError)
            {
                tailgate::base::Log(tailgate::base::LogLevel::Error,
                                    "funnel",
                                    "failed to restore previous settings: " +
                                        std::string(rollbackError.what()));
            }
            throw;
        }
        PrintFunnelAvailability(existing, options, options.Background);
        if (options.Background)
        {
            return 0;
        }
        std::signal(SIGINT, HandleStopSignal);
        std::signal(SIGTERM, HandleStopSignal);
        while (!Lifecycle::Stopping())
        {
            pause();
        }
        settings = tailgate::linux_frontend::ReadSettings().value_or(settings);
        if (settings.FunnelPort == options.Port)
        {
            settings.FunnelPort = 0;
            settings.FunnelLocalPort = 0;
            tailgate::linux_frontend::WriteSettings(settings);
            existing = RequireRunningDaemon();
            ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
        }
        return 0;
#endif
    }

    int Serve(const cli::ServeOptions& options) override
    {
#if !TAILGATE_ENABLE_SERVE
        (void)options;
        throw std::runtime_error("Serve support is disabled in this embedded build");
#else
        if (options.Tls)
        {
#if !TAILGATE_ENABLE_FUNNEL
            throw std::runtime_error("HTTPS Serve (--https) requires TLS/ACME support in this build");
#endif
        }
        tailgate::linux_frontend::DaemonStatus existing = RequireRunningDaemon();
        tailgate::linux_frontend::SettingsState settings =
            tailgate::linux_frontend::ReadSettings().value_or(
                tailgate::linux_frontend::SettingsState{});
        if (options.Off)
        {
            if (settings.ServePort == options.Port || options.Port == 0)
            {
                settings.ServePort = 0;
                settings.ServeTarget.clear();
                settings.ServeTls = false;
                tailgate::linux_frontend::WriteSettings(settings);
                ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
                (void)WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId), existing.Error);
            }
            std::cout << "Serve stopped.\n";
            return 0;
        }
        const auto parsedTarget = tailgate::serve::ParseServeTarget(
            options.Target, static_cast<std::uint16_t>(options.Port));
        if (!parsedTarget)
        {
            throw std::runtime_error("invalid serve target: " + options.Target);
        }
        const tailgate::linux_frontend::SettingsState previousSettings = settings;
        settings.ServePort = static_cast<int>(parsedTarget->ListenPort);
        settings.ServeTarget = options.Target;
        settings.ServeTls = options.Tls;
        tailgate::linux_frontend::WriteSettings(settings);
        ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
        try
        {
            existing = WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId), existing.Error);
        }
        catch (...)
        {
            const auto failedStatus = tailgate::linux_frontend::ReadDaemonStatus();
            const std::string failedError = failedStatus ? failedStatus->Error : "";
            tailgate::linux_frontend::WriteSettings(previousSettings);
            try
            {
                ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
                (void)WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId), failedError);
            }
            catch (const std::exception& rollbackError)
            {
                tailgate::base::Log(tailgate::base::LogLevel::Error,
                                    "serve",
                                    "failed to restore previous settings: " +
                                        std::string(rollbackError.what()));
            }
            throw;
        }
        const std::string hostLabel =
            existing.Domain.empty() ? existing.Address
                                    : std::format("{}.{}", existing.Hostname, existing.Domain);
        std::cout << std::format(
            "Available within your tailnet at: {}://{}:{} -> {}\n",
            options.Tls ? "https" : "http",
            hostLabel,
            parsedTarget->ListenPort,
            options.Target);
        if (options.Background)
        {
            std::cout << "Serve started in the background.\n";
            return 0;
        }
        std::cout << "Press Ctrl+C to exit.\n";
        std::signal(SIGINT, HandleStopSignal);
        std::signal(SIGTERM, HandleStopSignal);
        while (!Lifecycle::Stopping())
        {
            pause();
        }
        settings = tailgate::linux_frontend::ReadSettings().value_or(settings);
        if (settings.ServePort == static_cast<int>(parsedTarget->ListenPort))
        {
            settings.ServePort = 0;
            settings.ServeTarget.clear();
            settings.ServeTls = false;
            tailgate::linux_frontend::WriteSettings(settings);
            existing = RequireRunningDaemon();
            ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
        }
        return 0;
#endif
    }

    int Expose(const cli::ExposeOptions& options) override
    {
#if !TAILGATE_ENABLE_HOSTED
        (void)options;
        throw std::runtime_error("hosted relay expose support is disabled in this embedded build");
#else
        tailgate::linux_frontend::DaemonStatus existing = RequireRunningDaemon();
        tailgate::linux_frontend::SettingsState settings =
            tailgate::linux_frontend::ReadSettings().value_or(
                tailgate::linux_frontend::SettingsState{});
        if (options.Off)
        {
            if (settings.ExposePort == options.Port)
            {
                settings.ExposePort = 0;
                settings.FunnelPort = 0;
                settings.FunnelLocalPort = 0;
                tailgate::linux_frontend::WriteSettings(settings);
                ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
                (void)WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId), existing.Error);
            }
            std::cout << "Tailgate expose stopped.\n";
            return 0;
        }

        const tailgate::linux_frontend::SettingsState previousSettings = settings;
        settings.ExposePort = options.Port;
        settings.FunnelPort = options.Port;
        settings.FunnelLocalPort = ExposeLocalPort;
        tailgate::linux_frontend::WriteSettings(settings);
        ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
        try
        {
            existing = WaitForDaemonReload(static_cast<pid_t>(existing.ProcessId), existing.Error);
        }
        catch (...)
        {
            tailgate::linux_frontend::WriteSettings(previousSettings);
            ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
            throw;
        }
        const std::string url =
            std::format("https://{}.{}:{}", existing.Hostname, existing.Domain, options.Port);
        std::cout << std::format("Exposed to the internet at: {}\n\n", url);
        if (options.Background)
        {
            std::cout << "Tailgate opened and running in the background.\n";
            std::cout << std::format("To disable the proxy, run: tailgate expose --port={} off\n",
                                     options.Port);
            return 0;
        }
        std::cout << "Press Ctrl+C to exit.\n";
        std::signal(SIGINT, HandleStopSignal);
        std::signal(SIGTERM, HandleStopSignal);
        while (!Lifecycle::Stopping())
        {
            pause();
        }
        settings = tailgate::linux_frontend::ReadSettings().value_or(settings);
        if (settings.ExposePort == options.Port)
        {
            settings.ExposePort = 0;
            settings.FunnelPort = 0;
            settings.FunnelLocalPort = 0;
            tailgate::linux_frontend::WriteSettings(settings);
            existing = RequireRunningDaemon();
            ReloadDaemon(static_cast<pid_t>(existing.ProcessId));
        }
        return 0;
#endif
    }

    tailgate::Status ReadStatus() override
    {
        if (const auto apiStatus = tailgate::linux_frontend::TryReadLocalApiStatus())
        {
            return *apiStatus;
        }
        std::optional<tailgate::linux_frontend::DaemonStatus> status =
            tailgate::linux_frontend::ReadDaemonStatus();
        if (!status)
        {
            return {};
        }
        if (!tailgate::linux_frontend::IsProcessRunning(status->ProcessId))
        {
            status->ProcessId = 0;
            status->Online = false;
            status->BackendState = "Stopped";
            tailgate::linux_frontend::RestoreResolverConfiguration();
        }
        return *status;
    }

    PingResult PingOnce(const std::string& target,
                        int timeoutSeconds,
                        std::uint16_t sequence,
                        bool tsmp) override
    {
        (void)sequence;
        const tailgate::Status status = ReadStatus();
        std::string_view literalCandidate = tailgate::base::Trim(target);
        if (literalCandidate.starts_with('[') && literalCandidate.ends_with(']') &&
            literalCandidate.size() > 2)
        {
            literalCandidate = literalCandidate.substr(1, literalCandidate.size() - 2);
        }
        std::string resolved;
        if (const auto ip = tailgate::net::IpAddress::TryParse(literalCandidate))
        {
            resolved = ip->ToString();
        }
        else if (const auto peerAddress =
                     tailgate::linux_frontend::ResolveTailnetPeerAddress(status, target))
        {
            resolved = *peerAddress;
        }
        else
        {
            tailgate::linux_frontend::impl::TcpResolver resolver;
            std::string ipv6Fallback;
            for (const auto& entry :
                 resolver.Resolve(target, {}, std::chrono::seconds(std::max(1, timeoutSeconds)), {}))
            {
                if (entry.Family == AF_INET)
                {
                    const auto& address = reinterpret_cast<const sockaddr_in&>(entry.Address);
                    std::array<char, INET_ADDRSTRLEN> text{};
                    if (inet_ntop(AF_INET, &address.sin_addr, text.data(), text.size()) != nullptr)
                    {
                        resolved = text.data();
                        break;
                    }
                }
                else if (entry.Family == AF_INET6 && ipv6Fallback.empty())
                {
                    const auto& address = reinterpret_cast<const sockaddr_in6&>(entry.Address);
                    std::array<char, INET6_ADDRSTRLEN> text{};
                    if (inet_ntop(AF_INET6, &address.sin6_addr, text.data(), text.size()) !=
                        nullptr)
                    {
                        ipv6Fallback = text.data();
                    }
                }
            }
            if (resolved.empty())
            {
                resolved = std::move(ipv6Fallback);
            }
        }
        if (resolved.empty())
        {
            throw std::runtime_error("cannot resolve " + target + " to an IP address");
        }
        const bool isSelfIp =
            (!status.Address.empty() && resolved == status.Address) ||
            std::ranges::any_of(status.Addresses,
                                [&](const std::string& addr)
                                {
                                    const std::size_t slash = addr.find('/');
                                    const std::string_view stripped =
                                        slash == std::string_view::npos
                                            ? std::string_view(addr)
                                            : std::string_view(addr).substr(0, slash);
                                    return stripped == resolved;
                                });
        if (isSelfIp)
        {
            PingResult local;
            local.Local = true;
            local.NodeName = status.Hostname;
            local.NodeAddress = resolved;
            return local;
        }
        return tailgate::linux_frontend::RequestDaemonPing(resolved, timeoutSeconds, tsmp);
    }

    WhoIsResult WhoIs(const std::string& target) override
    {
        if (const auto apiWhoIs = tailgate::linux_frontend::TryReadLocalApiWhoIs(target))
        {
            return WhoIsResult{.Found = true, .Self = apiWhoIs->Self, .Node = apiWhoIs->Node};
        }

        const tailgate::Status status = ReadStatus();
        std::string_view stripped = tailgate::base::Trim(target);
        if (stripped.starts_with('['))
        {
            const std::size_t close = stripped.find(']');
            if (close != std::string_view::npos)
            {
                stripped = stripped.substr(1, close - 1);
            }
        }
        else
        {
            const std::size_t firstColon = stripped.find(':');
            const std::size_t lastColon = stripped.rfind(':');
            if (firstColon != std::string_view::npos && firstColon == lastColon)
            {
                stripped = stripped.substr(0, firstColon);
            }
        }
        if (const std::size_t slash = stripped.find('/'); slash != std::string_view::npos)
        {
            stripped = stripped.substr(0, slash);
        }
        const auto stripCidr = [](std::string_view addr)
        {
            const std::size_t slash = addr.find('/');
            return slash == std::string_view::npos ? addr : addr.substr(0, slash);
        };
        const auto matchesAny = [&](const std::string& primary,
                                    const std::vector<std::string>& all)
        {
            if (!primary.empty() && stripCidr(primary) == stripped)
            {
                return true;
            }
            for (const std::string& candidate : all)
            {
                if (!candidate.empty() && stripCidr(candidate) == stripped)
                {
                    return true;
                }
            }
            return false;
        };

        if (matchesAny(status.Address, status.Addresses))
        {
            tailgate::PeerStatus self;
            self.NodeId = status.NodeId;
            self.Address = status.Address;
            self.Addresses = status.Addresses;
            if (self.Addresses.empty() && !self.Address.empty())
            {
                self.Addresses.push_back(self.Address);
            }
            self.Hostname = status.Hostname;
            self.DnsName = status.DnsName;
            self.Owner = status.Owner;
            self.Key = status.Key;
            self.OperatingSystem = status.OperatingSystem;
            self.Relay = status.DerpCode;
            self.Online = status.Online;
            return WhoIsResult{.Found = true, .Self = true, .Node = std::move(self)};
        }
        for (const tailgate::PeerStatus& peer : status.Peers)
        {
            if (matchesAny(peer.Address, peer.Addresses))
            {
                return WhoIsResult{.Found = true, .Self = false, .Node = peer};
            }
        }
        return {};
    }

    NetcheckReport Netcheck(bool verbose) override
    {
        return tailgate::linux_frontend::RunNetcheckProbe(ReadStatus(), verbose);
    }

    std::optional<std::string> ReadHealthJson() override
    {
        return tailgate::linux_frontend::TryReadLocalApiHealthJson();
    }

    std::optional<std::string> ReadMetrics() override
    {
        return tailgate::linux_frontend::TryReadLocalApiMetrics();
    }

    int Cert(const cli::CertOptions& options) override
    {
#if !TAILGATE_ENABLE_FUNNEL
        (void)options;
        throw std::runtime_error(
            "TLS certificate issuance (tailgate cert) is disabled in this embedded build");
#else
        std::string domain = tailgate::base::ToLower(tailgate::base::Trim(options.Domain));
        while (!domain.empty() && domain.back() == '.')
        {
            domain.pop_back();
        }
        if (domain.empty())
        {
            throw std::invalid_argument("certificate domain must not be empty");
        }
        const std::optional<tailgate::linux_frontend::IdentityState> identity =
            tailgate::linux_frontend::ReadIdentity();
        if (!identity || !identity->RegistrationComplete)
        {
            throw std::runtime_error("this node is not logged in; run 'tailgate up' first");
        }

        if (const std::optional<tailgate::linux_frontend::DaemonStatus> status =
                tailgate::linux_frontend::ReadDaemonStatus();
            status && status->Online && !status->CertDomains.empty())
        {
            const bool authorized = std::any_of(
                status->CertDomains.begin(),
                status->CertDomains.end(),
                [&](const std::string& candidate)
                { return tailgate::base::ToLower(candidate) == domain; });
            if (!authorized)
            {
                throw std::runtime_error("control did not authorize an HTTPS certificate for " +
                                         domain);
            }
        }

        tailgate::di::Injector injector;
        tailgate::linux_frontend::InstallBindings(injector);
        auto& crypto = injector.create<tailgate::crypto::Certificate&>();
        const std::chrono::hours minValidity(std::max(0, options.MinValidityHours));
        const std::optional<tailgate::serve::acme::CertificateState> cached =
            tailgate::linux_frontend::ReadAcmeState();

        tailgate::serve::acme::CertificateState state;
        bool usedCache = false;
        if (cached && tailgate::base::ToLower(cached->Domain) == domain &&
            !cached->CertificatePem.empty() && !cached->PrivateKeyPem.empty() &&
            crypto.CertificateValidFor(cached->CertificatePem, minValidity))
        {
            state = *cached;
            usedCache = true;
        }
        else
        {
            const std::optional<tailgate::linux_frontend::SettingsState> settings =
                tailgate::linux_frontend::ReadSettings();
            tailgate::control::client::HostInfo host;
            const std::string configuredHost = settings && !settings->Hostname.empty()
                                                   ? settings->Hostname
                                                   : identity->Hostname;
            if (!configuredHost.empty())
            {
                host.SetHostname(configuredHost);
            }
            tailgate::control::client::ConnectionFactory& factory =
                injector.create<tailgate::control::client::ConnectionFactory&>();
            std::unique_ptr<tailgate::control::client::Connection> control =
                factory.CreateConnection(tailgate::control::client::SessionOptions{
                    .Host = std::move(host),
                    .MachinePrivateKey = identity->MachinePrivateKey,
                    .NodePrivateKey = identity->NodePrivateKey,
                    .ExternalNodePublicKey = std::nullopt,
                    .NetworkInterface = DefaultRouteInterface(),
                    .ReadinessToken = {},
                    .ControlUrl = settings ? settings->LoginServer : std::string{},
                });
            const tailgate::control::client::RegistrationResult registration =
                control->RegisterUntilAuthorized("", {});
            if (!registration.Network)
            {
                throw std::runtime_error("control session returned without a network map");
            }
            state = tailgate::ipn::ipnlocal::NodeBootstrap::IssueOrReuseCertificate(
                *control,
                *registration.Network,
                injector.create<tailgate::net::http::Client&>(),
                crypto,
                cached,
                domain,
                minValidity,
                usedCache);
            if (!usedCache)
            {
                tailgate::linux_frontend::WriteAcmeState(state);
            }
        }

        const std::string certFile =
            options.CertFile.empty() ? domain + ".crt" : options.CertFile;
        const std::string keyFile = options.KeyFile.empty() ? domain + ".key" : options.KeyFile;
        tailgate::linux_frontend::WriteCertificateFiles(
            certFile, keyFile, state.CertificatePem, state.PrivateKeyPem);
        if (certFile != "-" && keyFile != "-")
        {
            std::cout << std::format(
                "Wrote certificate for {} ({}) to {} and {}\n",
                domain,
                usedCache ? "cached" : "issued",
                certFile,
                keyFile);
        }
        return 0;
#endif
    }

    std::string ActiveProfile() override
    {
        return tailgate::linux_frontend::ActiveProfileName();
    }

    std::vector<std::string> ListProfiles() override
    {
        return tailgate::linux_frontend::ListProfiles();
    }

    int SwitchProfile(const std::string& name) override
    {
        tailgate::linux_frontend::SwitchProfile(name);
        if (!tailgate::linux_frontend::TryRequestLocalApiReload())
        {
            const tailgate::linux_frontend::DaemonStatus status = ReadStatus();
            if (status.ProcessId > 0 && tailgate::linux_frontend::IsProcessRunning(status.ProcessId))
            {
                ReloadDaemon(static_cast<pid_t>(status.ProcessId));
            }
        }
        return 0;
    }

    int Nc(const cli::NcOptions& options) override
    {
        const tailgate::Status status = ReadStatus();
        tailgate::linux_frontend::UniqueFd peerFd = tailgate::linux_frontend::OpenPeerTcpConnection(
            status, options.Target, options.Port, options.Socks5Server);
        tailgate::linux_frontend::RelayBidirectionalFd(STDIN_FILENO, STDOUT_FILENO, peerFd.Fd);
        return 0;
    }

    int Ssh(const cli::SshOptions& options) override
    {
#if !TAILGATE_ENABLE_SSH
        (void)options;
        throw std::runtime_error("Tailscale SSH client is disabled in this embedded build");
#else
        return tailgate::linux_frontend::RunSshClient(ReadStatus(), options);
#endif
    }
};

} // namespace

std::unique_ptr<IPlatformFrontend> CreateFrontend()
{
    namespace di = boost::di;
    auto injector = di::make_injector(di::bind<IPlatformFrontend>.to<Frontend>());
    return injector.create<std::unique_ptr<IPlatformFrontend>>();
}

} // namespace tailgate::platform
