#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace tailgate::cli
{

enum class Command
{
    Up,
    Login,
    Daemon,
    Cleanup,
    Down,
    Logout,
    Status,
    Ping,
    Set,
    Funnel,
    Serve,
    Expose,
    Cert,
    Ip,
    WhoIs,
    Netcheck,
    Health,
    Metrics,
    Version,
    ExitNodeList,
    BugReport,
    Switch,
    Nc,
    Ssh,
    Help,
};

struct GlobalOptions
{
    std::string StateDir;
    std::string RunDir;
    std::string SocketPath;
    std::string State;
    std::string CaBundle;
    std::optional<int> UdpBufferKb;
    std::string Tun;
    std::string Socks5Server;
    std::string OutboundHttpProxyListen;
    std::uint16_t Port = 0;
    int Verbosity = 0;
};

struct UpOptions
{
    std::string AuthKey;
    std::string QrFormat = "auto";
    std::string Hostname;
    std::string ExitNode;
    std::string TailgateUrl;
    std::string LoginServer;
    std::vector<std::string> AdvertiseTags;
    std::vector<std::string> AdvertiseRoutes;
    bool AcceptDns = true;
    bool ShieldsUp = false;
    bool AdvertiseExitNode = false;
    bool AcceptRoutes = false;
    bool SnatSubnetRoutes = true;
    bool ExitNodeAllowLanAccess = false;
    bool Ssh = false;
    bool Reset = false;
    bool Qr = false;
    bool Foreground = false;
    int TimeoutSeconds = 0;
    bool HostnameSet = false;
    bool AcceptDnsSet = false;
    bool ExitNodeSet = false;
    bool TailgateUrlSet = false;
    bool ShieldsUpSet = false;
    bool LoginServerSet = false;
    bool AdvertiseTagsSet = false;
    bool AdvertiseRoutesSet = false;
    bool AdvertiseExitNodeSet = false;
    bool AcceptRoutesSet = false;
    bool SnatSubnetRoutesSet = false;
    bool ExitNodeAllowLanAccessSet = false;
    bool SshSet = false;
};

struct SetOptions
{
    std::optional<std::string> Hostname;
    std::optional<std::string> ExitNode;
    std::optional<std::string> TailgateUrl;
    std::optional<bool> AcceptDns;
    std::optional<bool> ShieldsUp;
    std::optional<std::string> LoginServer;
    std::optional<std::vector<std::string>> AdvertiseTags;
    std::optional<std::vector<std::string>> AdvertiseRoutes;
    std::optional<bool> AdvertiseExitNode;
    std::optional<bool> AcceptRoutes;
    std::optional<bool> SnatSubnetRoutes;
    std::optional<bool> ExitNodeAllowLanAccess;
    std::optional<bool> Ssh;
};

struct StatusOptions
{
    bool Json = false;
    bool Active = false;
    bool Verbose = false;
};

struct PingOptions
{
    std::string Target;
    int Count = 10;
    int TimeoutSeconds = 5;
    bool UntilDirect = true;
    bool Tsmp = false;
};

struct FunnelOptions
{
    int Port = 0;
    int LocalPort = 0;
    std::string Target;
    bool Off = false;
    bool Background = false;
};

struct ServeOptions
{
    int Port = 80;
    bool Tls = false;
    std::string Target;
    bool Off = false;
    bool Background = false;
};

struct CertOptions
{
    std::string Domain;
    std::string CertFile;
    std::string KeyFile;
    int MinValidityHours = 720;
};

struct ExposeOptions
{
    int Port = 0;
    std::string Action;
    bool Off = false;
    bool Background = false;
};

struct IpOptions
{
    bool One = false;
    bool Four = false;
    bool Six = false;
    std::string Peer;
};

struct WhoIsOptions
{
    std::string Target;
    bool Json = false;
};

struct NetcheckOptions
{
    bool Verbose = false;
    bool Json = false;
};

struct HealthOptions
{
    bool Json = false;
};

struct VersionOptions
{
    bool Json = false;
};

struct ExitNodeListOptions
{
    bool Json = false;
};

struct SwitchOptions
{
    std::string Profile;
    bool List = false;
    bool Json = false;
};

struct NcOptions
{
    std::string Target;
    std::uint16_t Port = 0;
    std::string Socks5Server;
};

struct SshOptions
{
    std::string Target;
    std::string Username;
    std::string Command;
    std::string Socks5Server;
};

struct Arguments
{
    Command SelectedCommand = Command::Help;
    GlobalOptions Global;
    UpOptions Up;
    StatusOptions Status;
    PingOptions Ping;
    SetOptions Set;
    FunnelOptions Funnel;
    ServeOptions Serve;
    ExposeOptions Expose;
    CertOptions Cert;
    IpOptions Ip;
    WhoIsOptions WhoIs;
    NetcheckOptions Netcheck;
    HealthOptions Health;
    VersionOptions Version;
    ExitNodeListOptions ExitNodeList;
    SwitchOptions Switch;
    NcOptions Nc;
    SshOptions Ssh;
    std::string HelpOutput;

    [[nodiscard]] static Arguments Parse(const std::vector<std::string>& arguments,
                                         bool daemonBinary = false);
    [[nodiscard]] static bool IsDaemonBinaryName(std::string_view executablePath) noexcept;
    [[nodiscard]] static std::string HelpText();
};

class ArgumentError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

} // namespace tailgate::cli
