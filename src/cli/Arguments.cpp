#include <tailgate/cli/Arguments.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <format>
#include <memory>
#include <string>
#include <string_view>

#include <CLI/CLI.hpp>

#include <tailgate/net/packet/IpPrefix.h>

namespace tailgate::cli
{
namespace
{

class TailgateHelpFormatter final : public CLI::FormatterBase
{
public:
    std::string make_help(const CLI::App* app, std::string, CLI::AppFormatMode) const override
    {
        std::string output;
        const std::string description = app->get_description();
        const std::size_t detailsStart = description.find("\n\n");
        output += std::format(
            "{}\n\nUSAGE\n  {}\n", description.substr(0, detailsStart), app->get_usage());
        if (detailsStart != std::string::npos)
        {
            output += std::format("\n{}\n", description.substr(detailsStart + 2));
        }

        const std::vector<const CLI::App*> subcommands = app->get_subcommands({});
        if (!subcommands.empty())
        {
            std::size_t width = 0;
            for (const CLI::App* command : subcommands)
            {
                width = std::max(width, command->get_name().size());
            }
            output += "\nSUBCOMMANDS\n";
            for (const CLI::App* command : subcommands)
            {
                const std::string commandDescription = command->get_description();
                output += std::format("  {:<{}}{}\n",
                                      command->get_name(),
                                      width + 4,
                                      commandDescription.substr(0, commandDescription.find('\n')));
            }
        }

        const std::vector<const CLI::Option*> options = app->get_options(
            [app](const CLI::Option* option)
            {
                return option != app->get_help_ptr() && !option->get_positional();
            });
        if (!options.empty())
        {
            output += "\nFLAGS\n";
            for (const CLI::Option* option : options)
            {
                std::string name = option->get_name(false, true, true);
                const std::string typeName = option->get_type_name();
                if (!typeName.empty() && typeName != "BOOLEAN")
                {
                    name += std::format(" {}", typeName);
                }
                output += std::format("  {}\n      {}", name, option->get_description());
                if (!option->get_default_str().empty())
                {
                    output += std::format(" (default {})", option->get_default_str());
                }
                output += '\n';
            }
        }
        return output;
    }
};

int ParseTcpUrlPort(const std::string& value)
{
    constexpr std::string_view prefix = "tcp://localhost:";
    if (value.rfind(prefix, 0) != 0)
    {
        throw CLI::ValidationError("target must be tcp://localhost:<port>");
    }
    const std::string portText = value.substr(prefix.size());
    std::size_t consumed = 0;
    const int port = std::stoi(portText, &consumed);
    if (consumed != portText.size() || port <= 0 || port > 65535)
    {
        throw CLI::ValidationError("target port must be between 1 and 65535");
    }
    return port;
}

int ParseDurationSeconds(std::string_view raw)
{
    if (raw.empty())
    {
        throw ArgumentError("--timeout requires a non-empty duration");
    }
    bool allDigits = true;
    for (const char ch : raw)
    {
        if (!std::isdigit(static_cast<unsigned char>(ch)))
        {
            allDigits = false;
            break;
        }
    }
    if (allDigits)
    {
        long long seconds = 0;
        const auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), seconds);
        if (ec != std::errc{} || ptr != raw.data() + raw.size() || seconds < 0 ||
            seconds > 86400LL * 365)
        {
            throw ArgumentError(std::format("Invalid --timeout duration: '{}'", raw));
        }
        return static_cast<int>(seconds);
    }

    long long totalSeconds = 0;
    std::size_t pos = 0;
    while (pos < raw.size())
    {
        std::size_t numEnd = pos;
        while (numEnd < raw.size() && std::isdigit(static_cast<unsigned char>(raw[numEnd])))
        {
            ++numEnd;
        }
        if (numEnd == pos || numEnd == raw.size())
        {
            throw ArgumentError(std::format("Invalid --timeout duration: '{}'", raw));
        }
        long long value = 0;
        const auto [ptr, ec] = std::from_chars(raw.data() + pos, raw.data() + numEnd, value);
        if (ec != std::errc{} || ptr != raw.data() + numEnd)
        {
            throw ArgumentError(std::format("Invalid --timeout duration: '{}'", raw));
        }
        if (raw.substr(numEnd, 2) == "ms")
        {
            const long long addSeconds = (value + 999) / 1000;
            if (addSeconds > 86400LL * 365 - totalSeconds)
            {
                throw ArgumentError(std::format("Timeout duration '{}' is too large", raw));
            }
            totalSeconds += addSeconds;
            pos = numEnd + 2;
            continue;
        }
        long long multiplier = 0;
        switch (raw[numEnd])
        {
        case 's':
            multiplier = 1;
            break;
        case 'm':
            multiplier = 60;
            break;
        case 'h':
            multiplier = 3600;
            break;
        case 'd':
            multiplier = 86400;
            break;
        default:
            throw ArgumentError(std::format("Invalid --timeout duration unit in '{}'", raw));
        }
        if (value > (86400LL * 365 - totalSeconds) / multiplier)
        {
            throw ArgumentError(std::format("Timeout duration '{}' is too large", raw));
        }
        totalSeconds += value * multiplier;
        pos = numEnd + 1;
    }
    return static_cast<int>(totalSeconds);
}

std::string ValidateTailgateUrl(std::string& value)
{
    if (value.empty() || value.rfind("https://", 0) == 0)
    {
        return {};
    }
    if (value.find("://") != std::string::npos)
    {
        return "tailgate URL must use HTTPS";
    }
    return {};
}

void NormalizeTailgateUrl(std::string& value)
{
    if (!value.empty() && value.rfind("https://", 0) != 0)
    {
        value = std::format("https://{}", value);
    }
}

std::string ValidateLoginServerUrl(std::string& value)
{
    if (value.empty())
    {
        return {};
    }
    const std::size_t schemePos = value.find("://");
    if (schemePos != std::string::npos)
    {
        const std::string_view scheme(value.data(), schemePos);
        if (scheme != "https" && scheme != "http")
        {
            return "login-server URL must use https:// or http://";
        }
        if (value.size() <= schemePos + 3 || value[schemePos + 3] == '/')
        {
            return "login-server URL must specify a host";
        }
    }
    else if (value.front() == '/' || value.find_first_of(" \t\r\n") != std::string::npos)
    {
        return "login-server URL must specify a valid host";
    }
    return {};
}

std::vector<std::string> ParseAdvertiseTags(std::string_view raw)
{
    if (raw.empty())
    {
        return {};
    }
    std::vector<std::string> tags;
    std::size_t cursor = 0;
    while (cursor <= raw.size())
    {
        const std::size_t comma = raw.find(',', cursor);
        const std::string_view piece =
            comma == std::string_view::npos ? raw.substr(cursor) : raw.substr(cursor, comma - cursor);
        if (piece.empty() || !piece.starts_with("tag:") || piece.size() <= 4 ||
            piece.find_first_of(" \t\r\n") != std::string_view::npos)
        {
            throw CLI::ValidationError(
                "advertise-tags entries must be non-empty comma-separated tag:<name> values");
        }
        tags.emplace_back(piece);
        if (comma == std::string_view::npos)
        {
            break;
        }
        cursor = comma + 1;
    }
    return tags;
}

std::vector<std::string> ParseAdvertiseRoutes(std::string_view raw)
{
    if (raw.empty())
    {
        return {};
    }
    std::vector<std::string> routes;
    std::size_t cursor = 0;
    while (cursor <= raw.size())
    {
        const std::size_t comma = raw.find(',', cursor);
        const std::string_view piece =
            comma == std::string_view::npos ? raw.substr(cursor) : raw.substr(cursor, comma - cursor);
        if (piece.empty() || piece.find('/') == std::string_view::npos)
        {
            throw CLI::ValidationError(
                "advertise-routes entries must be comma-separated CIDR prefixes (e.g. 192.168.1.0/24)");
        }
        const auto parsed = tailgate::net::packet::IpPrefix::TryParse(piece);
        if (!parsed)
        {
            throw CLI::ValidationError(
                std::format("invalid CIDR route in --advertise-routes: {}", piece));
        }
        routes.push_back(parsed->ToString());
        if (comma == std::string_view::npos)
        {
            break;
        }
        cursor = comma + 1;
    }
    return routes;
}

struct SessionFlagsScratch
{
    std::string AdvertiseTagsRaw;
    std::string AdvertiseRoutesRaw;
};

void RegisterSessionFlags(CLI::App* command,
                          UpOptions& target,
                          Arguments& result,
                          SessionFlagsScratch& scratch,
                          Command selectedCommand,
                          bool foreground)
{
    command->add_option("--authkey,--auth-key",
                        target.AuthKey,
                        "node authorization key; file:PATH reads the key from a file");
    CLI::Option* hostname = command->add_option(
        "--hostname", target.Hostname, "Hostname to use instead of the OS hostname");
    CLI::Option* acceptDns = command->add_flag("--accept-dns",
                                               target.AcceptDns,
                                               "accept DNS configuration from the admin panel")
                                      ->capture_default_str();
    CLI::Option* exitNode =
        command->add_option("--exit-node",
                            target.ExitNode,
                            "Tailscale exit node (IP or base name) for internet traffic, or empty "
                            "to disable")
            ->type_name("NAME|IP");
    CLI::Option* tailgate =
        command->add_option("--tailgate", target.TailgateUrl, "Tailgate expose server URL")
            ->check(CLI::Validator(ValidateTailgateUrl, "HTTPS URL"));
    CLI::Option* shieldsUp =
        command->add_flag("--shields-up",
                          target.ShieldsUp,
                          "block incoming connections from other devices on the tailnet")
            ->capture_default_str();
    CLI::Option* loginServer =
        command->add_option("--login-server",
                            target.LoginServer,
                            "base URL of control server (for Headscale or self-hosted control)")
            ->check(CLI::Validator(ValidateLoginServerUrl, "HTTP/HTTPS URL"));
    CLI::Option* advertiseTags =
        command->add_option("--advertise-tags",
                            scratch.AdvertiseTagsRaw,
                            "comma-separated ACL tags to request for this node (e.g. tag:edge)");
    CLI::Option* advertiseRoutes = command->add_option(
        "--advertise-routes",
        scratch.AdvertiseRoutesRaw,
        "comma-separated CIDR subnets to advertise to the tailnet (e.g. 192.168.1.0/24)");
    CLI::Option* advertiseExitNode =
        command->add_flag("--advertise-exit-node",
                          target.AdvertiseExitNode,
                          "offer to be an exit node for outbound internet traffic from the tailnet")
            ->capture_default_str();
    CLI::Option* acceptRoutes =
        command->add_flag("--accept-routes",
                          target.AcceptRoutes,
                          "accept subnet routes advertised by other nodes")
            ->capture_default_str();
    CLI::Option* snatSubnetRoutes =
        command->add_flag("--snat-subnet-routes",
                          target.SnatSubnetRoutes,
                          "source NAT traffic forwarded to advertised subnet routes")
            ->capture_default_str();
    CLI::Option* allowLanAccess =
        command->add_flag("--exit-node-allow-lan-access",
                          target.ExitNodeAllowLanAccess,
                          "allow direct access to local LAN when routing traffic via an exit node")
            ->capture_default_str();
    CLI::Option* sshFlag =
        command->add_flag("--ssh", target.Ssh, "run a Tailscale SSH server on this node")
            ->capture_default_str();
    command->add_flag("--reset", target.Reset, "Reset unspecified settings to their defaults");
    command->callback(
        [&result,
         &target,
         &scratch,
         hostname,
         acceptDns,
         exitNode,
         tailgate,
         shieldsUp,
         loginServer,
         advertiseTags,
         advertiseRoutes,
         advertiseExitNode,
         acceptRoutes,
         snatSubnetRoutes,
         allowLanAccess,
         sshFlag,
         selectedCommand,
         foreground]()
        {
            target.HostnameSet = hostname->count() != 0;
            target.AcceptDnsSet = acceptDns->count() != 0;
            target.ExitNodeSet = exitNode->count() != 0;
            target.TailgateUrlSet = tailgate->count() != 0;
            target.ShieldsUpSet = shieldsUp->count() != 0;
            target.LoginServerSet = loginServer->count() != 0;
            target.AdvertiseTagsSet = advertiseTags->count() != 0;
            target.AdvertiseRoutesSet = advertiseRoutes->count() != 0;
            target.AdvertiseExitNodeSet = advertiseExitNode->count() != 0;
            target.AcceptRoutesSet = acceptRoutes->count() != 0;
            target.SnatSubnetRoutesSet = snatSubnetRoutes->count() != 0;
            target.ExitNodeAllowLanAccessSet = allowLanAccess->count() != 0;
            target.SshSet = sshFlag->count() != 0;
            if (target.AdvertiseTagsSet)
            {
                target.AdvertiseTags = ParseAdvertiseTags(scratch.AdvertiseTagsRaw);
            }
            if (target.AdvertiseRoutesSet)
            {
                target.AdvertiseRoutes = ParseAdvertiseRoutes(scratch.AdvertiseRoutesRaw);
            }
            if (foreground)
            {
                target.Foreground = true;
            }
            result.SelectedCommand = selectedCommand;
        });
}

struct ParserScratch
{
    SessionFlagsScratch UpScratch;
    SessionFlagsScratch LoginScratch;
    SessionFlagsScratch DaemonScratch;
    bool SetAcceptDns = true;
    bool SetShieldsUp = false;
    std::string SetAdvertiseTagsRaw;
    std::string SetAdvertiseRoutesRaw;
    bool SetAdvertiseExitNode = false;
    bool SetAcceptRoutes = false;
    bool SetSnatSubnetRoutes = true;
    bool SetExitNodeAllowLanAccess = false;
    bool SetSsh = false;
    std::string CertMinValidityRaw = "720h";
    std::string TimeoutRaw;
    std::string SshTargetRaw;
    std::vector<std::string> SshCommandArgs;
    bool NoLogsNoSupport = false;
};

void Configure(CLI::App& app, Arguments& result, ParserScratch& scratch)
{
    app.name("tailgate");
    app.description("The easiest, most secure way to use WireGuard.\n\n"
                    "For help on subcommands, add --help after: \"tailgate status --help\".\n\n"
                    "This CLI is still under active development. Commands and flags will\n"
                    "change in the future.");
    app.usage("tailgate [flags] <subcommand> [command flags]");
    app.formatter(std::make_shared<TailgateHelpFormatter>());
    app.require_subcommand(1);
    app.add_option("--statedir",
                   result.Global.StateDir,
                   "Directory for persistent node identity and settings");
    app.add_option("--rundir",
                   result.Global.RunDir,
                   "Directory for ephemeral runtime status and control sockets");
    app.add_option("--socket",
                   result.Global.SocketPath,
                   "Path to the LocalAPI Unix domain socket");
    app.add_option("--state",
                   result.Global.State,
                   "State storage mode (set to 'mem:' for volatile in-memory state)");
    app.add_option("--ca-bundle",
                   result.Global.CaBundle,
                   "Path to a PEM CA certificate bundle");
    app.add_option("--udp-buffer-kb",
                   result.Global.UdpBufferKb,
                   "UDP socket receive/send buffer size in KiB")
        ->check(CLI::PositiveNumber);
    app.add_option("--tun",
                   result.Global.Tun,
                   "TUN interface name or 'userspace-networking' to run without /dev/net/tun");
    app.add_option("--socks5-server",
                   result.Global.Socks5Server,
                   "SOCKS5 proxy listen address (e.g. localhost:1055 or :1055)");
    app.add_option("--outbound-http-proxy-listen",
                   result.Global.OutboundHttpProxyListen,
                   "Outbound HTTP proxy listen address (e.g. localhost:1056 or :1056)");
    app.add_option("--port",
                   result.Global.Port,
                   "UDP port to listen on for WireGuard/peer traffic (0 = ephemeral)")
        ->check(CLI::Range(0, 65535));
    app.add_option("--verbose",
                   result.Global.Verbosity,
                   "log verbosity level; 0 is default, 1 or higher are increasingly verbose")
        ->check(CLI::Range(0, 9));
    app.add_flag("--no-logs-no-support",
                 scratch.NoLogsNoSupport,
                 "Compatibility flag (no remote telemetry is sent)");

    CLI::App* up = app.add_subcommand(
        "up",
        "Connect to Tailscale, logging in if needed\n\n"
        "\"tailgate up\" connects this machine to the tailnet, triggering authentication if "
        "necessary.\n\n"
        "With no flags, \"tailgate up\" brings the network online without changing any settings. "
        "It is the opposite of \"tailgate down\".\n\n"
        "If flags are specified, they must be the complete set of desired settings unless "
        "--reset is also used.");
    up->usage("tailgate up [flags]");
    up->add_flag("--qr", result.Up.Qr, "show QR code for login URLs");
    up->add_option("--qr-format", result.Up.QrFormat, "QR code formatting")
        ->check(CLI::IsMember({"auto", "ascii", "large", "small"}));
    up->add_flag("--foreground",
                 result.Up.Foreground,
                 "Run the daemon in the foreground without forking");
    up->add_option("--timeout",
                   scratch.TimeoutRaw,
                   "Maximum time to wait for connection (e.g. 10m, 30s)");
    RegisterSessionFlags(up, result.Up, result, scratch.UpScratch, Command::Up, false);

    CLI::App* login = app.add_subcommand("login", "Log in to a Tailscale account");
    login->usage("tailgate login [flags]");
    login->add_flag("--qr", result.Up.Qr, "show QR code for login URLs");
    login->add_option("--qr-format", result.Up.QrFormat, "QR code formatting")
        ->check(CLI::IsMember({"auto", "ascii", "large", "small"}));
    login->add_option("--timeout",
                      scratch.TimeoutRaw,
                      "Maximum time to wait for login completion (e.g. 10m, 30s)");
    RegisterSessionFlags(login, result.Up, result, scratch.LoginScratch, Command::Login, false);

    CLI::App* daemon = app.add_subcommand(
        "daemon",
        "Run Tailgate in the foreground for init systems and service managers");
    daemon->usage("tailgate daemon [flags]");
    RegisterSessionFlags(daemon, result.Up, result, scratch.DaemonScratch, Command::Daemon, true);

    CLI::App* cleanup =
        app.add_subcommand("cleanup", "Clean up system resolver and runtime state");
    cleanup->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Cleanup;
        });

    CLI::App* down = app.add_subcommand("down", "Disconnect from Tailscale");
    down->usage("tailgate down");
    down->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Down;
        });

    CLI::App* logout = app.add_subcommand("logout", "Disconnect and expire the current node key");
    logout->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Logout;
        });

    CLI::App* status = app.add_subcommand("status", "Show tailnet status");
    status->add_flag("--json", result.Status.Json, "Output JSON");
    status->add_flag("--active", result.Status.Active, "Show only active peers");
    status->add_flag("--verbose", result.Status.Verbose, "Show additional session details");
    status->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Status;
        });

    CLI::App* ping = app.add_subcommand("ping", "Ping a peer and show the path used");
    ping->add_option("target", result.Ping.Target, "Hostname or Tailscale IP")->required();
    ping->add_option("-c", result.Ping.Count, "Maximum number of pings (0 for unlimited)")
        ->check(CLI::NonNegativeNumber);
    ping->add_option("--timeout", result.Ping.TimeoutSeconds, "Timeout in seconds")
        ->check(CLI::PositiveNumber);
    ping->add_flag("--tsmp",
                   result.Ping.Tsmp,
                   "do a TSMP-level ping (through WireGuard, but not either host OS stack)");
    ping->add_flag(
            "--until-direct", result.Ping.UntilDirect, "Stop once a direct path is established")
        ->capture_default_str();
    ping->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Ping;
        });

    CLI::App* set = app.add_subcommand("set", "Change Tailgate preferences");
    set->add_option(
        "--hostname", result.Set.Hostname, "Hostname to use instead of the OS hostname");
    set->add_option(
        "--exit-node", result.Set.ExitNode, "Exit node name or Tailscale IP (empty to disable)");
    set->add_option("--tailgate", result.Set.TailgateUrl, "Tailgate expose server URL")
        ->check(CLI::Validator(ValidateTailgateUrl, "HTTPS URL"));
    CLI::Option* setAcceptDnsOpt = set->add_flag(
        "--accept-dns",
        scratch.SetAcceptDns,
        "accept DNS configuration from the admin panel");
    CLI::Option* setShieldsUpOpt = set->add_flag(
        "--shields-up",
        scratch.SetShieldsUp,
        "block incoming connections from other devices on the tailnet");
    set->add_option(
           "--login-server",
           result.Set.LoginServer,
           "base URL of control server (empty to restore controlplane.tailscale.com)")
        ->check(CLI::Validator(ValidateLoginServerUrl, "HTTP/HTTPS URL"));
    CLI::Option* setTagsOpt = set->add_option(
        "--advertise-tags",
        scratch.SetAdvertiseTagsRaw,
        "comma-separated ACL tags to request for this node (empty to clear)");
    CLI::Option* setRoutesOpt = set->add_option(
        "--advertise-routes",
        scratch.SetAdvertiseRoutesRaw,
        "comma-separated CIDR subnets to advertise (empty to clear)");
    CLI::Option* setAdvertiseExitNodeOpt = set->add_flag(
        "--advertise-exit-node",
        scratch.SetAdvertiseExitNode,
        "offer to be an exit node for outbound internet traffic from the tailnet");
    CLI::Option* setAcceptRoutesOpt = set->add_flag(
        "--accept-routes",
        scratch.SetAcceptRoutes,
        "accept subnet routes advertised by other nodes");
    CLI::Option* setSnatSubnetRoutesOpt = set->add_flag(
        "--snat-subnet-routes",
        scratch.SetSnatSubnetRoutes,
        "source NAT traffic forwarded to advertised subnet routes");
    CLI::Option* setAllowLanOpt = set->add_flag(
        "--exit-node-allow-lan-access",
        scratch.SetExitNodeAllowLanAccess,
        "allow direct access to local LAN when routing traffic via an exit node");
    CLI::Option* setSshOpt =
        set->add_flag("--ssh", scratch.SetSsh, "run a Tailscale SSH server on this node");
    set->require_option(1, 13);
    set->callback(
        [&result,
         &scratch,
         setAcceptDnsOpt,
         setShieldsUpOpt,
         setTagsOpt,
         setRoutesOpt,
         setAdvertiseExitNodeOpt,
         setAcceptRoutesOpt,
         setSnatSubnetRoutesOpt,
         setAllowLanOpt,
         setSshOpt]()
        {
            if (setAcceptDnsOpt->count() != 0)
            {
                result.Set.AcceptDns = scratch.SetAcceptDns;
            }
            if (setShieldsUpOpt->count() != 0)
            {
                result.Set.ShieldsUp = scratch.SetShieldsUp;
            }
            if (setTagsOpt->count() != 0)
            {
                result.Set.AdvertiseTags = ParseAdvertiseTags(scratch.SetAdvertiseTagsRaw);
            }
            if (setRoutesOpt->count() != 0)
            {
                result.Set.AdvertiseRoutes = ParseAdvertiseRoutes(scratch.SetAdvertiseRoutesRaw);
            }
            if (setAdvertiseExitNodeOpt->count() != 0)
            {
                result.Set.AdvertiseExitNode = scratch.SetAdvertiseExitNode;
            }
            if (setAcceptRoutesOpt->count() != 0)
            {
                result.Set.AcceptRoutes = scratch.SetAcceptRoutes;
            }
            if (setSnatSubnetRoutesOpt->count() != 0)
            {
                result.Set.SnatSubnetRoutes = scratch.SetSnatSubnetRoutes;
            }
            if (setAllowLanOpt->count() != 0)
            {
                result.Set.ExitNodeAllowLanAccess = scratch.SetExitNodeAllowLanAccess;
            }
            if (setSshOpt->count() != 0)
            {
                result.Set.Ssh = scratch.SetSsh;
            }
            result.SelectedCommand = Command::Set;
        });

    CLI::App* funnel = app.add_subcommand("funnel", "Expose a local TCP service with Funnel");
    funnel
        ->add_option("--https,--tls-terminated-tcp",
                     result.Funnel.Port,
                     "HTTPS Funnel port that terminates TLS")
        ->required()
        ->check(CLI::IsMember({"443", "8443", "10000"}));
    funnel->add_flag("--bg", result.Funnel.Background, "Run in the background");
    funnel->add_option("target", result.Funnel.Target, "tcp://localhost:<local-port> or off");
    funnel->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Funnel;
            if (result.Funnel.Target == "off")
            {
                result.Funnel.Off = true;
                return;
            }
            if (result.Funnel.Target.empty())
            {
                throw CLI::ValidationError("funnel requires tcp://localhost:<local-port> or off");
            }
            result.Funnel.LocalPort = ParseTcpUrlPort(result.Funnel.Target);
        });

    CLI::App* serve =
        app.add_subcommand("serve", "Reverse-proxy a local HTTP service on the tailnet");
    auto* serveHttpOpt =
        serve->add_option("--http", result.Serve.Port, "Tailnet HTTP port to listen on")
            ->check(CLI::Range(1, 65535));
    auto* serveHttpsOpt =
        serve->add_option("--https", result.Serve.Port, "Tailnet HTTPS port to listen on")
            ->check(CLI::Range(1, 65535));
    serve->add_flag("--bg", result.Serve.Background, "Run in the background");
    serve->add_option("target", result.Serve.Target, "Local port or URL (e.g. 8080, http://127.0.0.1:8080, or off)");
    serve->callback(
        [&result, serveHttpOpt, serveHttpsOpt]()
        {
            if (serveHttpOpt->count() > 0 && serveHttpsOpt->count() > 0)
            {
                throw CLI::ValidationError("--http and --https cannot both be specified");
            }
            if (serveHttpsOpt->count() > 0)
            {
                result.Serve.Tls = true;
                if (serveHttpsOpt->count() == 1 && result.Serve.Port == 80)
                {
                    result.Serve.Port = 443;
                }
            }
            result.SelectedCommand = Command::Serve;
            if (result.Serve.Target == "off")
            {
                result.Serve.Off = true;
                return;
            }
            if (result.Serve.Target.empty())
            {
                throw CLI::ValidationError(
                    "serve requires a target port/URL (e.g. 8080) or 'off'");
            }
        });

    CLI::App* cert = app.add_subcommand("cert", "Get TLS certificates for a domain");
    cert->add_option("--cert-file",
                     result.Cert.CertFile,
                     "Path to write PEM certificate ('-' for stdout; default <domain>.crt)");
    cert->add_option("--key-file",
                     result.Cert.KeyFile,
                     "Path to write PEM private key ('-' for stdout; default <domain>.key)");
    auto* certValidityOpt =
        cert->add_option("--min-validity",
                         scratch.CertMinValidityRaw,
                         "Minimum remaining certificate validity (e.g. 720h or 30d)")
            ->capture_default_str();
    cert->add_option("domain", result.Cert.Domain, "Authorized tailnet FQDN for TLS certificate")
        ->required();
    cert->callback(
        [&result, &scratch, certValidityOpt]()
        {
            std::string normalized = result.Cert.Domain;
            while (!normalized.empty() &&
                   (normalized.front() == ' ' || normalized.front() == '\t'))
            {
                normalized.erase(normalized.begin());
            }
            while (!normalized.empty() &&
                   (normalized.back() == ' ' || normalized.back() == '\t' ||
                    normalized.back() == '.'))
            {
                normalized.pop_back();
            }
            std::transform(normalized.begin(),
                           normalized.end(),
                           normalized.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
            if (normalized.empty())
            {
                throw CLI::ValidationError("domain must not be empty");
            }
            result.Cert.Domain = normalized;
            if (result.Cert.CertFile.empty())
            {
                result.Cert.CertFile = normalized + ".crt";
            }
            if (result.Cert.KeyFile.empty())
            {
                result.Cert.KeyFile = normalized + ".key";
            }
            if (certValidityOpt->count() > 0)
            {
                std::string_view raw = scratch.CertMinValidityRaw;
                int multiplier = 1;
                if (raw.ends_with('d') || raw.ends_with('D'))
                {
                    multiplier = 24;
                    raw.remove_suffix(1);
                }
                else if (raw.ends_with('h') || raw.ends_with('H'))
                {
                    raw.remove_suffix(1);
                }
                int value = -1;
                const auto [ptr, ec] =
                    std::from_chars(raw.data(), raw.data() + raw.size(), value);
                if (ec != std::errc{} || ptr != raw.data() + raw.size() || value < 0 ||
                    value > 100000)
                {
                    throw CLI::ValidationError("invalid --min-validity duration; use e.g. 720h or 30d");
                }
                result.Cert.MinValidityHours = value * multiplier;
            }
            result.SelectedCommand = Command::Cert;
        });

    CLI::App* expose = app.add_subcommand("expose", "Host remote Tailgate profiles with Funnel");
    expose->add_option("--port", result.Expose.Port, "Funnel HTTPS port")
        ->required()
        ->check(CLI::IsMember({"443", "8443", "10000"}));
    expose->add_flag("--bg", result.Expose.Background, "Run in the background");
    expose->add_option("action", result.Expose.Action, "off")->check(CLI::IsMember({"off"}));
    expose->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Expose;
            result.Expose.Off = result.Expose.Action == "off";
        });

    CLI::App* ip = app.add_subcommand("ip", "Show Tailscale IP addresses");
    ip->add_flag("-1,--one", result.Ip.One, "Only print one IP address");
    ip->add_flag("-4", result.Ip.Four, "Only print IPv4 address");
    ip->add_flag("-6", result.Ip.Six, "Only print IPv6 address");
    ip->add_option("peer", result.Ip.Peer, "Peer hostname or Tailscale IP");
    ip->callback(
        [&result]()
        {
            if (result.Ip.Four && result.Ip.Six)
            {
                throw CLI::ValidationError("-4 and -6 cannot both be specified");
            }
            result.SelectedCommand = Command::Ip;
        });

    CLI::App* whois = app.add_subcommand("whois", "Show the machine and user associated with a Tailscale IP");
    whois->add_option("target", result.WhoIs.Target, "Tailscale IP (or IP:port)")->required();
    whois->add_flag("--json", result.WhoIs.Json, "Output JSON");
    whois->callback(
        [&result]()
        {
            result.SelectedCommand = Command::WhoIs;
        });

    CLI::App* netcheck = app.add_subcommand("netcheck", "Print an analysis of local network conditions");
    netcheck->add_flag("--verbose", result.Netcheck.Verbose, "Show per-DERP probe details");
    netcheck->add_flag("--json", result.Netcheck.Json, "Output JSON");
    netcheck->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Netcheck;
        });

    CLI::App* health = app.add_subcommand("health", "Check running daemon health over LocalAPI");
    health->add_flag("--json", result.Health.Json, "Output raw health JSON");
    health->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Health;
        });

    CLI::App* metrics =
        app.add_subcommand("metrics", "Print Prometheus metrics exposed by the running daemon");
    metrics->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Metrics;
        });

    CLI::App* version = app.add_subcommand("version", "Print Tailgate version and build features");
    version->add_flag("--json", result.Version.Json, "Output JSON");
    version->callback(
        [&result]()
        {
            result.SelectedCommand = Command::Version;
        });

    CLI::App* exitNode = app.add_subcommand("exit-node", "Inspect available exit nodes");
    exitNode->require_subcommand(1);
    CLI::App* exitNodeList =
        exitNode->add_subcommand("list", "List tailnet peers advertising as exit nodes");
    exitNodeList->add_flag("--json", result.ExitNodeList.Json, "Output JSON");
    exitNodeList->callback(
        [&result]()
        {
            result.SelectedCommand = Command::ExitNodeList;
        });

    CLI::App* bugreport =
        app.add_subcommand("bugreport", "Print a sanitized diagnostic summary for bug reports");
    bugreport->callback(
        [&result]()
        {
            result.SelectedCommand = Command::BugReport;
        });

    CLI::App* sw = app.add_subcommand("switch", "Switch between Tailgate identity profiles");
    sw->add_option("profile", result.Switch.Profile, "Profile name to switch to");
    sw->add_flag("--list", result.Switch.List, "List available Tailgate profiles");
    sw->add_flag("--json", result.Switch.Json, "Output JSON (with --list)");
    sw->callback(
        [&result]()
        {
            if (!result.Switch.List && result.Switch.Profile.empty())
            {
                throw CLI::ValidationError("specify a profile name or --list");
            }
            if (result.Switch.List && !result.Switch.Profile.empty())
            {
                throw CLI::ValidationError("--list cannot be combined with a profile name");
            }
            result.SelectedCommand = Command::Switch;
        });

    CLI::App* nc = app.add_subcommand("nc", "Connect to a port on a tailnet host via stdin/stdout");
    nc->add_option("--socks5-server",
                   result.Nc.Socks5Server,
                   "SOCKS5 proxy address (host:port); defaults to daemon listener if running");
    nc->add_option("host", result.Nc.Target, "Peer hostname, MagicDNS name, or Tailscale IP")
        ->required();
    nc->add_option("port", result.Nc.Port, "Destination TCP port (1..65535)")
        ->required()
        ->check(CLI::Range(1, 65535));
    nc->callback(
        [&result]()
        {
            if (result.Nc.Target.empty() || result.Nc.Port == 0)
            {
                throw CLI::ValidationError("nc requires <host> and <port>");
            }
            result.SelectedCommand = Command::Nc;
        });

    CLI::App* sshCmd = app.add_subcommand("ssh", "Connect to a Tailscale SSH peer");
    sshCmd->add_option("--socks5-server",
                       result.Ssh.Socks5Server,
                       "SOCKS5 proxy address (host:port); defaults to daemon listener if running");
    sshCmd->add_option("target", scratch.SshTargetRaw, "[user@]<host>")->required();
    sshCmd->add_option("command", scratch.SshCommandArgs, "Remote command to execute")
        ->expected(-1);
    sshCmd->callback(
        [&result, &scratch]()
        {
            const std::size_t at = scratch.SshTargetRaw.find('@');
            if (at != std::string::npos)
            {
                result.Ssh.Username = scratch.SshTargetRaw.substr(0, at);
                result.Ssh.Target = scratch.SshTargetRaw.substr(at + 1);
                if (result.Ssh.Username.empty() || result.Ssh.Target.empty())
                {
                    throw CLI::ValidationError("ssh target must be <host> or <user>@<host>");
                }
            }
            else
            {
                result.Ssh.Username.clear();
                result.Ssh.Target = scratch.SshTargetRaw;
            }
            if (result.Ssh.Target.empty())
            {
                throw CLI::ValidationError("ssh target must not be empty");
            }
            result.Ssh.Command.clear();
            for (const std::string& arg : scratch.SshCommandArgs)
            {
                if (!result.Ssh.Command.empty())
                {
                    result.Ssh.Command += ' ';
                }
                result.Ssh.Command += arg;
            }
            result.SelectedCommand = Command::Ssh;
        });
}

} // namespace

bool Arguments::IsDaemonBinaryName(std::string_view executablePath) noexcept
{
    const std::size_t slash = executablePath.find_last_of("/\\");
    const std::string_view base =
        slash == std::string_view::npos ? executablePath : executablePath.substr(slash + 1);
    return base == "tailscaled";
}

Arguments Arguments::Parse(const std::vector<std::string>& arguments, bool daemonBinary)
{
    Arguments result;
    if (const char* verbosity = std::getenv("TS_LOG_VERBOSITY"))
    {
        char* end = nullptr;
        const long value = std::strtol(verbosity, &end, 10);
        if (end != verbosity && *end == '\0' && value >= 0 && value <= 9)
        {
            result.Global.Verbosity = static_cast<int>(value);
        }
    }
    ParserScratch scratch;
    CLI::App app;
    Configure(app, result, scratch);

    std::vector<std::string> preprocessed;
    preprocessed.reserve(arguments.size() + 1);
    bool translatedTopFlag = false;
    bool hasSubcommandOrHelp = false;
    bool expectGlobalVal = false;
    for (const std::string& arg : arguments)
    {
        if (expectGlobalVal)
        {
            expectGlobalVal = false;
            preprocessed.push_back(arg);
            continue;
        }
        if (!hasSubcommandOrHelp && !translatedTopFlag)
        {
            if (arg == "--version")
            {
                preprocessed.emplace_back("version");
                translatedTopFlag = true;
                hasSubcommandOrHelp = true;
                continue;
            }
            if (arg == "--cleanup")
            {
                preprocessed.emplace_back("cleanup");
                translatedTopFlag = true;
                hasSubcommandOrHelp = true;
                continue;
            }
            if (arg == "-h" || arg == "--help")
            {
                hasSubcommandOrHelp = true;
            }
            else if (arg == "--statedir" || arg == "--rundir" || arg == "--socket" ||
                     arg == "--state" || arg == "--ca-bundle" || arg == "--udp-buffer-kb" ||
                     arg == "--tun" || arg == "--socks5-server" ||
                     arg == "--outbound-http-proxy-listen" || arg == "--port" ||
                     arg == "--verbose")
            {
                expectGlobalVal = true;
            }
            else if (!arg.starts_with('-'))
            {
                hasSubcommandOrHelp = true;
            }
        }
        preprocessed.push_back(arg);
    }
    if (daemonBinary && !hasSubcommandOrHelp && !expectGlobalVal)
    {
        preprocessed.emplace_back("daemon");
    }

    std::vector<std::string> storage{"tailgate"};
    bool seenSshSubcommand = false;
    bool sshExpectSocksValue = false;
    bool sshTargetSeen = false;
    bool sshInjectedDashDash = false;
    for (const std::string& argument : preprocessed)
    {
        if (seenSshSubcommand && !sshInjectedDashDash)
        {
            if (sshExpectSocksValue)
            {
                sshExpectSocksValue = false;
                storage.push_back(argument);
                continue;
            }
            if (argument == "--")
            {
                sshInjectedDashDash = true;
                storage.push_back(argument);
                continue;
            }
            if (!sshTargetSeen)
            {
                if (argument == "--socks5-server")
                {
                    sshExpectSocksValue = true;
                    storage.push_back(argument);
                    continue;
                }
                if (argument.starts_with("--") || (argument.size() > 1 && argument[0] == '-'))
                {
                    storage.push_back(argument);
                    continue;
                }
                sshTargetSeen = true;
                storage.push_back(argument);
                continue;
            }
            sshInjectedDashDash = true;
            storage.emplace_back("--");
            storage.push_back(argument);
            continue;
        }
        if (storage.size() == 1 || (!argument.starts_with('-') && storage.back().starts_with('-')))
        {
            // Check subcommand boundary lazily below
        }
        if (argument == "ssh" && !seenSshSubcommand)
        {
            bool onlyGlobalFlagsBefore = true;
            for (std::size_t idx = 1; idx < storage.size(); ++idx)
            {
                if (!storage[idx].starts_with('-'))
                {
                    onlyGlobalFlagsBefore = false;
                    break;
                }
            }
            if (onlyGlobalFlagsBefore)
            {
                seenSshSubcommand = true;
            }
        }
        if (argument == "--exit-node=" || argument == "--tailgate=" ||
            argument == "--login-server=" || argument == "--advertise-tags=" ||
            argument == "--advertise-routes=")
        {
            storage.emplace_back(argument.substr(0, argument.size() - 1));
            storage.emplace_back("");
        }
        else
        {
            storage.push_back(argument);
        }
    }
    std::vector<char*> argv;
    argv.reserve(storage.size());
    for (std::string& argument : storage)
    {
        argv.push_back(argument.data());
    }
    try
    {
        app.parse(static_cast<int>(argv.size()), argv.data());
        if (!scratch.TimeoutRaw.empty())
        {
            result.Up.TimeoutSeconds = ParseDurationSeconds(scratch.TimeoutRaw);
        }
        if (result.SelectedCommand == Command::Up || result.SelectedCommand == Command::Login ||
            result.SelectedCommand == Command::Daemon)
        {
            NormalizeTailgateUrl(result.Up.TailgateUrl);
        }
        else if (result.SelectedCommand == Command::Set && result.Set.TailgateUrl)
        {
            NormalizeTailgateUrl(*result.Set.TailgateUrl);
        }
    }
    catch (const CLI::ParseError& error)
    {
        if (error.get_exit_code() == 0)
        {
            result.SelectedCommand = Command::Help;
            const std::vector<CLI::App*> parsed = app.get_subcommands();
            result.HelpOutput = parsed.empty() ? app.help() : parsed.back()->help();
            return result;
        }
        throw ArgumentError(std::format("{}\n{}", app.help(), error.what()));
    }
    return result;
}

std::string Arguments::HelpText()
{
    Arguments result;
    ParserScratch scratch;
    CLI::App app;
    Configure(app, result, scratch);
    return app.help();
}

} // namespace tailgate::cli
