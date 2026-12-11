#include <tailgate/Application.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <format>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include <tailgate/base/Logging.h>
#include <tailgate/cli/Arguments.h>

namespace tailgate
{
namespace
{

std::string PeerDetail(const PeerStatus& peer)
{
    if (!peer.Active)
    {
        if (peer.ExitNodeOption)
        {
            return std::format("idle; offers exit node{}", peer.Online ? "" : "; offline");
        }
        return peer.Online ? (peer.TxBytes || peer.RxBytes ? "idle" : "-") : "offline";
    }

    std::string result = "active; ";
    if (peer.ExitNodeOption)
    {
        result += "offers exit node; ";
    }
    result += peer.Direct ? std::format("direct {}", peer.Endpoint)
                          : std::format("relay \"{}\"", peer.Relay);
    if (peer.TxBytes != 0 || peer.RxBytes != 0)
    {
        result += std::format(", tx {} rx {}", peer.TxBytes, peer.RxBytes);
    }
    return result;
}

std::string StripPrefix(std::string_view ip)
{
    const std::size_t slash = ip.find('/');
    return std::string(slash == std::string_view::npos ? ip : ip.substr(0, slash));
}

void PrintStatusJson(const Status& status, bool activeOnly)
{
    nlohmann::json peers = nlohmann::json::array();
    for (const PeerStatus& peer : status.Peers)
    {
        if (activeOnly && !peer.Active)
        {
            continue;
        }
        peers.push_back({
            {"TailscaleIP", StripPrefix(peer.Address)},
            {"HostName", peer.Hostname},
            {"OS", peer.OperatingSystem},
            {"Online", peer.Online},
            {"Active", peer.Active},
            {"CurAddr", peer.Endpoint},
            {"Relay", peer.Relay},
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
    nlohmann::json selfIps = nlohmann::json::array();
    for (const std::string& addr : status.Addresses)
    {
        const std::string clean = StripPrefix(addr);
        if (!clean.empty())
        {
            selfIps.push_back(clean);
        }
    }
    if (selfIps.empty() && !status.Address.empty())
    {
        selfIps.push_back(StripPrefix(status.Address));
    }

    // luci-app-tailscale reads `User[Self.UserID].DisplayName` to render its login link. The C++
    // backend has no numeric tailnet user id, so expose a stable synthetic id and map it to the
    // identity we do have. This keeps the unmodified LuCI view from dereferencing undefined.
    const std::string selfUserId = std::to_string(status.NodeId);
    nlohmann::json users = nlohmann::json::object();
    users[selfUserId] = {{"DisplayName", status.Owner.empty() ? status.Hostname : status.Owner},
                         {"LoginName", status.Owner}};

    std::cout << nlohmann::json(
                     {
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
                         {"MagicDNSSuffix", status.Domain},
                         {"CurrentTailnet", {{"Name", status.Domain}}},
                         {"Self",
                          {{"NodeId", status.NodeId},
                           {"UserID", selfUserId},
                           {"HostName", status.Hostname},
                           {"DnsName", status.DnsName},
                           {"TailscaleIPs", selfIps},
                           {"Online", status.Online},
                           {"Owner", status.Owner},
                           {"Key", status.Key},
                           {"OS", status.OperatingSystem},
                           {"OSVersion", status.OperatingSystemVersion}}},
                         {"AuthURL", status.AuthorizationUrl},
                         {"User", std::move(users)},
                         {"Peer", std::move(peers)},
                         {"Error", status.Error},
                     })
                     .dump(2)
              << "\n";
}

void PrintStatus(const Status& status, const cli::StatusOptions& options)
{
    if (options.Json)
    {
        PrintStatusJson(status, options.Active);
        return;
    }
    if (!status.Online)
    {
        std::cout << std::format("Tailgate is {}.\n",
                                 status.BackendState == "Stopped" ? "stopped" : "starting");
        if (!status.AuthorizationUrl.empty())
        {
            std::cout << std::format("{}{}\n",
                                     status.BackendState == "NeedsMachineAuth" ? "\nApprove at: "
                                                                               : "\nLog in at: ",
                                     status.AuthorizationUrl);
        }
        if (!status.Error.empty())
        {
            std::cout << std::format("# Health check:\n#     - {}\n", status.Error);
        }
        return;
    }

    std::size_t addressWidth = status.Address.size();
    std::size_t hostWidth = status.Hostname.size();
    std::size_t osWidth = status.OperatingSystem.size();
    for (const PeerStatus& peer : status.Peers)
    {
        addressWidth = std::max(addressWidth, peer.Address.size());
        hostWidth = std::max(hostWidth, peer.Hostname.size());
        osWidth = std::max(osWidth, peer.OperatingSystem.size());
    }
    const auto row = [&](const std::string& address,
                         const std::string& host,
                         const std::string& os,
                         const std::string& detail)
    {
        std::cout << std::format("{:<{}}{:<{}}{:<3}{:<{}}{}\n",
                                 address,
                                 addressWidth + 2,
                                 host,
                                 hostWidth + 2,
                                 "-",
                                 os,
                                 osWidth + 2,
                                 detail);
    };
    row(status.Address, status.Hostname, status.OperatingSystem, "-");
    for (const PeerStatus& peer : status.Peers)
    {
        if (!options.Active || peer.Active)
        {
            std::string detail = PeerDetail(peer);
            if (options.Verbose && peer.Protocol == PeerStatus::HybridProtocol)
            {
                detail += "; hybrid-pq";
            }
            row(peer.Address, peer.Hostname, peer.OperatingSystem, detail);
        }
    }
}

int RunPing(platform::IPlatformFrontend& frontend, const cli::PingOptions& options)
{
    bool receivedAny = false;
    for (int attempt = 1; options.Count == 0 || attempt <= options.Count; ++attempt)
    {
        const platform::PingResult result = frontend.PingOnce(options.Target,
                                                              options.TimeoutSeconds,
                                                              static_cast<std::uint16_t>(attempt),
                                                              options.Tsmp);
        if (result.Local)
        {
            std::cout << std::format("{} is local Tailscale IP\n", result.NodeAddress);
            return 0;
        }
        if (result.Responded)
        {
            receivedAny = true;
            const std::string via =
                options.Tsmp ? "TSMP"
                             : (result.Endpoint.empty() ? std::format("DERP({})", result.Relay)
                                                        : result.Endpoint);
            const std::string peerApiPort =
                result.PeerApiPort == 0 ? "" : std::format(", {}", result.PeerApiPort);
            std::cout << std::format("pong from {} ({}{}) via {} in {}ms\n",
                                     result.NodeName,
                                     result.NodeAddress,
                                     peerApiPort,
                                     via,
                                     result.LatencyMilliseconds);
            if (options.Tsmp || (options.UntilDirect && !result.Endpoint.empty()))
            {
                return 0;
            }
        }
        else
        {
            std::cout << std::format("timeout waiting for pong from {}\n", options.Target);
        }
        if (options.Count == 0 || attempt < options.Count)
        {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
    if (!receivedAny)
    {
        throw std::runtime_error("no reply");
    }
    if (options.UntilDirect)
    {
        throw std::runtime_error("direct connection not established");
    }
    return 0;
}

std::string AsciiLower(std::string_view input)
{
    std::string out(input);
    for (char& ch : out)
    {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

bool MatchesPeerNameOrIp(const PeerStatus& peer, std::string_view domain, std::string_view target)
{
    const std::string normalizedTarget = AsciiLower(
        target.ends_with('.') ? target.substr(0, target.size() - 1) : target);
    const auto matchesName = [&](std::string_view candidate)
    {
        if (candidate.empty())
        {
            return false;
        }
        const std::string normalized = AsciiLower(
            candidate.ends_with('.') ? candidate.substr(0, candidate.size() - 1) : candidate);
        if (normalized == normalizedTarget)
        {
            return true;
        }
        if (!domain.empty() &&
            std::format("{}.{}", normalized, AsciiLower(domain)) == normalizedTarget)
        {
            return true;
        }
        const std::size_t dot = normalized.find('.');
        return dot != std::string::npos && normalized.substr(0, dot) == normalizedTarget;
    };

    if (StripPrefix(peer.Address) == target || matchesName(peer.Hostname) ||
        matchesName(peer.DnsName))
    {
        return true;
    }
    for (const std::string& addr : peer.Addresses)
    {
        if (StripPrefix(addr) == target)
        {
            return true;
        }
    }
    return false;
}

int RunIp(platform::IPlatformFrontend& frontend, const cli::IpOptions& options)
{
    const Status status = frontend.ReadStatus();
    if (!status.Online && status.Address.empty() && status.Addresses.empty())
    {
        throw std::runtime_error("Tailgate is not running");
    }

    std::vector<std::string> candidates;
    if (options.Peer.empty())
    {
        candidates = status.Addresses;
        if (candidates.empty() && !status.Address.empty())
        {
            candidates.push_back(status.Address);
        }
    }
    else
    {
        for (const PeerStatus& peer : status.Peers)
        {
            if (MatchesPeerNameOrIp(peer, status.Domain, options.Peer))
            {
                candidates = peer.Addresses;
                if (candidates.empty() && !peer.Address.empty())
                {
                    candidates.push_back(peer.Address);
                }
                break;
            }
        }
        if (candidates.empty())
        {
            throw std::runtime_error("no matching peer found for " + options.Peer);
        }
    }

    std::vector<std::string> filtered;
    for (const std::string& raw : candidates)
    {
        const std::string clean = StripPrefix(raw);
        if (clean.empty())
        {
            continue;
        }
        const bool isV6 = clean.find(':') != std::string::npos;
        if (options.Four && isV6)
        {
            continue;
        }
        if (options.Six && !isV6)
        {
            continue;
        }
        if (std::ranges::find(filtered, clean) == filtered.end())
        {
            filtered.push_back(clean);
        }
    }
    if (filtered.empty())
    {
        throw std::runtime_error("no matching Tailscale IP address found");
    }
    if (options.One)
    {
        std::cout << filtered.front() << "\n";
        return 0;
    }
    for (const std::string& ip : filtered)
    {
        std::cout << ip << "\n";
    }
    return 0;
}

int RunWhoIs(platform::IPlatformFrontend& frontend, const cli::WhoIsOptions& options)
{
    const platform::WhoIsResult result = frontend.WhoIs(options.Target);
    if (!result.Found)
    {
        throw std::runtime_error("no node found for " + options.Target);
    }
    const PeerStatus& node = result.Node;
    std::vector<std::string> ips = node.Addresses;
    if (ips.empty() && !node.Address.empty())
    {
        ips.push_back(node.Address);
    }

    if (options.Json)
    {
        std::cout << nlohmann::json(
                         {
                             {"Self", result.Self},
                             {"Node",
                              {
                                  {"NodeId", node.NodeId},
                                  {"TailscaleIPs", ips},
                                  {"HostName", node.Hostname},
                                  {"DnsName", node.DnsName},
                                  {"Owner", node.Owner},
                                  {"Key", node.Key},
                                  {"Capabilities", node.Capabilities},
                                  {"OS", node.OperatingSystem},
                                  {"Online", node.Online},
                                  {"CurAddr", node.Endpoint},
                                  {"Relay", node.Relay},
                              }},
                         })
                         .dump(2)
                  << "\n";
        return 0;
    }

    const std::string displayName = node.DnsName.empty() ? node.Hostname : node.DnsName;
    std::cout << std::format("Name:          {}\n", displayName);
    if (node.NodeId != 0)
    {
        std::cout << std::format("ID:            {}\n", node.NodeId);
    }
    if (!ips.empty())
    {
        std::cout << "Tailscale IPs:\n";
        for (const std::string& ip : ips)
        {
            std::cout << std::format("               {}\n", ip);
        }
    }
    if (!node.Owner.empty())
    {
        std::cout << std::format("User:          {}\n", node.Owner);
    }
    if (!node.Key.empty())
    {
        std::cout << std::format("Key:           {}\n", node.Key);
    }
    if (!node.Capabilities.empty())
    {
        std::cout << "Capabilities:\n";
        for (const std::string& cap : node.Capabilities)
        {
            std::cout << std::format("               {}\n", cap);
        }
    }
    return 0;
}

int RunNetcheck(platform::IPlatformFrontend& frontend, const cli::NetcheckOptions& options)
{
    const platform::NetcheckReport report = frontend.Netcheck(options.Verbose);
    if (options.Json)
    {
        nlohmann::json regionLatency = nlohmann::json::object();
        for (const platform::DerpLatencyReport& derp : report.DerpLatencies)
        {
            if (derp.Reachable)
            {
                const std::string key =
                    !derp.RegionCode.empty() ? derp.RegionCode : derp.Host;
                regionLatency[key] = derp.LatencyMs;
            }
        }
        nlohmann::json payload = {
            {"UDP", report.Udp},
            {"IPv4", report.Ipv4},
            {"IPv6", report.Ipv6},
            {"IPv4CanSend", report.Ipv4CanSend},
            {"IPv6CanSend", report.Ipv6CanSend},
            {"GlobalV4", report.GlobalV4},
            {"GlobalV6", report.GlobalV6},
            {"PreferredDERP", report.PreferredDerp},
            {"PreferredDERPCode", report.PreferredDerpCode},
            {"RegionLatency", std::move(regionLatency)},
        };
        if (report.MappingVariesByDestIp.has_value())
        {
            payload["MappingVariesByDestIP"] = *report.MappingVariesByDestIp;
        }
        else
        {
            payload["MappingVariesByDestIP"] = nullptr;
        }
        std::cout << payload.dump(2) << "\n";
        return 0;
    }

    std::cout << "\nReport:\n";
    std::cout << std::format("\t* UDP: {}\n", report.Udp ? "true" : "false");
    std::cout << std::format("\t* IPv4: {}{}\n",
                             report.Ipv4 ? "yes" : "no",
                             report.GlobalV4.empty() ? "" : std::format(", {}", report.GlobalV4));
    std::cout << std::format("\t* IPv6: {}{}\n",
                             report.Ipv6 ? "yes" : "no",
                             report.GlobalV6.empty() ? "" : std::format(", {}", report.GlobalV6));
    std::cout << std::format(
        "\t* MappingVariesByDestIP: {}\n",
        report.MappingVariesByDestIp.has_value()
            ? (*report.MappingVariesByDestIp ? "true" : "false")
            : "unknown");
    if (!report.PreferredDerpCode.empty())
    {
        std::cout << std::format("\t* Nearest DERP: {}\n", report.PreferredDerpCode);
    }
    if (!report.DerpLatencies.empty())
    {
        std::cout << "\t* DERP latency:\n";
        for (const platform::DerpLatencyReport& derp : report.DerpLatencies)
        {
            const std::string label = derp.RegionCode.empty() ? derp.Host : derp.RegionCode;
            if (derp.Reachable)
            {
                std::cout << std::format(
                    "\t\t- {:>4}: {}ms ({})\n", label, derp.LatencyMs, derp.Host);
            }
            else if (options.Verbose)
            {
                std::cout << std::format("\t\t- {:>4}: unreachable ({})\n", label, derp.Host);
            }
        }
    }
    return 0;
}

int RunHealth(platform::IPlatformFrontend& frontend, const cli::HealthOptions& options)
{
    const std::optional<std::string> healthJson = frontend.ReadHealthJson();
    if (!healthJson)
    {
        throw std::runtime_error("cannot reach Tailgate daemon LocalAPI health endpoint");
    }
    const nlohmann::json parsed = nlohmann::json::parse(*healthJson, nullptr, false);
    if (!parsed.is_object())
    {
        throw std::runtime_error("invalid LocalAPI health JSON payload");
    }
    const bool online = parsed.value("online", false);
    if (options.Json)
    {
        std::cout << parsed.dump(2) << "\n";
        return online ? 0 : 1;
    }
    std::cout << std::format(
        "{} state={} uptime={}s peers={}/{} (direct={}, relayed={}) durable_writes={} "
        "volatile_writes={}\n",
        online ? "healthy" : "unhealthy",
        parsed.value("backendState", "Unknown"),
        parsed.value("uptimeSeconds", std::uint64_t{0}),
        parsed.value("onlinePeers", std::size_t{0}),
        parsed.value("peerCount", std::size_t{0}),
        parsed.value("directPeers", std::size_t{0}),
        parsed.value("relayedPeers", std::size_t{0}),
        parsed.value("durableWrites", std::uint64_t{0}),
        parsed.value("volatileWrites", std::uint64_t{0}));
    return online ? 0 : 1;
}

int RunMetrics(platform::IPlatformFrontend& frontend)
{
    const std::optional<std::string> metricsText = frontend.ReadMetrics();
    if (!metricsText)
    {
        throw std::runtime_error("cannot reach Tailgate daemon LocalAPI metrics endpoint");
    }
    std::cout << *metricsText;
    if (!metricsText->empty() && metricsText->back() != '\n')
    {
        std::cout << '\n';
    }
    return 0;
}

nlohmann::json BuildFeaturesJson()
{
    return nlohmann::json{
        {"netstack", static_cast<bool>(TAILGATE_HAS_NETSTACK)},
        {"userspaceNet", static_cast<bool>(TAILGATE_ENABLE_USERSPACE_NET)},
        {"ssh", static_cast<bool>(TAILGATE_ENABLE_SSH)},
        {"serve", static_cast<bool>(TAILGATE_ENABLE_SERVE)},
        {"funnel", static_cast<bool>(TAILGATE_ENABLE_FUNNEL)},
        {"hosted", static_cast<bool>(TAILGATE_ENABLE_HOSTED)},
        {"taildrive", static_cast<bool>(TAILGATE_ENABLE_TAILDRIVE)},
        {"qr", static_cast<bool>(TAILGATE_ENABLE_QR)},
        {"zstd", static_cast<bool>(TAILGATE_ENABLE_ZSTD)},
        {"embeddedCaBundle", static_cast<bool>(TAILGATE_EMBED_CA_BUNDLE)},
    };
}

std::string EnabledFeatureSummary()
{
    std::vector<std::string_view> flags;
    if (TAILGATE_HAS_NETSTACK)
    {
        flags.push_back("netstack");
    }
    if (TAILGATE_ENABLE_USERSPACE_NET)
    {
        flags.push_back("userspace-net");
    }
    if (TAILGATE_ENABLE_SSH)
    {
        flags.push_back("ssh");
    }
    if (TAILGATE_ENABLE_SERVE)
    {
        flags.push_back("serve");
    }
    if (TAILGATE_ENABLE_FUNNEL)
    {
        flags.push_back("funnel");
    }
    if (TAILGATE_ENABLE_HOSTED)
    {
        flags.push_back("hosted");
    }
    if (TAILGATE_ENABLE_TAILDRIVE)
    {
        flags.push_back("taildrive");
    }
    if (TAILGATE_ENABLE_QR)
    {
        flags.push_back("qr");
    }
    if (TAILGATE_ENABLE_ZSTD)
    {
        flags.push_back("zstd");
    }
    std::string joined;
    for (std::string_view flag : flags)
    {
        if (!joined.empty())
        {
            joined += ',';
        }
        joined.append(flag);
    }
    return joined.empty() ? std::string("minimal") : joined;
}

int RunVersion(platform::IPlatformFrontend& frontend, const cli::VersionOptions& options)
{
    std::optional<Status> daemonStatus;
    try
    {
        const Status status = frontend.ReadStatus();
        if (!status.BackendState.empty() && status.BackendState != "Stopped")
        {
            daemonStatus = status;
        }
    }
    catch (const std::exception&)
    {
    }
    if (options.Json)
    {
        nlohmann::json payload = {
            {"version", TAILGATE_PROJECT_VERSION},
            {"features", BuildFeaturesJson()},
        };
        if (daemonStatus)
        {
            payload["daemon"] = {
                {"backendState", daemonStatus->BackendState},
                {"online", daemonStatus->Online},
                {"pid", daemonStatus->ProcessId},
                {"clientVersion", daemonStatus->ClientVersion},
            };
        }
        std::cout << payload.dump(2) << "\n";
        return 0;
    }
    std::cout << std::format(
        "tailgate {} features=[{}]\n", TAILGATE_PROJECT_VERSION, EnabledFeatureSummary());
    if (daemonStatus)
    {
        std::cout << std::format("daemon: state={} online={} pid={}\n",
                                 daemonStatus->BackendState,
                                 daemonStatus->Online ? "true" : "false",
                                 daemonStatus->ProcessId);
    }
    return 0;
}

int RunExitNodeList(platform::IPlatformFrontend& frontend, const cli::ExitNodeListOptions& options)
{
    const Status status = frontend.ReadStatus();
    std::vector<PeerStatus> exitNodes;
    for (const PeerStatus& peer : status.Peers)
    {
        if (peer.ExitNodeOption)
        {
            exitNodes.push_back(peer);
        }
    }
    if (options.Json)
    {
        nlohmann::json list = nlohmann::json::array();
        for (const PeerStatus& peer : exitNodes)
        {
            list.push_back({
                {"TailscaleIP", peer.Address},
                {"TailscaleIPs", peer.Addresses},
                {"HostName", peer.Hostname},
                {"DnsName", peer.DnsName},
                {"Online", peer.Online},
                {"Relay", peer.Relay},
                {"CurAddr", peer.Endpoint},
            });
        }
        std::cout << list.dump(2) << "\n";
        return 0;
    }
    if (exitNodes.empty())
    {
        std::cout << "No exit nodes available on this tailnet.\n";
        return 0;
    }
    for (const PeerStatus& peer : exitNodes)
    {
        const std::string name = peer.DnsName.empty() ? peer.Hostname : peer.DnsName;
        const std::string path =
            !peer.Endpoint.empty() ? peer.Endpoint
                                   : (peer.Relay.empty() ? "-" : std::format("relay \"{}\"", peer.Relay));
        std::cout << std::format("{:<18} {:<32} {:<8} {}\n",
                                 peer.Address,
                                 name,
                                 peer.Online ? "online" : "offline",
                                 path);
    }
    return 0;
}

int RunBugReport(platform::IPlatformFrontend& frontend)
{
    std::cout << std::format("tailgate_version: {}\n", TAILGATE_PROJECT_VERSION);
    std::cout << std::format("build_features: {}\n", EnabledFeatureSummary());
    try
    {
        const Status status = frontend.ReadStatus();
        std::size_t onlinePeers = 0;
        std::size_t exitNodes = 0;
        for (const PeerStatus& peer : status.Peers)
        {
            if (peer.Online)
            {
                ++onlinePeers;
            }
            if (peer.ExitNodeOption)
            {
                ++exitNodes;
            }
        }
        std::cout << std::format("backend_state: {} online={}\n",
                                 status.BackendState,
                                 status.Online ? "true" : "false");
        std::cout << std::format(
            "mode: desired={} effective={} transitions={} failures={} shields_up={}\n",
            status.DesiredMode.empty() ? "-" : status.DesiredMode,
            status.EffectiveMode.empty() ? "-" : status.EffectiveMode,
            status.ModeTransition,
            status.ModeFailure,
            status.ShieldsUp ? "true" : "false");
        std::cout << std::format("peers: total={} online={} exit_nodes={}\n",
                                 status.Peers.size(),
                                 onlinePeers,
                                 exitNodes);
        if (!status.Error.empty())
        {
            std::cout << std::format("last_error: {}\n", status.Error);
        }
    }
    catch (const std::exception& error)
    {
        std::cout << std::format("status_error: {}\n", error.what());
    }

    if (const std::optional<std::string> healthJson = frontend.ReadHealthJson())
    {
        const nlohmann::json health = nlohmann::json::parse(*healthJson, nullptr, false);
        if (health.is_object())
        {
            std::cout << std::format("localapi_health: uptime={}s durable_writes={} "
                                     "volatile_writes={} direct_peers={} relayed_peers={}\n",
                                     health.value("uptimeSeconds", std::uint64_t{0}),
                                     health.value("durableWrites", std::uint64_t{0}),
                                     health.value("volatileWrites", std::uint64_t{0}),
                                     health.value("directPeers", std::size_t{0}),
                                     health.value("relayedPeers", std::size_t{0}));
        }
    }
    else
    {
        std::cout << "localapi_health: unreachable\n";
    }
    return 0;
}

int RunSwitch(platform::IPlatformFrontend& frontend, const cli::SwitchOptions& options)
{
    if (options.List)
    {
        const std::string active = frontend.ActiveProfile();
        const std::vector<std::string> profiles = frontend.ListProfiles();
        if (options.Json)
        {
            std::cout << nlohmann::json({{"active", active}, {"profiles", profiles}}).dump(2)
                      << "\n";
            return 0;
        }
        for (const std::string& profile : profiles)
        {
            std::cout << std::format("{} {}\n", profile == active ? '*' : ' ', profile);
        }
        return 0;
    }
    const int rc = frontend.SwitchProfile(options.Profile);
    if (rc == 0)
    {
        std::cout << std::format("Switched active Tailgate profile to '{}'.\n", options.Profile);
    }
    return rc;
}

} // namespace

int RunApplication(int argc, char** argv, platform::IPlatformFrontend& frontend)
{
    try
    {
        const bool daemonBinary =
            argc > 0 && argv[0] != nullptr && cli::Arguments::IsDaemonBinaryName(argv[0]);
        std::vector<std::string> rawArguments;
        for (int index = 1; index < argc; ++index)
        {
            rawArguments.emplace_back(argv[index]);
        }
        if (rawArguments.empty() && !daemonBinary)
        {
            std::cout << cli::Arguments::HelpText();
            return 0;
        }

        const cli::Arguments arguments = cli::Arguments::Parse(rawArguments, daemonBinary);
        if (arguments.SelectedCommand != cli::Command::Help)
        {
            // Go's logtail writes level 0 always, [v1] at --verbose>=1 and [v2] at --verbose>=2.
            const tailgate::base::LogLevel minimum = arguments.Global.Verbosity >= 2
                                                         ? tailgate::base::LogLevel::Trace
                                                         : arguments.Global.Verbosity == 1
                                                             ? tailgate::base::LogLevel::Debug
                                                             : tailgate::base::LogLevel::Info;
            tailgate::base::SetMinimumLogLevel(minimum);
            frontend.Configure(arguments.Global);
        }
        switch (arguments.SelectedCommand)
        {
        case cli::Command::Up:
        {
            const platform::UpResult result = frontend.Up(arguments.Up);
            if (!result.Ready)
            {
                std::cout << "Tailgate is starting in the background; run 'tailgate status'.\n";
            }
            return 0;
        }
        case cli::Command::Login:
            return frontend.Login(arguments.Up);
        case cli::Command::Daemon:
            return frontend.Daemon(arguments.Up);
        case cli::Command::Cleanup:
            return frontend.Cleanup();
        case cli::Command::Down:
            return frontend.Down();
        case cli::Command::Logout:
            return frontend.Logout();
        case cli::Command::Status:
        {
            const Status status = frontend.ReadStatus();
            PrintStatus(status, arguments.Status);
            if (arguments.Status.Json && status.ProcessId > 0)
            {
                return 0;
            }
            return status.Online ? 0 : 1;
        }
        case cli::Command::Ping:
            return RunPing(frontend, arguments.Ping);
        case cli::Command::Set:
            return frontend.Set(arguments.Set);
        case cli::Command::Funnel:
            return frontend.Funnel(arguments.Funnel);
        case cli::Command::Serve:
            return frontend.Serve(arguments.Serve);
        case cli::Command::Expose:
            return frontend.Expose(arguments.Expose);
        case cli::Command::Cert:
            return frontend.Cert(arguments.Cert);
        case cli::Command::Ip:
            return RunIp(frontend, arguments.Ip);
        case cli::Command::WhoIs:
            return RunWhoIs(frontend, arguments.WhoIs);
        case cli::Command::Netcheck:
            return RunNetcheck(frontend, arguments.Netcheck);
        case cli::Command::Health:
            return RunHealth(frontend, arguments.Health);
        case cli::Command::Metrics:
            return RunMetrics(frontend);
        case cli::Command::Version:
            return RunVersion(frontend, arguments.Version);
        case cli::Command::ExitNodeList:
            return RunExitNodeList(frontend, arguments.ExitNodeList);
        case cli::Command::BugReport:
            return RunBugReport(frontend);
        case cli::Command::Switch:
            return RunSwitch(frontend, arguments.Switch);
        case cli::Command::Nc:
            return frontend.Nc(arguments.Nc);
        case cli::Command::Ssh:
            return frontend.Ssh(arguments.Ssh);
        case cli::Command::Help:
            std::cout << (arguments.HelpOutput.empty() ? cli::Arguments::HelpText()
                                                       : arguments.HelpOutput);
            return 0;
        }
    }
    catch (const cli::ArgumentError& error)
    {
        std::cerr << error.what() << "\n";
        return 2;
    }
    catch (const std::exception& error)
    {
        std::cerr << std::format("tailgate: {}\n", error.what());
        return 1;
    }
    return 0;
}

int RunSwitch(platform::IPlatformFrontend& frontend, const cli::SwitchOptions& options)
{
    if (options.List)
    {
        const std::string active = frontend.ActiveProfile();
        const std::vector<std::string> profiles = frontend.ListProfiles();
        if (options.Json)
        {
            std::cout << nlohmann::json({{"active", active}, {"profiles", profiles}}).dump(2)
                      << "\n";
            return 0;
        }
        for (const std::string& profile : profiles)
        {
            std::cout << std::format("{} {}\n", profile == active ? '*' : ' ', profile);
        }
        return 0;
    }
    const int rc = frontend.SwitchProfile(options.Profile);
    if (rc == 0)
    {
        std::cout << std::format("Switched active Tailgate profile to '{}'.\n", options.Profile);
    }
    return rc;
}

} // namespace tailgate
