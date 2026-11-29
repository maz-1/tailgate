#include "LocalApiServer.h"

#include <array>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <format>
#include <stdexcept>
#include <string_view>

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include <tailgate/base/Logging.h>
#include <tailgate/base/Strings.h>

#include "DataplaneEvents.h"
#include "Lifecycle.h"

namespace tailgate::linux_frontend
{
namespace
{

constexpr int ListenBacklog = 16;
constexpr std::size_t MaxRequestBytes = 4096;
constexpr int ClientTimeoutMs = 1000;

void SetUnixPath(sockaddr_un& address, const std::string& path)
{
    if (path.size() >= sizeof(address.sun_path))
    {
        throw std::runtime_error("LocalAPI socket path is too long: " + path);
    }
    address.sun_family = AF_UNIX;
    std::copy(path.begin(), path.end(), address.sun_path);
    address.sun_path[path.size()] = '\0';
}

bool WriteAll(int fd, std::string_view data)
{
    std::size_t offset = 0;
    while (offset < data.size())
    {
        const ssize_t sent = send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);
        if (sent < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                pollfd descriptor{.fd = fd, .events = POLLOUT, .revents = 0};
                if (poll(&descriptor, 1, ClientTimeoutMs) <= 0)
                {
                    return false;
                }
                continue;
            }
            return false;
        }
        offset += static_cast<std::size_t>(sent);
    }
    return true;
}

std::string ReadHttpRequestHeader(int fd)
{
    std::string buffer;
    std::array<char, 1024> chunk{};
    while (buffer.size() < MaxRequestBytes)
    {
        const ssize_t received = recv(fd, chunk.data(), chunk.size(), 0);
        if (received > 0)
        {
            buffer.append(chunk.data(), static_cast<std::size_t>(received));
            if (buffer.find("\r\n\r\n") != std::string::npos ||
                buffer.find("\n\n") != std::string::npos)
            {
                break;
            }
            continue;
        }
        if (received == 0)
        {
            break;
        }
        if (errno == EINTR)
        {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK)
        {
            pollfd descriptor{.fd = fd, .events = POLLIN, .revents = 0};
            if (poll(&descriptor, 1, 100) <= 0)
            {
                break;
            }
            continue;
        }
        break;
    }
    return buffer;
}

std::string FormatHttpResponse(int statusCode,
                               std::string_view statusText,
                               std::string_view body,
                               std::string_view contentType = "application/json")
{
    return std::format(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: "
        "close\r\n\r\n{}",
        statusCode,
        statusText,
        contentType,
        body.size(),
        body);
}

struct HttpResponse
{
    int StatusCode = 0;
    std::string Body;
};

std::optional<HttpResponse> SendLocalApiRequest(std::string_view method, std::string_view path)
{
    const std::string socketPath = LocalApiSocketPath();
    if (socketPath.size() >= sizeof(sockaddr_un::sun_path))
    {
        return std::nullopt;
    }
    UniqueFd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (fd.Fd < 0)
    {
        return std::nullopt;
    }
    sockaddr_un address{};
    SetUnixPath(address, socketPath);
    if (connect(fd.Fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0)
    {
        return std::nullopt;
    }
    const std::string request =
        std::format("{} {} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n",
                    method,
                    path);
    if (!WriteAll(fd.Fd, request))
    {
        return std::nullopt;
    }

    std::string raw;
    std::array<char, 4096> chunk{};
    while (true)
    {
        pollfd descriptor{.fd = fd.Fd, .events = POLLIN, .revents = 0};
        const int ready = poll(&descriptor, 1, ClientTimeoutMs);
        if (ready <= 0)
        {
            break;
        }
        const ssize_t received = recv(fd.Fd, chunk.data(), chunk.size(), 0);
        if (received < 0 && errno == EINTR)
        {
            continue;
        }
        if (received <= 0)
        {
            break;
        }
        raw.append(chunk.data(), static_cast<std::size_t>(received));
    }

    const std::size_t headerEnd = raw.find("\r\n\r\n");
    if (headerEnd == std::string::npos)
    {
        return std::nullopt;
    }
    const std::size_t lineEnd = raw.find("\r\n");
    const std::string_view statusLine(raw.data(), lineEnd);
    const std::size_t firstSpace = statusLine.find(' ');
    if (firstSpace == std::string_view::npos)
    {
        return std::nullopt;
    }
    const std::string_view rest = statusLine.substr(firstSpace + 1);
    const std::size_t secondSpace = rest.find(' ');
    const std::string_view codeText =
        secondSpace == std::string_view::npos ? rest : rest.substr(0, secondSpace);
    int code = 0;
    for (char ch : codeText)
    {
        if (ch < '0' || ch > '9')
        {
            return std::nullopt;
        }
        code = code * 10 + (ch - '0');
    }
    return HttpResponse{.StatusCode = code, .Body = raw.substr(headerEnd + 4)};
}

[[nodiscard]] std::string UrlDecode(std::string_view input)
{
    std::string out;
    out.reserve(input.size());
    for (std::size_t i = 0; i < input.size(); ++i)
    {
        if (input[i] == '%' && i + 2 < input.size())
        {
            auto hexVal = [](char ch) -> int
            {
                if (ch >= '0' && ch <= '9')
                {
                    return ch - '0';
                }
                if (ch >= 'a' && ch <= 'f')
                {
                    return 10 + (ch - 'a');
                }
                if (ch >= 'A' && ch <= 'F')
                {
                    return 10 + (ch - 'A');
                }
                return -1;
            };
            const int hi = hexVal(input[i + 1]);
            const int lo = hexVal(input[i + 2]);
            if (hi >= 0 && lo >= 0)
            {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        else if (input[i] == '+')
        {
            out.push_back(' ');
            continue;
        }
        out.push_back(input[i]);
    }
    return out;
}

[[nodiscard]] std::string UrlEncode(std::string_view input)
{
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(input.size());
    for (unsigned char ch : input)
    {
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
            ch == '-' || ch == '_' || ch == '.' || ch == '~')
        {
            out.push_back(static_cast<char>(ch));
        }
        else
        {
            out.push_back('%');
            out.push_back(kHex[(ch >> 4) & 0xF]);
            out.push_back(kHex[ch & 0xF]);
        }
    }
    return out;
}

[[nodiscard]] std::string ExtractQueryParam(std::string_view target, std::string_view key)
{
    const std::size_t q = target.find('?');
    if (q == std::string_view::npos)
    {
        return {};
    }
    std::string_view query = target.substr(q + 1);
    while (!query.empty())
    {
        const std::size_t amp = query.find('&');
        const std::string_view part =
            amp == std::string_view::npos ? query : query.substr(0, amp);
        const std::size_t eq = part.find('=');
        if (eq != std::string_view::npos && part.substr(0, eq) == key)
        {
            return UrlDecode(part.substr(eq + 1));
        }
        if (amp == std::string_view::npos)
        {
            break;
        }
        query.remove_prefix(amp + 1);
    }
    return {};
}

[[nodiscard]] std::string StripEndpointPort(std::string_view input)
{
    input = tailgate::base::Trim(input);
    if (input.empty())
    {
        return {};
    }
    if (input.front() == '[')
    {
        const std::size_t close = input.find(']');
        if (close != std::string_view::npos)
        {
            return std::string(input.substr(1, close - 1));
        }
    }
    const std::size_t firstColon = input.find(':');
    const std::size_t lastColon = input.rfind(':');
    if (firstColon != std::string_view::npos && firstColon == lastColon)
    {
        return std::string(input.substr(0, firstColon));
    }
    return std::string(input);
}

[[nodiscard]] std::string StripCidrPrefix(std::string_view addr)
{
    const std::size_t slash = addr.find('/');
    return std::string(slash == std::string_view::npos ? addr : addr.substr(0, slash));
}

[[nodiscard]] bool AddressMatches(std::string_view candidate, std::string_view queryIp)
{
    return !candidate.empty() && StripCidrPrefix(candidate) == queryIp;
}

[[nodiscard]] PeerStatus BuildSelfWhoIsNode(const DaemonStatus& status)
{
    PeerStatus node;
    node.NodeId = status.NodeId;
    node.Address = status.Address;
    node.Addresses = status.Addresses;
    if (node.Addresses.empty() && !node.Address.empty())
    {
        node.Addresses.push_back(node.Address);
    }
    node.Hostname = status.Hostname;
    node.DnsName = status.DnsName;
    node.Owner = status.Owner;
    node.Key = status.Key;
    node.OperatingSystem = status.OperatingSystem;
    node.Relay = status.DerpCode;
    node.Online = status.Online;
    return node;
}

[[nodiscard]] nlohmann::json EncodePeerStatusJson(const PeerStatus& peer)
{
    nlohmann::json ips = peer.Addresses;
    if (ips.empty() && !peer.Address.empty())
    {
        ips.push_back(peer.Address);
    }
    return nlohmann::json{
        {"NodeId", peer.NodeId},
        {"TailscaleIP", peer.Address},
        {"TailscaleIPs", std::move(ips)},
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
    };
}

struct PeerTelemetrySummary
{
    std::size_t Total = 0;
    std::size_t Online = 0;
    std::size_t Active = 0;
    std::size_t Direct = 0;
    std::size_t Relayed = 0;
    std::uint64_t TxBytes = 0;
    std::uint64_t RxBytes = 0;
};

[[nodiscard]] PeerTelemetrySummary SummarizePeerTelemetry(const DaemonStatus& status) noexcept
{
    PeerTelemetrySummary summary;
    summary.Total = status.Peers.size();
    for (const PeerStatus& peer : status.Peers)
    {
        if (peer.Online)
        {
            ++summary.Online;
        }
        if (peer.Active)
        {
            ++summary.Active;
        }
        if (peer.Direct)
        {
            ++summary.Direct;
        }
        else if (!peer.Relay.empty())
        {
            ++summary.Relayed;
        }
        summary.TxBytes += peer.TxBytes;
        summary.RxBytes += peer.RxBytes;
    }
    return summary;
}

[[nodiscard]] std::uint64_t UptimeSecondsSince(std::chrono::steady_clock::time_point startedAt) noexcept
{
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - startedAt);
    return elapsed.count() > 0 ? static_cast<std::uint64_t>(elapsed.count()) : 0ULL;
}

[[nodiscard]] std::string FormatPrometheusMetrics(const DaemonStatus& status,
                                                  std::uint64_t uptimeSeconds)
{
    const PeerTelemetrySummary peers = SummarizePeerTelemetry(status);
    return std::format(
        "# HELP tailgate_up Whether the Tailgate node is online.\n"
        "# TYPE tailgate_up gauge\n"
        "tailgate_up {}\n"
        "# HELP tailgate_uptime_seconds Seconds since the LocalAPI server started.\n"
        "# TYPE tailgate_uptime_seconds gauge\n"
        "tailgate_uptime_seconds {}\n"
        "# HELP tailgate_peers_total Total known peers in netmap.\n"
        "# TYPE tailgate_peers_total gauge\n"
        "tailgate_peers_total {}\n"
        "# HELP tailgate_peers_online Online peers reported by control.\n"
        "# TYPE tailgate_peers_online gauge\n"
        "tailgate_peers_online {}\n"
        "# HELP tailgate_peers_active Peers with active WireGuard sessions.\n"
        "# TYPE tailgate_peers_active gauge\n"
        "tailgate_peers_active {}\n"
        "# HELP tailgate_peers_direct Peers currently reachable via direct UDP path.\n"
        "# TYPE tailgate_peers_direct gauge\n"
        "tailgate_peers_direct {}\n"
        "# HELP tailgate_peers_relayed Peers currently routed via DERP relay.\n"
        "# TYPE tailgate_peers_relayed gauge\n"
        "tailgate_peers_relayed {}\n"
        "# HELP tailgate_tx_bytes_total Total transmitted payload bytes across peers.\n"
        "# TYPE tailgate_tx_bytes_total counter\n"
        "tailgate_tx_bytes_total {}\n"
        "# HELP tailgate_rx_bytes_total Total received payload bytes across peers.\n"
        "# TYPE tailgate_rx_bytes_total counter\n"
        "tailgate_rx_bytes_total {}\n"
        "# HELP tailgate_state_durable_writes_total Durable state writes to statedir.\n"
        "# TYPE tailgate_state_durable_writes_total counter\n"
        "tailgate_state_durable_writes_total {}\n"
        "# HELP tailgate_state_volatile_writes_total Volatile runtime writes to rundir.\n"
        "# TYPE tailgate_state_volatile_writes_total counter\n"
        "tailgate_state_volatile_writes_total {}\n"
        "# HELP tailgate_mode_transitions_total Total dataplane mode transitions.\n"
        "# TYPE tailgate_mode_transitions_total counter\n"
        "tailgate_mode_transitions_total {}\n"
        "# HELP tailgate_mode_failures_total Total dataplane mode transition failures.\n"
        "# TYPE tailgate_mode_failures_total counter\n"
        "tailgate_mode_failures_total {}\n",
        status.Online ? 1 : 0,
        uptimeSeconds,
        peers.Total,
        peers.Online,
        peers.Active,
        peers.Direct,
        peers.Relayed,
        peers.TxBytes,
        peers.RxBytes,
        DurableWriteCount(),
        VolatileWriteCount(),
        status.ModeTransition,
        status.ModeFailure);
}

} // namespace

LocalApiServer::LocalApiServer(event::EventRegistry& events,
                               const DaemonStatus& status,
                               std::string socketPath)
    : m_status(status),
      m_socketPath(std::move(socketPath)),
      m_startedAt(std::chrono::steady_clock::now())
{
    const std::filesystem::path parent = std::filesystem::path(m_socketPath).parent_path();
    if (!parent.empty())
    {
        std::filesystem::create_directories(parent);
        std::filesystem::permissions(
            parent, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);
    }

    m_listener = UniqueFd(socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (m_listener.Fd < 0)
    {
        throw std::runtime_error("failed to create LocalAPI socket");
    }

    sockaddr_un address{};
    SetUnixPath(address, m_socketPath);
    unlink(m_socketPath.c_str());
    if (bind(m_listener.Fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0)
    {
        throw std::runtime_error(
            std::format("failed to bind LocalAPI socket {}: {}", m_socketPath, std::strerror(errno)));
    }
    if (chmod(m_socketPath.c_str(), 0600) != 0)
    {
        throw std::runtime_error("failed to set LocalAPI socket permissions: " +
                                 std::string(std::strerror(errno)));
    }
    if (listen(m_listener.Fd, ListenBacklog) != 0)
    {
        throw std::runtime_error("failed to listen on LocalAPI socket: " +
                                 std::string(std::strerror(errno)));
    }
    m_registration = events.Register(m_listener.Fd,
                                     event::EventInterest::Readable,
                                     DataplaneEvent(DataplaneEvent::Kind::LocalApi).Token());
}

LocalApiServer::~LocalApiServer()
{
    m_registration.Reset();
    m_listener.Reset();
    if (!m_socketPath.empty())
    {
        unlink(m_socketPath.c_str());
    }
}

const std::string& LocalApiServer::SocketPath() const noexcept
{
    return m_socketPath;
}

void LocalApiServer::ProcessEvent(const base::Event& event)
{
    if (event.Token != DataplaneEvent(DataplaneEvent::Kind::LocalApi).Token())
    {
        return;
    }
    while (true)
    {
        UniqueFd client(accept4(m_listener.Fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
        if (client.Fd < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                break;
            }
            base::Log(base::LogLevel::Warning,
                      "localapi",
                      std::format("accept failed: {}", std::strerror(errno)));
            break;
        }
        HandleClient(client.Fd);
    }
}

void LocalApiServer::HandleClient(int clientFd)
{
    const std::string request = ReadHttpRequestHeader(clientFd);
    const std::size_t lineEnd = request.find("\r\n");
    const std::string_view line(
        request.data(), lineEnd == std::string::npos ? request.find('\n') : lineEnd);
    const std::size_t firstSpace = line.find(' ');
    const std::size_t secondSpace =
        firstSpace == std::string_view::npos ? std::string_view::npos : line.find(' ', firstSpace + 1);
    if (firstSpace == std::string_view::npos || secondSpace == std::string_view::npos)
    {
        (void)WriteAll(clientFd,
                       FormatHttpResponse(400, "Bad Request", R"({"error":"bad request"})"));
        return;
    }
    const std::string_view method = line.substr(0, firstSpace);
    const std::string_view target = line.substr(firstSpace + 1, secondSpace - firstSpace - 1);
    const std::string_view path = target.substr(0, target.find('?'));

    if (method == "GET" && path == "/localapi/v0/status")
    {
        (void)WriteAll(clientFd, FormatHttpResponse(200, "OK", EncodeDaemonStatusJson(m_status)));
        return;
    }
    if (method == "GET" && path == "/localapi/v0/whois")
    {
        const std::string addr = StripEndpointPort(ExtractQueryParam(target, "addr"));
        if (addr.empty())
        {
            (void)WriteAll(clientFd,
                           FormatHttpResponse(400, "Bad Request", R"({"error":"missing addr"})"));
            return;
        }
        bool matchedSelf = AddressMatches(m_status.Address, addr);
        if (!matchedSelf)
        {
            for (const std::string& ip : m_status.Addresses)
            {
                if (AddressMatches(ip, addr))
                {
                    matchedSelf = true;
                    break;
                }
            }
        }
        if (matchedSelf)
        {
            const nlohmann::json payload = {
                {"Self", true},
                {"Node", EncodePeerStatusJson(BuildSelfWhoIsNode(m_status))},
            };
            (void)WriteAll(clientFd, FormatHttpResponse(200, "OK", payload.dump()));
            return;
        }
        for (const PeerStatus& peer : m_status.Peers)
        {
            bool matchedPeer = AddressMatches(peer.Address, addr);
            if (!matchedPeer)
            {
                for (const std::string& ip : peer.Addresses)
                {
                    if (AddressMatches(ip, addr))
                    {
                        matchedPeer = true;
                        break;
                    }
                }
            }
            if (matchedPeer)
            {
                const nlohmann::json payload = {
                    {"Self", false},
                    {"Node", EncodePeerStatusJson(peer)},
                };
                (void)WriteAll(clientFd, FormatHttpResponse(200, "OK", payload.dump()));
                return;
            }
        }
        (void)WriteAll(clientFd,
                       FormatHttpResponse(404, "Not Found", R"({"error":"node not found"})"));
        return;
    }
    if (method == "GET" && path == "/localapi/v0/health")
    {
        const PeerTelemetrySummary peers = SummarizePeerTelemetry(m_status);
        const std::string body = nlohmann::json({
                                                    {"online", m_status.Online},
                                                    {"backendState", m_status.BackendState},
                                                    {"pid", m_status.ProcessId},
                                                    {"error", m_status.Error},
                                                    {"uptimeSeconds", UptimeSecondsSince(m_startedAt)},
                                                    {"derpCode", m_status.DerpCode},
                                                    {"shieldsUp", m_status.ShieldsUp},
                                                    {"peerCount", peers.Total},
                                                    {"onlinePeers", peers.Online},
                                                    {"activePeers", peers.Active},
                                                    {"directPeers", peers.Direct},
                                                    {"relayedPeers", peers.Relayed},
                                                    {"txBytes", peers.TxBytes},
                                                    {"rxBytes", peers.RxBytes},
                                                    {"durableWrites", DurableWriteCount()},
                                                    {"volatileWrites", VolatileWriteCount()},
                                                })
                                     .dump();
        (void)WriteAll(clientFd,
                       m_status.Online ? FormatHttpResponse(200, "OK", body)
                                       : FormatHttpResponse(503, "Service Unavailable", body));
        return;
    }
    if (method == "GET" && path == "/localapi/v0/metrics")
    {
        (void)WriteAll(clientFd,
                       FormatHttpResponse(200,
                                          "OK",
                                          FormatPrometheusMetrics(m_status, UptimeSecondsSince(m_startedAt)),
                                          "text/plain; version=0.0.4; charset=utf-8"));
        return;
    }
    if (method == "POST" && path == "/localapi/v0/down")
    {
        (void)WriteAll(clientFd, FormatHttpResponse(200, "OK", R"({"stopping":true})"));
        Lifecycle::RequestStop();
        return;
    }
    if (method == "POST" && path == "/localapi/v0/reload")
    {
        (void)WriteAll(clientFd, FormatHttpResponse(200, "OK", R"({"reloading":true})"));
        Lifecycle::RequestReload();
        return;
    }
    (void)WriteAll(clientFd, FormatHttpResponse(404, "Not Found", R"({"error":"not found"})"));
}

std::optional<DaemonStatus> TryReadLocalApiStatus()
{
    const auto response = SendLocalApiRequest("GET", "/localapi/v0/status");
    if (!response || response->StatusCode != 200)
    {
        return std::nullopt;
    }
    return DecodeDaemonStatusJson(response->Body);
}

std::optional<LocalApiWhoIsResult> TryReadLocalApiWhoIs(std::string_view address)
{
    const auto response =
        SendLocalApiRequest("GET", "/localapi/v0/whois?addr=" + UrlEncode(address));
    if (!response || response->StatusCode != 200)
    {
        return std::nullopt;
    }
    const nlohmann::json json = nlohmann::json::parse(response->Body, nullptr, false);
    if (!json.is_object() || !json.contains("Node") || !json.at("Node").is_object())
    {
        return std::nullopt;
    }
    const nlohmann::json& peer = json.at("Node");
    LocalApiWhoIsResult result;
    result.Self = json.value("Self", false);
    result.Node = PeerStatus{.Address = peer.value("TailscaleIP", ""),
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
                             .NodeId = peer.value("NodeId", std::uint64_t{0}),
                             .DnsName = peer.value("DnsName", ""),
                             .Owner = peer.value("Owner", ""),
                             .Key = peer.value("Key", ""),
                             .Addresses = peer.value("TailscaleIPs", std::vector<std::string>{}),
                             .Capabilities =
                                 peer.value("Capabilities", std::vector<std::string>{})};
    if (result.Node.Addresses.empty() && !result.Node.Address.empty())
    {
        result.Node.Addresses.push_back(result.Node.Address);
    }
    if (result.Node.Address.empty() && !result.Node.Addresses.empty())
    {
        result.Node.Address = result.Node.Addresses.front();
    }
    return result;
}

std::optional<std::string> TryReadLocalApiHealthJson()
{
    const auto response = SendLocalApiRequest("GET", "/localapi/v0/health");
    if (!response || (response->StatusCode != 200 && response->StatusCode != 503))
    {
        return std::nullopt;
    }
    return response->Body;
}

std::optional<std::string> TryReadLocalApiMetrics()
{
    const auto response = SendLocalApiRequest("GET", "/localapi/v0/metrics");
    if (!response || response->StatusCode != 200)
    {
        return std::nullopt;
    }
    return response->Body;
}

bool TryRequestLocalApiDown()
{
    const auto response = SendLocalApiRequest("POST", "/localapi/v0/down");
    return response && response->StatusCode == 200;
}

bool TryRequestLocalApiReload()
{
    const auto response = SendLocalApiRequest("POST", "/localapi/v0/reload");
    return response && response->StatusCode == 200;
}

} // namespace tailgate::linux_frontend
