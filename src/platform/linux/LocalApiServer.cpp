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
                               std::string_view body)
{
    return std::format(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: "
        "close\r\n\r\n{}",
        statusCode,
        statusText,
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

} // namespace

LocalApiServer::LocalApiServer(event::EventRegistry& events,
                               const DaemonStatus& status,
                               std::string socketPath)
    : m_status(status), m_socketPath(std::move(socketPath))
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
    if (method == "GET" && path == "/localapi/v0/health")
    {
        const std::string body = nlohmann::json({
                                                    {"online", m_status.Online},
                                                    {"backendState", m_status.BackendState},
                                                    {"pid", m_status.ProcessId},
                                                    {"error", m_status.Error},
                                                })
                                     .dump();
        (void)WriteAll(clientFd,
                       m_status.Online ? FormatHttpResponse(200, "OK", body)
                                       : FormatHttpResponse(503, "Service Unavailable", body));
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
