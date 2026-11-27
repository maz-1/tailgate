#include "UserspaceProxyServer.h"

#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <format>
#include <span>
#include <stdexcept>
#include <utility>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <tailgate/base/Logging.h>
#include <tailgate/base/Strings.h>
#include <tailgate/net/IpAddress.h>
#include <tailgate/net/Ipv4Address.h>
#include <tailgate/net/proxy/HttpOutboundProxy.h>
#include <tailgate/net/proxy/Socks5.h>

namespace tailgate::linux_frontend
{
namespace
{

constexpr int ListenBacklog = 32;
constexpr int ClientReadTimeoutMs = 5000;
constexpr std::size_t RelayBufferSize = 8192;

UniqueFd OpenTcpListener(const UserspaceProxyListen& listenSpec, std::uint16_t& boundPort)
{
    const auto address = net::IpAddress::TryParse(listenSpec.Host);
    if (!address)
    {
        throw std::runtime_error("invalid proxy listen address: " + listenSpec.Host);
    }
    const bool isV6 = address->Family() == net::AddressFamily::Ipv6;
    UniqueFd fd(socket(isV6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (fd.Fd < 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    int reuse = 1;
    (void)setsockopt(fd.Fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    if (isV6)
    {
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(listenSpec.Port);
        const auto bytes = address->Bytes();
        std::memcpy(&addr.sin6_addr, bytes.data(), bytes.size());
        if (bind(fd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(fd.Fd, ListenBacklog) != 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        socklen_t addrLen = sizeof(addr);
        if (getsockname(fd.Fd, reinterpret_cast<sockaddr*>(&addr), &addrLen) == 0)
        {
            boundPort = ntohs(addr.sin6_port);
        }
    }
    else
    {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(listenSpec.Port);
        const auto bytes = address->Bytes();
        std::memcpy(&addr.sin_addr, bytes.data(), bytes.size());
        if (bind(fd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(fd.Fd, ListenBacklog) != 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        socklen_t addrLen = sizeof(addr);
        if (getsockname(fd.Fd, reinterpret_cast<sockaddr*>(&addr), &addrLen) == 0)
        {
            boundPort = ntohs(addr.sin_port);
        }
    }
    return fd;
}

UniqueFd DefaultDirectDial(const std::string& host, std::uint16_t port)
{
    const auto address = net::IpAddress::TryParse(host);
    if (!address)
    {
        return {};
    }
    const bool isV6 = address->Family() == net::AddressFamily::Ipv6;
    UniqueFd fd(socket(isV6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (fd.Fd < 0)
    {
        return {};
    }
    int rc = -1;
    if (isV6)
    {
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(port);
        const auto bytes = address->Bytes();
        std::memcpy(&addr.sin6_addr, bytes.data(), bytes.size());
        rc = connect(fd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    }
    else
    {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        const auto bytes = address->Bytes();
        std::memcpy(&addr.sin_addr, bytes.data(), bytes.size());
        rc = connect(fd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    }
    if (rc != 0)
    {
        return {};
    }
    return fd;
}

bool WriteAll(int fd, std::span<const std::uint8_t> data) noexcept
{
    std::size_t offset = 0;
    while (offset < data.size())
    {
        const ssize_t n =
            send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                pollfd pfd{.fd = fd, .events = POLLOUT, .revents = 0};
                if (poll(&pfd, 1, ClientReadTimeoutMs) <= 0)
                {
                    return false;
                }
                continue;
            }
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

bool WriteAllText(int fd, std::string_view text) noexcept
{
    return WriteAll(fd,
                    std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()),
                                                  text.size()));
}

bool ReadInto(int fd, std::vector<std::uint8_t>& buffer) noexcept
{
    pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
    if (poll(&pfd, 1, ClientReadTimeoutMs) <= 0 || (pfd.revents & POLLIN) == 0)
    {
        return false;
    }
    std::array<std::uint8_t, 2048> chunk{};
    const ssize_t n = recv(fd, chunk.data(), chunk.size(), 0);
    if (n <= 0)
    {
        return false;
    }
    buffer.insert(buffer.end(), chunk.begin(), chunk.begin() + n);
    return true;
}

void RelayBidirectional(int clientFd, int targetFd, const std::atomic<bool>& stopping) noexcept
{
    std::array<std::uint8_t, RelayBufferSize> scratch{};
    bool clientOpen = true;
    bool targetOpen = true;
    while (!stopping.load(std::memory_order_relaxed) && (clientOpen || targetOpen))
    {
        std::array<pollfd, 2> fds{};
        nfds_t count = 0;
        if (clientOpen)
        {
            fds[count++] = pollfd{.fd = clientFd, .events = POLLIN, .revents = 0};
        }
        if (targetOpen)
        {
            fds[count++] = pollfd{.fd = targetFd, .events = POLLIN, .revents = 0};
        }
        const int ready = poll(fds.data(), count, 250);
        if (ready < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            break;
        }
        if (ready == 0)
        {
            continue;
        }
        for (nfds_t idx = 0; idx < count; ++idx)
        {
            if ((fds[idx].revents & (POLLIN | POLLHUP | POLLERR)) == 0)
            {
                continue;
            }
            const int src = fds[idx].fd;
            const int dst = (src == clientFd) ? targetFd : clientFd;
            const ssize_t n = recv(src, scratch.data(), scratch.size(), 0);
            if (n <= 0)
            {
                if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
                {
                    continue;
                }
                if (src == clientFd)
                {
                    clientOpen = false;
                    (void)shutdown(targetFd, SHUT_WR);
                }
                else
                {
                    targetOpen = false;
                    (void)shutdown(clientFd, SHUT_WR);
                }
                continue;
            }
            if (!WriteAll(dst, std::span<const std::uint8_t>(scratch.data(), static_cast<std::size_t>(n))))
            {
                return;
            }
        }
    }
}

} // namespace

std::optional<UserspaceProxyListen> ParseProxyListenSpec(std::string_view spec)
{
    spec = tailgate::base::Trim(spec);
    if (spec.empty())
    {
        return std::nullopt;
    }
    std::string host = "127.0.0.1";
    std::string_view portView;
    if (spec.front() == '[')
    {
        const std::size_t close = spec.find(']');
        if (close == std::string_view::npos || close == 1 || close + 1 >= spec.size() ||
            spec[close + 1] != ':')
        {
            return std::nullopt;
        }
        host = std::string(spec.substr(1, close - 1));
        portView = spec.substr(close + 2);
    }
    else
    {
        const std::size_t colon = spec.rfind(':');
        if (colon == std::string_view::npos)
        {
            return std::nullopt;
        }
        if (colon > 0)
        {
            host = std::string(spec.substr(0, colon));
        }
        portView = spec.substr(colon + 1);
    }
    unsigned int port = 0;
    const auto [ptr, ec] = std::from_chars(portView.data(), portView.data() + portView.size(), port);
    if (ec != std::errc{} || ptr != portView.data() + portView.size() || port > 65535)
    {
        return std::nullopt;
    }
    if (!net::IpAddress::TryParse(host))
    {
        return std::nullopt;
    }
    return UserspaceProxyListen{.Host = std::move(host), .Port = static_cast<std::uint16_t>(port)};
}

UserspaceProxyServer::UserspaceProxyServer(std::string socks5ListenSpec,
                                           std::string httpProxyListenSpec,
                                           DialTargetFn dialer)
    : m_dialer(dialer ? std::move(dialer) : DialTargetFn(DefaultDirectDial))
{
    int wake[2]{-1, -1};
    if (pipe2(wake, O_CLOEXEC | O_NONBLOCK) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    m_wakePipeRead = UniqueFd(wake[0]);
    m_wakePipeWrite = UniqueFd(wake[1]);

    if (!socks5ListenSpec.empty())
    {
        const auto parsed = ParseProxyListenSpec(socks5ListenSpec);
        if (!parsed)
        {
            throw std::invalid_argument("invalid --socks5-server address: " + socks5ListenSpec);
        }
        Listener listener;
        listener.Fd = OpenTcpListener(*parsed, m_socks5Port);
        listener.Port = m_socks5Port;
        listener.IsHttp = false;
        m_listeners.push_back(std::move(listener));
    }
    if (!httpProxyListenSpec.empty())
    {
        const auto parsed = ParseProxyListenSpec(httpProxyListenSpec);
        if (!parsed)
        {
            throw std::invalid_argument("invalid --outbound-http-proxy-listen address: " +
                                        httpProxyListenSpec);
        }
        Listener listener;
        listener.Fd = OpenTcpListener(*parsed, m_httpProxyPort);
        listener.Port = m_httpProxyPort;
        listener.IsHttp = true;
        m_listeners.push_back(std::move(listener));
    }
    if (!m_listeners.empty())
    {
        m_worker = std::jthread([this]() { Run(); });
    }
}

UserspaceProxyServer::~UserspaceProxyServer()
{
    Stop();
}

std::uint16_t UserspaceProxyServer::Socks5Port() const noexcept
{
    return m_socks5Port;
}

std::uint16_t UserspaceProxyServer::HttpProxyPort() const noexcept
{
    return m_httpProxyPort;
}

void UserspaceProxyServer::Stop() noexcept
{
    const bool wasStopping = m_stopping.exchange(true);
    if (!wasStopping && m_wakePipeWrite.Fd >= 0)
    {
        const std::uint8_t byte = 1;
        if (write(m_wakePipeWrite.Fd, &byte, 1) < 0)
        {
        }
    }
    if (m_worker.joinable())
    {
        m_worker.join();
    }
    m_listeners.clear();
}

void UserspaceProxyServer::Run()
{
    while (!m_stopping.load(std::memory_order_relaxed))
    {
        std::vector<pollfd> fds;
        fds.reserve(1 + m_listeners.size());
        fds.push_back(pollfd{.fd = m_wakePipeRead.Fd, .events = POLLIN, .revents = 0});
        for (const Listener& listener : m_listeners)
        {
            fds.push_back(pollfd{.fd = listener.Fd.Fd, .events = POLLIN, .revents = 0});
        }
        const int ready = poll(fds.data(), fds.size(), -1);
        if (ready < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            break;
        }
        if ((fds[0].revents & POLLIN) != 0)
        {
            break;
        }
        for (std::size_t idx = 0; idx < m_listeners.size(); ++idx)
        {
            if ((fds[idx + 1].revents & POLLIN) == 0)
            {
                continue;
            }
            while (!m_stopping.load(std::memory_order_relaxed))
            {
                UniqueFd client(accept4(m_listeners[idx].Fd.Fd, nullptr, nullptr, SOCK_CLOEXEC));
                if (client.Fd < 0)
                {
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                    {
                        break;
                    }
                    break;
                }
                const bool isHttp = m_listeners[idx].IsHttp;
                std::thread([this, fd = std::move(client), isHttp]() mutable
                            { HandleClient(std::move(fd), isHttp); })
                    .detach();
            }
        }
    }
}

void UserspaceProxyServer::HandleClient(UniqueFd clientFd, bool isHttp) const
{
    std::vector<std::uint8_t> buffer;
    if (!isHttp)
    {
        net::proxy::Socks5GreetingResult greeting{};
        while (greeting.Status == net::proxy::Socks5ParseStatus::NeedsMore)
        {
            if (!ReadInto(clientFd.Fd, buffer))
            {
                return;
            }
            greeting = net::proxy::ParseSocks5Greeting(buffer);
        }
        if (greeting.Status != net::proxy::Socks5ParseStatus::Complete || !greeting.OffersNoAuth)
        {
            (void)WriteAll(
                clientFd.Fd,
                net::proxy::BuildSocks5MethodSelection(net::proxy::Socks5MethodNoAcceptable));
            return;
        }
        buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(greeting.ConsumedBytes));
        if (!WriteAll(clientFd.Fd,
                      net::proxy::BuildSocks5MethodSelection(net::proxy::Socks5MethodNoAuth)))
        {
            return;
        }

        net::proxy::Socks5ConnectResult connectReq{};
        while (connectReq.Status == net::proxy::Socks5ParseStatus::NeedsMore)
        {
            if (buffer.empty() && !ReadInto(clientFd.Fd, buffer))
            {
                return;
            }
            connectReq = net::proxy::ParseSocks5ConnectRequest(buffer);
            if (connectReq.Status == net::proxy::Socks5ParseStatus::NeedsMore &&
                !ReadInto(clientFd.Fd, buffer))
            {
                return;
            }
        }
        const net::IpAddress unspecified(net::Ipv4Address::FromOctets(0, 0, 0, 0));
        if (connectReq.Status != net::proxy::Socks5ParseStatus::Complete)
        {
            (void)WriteAll(
                clientFd.Fd,
                net::proxy::BuildSocks5Reply(net::proxy::Socks5ReplyCommandNotSupported, unspecified, 0));
            return;
        }
        buffer.erase(buffer.begin(),
                     buffer.begin() + static_cast<std::ptrdiff_t>(connectReq.ConsumedBytes));
        UniqueFd target = m_dialer(connectReq.TargetHost, connectReq.TargetPort);
        if (target.Fd < 0)
        {
            (void)WriteAll(
                clientFd.Fd,
                net::proxy::BuildSocks5Reply(net::proxy::Socks5ReplyHostUnreachable, unspecified, 0));
            return;
        }
        if (!WriteAll(
                clientFd.Fd,
                net::proxy::BuildSocks5Reply(net::proxy::Socks5ReplySucceeded, unspecified, 0)))
        {
            return;
        }
        if (!buffer.empty() && !WriteAll(target.Fd, buffer))
        {
            return;
        }
        RelayBidirectional(clientFd.Fd, target.Fd, m_stopping);
        return;
    }

    net::proxy::HttpProxyClientRequest req{};
    while (req.Status == net::proxy::HttpProxyParseStatus::NeedsMore)
    {
        if (!ReadInto(clientFd.Fd, buffer))
        {
            return;
        }
        req = net::proxy::ParseHttpProxyClientRequest(buffer);
    }
    if (req.Status != net::proxy::HttpProxyParseStatus::Complete)
    {
        (void)WriteAllText(clientFd.Fd, net::proxy::BuildHttpProxyError(400, "Bad Request"));
        return;
    }
    UniqueFd target = m_dialer(req.TargetHost, req.TargetPort);
    if (target.Fd < 0)
    {
        (void)WriteAllText(clientFd.Fd, net::proxy::BuildHttpProxyError(502, "Bad Gateway"));
        return;
    }
    buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(req.ConsumedBytes));
    if (req.IsConnect)
    {
        if (!WriteAllText(clientFd.Fd, net::proxy::BuildHttpProxyConnectOk()))
        {
            return;
        }
    }
    else
    {
        if (!WriteAllText(target.Fd, req.ForwardedHeaders))
        {
            return;
        }
    }
    if (!buffer.empty() && !WriteAll(target.Fd, buffer))
    {
        return;
    }
    RelayBidirectional(clientFd.Fd, target.Fd, m_stopping);
}

} // namespace tailgate::linux_frontend
