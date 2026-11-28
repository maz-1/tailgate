#include "PeerDialer.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <format>
#include <span>
#include <stdexcept>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <tailgate/base/Strings.h>
#include <tailgate/net/IpAddress.h>
#include <tailgate/net/proxy/Socks5.h>

#include "impl/TcpResolver.h"

namespace tailgate::linux_frontend
{
namespace
{

constexpr int ProxyHandshakeTimeoutMs = 10000;

[[nodiscard]] std::string StripIpv6Brackets(std::string_view value)
{
    value = base::Trim(value);
    if (value.starts_with('[') && value.ends_with(']') && value.size() > 2)
    {
        value = value.substr(1, value.size() - 2);
    }
    return std::string(value);
}

[[nodiscard]] bool WriteAllFd(int fd, std::span<const std::uint8_t> data, bool isSocket) noexcept
{
    std::size_t offset = 0;
    while (offset < data.size())
    {
        const ssize_t n = isSocket ? send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL)
                                   : write(fd, data.data() + offset, data.size() - offset);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                pollfd pfd{.fd = fd, .events = POLLOUT, .revents = 0};
                if (poll(&pfd, 1, 5000) <= 0)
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

[[nodiscard]] UniqueFd ConnectSockaddr(const sockaddr* address, socklen_t len, int timeoutMs)
{
    UniqueFd fd(socket(address->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (fd.Fd < 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    if (connect(fd.Fd, address, len) != 0)
    {
        if (errno != EINPROGRESS)
        {
            throw std::system_error(errno, std::generic_category());
        }
        pollfd pfd{.fd = fd.Fd, .events = POLLOUT, .revents = 0};
        const int ready = poll(&pfd, 1, timeoutMs);
        if (ready == 0)
        {
            throw std::runtime_error("TCP connect timed out");
        }
        if (ready < 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        int soError = 0;
        socklen_t errLen = sizeof(soError);
        if (getsockopt(fd.Fd, SOL_SOCKET, SO_ERROR, &soError, &errLen) != 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        if (soError != 0)
        {
            throw std::system_error(soError, std::generic_category());
        }
    }
    const int flags = fcntl(fd.Fd, F_GETFL, 0);
    if (flags >= 0)
    {
        (void)fcntl(fd.Fd, F_SETFL, flags & ~O_NONBLOCK);
    }
    return fd;
}

void PerformSocks5Connect(int fd, std::string_view targetHost, std::uint16_t port, int timeoutMs)
{
    const std::vector<std::uint8_t> greeting = net::proxy::BuildSocks5Greeting();
    if (!WriteAllFd(fd, greeting, true))
    {
        throw std::runtime_error("failed to send SOCKS5 greeting");
    }
    std::vector<std::uint8_t> buffer;
    std::array<std::uint8_t, 512> chunk{};
    while (true)
    {
        pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
        if (poll(&pfd, 1, timeoutMs) <= 0)
        {
            throw std::runtime_error("SOCKS5 authentication negotiation timed out");
        }
        const ssize_t n = recv(fd, chunk.data(), chunk.size(), 0);
        if (n <= 0)
        {
            throw std::runtime_error("SOCKS5 proxy closed connection during greeting");
        }
        buffer.insert(buffer.end(), chunk.data(), chunk.data() + n);
        const auto selection = net::proxy::ParseSocks5MethodSelection(buffer);
        if (selection.Status == net::proxy::Socks5ParseStatus::Invalid)
        {
            throw std::runtime_error("invalid SOCKS5 authentication reply");
        }
        if (selection.Status == net::proxy::Socks5ParseStatus::Complete)
        {
            if (selection.SelectedMethod != net::proxy::Socks5MethodNoAuth)
            {
                throw std::runtime_error("SOCKS5 proxy requires unsupported authentication");
            }
            buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(selection.ConsumedBytes));
            break;
        }
    }

    const std::vector<std::uint8_t> connectReq =
        net::proxy::BuildSocks5ConnectRequest(targetHost, port);
    if (!WriteAllFd(fd, connectReq, true))
    {
        throw std::runtime_error("failed to send SOCKS5 CONNECT request");
    }
    while (true)
    {
        const auto reply = net::proxy::ParseSocks5Reply(buffer);
        if (reply.Status == net::proxy::Socks5ParseStatus::Invalid)
        {
            throw std::runtime_error("invalid SOCKS5 CONNECT reply");
        }
        if (reply.Status == net::proxy::Socks5ParseStatus::Complete)
        {
            if (reply.ReplyCode != net::proxy::Socks5ReplySucceeded)
            {
                throw std::runtime_error(
                    std::format("SOCKS5 CONNECT failed with code {}", reply.ReplyCode));
            }
            return;
        }
        pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
        if (poll(&pfd, 1, timeoutMs) <= 0)
        {
            throw std::runtime_error("SOCKS5 CONNECT timed out");
        }
        const ssize_t n = recv(fd, chunk.data(), chunk.size(), 0);
        if (n <= 0)
        {
            throw std::runtime_error("SOCKS5 proxy closed connection during CONNECT");
        }
        buffer.insert(buffer.end(), chunk.data(), chunk.data() + n);
    }
}

} // namespace

std::optional<std::string> ResolveTailnetPeerAddress(const tailgate::Status& status,
                                                     std::string_view target)
{
    const std::string normalizedTarget = base::ToLower(
        target.ends_with('.') ? target.substr(0, target.size() - 1) : target);
    const auto matchesName = [&](std::string_view candidate)
    {
        if (candidate.empty())
        {
            return false;
        }
        const std::string normalized = base::ToLower(
            candidate.ends_with('.') ? candidate.substr(0, candidate.size() - 1) : candidate);
        if (normalized == normalizedTarget)
        {
            return true;
        }
        if (!status.Domain.empty() &&
            std::format("{}.{}", normalized, base::ToLower(status.Domain)) == normalizedTarget)
        {
            return true;
        }
        const std::size_t dot = normalized.find('.');
        return dot != std::string::npos && normalized.substr(0, dot) == normalizedTarget;
    };

    const auto primaryOrFirst = [](const std::string& primary, const std::vector<std::string>& all)
        -> std::optional<std::string>
    {
        if (!primary.empty())
        {
            return primary;
        }
        return all.empty() ? std::nullopt : std::optional<std::string>(all.front());
    };

    if (matchesName(status.Hostname) || matchesName(status.DnsName))
    {
        if (const auto address = primaryOrFirst(status.Address, status.Addresses))
        {
            return address;
        }
    }
    for (const tailgate::PeerStatus& peer : status.Peers)
    {
        if (matchesName(peer.Hostname) || matchesName(peer.DnsName))
        {
            if (const auto address = primaryOrFirst(peer.Address, peer.Addresses))
            {
                return address;
            }
        }
    }
    return std::nullopt;
}

std::pair<std::string, std::uint16_t> ParseHostPort(std::string_view spec)
{
    spec = base::Trim(spec);
    if (spec.empty())
    {
        throw std::invalid_argument("empty host:port endpoint");
    }
    std::string host;
    std::string_view portText;
    if (spec.front() == '[')
    {
        const std::size_t close = spec.find(']');
        if (close == std::string_view::npos || close + 1 >= spec.size() || spec[close + 1] != ':')
        {
            throw std::invalid_argument("invalid bracketed host:port endpoint: " + std::string(spec));
        }
        host = std::string(spec.substr(1, close - 1));
        portText = spec.substr(close + 2);
    }
    else
    {
        const std::size_t colon = spec.rfind(':');
        if (colon == std::string_view::npos || colon == 0 || colon + 1 >= spec.size())
        {
            throw std::invalid_argument("invalid host:port endpoint: " + std::string(spec));
        }
        host = std::string(spec.substr(0, colon));
        portText = spec.substr(colon + 1);
    }
    unsigned int parsedPort = 0;
    const auto [ptr, ec] =
        std::from_chars(portText.data(), portText.data() + portText.size(), parsedPort);
    if (ec != std::errc{} || ptr != portText.data() + portText.size() || parsedPort == 0 ||
        parsedPort > 65535)
    {
        throw std::invalid_argument("invalid port in endpoint: " + std::string(spec));
    }
    return {std::move(host), static_cast<std::uint16_t>(parsedPort)};
}

UniqueFd ConnectTcpHostPort(std::string_view host, std::uint16_t port, int timeoutMs)
{
    const std::string cleanHost = StripIpv6Brackets(host);
    if (cleanHost.empty() || port == 0)
    {
        throw std::invalid_argument("TCP target requires host and port");
    }
    if (const auto ip = net::IpAddress::TryParse(cleanHost))
    {
        if (ip->Family() == net::AddressFamily::Ipv6)
        {
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_port = htons(port);
            const auto bytes = ip->Bytes();
            std::memcpy(&addr.sin6_addr, bytes.data(), bytes.size());
            return ConnectSockaddr(reinterpret_cast<const sockaddr*>(&addr), sizeof(addr), timeoutMs);
        }
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        const auto bytes = ip->Bytes();
        std::memcpy(&addr.sin_addr, bytes.data(), bytes.size());
        return ConnectSockaddr(reinterpret_cast<const sockaddr*>(&addr), sizeof(addr), timeoutMs);
    }

    impl::TcpResolver resolver;
    const auto entries = resolver.Resolve(
        cleanHost, std::to_string(port), std::chrono::seconds(std::max(1, timeoutMs / 1000)), {});
    if (entries.empty())
    {
        throw std::runtime_error("unable to resolve TCP host: " + cleanHost);
    }
    std::exception_ptr lastError;
    for (const auto& entry : entries)
    {
        try
        {
            return ConnectSockaddr(
                reinterpret_cast<const sockaddr*>(&entry.Address), entry.Length, timeoutMs);
        }
        catch (...)
        {
            lastError = std::current_exception();
        }
    }
    std::rethrow_exception(lastError);
}

UniqueFd OpenPeerTcpConnection(const tailgate::Status& status,
                               std::string_view target,
                               std::uint16_t port,
                               std::string_view socks5Override,
                               int timeoutMs)
{
    if (port == 0)
    {
        throw std::invalid_argument("target port must be 1..65535");
    }
    std::string cleanTarget = StripIpv6Brackets(target);
    if (cleanTarget.empty())
    {
        throw std::invalid_argument("target host must not be empty");
    }
    if (!net::IpAddress::TryParse(cleanTarget))
    {
        if (const auto resolved = ResolveTailnetPeerAddress(status, cleanTarget))
        {
            cleanTarget = *resolved;
        }
    }

    const std::string_view proxySpec = !socks5Override.empty()
                                           ? base::Trim(socks5Override)
                                           : base::Trim(status.Socks5Server);
    if (!proxySpec.empty())
    {
        const auto [proxyHost, proxyPort] = ParseHostPort(proxySpec);
        UniqueFd proxyFd = ConnectTcpHostPort(proxyHost, proxyPort, timeoutMs);
        PerformSocks5Connect(proxyFd.Fd, cleanTarget, port, std::max(timeoutMs, ProxyHandshakeTimeoutMs));
        return proxyFd;
    }

    return ConnectTcpHostPort(cleanTarget, port, timeoutMs);
}

void RelayBidirectionalFd(int inputFd, int outputFd, int remoteFd)
{
    bool inputOpen = true;
    bool remoteOpen = true;
    std::array<std::uint8_t, 8192> buffer{};
    while (remoteOpen)
    {
        std::array<pollfd, 2> fds{};
        nfds_t nfds = 0;
        if (inputOpen)
        {
            fds[nfds++] = pollfd{.fd = inputFd, .events = POLLIN, .revents = 0};
        }
        fds[nfds++] = pollfd{.fd = remoteFd, .events = POLLIN, .revents = 0};
        const int ready = poll(fds.data(), nfds, -1);
        if (ready < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            throw std::system_error(errno, std::generic_category());
        }
        for (nfds_t idx = 0; idx < nfds; ++idx)
        {
            const pollfd& item = fds[idx];
            if ((item.revents & (POLLIN | POLLHUP | POLLERR)) == 0)
            {
                continue;
            }
            if (item.fd == inputFd)
            {
                const ssize_t n = read(inputFd, buffer.data(), buffer.size());
                if (n < 0 && errno == EINTR)
                {
                    continue;
                }
                if (n <= 0)
                {
                    inputOpen = false;
                    (void)shutdown(remoteFd, SHUT_WR);
                    continue;
                }
                if (!WriteAllFd(remoteFd,
                                std::span<const std::uint8_t>(buffer.data(), static_cast<std::size_t>(n)),
                                true))
                {
                    remoteOpen = false;
                    break;
                }
            }
            else
            {
                const ssize_t n = recv(remoteFd, buffer.data(), buffer.size(), 0);
                if (n < 0 && errno == EINTR)
                {
                    continue;
                }
                if (n <= 0)
                {
                    remoteOpen = false;
                    break;
                }
                if (!WriteAllFd(outputFd,
                                std::span<const std::uint8_t>(buffer.data(), static_cast<std::size_t>(n)),
                                false))
                {
                    remoteOpen = false;
                    break;
                }
            }
        }
    }
}

} // namespace tailgate::linux_frontend
