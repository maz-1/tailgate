#include "ServeServer.h"

#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <system_error>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <tailgate/net/IpAddress.h>

namespace tailgate::linux_frontend
{
namespace
{

constexpr int ListenBacklog = 32;
constexpr int ClientTimeoutMs = 5000;

bool WriteAll(int fd, std::span<const std::uint8_t> data) noexcept
{
    std::size_t offset = 0;
    while (offset < data.size())
    {
        const ssize_t n = send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

std::string IpFromSockaddr(const sockaddr_storage& ss)
{
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (ss.ss_family == AF_INET)
    {
        const auto* addr = reinterpret_cast<const sockaddr_in*>(&ss);
        if (inet_ntop(AF_INET, &addr->sin_addr, buf.data(), buf.size()))
        {
            return buf.data();
        }
    }
    else if (ss.ss_family == AF_INET6)
    {
        const auto* addr = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (inet_ntop(AF_INET6, &addr->sin6_addr, buf.data(), buf.size()))
        {
            return buf.data();
        }
    }
    return {};
}

UniqueFd ConnectLocalBackend(const std::string& host, std::uint16_t port)
{
    const auto ip = net::IpAddress::TryParse(host);
    if (!ip)
    {
        return {};
    }
    const bool isV6 = ip->Family() == net::AddressFamily::Ipv6;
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
        const auto bytes = ip->Bytes();
        std::memcpy(&addr.sin6_addr, bytes.data(), bytes.size());
        rc = connect(fd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    }
    else
    {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        const auto bytes = ip->Bytes();
        std::memcpy(&addr.sin_addr, bytes.data(), bytes.size());
        rc = connect(fd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    }
    if (rc != 0)
    {
        return {};
    }
    return fd;
}

} // namespace

ServeServer::ServeServer(const std::string& listenAddress,
                         serve::ServeConfig config,
                         PeerIdentityFn peerLookup)
    : m_config(std::move(config)), m_peerLookup(std::move(peerLookup))
{
    const auto ip = net::IpAddress::TryParse(listenAddress);
    if (!ip)
    {
        throw std::invalid_argument("invalid serve listen address: " + listenAddress);
    }
    int wake[2]{-1, -1};
    if (pipe2(wake, O_CLOEXEC | O_NONBLOCK) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    m_wakeRead = UniqueFd(wake[0]);
    m_wakeWrite = UniqueFd(wake[1]);

    const bool isV6 = ip->Family() == net::AddressFamily::Ipv6;
    m_listenFd = UniqueFd(
        socket(isV6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (m_listenFd.Fd < 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    int reuse = 1;
    (void)setsockopt(m_listenFd.Fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    if (isV6)
    {
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(m_config.ListenPort);
        const auto bytes = ip->Bytes();
        std::memcpy(&addr.sin6_addr, bytes.data(), bytes.size());
        if (bind(m_listenFd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(m_listenFd.Fd, ListenBacklog) != 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        socklen_t len = sizeof(addr);
        if (getsockname(m_listenFd.Fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0)
        {
            m_listenPort = ntohs(addr.sin6_port);
        }
    }
    else
    {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(m_config.ListenPort);
        const auto bytes = ip->Bytes();
        std::memcpy(&addr.sin_addr, bytes.data(), bytes.size());
        if (bind(m_listenFd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(m_listenFd.Fd, ListenBacklog) != 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        socklen_t len = sizeof(addr);
        if (getsockname(m_listenFd.Fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0)
        {
            m_listenPort = ntohs(addr.sin_port);
        }
    }
    m_worker = std::jthread([this]() { RunAcceptLoop(); });
}

ServeServer::~ServeServer()
{
    Stop();
}

void ServeServer::UpdateNetwork(types::netmap::NetworkConfig network)
{
    std::lock_guard lock(m_networkMutex);
    m_network = std::move(network);
}

void ServeServer::Stop() noexcept
{
    const bool wasStopping = m_stopping.exchange(true);
    if (!wasStopping && m_wakeWrite.Fd >= 0)
    {
        const std::uint8_t byte = 1;
        if (write(m_wakeWrite.Fd, &byte, 1) < 0)
        {
        }
    }
    if (m_worker.joinable())
    {
        m_worker.join();
    }
    m_listenFd.Reset();
    std::unique_lock lock(m_clientsMutex);
    m_clientsIdle.wait(lock, [this]() { return m_activeClients == 0; });
}

std::pair<std::string, std::string> ServeServer::LookupPeer(const std::string& remoteIp)
{
    if (m_peerLookup)
    {
        return m_peerLookup(remoteIp);
    }
    std::lock_guard lock(m_networkMutex);
    const auto addr = net::IpAddress::TryParse(remoteIp);
    if (!addr)
    {
        return {};
    }
    const auto peerIdx = m_network.FindPeerAddress(*addr);
    if (!peerIdx || *peerIdx >= m_network.Peers().size())
    {
        return {};
    }
    const auto& peer = m_network.Peers()[*peerIdx];
    std::string login;
    for (const auto& profile : m_network.UserProfiles())
    {
        if (profile.Id == peer.OwnerId())
        {
            login = profile.LoginName;
            break;
        }
    }
    if (login.empty())
    {
        login = peer.Owner();
    }
    return {login, peer.DisplayName()};
}

void ServeServer::RunAcceptLoop()
{
    while (!m_stopping.load(std::memory_order_relaxed))
    {
        std::array<pollfd, 2> fds{
            pollfd{.fd = m_wakeRead.Fd, .events = POLLIN, .revents = 0},
            pollfd{.fd = m_listenFd.Fd, .events = POLLIN, .revents = 0},
        };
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
        if ((fds[1].revents & POLLIN) == 0)
        {
            continue;
        }
        while (!m_stopping.load(std::memory_order_relaxed))
        {
            sockaddr_storage ss{};
            socklen_t ssLen = sizeof(ss);
            UniqueFd client(
                accept4(m_listenFd.Fd, reinterpret_cast<sockaddr*>(&ss), &ssLen, SOCK_CLOEXEC));
            if (client.Fd < 0)
            {
                break;
            }
            std::string remoteIp = IpFromSockaddr(ss);
            {
                std::lock_guard lock(m_clientsMutex);
                ++m_activeClients;
            }
            std::thread(
                [this, fd = std::move(client), ip = std::move(remoteIp)]() mutable
                {
                    struct ActiveGuard
                    {
                        std::mutex& Mutex;
                        std::condition_variable& Idle;
                        std::size_t& Count;
                        ~ActiveGuard()
                        {
                            std::lock_guard lock(Mutex);
                            if (--Count == 0)
                            {
                                Idle.notify_all();
                            }
                        }
                    } guard{m_clientsMutex, m_clientsIdle, m_activeClients};
                    HandleClient(std::move(fd), ip);
                })
                .detach();
        }
    }
}

void ServeServer::HandleClient(UniqueFd clientFd, std::string remoteIp)
{
    std::string request;
    std::array<char, 4096> chunk{};
    std::size_t headerEnd = std::string::npos;
    while (headerEnd == std::string::npos && request.size() < 65536)
    {
        pollfd pfd{.fd = clientFd.Fd, .events = POLLIN, .revents = 0};
        if (poll(&pfd, 1, ClientTimeoutMs) <= 0 || (pfd.revents & POLLIN) == 0)
        {
            return;
        }
        const ssize_t n = recv(clientFd.Fd, chunk.data(), chunk.size(), 0);
        if (n <= 0)
        {
            return;
        }
        request.append(chunk.data(), static_cast<std::size_t>(n));
        headerEnd = request.find("\r\n\r\n");
    }
    if (headerEnd == std::string::npos)
    {
        return;
    }

    UniqueFd backend = ConnectLocalBackend(m_config.LocalHost, m_config.LocalPort);
    if (backend.Fd < 0)
    {
        constexpr std::string_view badGateway =
            "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        (void)WriteAll(clientFd.Fd,
                       std::span<const std::uint8_t>(
                           reinterpret_cast<const std::uint8_t*>(badGateway.data()),
                           badGateway.size()));
        return;
    }

    const auto [userLogin, userName] = LookupPeer(remoteIp);
    const std::string rewritten = serve::RewriteForwardedHttpRequest(
        std::string_view(request.data(), headerEnd),
        remoteIp,
        "http",
        userLogin,
        userName,
        m_config.PathPrefix);
    if (!WriteAll(backend.Fd,
                  std::span<const std::uint8_t>(
                      reinterpret_cast<const std::uint8_t*>(rewritten.data()), rewritten.size())))
    {
        return;
    }
    const std::size_t bodyOffset = headerEnd + 4;
    if (bodyOffset < request.size())
    {
        if (!WriteAll(backend.Fd,
                      std::span<const std::uint8_t>(
                          reinterpret_cast<const std::uint8_t*>(request.data() + bodyOffset),
                          request.size() - bodyOffset)))
        {
            return;
        }
    }

    // Half-duplex / close-on-complete proxy relay (Connection: close injected above).
    bool clientOpen = true;
    bool backendOpen = true;
    std::array<std::uint8_t, 8192> relayBuf{};
    while (!m_stopping.load(std::memory_order_relaxed) && backendOpen)
    {
        std::array<pollfd, 2> fds{};
        nfds_t nfds = 0;
        if (clientOpen)
        {
            fds[nfds++] = pollfd{.fd = clientFd.Fd, .events = POLLIN, .revents = 0};
        }
        fds[nfds++] = pollfd{.fd = backend.Fd, .events = POLLIN, .revents = 0};
        const int ready = poll(fds.data(), nfds, ClientTimeoutMs);
        if (ready <= 0)
        {
            break;
        }
        for (nfds_t idx = 0; idx < nfds; ++idx)
        {
            if ((fds[idx].revents & (POLLIN | POLLHUP | POLLERR)) == 0)
            {
                continue;
            }
            const int src = fds[idx].fd;
            const int dst = (src == clientFd.Fd) ? backend.Fd : clientFd.Fd;
            const ssize_t n = recv(src, relayBuf.data(), relayBuf.size(), 0);
            if (n <= 0)
            {
                if (src == clientFd.Fd)
                {
                    clientOpen = false;
                    (void)shutdown(backend.Fd, SHUT_WR);
                }
                else
                {
                    backendOpen = false;
                }
                continue;
            }
            if (!WriteAll(dst,
                          std::span<const std::uint8_t>(relayBuf.data(), static_cast<std::size_t>(n))))
            {
                return;
            }
        }
    }
}

} // namespace tailgate::linux_frontend
