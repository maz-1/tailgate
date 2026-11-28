#include "TcpStream.h"

#include <cerrno>
#include <cstring>
#include <format>
#include <stdexcept>

#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "NetlinkRouter.h"
#include "UniqueFd.h"

#include "CancellableWait.h"
#include "HttpProxy.h"
#include "TcpResolver.h"
#include "TcpSocketBinder.h"

namespace tailgate::linux_frontend::impl
{

TcpStream::TcpStream(TcpResolver& resolver,
                     TcpSocketBinder& binder,
                     const std::string& host,
                     const std::string& service,
                     const std::string& interfaceName,
                     int ioTimeoutSeconds,
                     int connectTimeoutSeconds,
                     std::stop_token cancellation)
    : m_cancellation(cancellation),
      m_readTimeout(std::chrono::seconds(ioTimeoutSeconds)),
      m_writeTimeout(ioTimeoutSeconds)
{
    if (ioTimeoutSeconds <= 0)
    {
        throw std::runtime_error("TCP stream timeout must be positive");
    }
    if (connectTimeoutSeconds <= 0)
    {
        connectTimeoutSeconds = ioTimeoutSeconds;
    }

    ThrowIfCancelled(cancellation);
    const std::optional<HttpProxyEndpoint> proxy =
        ResolveHttpProxyFromEnv(host, service == "443" || service == "8443");
    const std::string& connectHost = proxy ? proxy->Host : host;
    const std::string& connectService = proxy ? proxy->Port : service;
    const auto results = resolver.Resolve(
        connectHost, connectService, std::chrono::seconds(connectTimeoutSeconds), cancellation);
    UniqueFd connected;
    for (const auto& entry : results)
    {
        ThrowIfCancelled(cancellation);
        UniqueFd candidate(
            socket(entry.Family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, entry.Protocol));
        if (candidate.Fd < 0)
        {
            continue;
        }
        tailgate::linux_frontend::ApplySocketFwMark(candidate.Fd);
        if (!interfaceName.empty())
        {
            binder.BindToInterface(candidate.Fd, interfaceName);
        }
        bool success = connect(candidate.Fd,
                               reinterpret_cast<const sockaddr*>(&entry.Address),
                               entry.Length) == 0;
        if (!success && errno == EINPROGRESS)
        {
            try
            {
                WaitForSocket(candidate.Fd,
                              POLLOUT,
                              std::chrono::seconds(connectTimeoutSeconds),
                              cancellation);
                int error = 0;
                socklen_t size = sizeof(error);
                success = getsockopt(candidate.Fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 &&
                          error == 0;
            }
            catch (const std::system_error& error)
            {
                if (error.code() != std::errc::timed_out)
                {
                    throw;
                }
            }
        }
        if (success)
        {
            connected = std::move(candidate);
            break;
        }
    }
    m_fd = connected.Fd;

    if (m_fd < 0)
    {
        throw std::runtime_error(
            std::format("failed to connect TCP stream to {}:{}", host, service));
    }

    int noDelay = 1;
    if (setsockopt(m_fd, IPPROTO_TCP, TCP_NODELAY, &noDelay, sizeof(noDelay)) != 0)
    {
        throw std::runtime_error("failed to enable TCP_NODELAY: " +
                                 std::string(std::strerror(errno)));
    }
    int keepAlive = 1;
    if (setsockopt(m_fd, SOL_SOCKET, SO_KEEPALIVE, &keepAlive, sizeof(keepAlive)) == 0)
    {
#ifdef TCP_KEEPIDLE
        int keepIdle = 30;
        (void)setsockopt(m_fd, IPPROTO_TCP, TCP_KEEPIDLE, &keepIdle, sizeof(keepIdle));
#endif
#ifdef TCP_KEEPINTVL
        int keepInterval = 10;
        (void)setsockopt(m_fd, IPPROTO_TCP, TCP_KEEPINTVL, &keepInterval, sizeof(keepInterval));
#endif
#ifdef TCP_KEEPCNT
        int keepCount = 3;
        (void)setsockopt(m_fd, IPPROTO_TCP, TCP_KEEPCNT, &keepCount, sizeof(keepCount));
#endif
    }

    if (proxy)
    {
        const std::string connectReq =
            BuildConnectRequest(host, service, proxy->BasicAuthorization);
        std::size_t sentOffset = 0;
        while (sentOffset < connectReq.size())
        {
            ThrowIfCancelled(cancellation);
            const ssize_t n = send(m_fd,
                                   connectReq.data() + sentOffset,
                                   connectReq.size() - sentOffset,
                                   MSG_NOSIGNAL);
            if (n > 0)
            {
                sentOffset += static_cast<std::size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR)
            {
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            {
                WaitForSocket(
                    m_fd, POLLOUT, std::chrono::seconds(connectTimeoutSeconds), cancellation);
                continue;
            }
            throw std::runtime_error("HTTP CONNECT send failed");
        }

        std::string headers;
        std::array<char, 2048> peekBuf{};
        std::size_t headerEnd = std::string::npos;
        while (headers.size() < 8192)
        {
            ThrowIfCancelled(cancellation);
            const ssize_t peeked = recv(m_fd, peekBuf.data(), peekBuf.size(), MSG_PEEK);
            if (peeked < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                {
                    WaitForSocket(
                        m_fd, POLLIN, std::chrono::seconds(connectTimeoutSeconds), cancellation);
                    continue;
                }
                throw std::runtime_error("HTTP CONNECT response read failed");
            }
            if (peeked == 0)
            {
                throw std::runtime_error("HTTP CONNECT proxy closed connection");
            }
            const std::size_t searchStart = headers.size();
            const std::string_view peekView(peekBuf.data(), static_cast<std::size_t>(peeked));
            std::string combined = headers;
            combined.append(peekView);
            headerEnd = combined.find("\r\n\r\n");
            const std::size_t toConsume =
                headerEnd == std::string::npos
                    ? static_cast<std::size_t>(peeked)
                    : (headerEnd + 4 - searchStart);
            std::vector<char> drain(toConsume);
            std::size_t drained = 0;
            while (drained < toConsume)
            {
                const ssize_t r = recv(m_fd, drain.data() + drained, toConsume - drained, 0);
                if (r <= 0)
                {
                    throw std::runtime_error("HTTP CONNECT drain failed");
                }
                drained += static_cast<std::size_t>(r);
            }
            headers.append(drain.data(), drained);
            if (headerEnd != std::string::npos)
            {
                break;
            }
        }
        if (headerEnd == std::string::npos || ParseConnectStatusCode(headers) != 200)
        {
            throw std::runtime_error(
                std::format("HTTP CONNECT proxy {}:{} rejected tunnel to {}:{}",
                            proxy->Host,
                            proxy->Port,
                            host,
                            service));
        }
    }

    (void)connected.Release();
}

TcpStream::~TcpStream()
{
    if (m_fd >= 0)
    {
        close(m_fd);
    }
}

std::optional<std::size_t> TcpStream::TryWriteSome(const std::uint8_t* data, std::size_t size)
{
    for (;;)
    {
        ThrowIfCancelled(m_cancellation);
        const ssize_t result = send(m_fd, data, size, MSG_NOSIGNAL);
        if (result >= 0)
        {
            return static_cast<std::size_t>(result);
        }
        if (errno == EINTR)
        {
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK)
        {
            throw std::system_error(errno, std::generic_category());
        }
        if (m_nonBlocking)
        {
            return std::nullopt;
        }
        WaitForSocket(m_fd, POLLOUT, m_writeTimeout, m_cancellation);
    }
}

std::optional<std::vector<std::uint8_t>> TcpStream::TryReadSome(std::size_t maxBytes)
{
    std::vector<std::uint8_t> data(maxBytes);
    for (;;)
    {
        ThrowIfCancelled(m_cancellation);
        const ssize_t result = recv(m_fd, data.data(), data.size(), 0);
        if (result >= 0)
        {
            data.resize(static_cast<std::size_t>(result));
            return data;
        }
        if (errno == EINTR)
        {
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK)
        {
            throw std::system_error(errno, std::generic_category());
        }
        if (m_nonBlocking)
        {
            return std::nullopt;
        }
        WaitForSocket(
            m_fd, POLLIN, m_readTimeout.value_or(std::chrono::seconds::max()), m_cancellation);
    }
}

int TcpStream::NativeHandle() const
{
    return m_fd;
}

void TcpStream::SetReadTimeout(std::optional<std::chrono::seconds> timeout)
{
    m_readTimeout = timeout;
}

void TcpStream::SetNonBlocking(bool enabled)
{
    m_nonBlocking = enabled;
}

} // namespace tailgate::linux_frontend::impl
