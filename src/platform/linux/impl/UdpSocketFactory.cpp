#include "UdpSocketFactory.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <tailgate/net/Endpoint.h>
#include <tailgate/types/nettype/UdpSocket.h>

#include "NetlinkRouter.h"
#include "Network.h"
#include "UniqueFd.h"

namespace tailgate::linux_frontend::impl
{
namespace
{

constexpr std::size_t MaximumIpv4DatagramSize = std::numeric_limits<std::uint16_t>::max();

sockaddr_in NativeEndpoint(const tailgate::net::Endpoint& endpoint)
{
    sockaddr_in result{};
    result.sin_family = AF_INET;
    result.sin_addr.s_addr = htonl(endpoint.Address().HostOrder());
    result.sin_port = htons(endpoint.Port());
    return result;
}

tailgate::net::Endpoint PortableEndpoint(const sockaddr_in& endpoint)
{
    return tailgate::net::Endpoint(
        tailgate::net::Ipv4Address::FromHostOrder(ntohl(endpoint.sin_addr.s_addr)),
        ntohs(endpoint.sin_port));
}

bool IsUnavailableSendError(int error) noexcept
{
    switch (error)
    {
    case EACCES:
    case EADDRNOTAVAIL:
    case EHOSTDOWN:
    case EHOSTUNREACH:
    case EMSGSIZE:
    case ENETDOWN:
    case ENETUNREACH:
    case EPERM:
        return true;
    default:
        return false;
    }
}

class UdpSocket final : public tailgate::types::nettype::UdpSocket
{
public:
    UdpSocket(UniqueFd descriptor,
              std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> eventRegistry,
              tailgate::base::EventToken readinessToken)
        : m_descriptor(std::move(descriptor)),
          m_eventRegistry(std::move(eventRegistry)),
          m_readinessToken(readinessToken)
    {
        if (m_readinessToken.Value != 0)
        {
            m_eventHandle =
                m_eventRegistry->Register(m_descriptor.Fd,
                                          tailgate::linux_frontend::event::EventInterest::Readable,
                                          m_readinessToken);
        }
    }

    ~UdpSocket() override
    {
        Close();
    }

    tailgate::types::nettype::SocketIoResult
    TrySendTo(const tailgate::net::Endpoint& destination,
              const std::vector<std::uint8_t>& payload) override
    {
        if (m_descriptor.Fd < 0)
        {
            return tailgate::types::nettype::SocketIoResult::Closed;
        }
        const sockaddr_in endpoint = NativeEndpoint(destination);
        const ssize_t sent = sendto(m_descriptor.Fd,
                                    payload.data(),
                                    payload.size(),
                                    MSG_DONTWAIT,
                                    reinterpret_cast<const sockaddr*>(&endpoint),
                                    sizeof(endpoint));
        if (sent == static_cast<ssize_t>(payload.size()))
        {
            return tailgate::types::nettype::SocketIoResult::Complete;
        }
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS))
        {
            return tailgate::types::nettype::SocketIoResult::WouldBlock;
        }
        if (sent < 0 && (errno == EBADF || errno == ENOTSOCK))
        {
            return tailgate::types::nettype::SocketIoResult::Closed;
        }
        if (sent >= 0 || IsUnavailableSendError(errno))
        {
            return tailgate::types::nettype::SocketIoResult::Unavailable;
        }
        throw std::system_error(errno, std::generic_category());
    }

    tailgate::types::nettype::UdpReceiveResult TryReceive(std::size_t maximumSize) override
    {
        if (m_descriptor.Fd < 0)
        {
            return tailgate::types::nettype::UdpReceiveResult{
                .Result = tailgate::types::nettype::SocketIoResult::Closed,
                .Datagram = {},
            };
        }
        const std::size_t readSize = std::min(maximumSize, MaximumIpv4DatagramSize);
        // IPv4 bounds the datagram size. Keep scratch storage rather than initializing
        // and destroying the full receive budget for every short datagram or idle read.
        if (m_readBuffer.size() < readSize)
        {
            m_readBuffer.resize(readSize);
        }
        sockaddr_in source{};
        socklen_t sourceSize = sizeof(source);
        const ssize_t received = recvfrom(m_descriptor.Fd,
                                          m_readBuffer.data(),
                                          readSize,
                                          MSG_DONTWAIT,
                                          reinterpret_cast<sockaddr*>(&source),
                                          &sourceSize);
        if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            return {};
        }
        if (received < 0 && (errno == EBADF || errno == ENOTSOCK))
        {
            return tailgate::types::nettype::UdpReceiveResult{
                .Result = tailgate::types::nettype::SocketIoResult::Closed,
                .Datagram = {},
            };
        }
        if (received < 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        return tailgate::types::nettype::UdpReceiveResult{
            .Result = tailgate::types::nettype::SocketIoResult::Complete,
            .Datagram =
                tailgate::types::nettype::UdpDatagram{
                    .Source = PortableEndpoint(source),
                    .Payload = std::vector<std::uint8_t>(m_readBuffer.begin(),
                                                         m_readBuffer.begin() + received),
                },
        };
    }

    std::size_t TryReceiveBatch(std::size_t maximumDatagrams,
                                std::size_t maximumSize,
                                std::vector<tailgate::types::nettype::UdpDatagram>& datagrams,
                                tailgate::types::nettype::SocketIoResult& terminalResult) override
    {
        if (m_descriptor.Fd < 0)
        {
            terminalResult = tailgate::types::nettype::SocketIoResult::Closed;
            return 0;
        }
        const std::size_t readSize = std::min(maximumSize, MaximumIpv4DatagramSize);
        if (readSize == 0 || maximumDatagrams == 0)
        {
            terminalResult = tailgate::types::nettype::SocketIoResult::Complete;
            return 0;
        }
        EnsureBatchReadStorage(readSize);
        std::size_t totalReceived = 0;
        terminalResult = tailgate::types::nettype::SocketIoResult::Complete;
        while (totalReceived < maximumDatagrams)
        {
            const std::size_t batchCount =
                std::min(BatchCapacity, maximumDatagrams - totalReceived);
            for (std::size_t index = 0; index < batchCount; ++index)
            {
                m_recvIovecs[index].iov_base = m_batchReadBuffers[index].data();
                m_recvIovecs[index].iov_len = readSize;
                std::memset(&m_recvHeaders[index], 0, sizeof(m_recvHeaders[index]));
                m_recvHeaders[index].msg_hdr.msg_name = &m_recvSources[index];
                m_recvHeaders[index].msg_hdr.msg_namelen = sizeof(m_recvSources[index]);
                m_recvHeaders[index].msg_hdr.msg_iov = &m_recvIovecs[index];
                m_recvHeaders[index].msg_hdr.msg_iovlen = 1;
            }
            const int receivedCount = recvmmsg(m_descriptor.Fd,
                                               m_recvHeaders.data(),
                                               static_cast<unsigned int>(batchCount),
                                               MSG_DONTWAIT,
                                               nullptr);
            if (receivedCount < 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                {
                    terminalResult = tailgate::types::nettype::SocketIoResult::WouldBlock;
                    break;
                }
                if (errno == EBADF || errno == ENOTSOCK)
                {
                    terminalResult = tailgate::types::nettype::SocketIoResult::Closed;
                    break;
                }
                throw std::system_error(errno, std::generic_category());
            }
            if (receivedCount == 0)
            {
                terminalResult = tailgate::types::nettype::SocketIoResult::WouldBlock;
                break;
            }
            for (int index = 0; index < receivedCount; ++index)
            {
                const std::size_t length =
                    std::min<std::size_t>(m_recvHeaders[index].msg_len, readSize);
                const auto& buffer = m_batchReadBuffers[index];
                datagrams.push_back(tailgate::types::nettype::UdpDatagram{
                    .Source = PortableEndpoint(m_recvSources[index]),
                    .Payload = std::vector<std::uint8_t>(buffer.begin(), buffer.begin() + length),
                });
            }
            totalReceived += static_cast<std::size_t>(receivedCount);
            if (static_cast<std::size_t>(receivedCount) < batchCount)
            {
                terminalResult = tailgate::types::nettype::SocketIoResult::WouldBlock;
                break;
            }
        }
        return totalReceived;
    }

    std::size_t
    TrySendBatch(std::span<const tailgate::types::nettype::UdpOutboundDatagram> datagrams,
                 tailgate::types::nettype::SocketIoResult& lastResult) override
    {
        if (m_descriptor.Fd < 0)
        {
            lastResult = tailgate::types::nettype::SocketIoResult::Closed;
            return 0;
        }
        lastResult = tailgate::types::nettype::SocketIoResult::Complete;
        std::size_t totalSent = 0;
        while (totalSent < datagrams.size())
        {
            const std::size_t batchCount = std::min(BatchCapacity, datagrams.size() - totalSent);
            std::array<sockaddr_in, BatchCapacity> destinations{};
            std::array<iovec, BatchCapacity> iovecs{};
            std::array<mmsghdr, BatchCapacity> headers{};
            for (std::size_t index = 0; index < batchCount; ++index)
            {
                const auto& item = datagrams[totalSent + index];
                destinations[index] = NativeEndpoint(item.Destination);
                iovecs[index].iov_base = const_cast<std::uint8_t*>(item.Payload.data());
                iovecs[index].iov_len = item.Payload.size();
                std::memset(&headers[index], 0, sizeof(headers[index]));
                headers[index].msg_hdr.msg_name = &destinations[index];
                headers[index].msg_hdr.msg_namelen = sizeof(destinations[index]);
                headers[index].msg_hdr.msg_iov = &iovecs[index];
                headers[index].msg_hdr.msg_iovlen = 1;
            }
            const int sentCount = sendmmsg(m_descriptor.Fd,
                                           headers.data(),
                                           static_cast<unsigned int>(batchCount),
                                           MSG_DONTWAIT);
            if (sentCount < 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)
                {
                    lastResult = tailgate::types::nettype::SocketIoResult::WouldBlock;
                    break;
                }
                if (errno == EBADF || errno == ENOTSOCK)
                {
                    lastResult = tailgate::types::nettype::SocketIoResult::Closed;
                    break;
                }
                if (IsUnavailableSendError(errno))
                {
                    lastResult = tailgate::types::nettype::SocketIoResult::Unavailable;
                    break;
                }
                throw std::system_error(errno, std::generic_category());
            }
            totalSent += static_cast<std::size_t>(sentCount);
            if (static_cast<std::size_t>(sentCount) < batchCount)
            {
                tailgate::types::nettype::SocketIoResult probeResult =
                    tailgate::types::nettype::SocketIoResult::Complete;
                const std::size_t probed =
                    tailgate::types::nettype::UdpSocket::TrySendBatch(
                        datagrams.subspan(totalSent, 1), probeResult);
                if (probed == 1)
                {
                    ++totalSent;
                    continue;
                }
                lastResult = probeResult;
                break;
            }
        }
        return totalSent;
    }

    tailgate::net::Endpoint LocalEndpoint() const override
    {
        if (m_descriptor.Fd < 0)
        {
            return {};
        }
        sockaddr_in endpoint{};
        socklen_t endpointSize = sizeof(endpoint);
        if (getsockname(m_descriptor.Fd, reinterpret_cast<sockaddr*>(&endpoint), &endpointSize) !=
            0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        return PortableEndpoint(endpoint);
    }

    void SetWriteInterest(bool enabled) override
    {
        if (m_readinessToken.Value == 0 || m_writeInterest == enabled)
        {
            return;
        }
        const tailgate::linux_frontend::event::EventInterest interest =
            enabled ? tailgate::linux_frontend::event::EventInterest::Readable |
                          tailgate::linux_frontend::event::EventInterest::Writable
                    : tailgate::linux_frontend::event::EventInterest::Readable;
        m_eventHandle.Modify(interest);
        m_writeInterest = enabled;
    }

    void Close() noexcept override
    {
        m_eventHandle.Reset();
        m_descriptor.Reset();
    }

private:
    static constexpr std::size_t BatchCapacity = 32;

    void EnsureBatchReadStorage(std::size_t readSize)
    {
        for (std::vector<std::uint8_t>& buffer : m_batchReadBuffers)
        {
            if (buffer.size() < readSize)
            {
                buffer.resize(readSize);
            }
        }
    }

    UniqueFd m_descriptor;
    std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> m_eventRegistry;
    tailgate::linux_frontend::event::EventHandle m_eventHandle;
    tailgate::base::EventToken m_readinessToken;
    std::vector<std::uint8_t> m_readBuffer;
    std::array<std::vector<std::uint8_t>, BatchCapacity> m_batchReadBuffers;
    std::array<sockaddr_in, BatchCapacity> m_recvSources{};
    std::array<iovec, BatchCapacity> m_recvIovecs{};
    std::array<mmsghdr, BatchCapacity> m_recvHeaders{};
    bool m_writeInterest = false;
};

UniqueFd OpenDescriptor(const tailgate::types::nettype::UdpSocketOptions& options)
{
    UniqueFd descriptor(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    if (descriptor.Fd < 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    tailgate::linux_frontend::ApplySocketFwMark(descriptor.Fd);
    const int transportBufferBytes = tailgate::linux_frontend::UdpSocketBufferBytes();
    (void)setsockopt(
        descriptor.Fd, SOL_SOCKET, SO_RCVBUF, &transportBufferBytes, sizeof(transportBufferBytes));
    (void)setsockopt(
        descriptor.Fd, SOL_SOCKET, SO_SNDBUF, &transportBufferBytes, sizeof(transportBufferBytes));
#ifdef UDP_GRO
    int groEnabled = 1;
    (void)setsockopt(descriptor.Fd, IPPROTO_UDP, UDP_GRO, &groEnabled, sizeof(groEnabled));
#endif
    const int flags = fcntl(descriptor.Fd, F_GETFL, 0);
    if (flags < 0 || fcntl(descriptor.Fd, F_SETFL, flags | O_NONBLOCK) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    if (options.NetworkInterface && setsockopt(descriptor.Fd,
                                               SOL_SOCKET,
                                               SO_BINDTODEVICE,
                                               options.NetworkInterface->c_str(),
                                               options.NetworkInterface->size() + 1) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    const sockaddr_in bindEndpoint = NativeEndpoint(options.BindEndpoint);
    if (bind(descriptor.Fd,
             reinterpret_cast<const sockaddr*>(&bindEndpoint),
             sizeof(bindEndpoint)) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    return descriptor;
}

} // namespace

bool ProbeUdpGsoSupport(int fd) noexcept
{
    if (fd < 0)
    {
        return false;
    }
#ifdef UDP_SEGMENT
    int segmentSize = 0;
    socklen_t optionSize = sizeof(segmentSize);
    return getsockopt(fd, IPPROTO_UDP, UDP_SEGMENT, &segmentSize, &optionSize) == 0;
#else
    return false;
#endif
}

UdpSocketFactory::UdpSocketFactory(
    std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> eventRegistry)
    : m_eventRegistry(std::move(eventRegistry))
{
}

std::unique_ptr<tailgate::types::nettype::UdpSocket>
UdpSocketFactory::OpenUdpSocket(const tailgate::types::nettype::UdpSocketOptions& options)
{
    return std::make_unique<UdpSocket>(
        OpenDescriptor(options), m_eventRegistry, options.ReadinessToken);
}

} // namespace tailgate::linux_frontend::impl
