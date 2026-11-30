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
#include <netinet/in.h>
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

constexpr std::size_t MaximumUdpDatagramSize = std::numeric_limits<std::uint16_t>::max();
constexpr std::size_t MaxUdpGsoSegments = 64;
constexpr std::size_t UdpControlBufferSize = 64;

bool NativeEndpoint(const tailgate::net::Endpoint& endpoint,
                    bool socketIsIpv6,
                    sockaddr_storage& storage,
                    socklen_t& length) noexcept
{
    std::memset(&storage, 0, sizeof(storage));
    if (socketIsIpv6)
    {
        auto* addr6 = reinterpret_cast<sockaddr_in6*>(&storage);
        addr6->sin6_family = AF_INET6;
        addr6->sin6_port = htons(endpoint.Port());
        if (endpoint.Family() == tailgate::net::AddressFamily::Ipv6)
        {
            const auto bytes = endpoint.Ip().Bytes();
            std::copy_n(bytes.begin(), 16, addr6->sin6_addr.s6_addr);
        }
        else if (endpoint.Ip().IsUnspecified())
        {
            addr6->sin6_addr = in6addr_any;
        }
        else
        {
            // Dual-stack AF_INET6 socket sends IPv4 via ::ffff:a.b.c.d.
            addr6->sin6_addr.s6_addr[10] = 0xff;
            addr6->sin6_addr.s6_addr[11] = 0xff;
            const auto octets = endpoint.Address().Octets();
            std::copy_n(octets.begin(), 4, addr6->sin6_addr.s6_addr + 12);
        }
        length = sizeof(sockaddr_in6);
        return true;
    }
    if (endpoint.Family() == tailgate::net::AddressFamily::Ipv6)
    {
        return false;
    }
    auto* addr4 = reinterpret_cast<sockaddr_in*>(&storage);
    addr4->sin_family = AF_INET;
    addr4->sin_addr.s_addr = htonl(endpoint.Address().HostOrder());
    addr4->sin_port = htons(endpoint.Port());
    length = sizeof(sockaddr_in);
    return true;
}

tailgate::net::Endpoint PortableEndpoint(const sockaddr_storage& storage)
{
    if (storage.ss_family == AF_INET6)
    {
        const auto* addr6 = reinterpret_cast<const sockaddr_in6*>(&storage);
        const std::uint16_t port = ntohs(addr6->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr))
        {
            const auto* b = addr6->sin6_addr.s6_addr;
            return tailgate::net::Endpoint(
                tailgate::net::Ipv4Address::FromOctets(b[12], b[13], b[14], b[15]), port);
        }
        std::array<std::uint8_t, 16> raw{};
        std::copy_n(addr6->sin6_addr.s6_addr, raw.size(), raw.begin());
        return tailgate::net::Endpoint(tailgate::net::IpAddress::FromIpv6(raw), port);
    }
    const auto* addr4 = reinterpret_cast<const sockaddr_in*>(&storage);
    return tailgate::net::Endpoint(
        tailgate::net::Ipv4Address::FromHostOrder(ntohl(addr4->sin_addr.s_addr)),
        ntohs(addr4->sin_port));
}

bool IsUnavailableSendError(int error) noexcept
{
    switch (error)
    {
    case EACCES:
    case EADDRNOTAVAIL:
    case ECONNREFUSED:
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

bool IsTransientUdpError(int error) noexcept
{
    switch (error)
    {
    case EAGAIN:
#if EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
    case EINTR:
    case ENOBUFS:
    case ECONNRESET:
    case EPIPE:
        return true;
    default:
        return IsUnavailableSendError(error);
    }
}

struct BoundDescriptor
{
    UniqueFd Descriptor;
    bool IsIpv6 = false;
};

class UdpSocket final : public tailgate::types::nettype::UdpSocket
{
public:
    UdpSocket(BoundDescriptor bound,
              std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> eventRegistry,
              tailgate::base::EventToken readinessToken)
        : m_descriptor(std::move(bound.Descriptor)),
          m_isIpv6(bound.IsIpv6),
          m_gsoSupported(ProbeUdpGsoSupport(m_descriptor.Fd)),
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
              std::span<const std::uint8_t> payload) override
    {
        if (m_descriptor.Fd < 0)
        {
            return tailgate::types::nettype::SocketIoResult::Closed;
        }
        sockaddr_storage endpoint{};
        socklen_t endpointLength = 0;
        if (!NativeEndpoint(destination, m_isIpv6, endpoint, endpointLength))
        {
            return tailgate::types::nettype::SocketIoResult::Unavailable;
        }
        const ssize_t sent = sendto(m_descriptor.Fd,
                                    payload.data(),
                                    payload.size(),
                                    MSG_DONTWAIT,
                                    reinterpret_cast<const sockaddr*>(&endpoint),
                                    endpointLength);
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
        const std::size_t readSize = std::min(maximumSize, MaximumUdpDatagramSize);
        // Read straight into pooled storage and hand the block to the caller as a view.
        if (!m_readBuffer.Valid() || m_readBuffer.Capacity() < readSize)
        {
            m_readBuffer = tailgate::types::nettype::PacketBuffer::Reserve(readSize);
        }
        m_readBuffer.Resize(readSize);
        sockaddr_storage source{};
        socklen_t sourceSize = sizeof(source);
        ssize_t received = -1;
        for (std::size_t transientErrors = 0;; ++transientErrors)
        {
            sourceSize = sizeof(source);
            received = recvfrom(m_descriptor.Fd,
                                m_readBuffer.Data(),
                                readSize,
                                MSG_DONTWAIT,
                                reinterpret_cast<sockaddr*>(&source),
                                &sourceSize);
            if (received >= 0)
            {
                break;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                return {};
            }
            if (errno == EBADF || errno == ENOTSOCK)
            {
                return tailgate::types::nettype::UdpReceiveResult{
                    .Result = tailgate::types::nettype::SocketIoResult::Closed,
                    .Datagram = {},
                };
            }
            if (IsTransientUdpError(errno))
            {
                if (transientErrors + 1 >= BatchCapacity)
                {
                    return {};
                }
                continue;
            }
            throw std::system_error(errno, std::generic_category());
        }
        return tailgate::types::nettype::UdpReceiveResult{
            .Result = tailgate::types::nettype::SocketIoResult::Complete,
            .Datagram =
                tailgate::types::nettype::UdpDatagram{
                    .Source = PortableEndpoint(source),
                    .Payload = m_readBuffer.TakeHead(static_cast<std::size_t>(received)),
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
        const std::size_t readSize = std::min(maximumSize, MaximumUdpDatagramSize);
        if (readSize == 0 || maximumDatagrams == 0)
        {
            terminalResult = tailgate::types::nettype::SocketIoResult::Complete;
            return 0;
        }
        EnsureBatchReadStorage(readSize);
        std::size_t totalReceived = 0;
        std::size_t transientErrors = 0;
        terminalResult = tailgate::types::nettype::SocketIoResult::Complete;
        while (totalReceived < maximumDatagrams)
        {
            const std::size_t batchCount =
                std::min(BatchCapacity, maximumDatagrams - totalReceived);
            for (std::size_t index = 0; index < batchCount; ++index)
            {
                tailgate::types::nettype::PacketBuffer& slot = m_batchReadBuffers[index];
                if (!slot.Valid() || slot.Capacity() < readSize)
                {
                    slot = tailgate::types::nettype::PacketBuffer::Reserve(readSize);
                }
                slot.Resize(readSize);
                m_recvIovecs[index].iov_base = slot.Data();
                m_recvIovecs[index].iov_len = readSize;
                std::memset(&m_recvHeaders[index], 0, sizeof(m_recvHeaders[index]));
                m_recvHeaders[index].msg_hdr.msg_name = &m_recvSources[index];
                m_recvHeaders[index].msg_hdr.msg_namelen = sizeof(m_recvSources[index]);
                m_recvHeaders[index].msg_hdr.msg_iov = &m_recvIovecs[index];
                m_recvHeaders[index].msg_hdr.msg_iovlen = 1;
#ifdef UDP_GRO
                m_recvHeaders[index].msg_hdr.msg_control = m_recvControlBuffers[index].data();
                m_recvHeaders[index].msg_hdr.msg_controllen = m_recvControlBuffers[index].size();
#endif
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
                if (IsTransientUdpError(errno))
                {
                    if (++transientErrors >= BatchCapacity)
                    {
                        terminalResult = tailgate::types::nettype::SocketIoResult::WouldBlock;
                        break;
                    }
                    continue;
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
                totalReceived += AppendUdpDatagramsFromBuffer(
                    PortableEndpoint(m_recvSources[index]),
                    m_batchReadBuffers[index].TakeHead(length),
                    ExtractUdpGroSegmentSize(m_recvHeaders[index].msg_hdr),
                    readSize,
                    datagrams);
            }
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
            if (m_gsoSupported)
            {
                const std::size_t gsoRun = CountCoalescedGsoRun(datagrams.subspan(totalSent));
                if (gsoRun >= 2)
                {
                    bool gsoFallback = false;
                    const auto gsoOutcome = TrySendGsoRun(
                        datagrams.subspan(totalSent, gsoRun), lastResult, gsoFallback);
                    if (gsoOutcome)
                    {
                        totalSent += gsoRun;
                        continue;
                    }
                    if (!gsoFallback)
                    {
                        break;
                    }
                }
            }
            const std::size_t batchCount = std::min(BatchCapacity, datagrams.size() - totalSent);
            std::array<sockaddr_storage, BatchCapacity> destinations{};
            std::array<iovec, BatchCapacity> iovecs{};
            std::array<mmsghdr, BatchCapacity> headers{};
            for (std::size_t index = 0; index < batchCount; ++index)
            {
                const auto& item = datagrams[totalSent + index];
                socklen_t destinationLength = 0;
                if (!NativeEndpoint(
                        item.Destination, m_isIpv6, destinations[index], destinationLength))
                {
                    if (index == 0)
                    {
                        lastResult = tailgate::types::nettype::SocketIoResult::Unavailable;
                        return totalSent;
                    }
                    // Flush the compatible prefix first; the next iteration rejects the incompatible item.
                    break;
                }
                iovecs[index].iov_base = const_cast<std::uint8_t*>(item.Payload.data());
                iovecs[index].iov_len = item.Payload.size();
                std::memset(&headers[index], 0, sizeof(headers[index]));
                headers[index].msg_hdr.msg_name = &destinations[index];
                headers[index].msg_hdr.msg_namelen = destinationLength;
                headers[index].msg_hdr.msg_iov = &iovecs[index];
                headers[index].msg_hdr.msg_iovlen = 1;
            }
            std::size_t preparedCount = 0;
            while (preparedCount < batchCount && headers[preparedCount].msg_hdr.msg_namelen != 0)
            {
                ++preparedCount;
            }
            const int sentCount = sendmmsg(m_descriptor.Fd,
                                           headers.data(),
                                           static_cast<unsigned int>(preparedCount),
                                           MSG_DONTWAIT);
            if (sentCount < 0)
            {
                lastResult = ClassifySendError(errno);
                break;
            }
            totalSent += static_cast<std::size_t>(sentCount);
            if (static_cast<std::size_t>(sentCount) < preparedCount)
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
        sockaddr_storage endpoint{};
        socklen_t endpointSize = sizeof(endpoint);
        if (getsockname(m_descriptor.Fd, reinterpret_cast<sockaddr*>(&endpoint), &endpointSize) !=
            0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        return PortableEndpoint(endpoint);
    }

    bool ClearTransientError() override
    {
        if (m_descriptor.Fd < 0)
        {
            return false;
        }
        int socketError = 0;
        socklen_t errorSize = sizeof(socketError);
        if (getsockopt(m_descriptor.Fd, SOL_SOCKET, SO_ERROR, &socketError, &errorSize) != 0)
        {
            return false;
        }
        return socketError == 0 || IsTransientUdpError(socketError);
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
        for (tailgate::types::nettype::PacketBuffer& buffer : m_batchReadBuffers)
        {
            if (!buffer.Valid() || buffer.Capacity() < readSize)
            {
                buffer = tailgate::types::nettype::PacketBuffer::Reserve(readSize);
            }
            buffer.Resize(readSize);
        }
    }

    static tailgate::types::nettype::SocketIoResult ClassifySendError(int error)
    {
        if (error == EAGAIN || error == EWOULDBLOCK || error == ENOBUFS)
        {
            return tailgate::types::nettype::SocketIoResult::WouldBlock;
        }
        if (error == EBADF || error == ENOTSOCK)
        {
            return tailgate::types::nettype::SocketIoResult::Closed;
        }
        if (IsUnavailableSendError(error))
        {
            return tailgate::types::nettype::SocketIoResult::Unavailable;
        }
        throw std::system_error(error, std::generic_category());
    }

    bool TrySendGsoRun(std::span<const tailgate::types::nettype::UdpOutboundDatagram> run,
                       tailgate::types::nettype::SocketIoResult& lastResult,
                       bool& shouldFallback)
    {
        shouldFallback = false;
#ifdef UDP_SEGMENT
        sockaddr_storage destination{};
        socklen_t destinationLength = 0;
        if (!NativeEndpoint(run.front().Destination, m_isIpv6, destination, destinationLength))
        {
            lastResult = tailgate::types::nettype::SocketIoResult::Unavailable;
            return false;
        }
        const std::uint16_t segmentSize = static_cast<std::uint16_t>(run.front().Payload.size());
        m_gsoScratch.clear();
        for (const auto& item : run)
        {
            m_gsoScratch.insert(m_gsoScratch.end(), item.Payload.begin(), item.Payload.end());
        }
        iovec io{.iov_base = m_gsoScratch.data(), .iov_len = m_gsoScratch.size()};
        alignas(cmsghdr) std::array<char, UdpControlBufferSize> control{};
        msghdr msg{};
        msg.msg_name = &destination;
        msg.msg_namelen = destinationLength;
        msg.msg_iov = &io;
        msg.msg_iovlen = 1;
        msg.msg_control = control.data();
        msg.msg_controllen = CMSG_SPACE(sizeof(segmentSize));
        cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = IPPROTO_UDP;
        cmsg->cmsg_type = UDP_SEGMENT;
        cmsg->cmsg_len = CMSG_LEN(sizeof(segmentSize));
        std::memcpy(CMSG_DATA(cmsg), &segmentSize, sizeof(segmentSize));

        const ssize_t sent = sendmsg(m_descriptor.Fd, &msg, MSG_DONTWAIT);
        if (sent == static_cast<ssize_t>(m_gsoScratch.size()))
        {
            return true;
        }
        if (sent >= 0)
        {
            shouldFallback = true;
            m_gsoSupported = false;
            return false;
        }
        if (errno == EINVAL || errno == EOPNOTSUPP || errno == EIO)
        {
            shouldFallback = true;
            m_gsoSupported = false;
            return false;
        }
        lastResult = ClassifySendError(errno);
        return false;
#else
        (void)run;
        (void)lastResult;
        shouldFallback = true;
        m_gsoSupported = false;
        return false;
#endif
    }

    UniqueFd m_descriptor;
    bool m_isIpv6 = false;
    bool m_gsoSupported = false;
    std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> m_eventRegistry;
    tailgate::linux_frontend::event::EventHandle m_eventHandle;
    tailgate::base::EventToken m_readinessToken;
    tailgate::types::nettype::PacketBuffer m_readBuffer;
    std::vector<std::uint8_t> m_gsoScratch;
    std::array<tailgate::types::nettype::PacketBuffer, BatchCapacity> m_batchReadBuffers;
    std::array<sockaddr_storage, BatchCapacity> m_recvSources{};
    std::array<iovec, BatchCapacity> m_recvIovecs{};
    std::array<std::array<char, UdpControlBufferSize>, BatchCapacity> m_recvControlBuffers{};
    std::array<mmsghdr, BatchCapacity> m_recvHeaders{};
    bool m_writeInterest = false;
};

void ConfigureSocketOptions(int fd, const tailgate::types::nettype::UdpSocketOptions& options)
{
    tailgate::linux_frontend::ApplySocketFwMark(fd);
    const int transportBufferBytes = tailgate::linux_frontend::UdpSocketBufferBytes();
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &transportBufferBytes, sizeof(transportBufferBytes));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &transportBufferBytes, sizeof(transportBufferBytes));
#ifdef UDP_GRO
    int groEnabled = 1;
    (void)setsockopt(fd, IPPROTO_UDP, UDP_GRO, &groEnabled, sizeof(groEnabled));
#endif
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    if (options.BindToNetworkInterface && options.NetworkInterface &&
        setsockopt(fd,
                   SOL_SOCKET,
                   SO_BINDTODEVICE,
                   options.NetworkInterface->c_str(),
                   options.NetworkInterface->size() + 1) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
}

BoundDescriptor OpenDescriptor(const tailgate::types::nettype::UdpSocketOptions& options)
{
    const bool wantsIpv6 = options.BindEndpoint.Family() == tailgate::net::AddressFamily::Ipv6;
    const bool wildcardBind = options.BindEndpoint.Ip().IsUnspecified();
    if (wantsIpv6 || wildcardBind)
    {
        UniqueFd descriptor6(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
        if (descriptor6.Fd >= 0)
        {
            const int v6Only = 0;
            const bool dualStackOk =
                setsockopt(descriptor6.Fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only, sizeof(v6Only)) == 0;
            if (wantsIpv6 || dualStackOk)
            {
                ConfigureSocketOptions(descriptor6.Fd, options);
                sockaddr_storage bindEndpoint{};
                socklen_t bindLength = 0;
                (void)NativeEndpoint(options.BindEndpoint, true, bindEndpoint, bindLength);
                if (bind(descriptor6.Fd,
                         reinterpret_cast<const sockaddr*>(&bindEndpoint),
                         bindLength) == 0)
                {
                    return BoundDescriptor{.Descriptor = std::move(descriptor6), .IsIpv6 = true};
                }
                if (wantsIpv6)
                {
                    throw std::system_error(errno, std::generic_category());
                }
            }
        }
        else if (wantsIpv6)
        {
            throw std::system_error(errno, std::generic_category());
        }
    }

    UniqueFd descriptor(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    if (descriptor.Fd < 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    ConfigureSocketOptions(descriptor.Fd, options);
    sockaddr_storage bindEndpoint{};
    socklen_t bindLength = 0;
    (void)NativeEndpoint(options.BindEndpoint, false, bindEndpoint, bindLength);
    if (bind(descriptor.Fd, reinterpret_cast<const sockaddr*>(&bindEndpoint), bindLength) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    return BoundDescriptor{.Descriptor = std::move(descriptor), .IsIpv6 = false};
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

std::optional<std::uint16_t> ExtractUdpGroSegmentSize(const msghdr& header) noexcept
{
#ifdef UDP_GRO
    msghdr mutableHeader = header;
    for (cmsghdr* cmsg = CMSG_FIRSTHDR(&mutableHeader); cmsg != nullptr;
         cmsg = CMSG_NXTHDR(&mutableHeader, cmsg))
    {
        if (cmsg->cmsg_level == IPPROTO_UDP && cmsg->cmsg_type == UDP_GRO &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(std::uint16_t)))
        {
            std::uint16_t segmentSize = 0;
            std::memcpy(&segmentSize, CMSG_DATA(cmsg), sizeof(segmentSize));
            if (segmentSize > 0)
            {
                return segmentSize;
            }
        }
    }
#else
    (void)header;
#endif
    return std::nullopt;
}

std::size_t AppendUdpDatagramsFromBuffer(const tailgate::net::Endpoint& source,
                                         tailgate::types::nettype::PacketBuffer payload,
                                         std::optional<std::uint16_t> groSegmentSize,
                                         std::size_t maxDatagramSize,
                                         std::vector<tailgate::types::nettype::UdpDatagram>& out)
{
    const std::size_t size = payload.Size();
    if (!groSegmentSize || *groSegmentSize == 0 || size <= *groSegmentSize)
    {
        out.push_back(tailgate::types::nettype::UdpDatagram{
            .Source = source,
            .Payload = payload.Head(std::min(size, maxDatagramSize)),
        });
        return 1;
    }
    const std::size_t segmentSize = *groSegmentSize;
    std::size_t emitted = 0;
    for (std::size_t offset = 0; offset < size; offset += segmentSize)
    {
        const std::size_t chunkLength = std::min({segmentSize, size - offset, maxDatagramSize});
        out.push_back(tailgate::types::nettype::UdpDatagram{
            .Source = source,
            .Payload = payload.View(offset, chunkLength),
        });
        ++emitted;
    }
    return emitted;
}

std::size_t
CountCoalescedGsoRun(std::span<const tailgate::types::nettype::UdpOutboundDatagram> datagrams) noexcept
{
    if (datagrams.size() < 2)
    {
        return 0;
    }
    const std::size_t segmentSize = datagrams.front().Payload.size();
    if (segmentSize == 0 || segmentSize > MaximumUdpDatagramSize)
    {
        return 0;
    }
    const tailgate::net::Endpoint& destination = datagrams.front().Destination;
    std::size_t totalBytes = segmentSize;
    std::size_t count = 1;
    while (count < datagrams.size() && count < MaxUdpGsoSegments)
    {
        const auto& candidate = datagrams[count];
        if (candidate.Destination != destination || candidate.Payload.empty() ||
            candidate.Payload.size() > segmentSize ||
            totalBytes + candidate.Payload.size() > MaximumUdpDatagramSize)
        {
            break;
        }
        totalBytes += candidate.Payload.size();
        ++count;
        if (candidate.Payload.size() < segmentSize)
        {
            break;
        }
    }
    return count >= 2 ? count : 0;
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
