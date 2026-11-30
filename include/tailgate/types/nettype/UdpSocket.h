#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <tailgate/base/EventLoop.h>
#include <tailgate/net/Endpoint.h>
#include <tailgate/types/nettype/PacketBuffer.h>

namespace tailgate::types::nettype
{

enum class SocketIoResult
{
    Complete,
    WouldBlock,
    Unavailable,
    Closed,
};

struct UdpDatagram
{
    tailgate::net::Endpoint Source;
    // Pooled storage shared with the receive buffer, so a datagram costs no copy or allocation.
    PacketBuffer Payload;
};

struct UdpReceiveResult
{
    SocketIoResult Result = SocketIoResult::WouldBlock;
    UdpDatagram Datagram;
};

struct UdpOutboundDatagram
{
    tailgate::net::Endpoint Destination;
    std::span<const std::uint8_t> Payload;
};

class UdpSocket
{
public:
    virtual ~UdpSocket();

    [[nodiscard]] virtual SocketIoResult TrySendTo(const tailgate::net::Endpoint& destination,
                                                   std::span<const std::uint8_t> payload) = 0;
    [[nodiscard]] virtual UdpReceiveResult TryReceive(std::size_t maximumSize) = 0;
    [[nodiscard]] virtual std::size_t
    TryReceiveBatch(std::size_t maximumDatagrams,
                    std::size_t maximumSize,
                    std::vector<UdpDatagram>& datagrams,
                    SocketIoResult& terminalResult);
    [[nodiscard]] virtual std::size_t
    TrySendBatch(std::span<const UdpOutboundDatagram> datagrams, SocketIoResult& lastResult);
    // Port zero means native binding is still pending. A completed bind has a
    // nonzero port and signals Writable; setup failure signals Error instead.
    [[nodiscard]] virtual tailgate::net::Endpoint LocalEndpoint() const = 0;
    // Clears any pending asynchronous socket error. Returns true if the error was a transient
    // per-datagram/path error (such as ICMP unreachable/refused) and the socket remains usable.
    [[nodiscard]] virtual bool ClearTransientError();
    virtual void SetWriteInterest(bool enabled) = 0;
    virtual void Close() noexcept = 0;
};

struct UdpSocketOptions
{
    tailgate::net::Endpoint BindEndpoint;
    std::optional<std::string> NetworkInterface;
    tailgate::base::EventToken ReadinessToken;
    // Go's magicsock binds wildcard with fwmark so one socket can serve every local interface.
    bool BindToNetworkInterface = true;
};

class UdpSocketFactory
{
public:
    virtual ~UdpSocketFactory();

    // Must return without waiting for platform I/O. A socket whose native setup is still pending
    // reports SocketIoResult::WouldBlock until the event loop delivers its readiness event.
    [[nodiscard]] virtual std::unique_ptr<UdpSocket>
    OpenUdpSocket(const UdpSocketOptions& options) = 0;
};

} // namespace tailgate::types::nettype
