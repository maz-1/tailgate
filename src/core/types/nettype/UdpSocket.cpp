#include "tailgate/types/nettype/UdpSocket.h"

namespace tailgate::types::nettype
{

UdpSocket::~UdpSocket() = default;

bool UdpSocket::ClearTransientError()
{
    return false;
}

std::size_t UdpSocket::TryReceiveBatch(std::size_t maximumDatagrams,
                                       std::size_t maximumSize,
                                       std::vector<UdpDatagram>& datagrams,
                                       SocketIoResult& terminalResult)
{
    std::size_t count = 0;
    terminalResult = SocketIoResult::Complete;
    for (; count < maximumDatagrams; ++count)
    {
        UdpReceiveResult received = TryReceive(maximumSize);
        if (received.Result != SocketIoResult::Complete)
        {
            terminalResult = received.Result;
            break;
        }
        datagrams.push_back(std::move(received.Datagram));
    }
    return count;
}

std::size_t UdpSocket::TrySendBatch(std::span<const UdpOutboundDatagram> datagrams,
                                    SocketIoResult& lastResult)
{
    lastResult = SocketIoResult::Complete;
    std::size_t sentCount = 0;
    for (const UdpOutboundDatagram& datagram : datagrams)
    {
        std::vector<std::uint8_t> copy(datagram.Payload.begin(), datagram.Payload.end());
        const SocketIoResult result = TrySendTo(datagram.Destination, copy);
        if (result != SocketIoResult::Complete)
        {
            lastResult = result;
            break;
        }
        ++sentCount;
    }
    return sentCount;
}

UdpSocketFactory::~UdpSocketFactory() = default;

} // namespace tailgate::types::nettype
