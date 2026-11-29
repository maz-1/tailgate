#include "tailgate/ipn/ipnlocal/NodeRuntime.h"

#include <utility>

#include <tailgate/net/dns/TailnetDns.h>
#include <tailgate/net/packet/Ip.h>
#include <tailgate/net/packet/Ipv4.h>
#include <tailgate/net/packet/Tsmp.h>

namespace tailgate::ipn::ipnlocal
{

NodeRuntime::NodeRuntime(LocalServices& services, DnsForwarder& dns, wgengine::ping::Tracker& pings)
    : m_dispatch(services), m_dns(dns), m_pings(pings)
{
}

void NodeRuntime::SetNetworkConfig(const types::netmap::NetworkConfig& config)
{
    m_dispatch.SetNetworkConfig(config);
    m_filter.SetNetworkConfig(config);
    m_network = config;
}

void NodeRuntime::SetPeerApiPort(std::optional<std::uint16_t> port) noexcept
{
    m_peerApiPort = port;
}

void NodeRuntime::SetShieldsUp(bool enabled) noexcept
{
    m_filter.SetShieldsUp(enabled);
}

void NodeRuntime::HandleHostPacket(std::span<const std::uint8_t> packet,
                                   const PacketDelivery& delivery,
                                   std::vector<HostDnsQuery>* forwardedDns,
                                   base::TimeProvider::TimePoint now)
{
    const auto dispatchMagicDns = [&](const net::Endpoint& client,
                                      std::span<const std::uint8_t> queryPayload)
    {
        if (auto response = net::dns::TailnetDnsResponse::Build(m_network, packet))
        {
            if (forwardedDns != nullptr)
            {
                constexpr std::uint8_t DnsResponseCodeRefused = 5;
                std::optional<std::vector<std::uint8_t>> responsePayload;
                if (client.Family() == net::AddressFamily::Ipv6)
                {
                    if (const auto parsed = net::packet::Ipv6UdpDatagram::Parse(*response))
                    {
                        responsePayload = parsed->Payload();
                    }
                }
                else if (const auto parsed = net::packet::Ipv4UdpDatagram::Parse(*response))
                {
                    responsePayload = parsed->Payload();
                }
                if (responsePayload && responsePayload->size() >= 4 &&
                    ((*responsePayload)[3] & 0x0fU) == DnsResponseCodeRefused)
                {
                    forwardedDns->push_back(HostDnsQuery{
                        .Client = client,
                        .Payload = std::vector<std::uint8_t>(queryPayload.begin(),
                                                            queryPayload.end()),
                    });
                    return;
                }
            }
            (void)delivery.Host(tailgate::types::nettype::PacketBuffer::CopyFrom(*response));
        }
    };

    if (const auto query = net::packet::Ipv4UdpDatagram::Parse(packet);
        query && query->Destination() == net::dns::MagicDnsIpv4Address &&
        query->DestinationPort() == net::dns::DnsPort)
    {
        const auto self = net::Ipv4Address::TryParse(m_network.SelfAddress());
        if (self && query->Source() == self->HostOrder())
        {
            dispatchMagicDns(net::Endpoint(*self, query->SourcePort()), query->Payload());
        }
        return;
    }
    if (const auto queryV6 = net::packet::Ipv6UdpDatagram::Parse(packet);
        queryV6 && queryV6->Destination() == net::dns::MagicDnsIpv6Address() &&
        queryV6->DestinationPort() == net::dns::DnsPort)
    {
        for (const std::string& candidate : m_network.SelfAddresses())
        {
            if (const auto parsed = net::IpAddress::TryParse(candidate);
                parsed && *parsed == queryV6->Source())
            {
                dispatchMagicDns(net::Endpoint(queryV6->Source(), queryV6->SourcePort()),
                                 queryV6->Payload());
                break;
            }
        }
        return;
    }
    m_filter.RecordOutbound(packet, now);
    if (!m_dispatch.HandleHostPacket(packet))
    {
        // IPv4 and IPv6 routing both belong to the shared WireGuard router.
        delivery.Network(packet);
    }
}

NodeReceiveResult NodeRuntime::HandlePeerPacket(const crypto::Bytes32& peer,
                                                tailgate::types::nettype::PacketBuffer packet,
                                                base::TimeProvider::TimePoint now,
                                                const PacketDelivery& delivery)
{
    NodeReceiveResult result;
    const std::span<const std::uint8_t> bytes = packet.Bytes();
    if (const auto pong = net::packet::TsmpPacket::ParsePong(bytes))
    {
        result.Ping = m_pings.CompleteTsmp(pong->Token(), pong->PeerApiPort(), now);
        return result;
    }
    if ((result.Dns = m_dns.CompletePacket(bytes)))
    {
        return result;
    }
    if (m_filter.CheckInbound(bytes, now) == FilterVerdict::Drop)
    {
        return result;
    }
    if (m_dispatch.HandlePeerPacket(peer, bytes))
    {
        return result;
    }
    if (m_peerApiPort)
    {
        if (const auto pong = net::packet::TsmpPacket::BuildPong(bytes, *m_peerApiPort))
        {
            delivery.Peer(peer, *pong);
            return result;
        }
    }
    result.HostAvailable = delivery.Host(std::move(packet));
    return result;
}

void NodeRuntime::Poll(std::size_t maximumPackets, const PacketDelivery& delivery)
{
    m_dispatch.Poll(maximumPackets, delivery);
}

std::optional<base::TimeProvider::TimePoint> NodeRuntime::NextDeadline() const
{
    auto deadline = m_dispatch.NextDeadline();
    for (const auto candidate : {m_dns.NextDeadline(), m_pings.NextDeadline()})
    {
        if (candidate && (!deadline || *candidate < *deadline))
        {
            deadline = candidate;
        }
    }
    return deadline;
}

} // namespace tailgate::ipn::ipnlocal
