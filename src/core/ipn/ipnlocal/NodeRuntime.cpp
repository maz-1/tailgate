#include "tailgate/ipn/ipnlocal/NodeRuntime.h"

#include <utility>

#include <tailgate/net/dns/TailnetDns.h>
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

void NodeRuntime::HandleHostPacket(const std::vector<std::uint8_t>& packet,
                                   const PacketDelivery& delivery,
                                   std::vector<HostDnsQuery>* forwardedDns,
                                   base::TimeProvider::TimePoint now)
{
    if (const auto query = net::packet::Ipv4UdpDatagram::Parse(packet);
        query && query->Destination() == net::dns::MagicDnsIpv4Address &&
        query->DestinationPort() == net::dns::DnsPort)
    {
        const auto self = net::Ipv4Address::TryParse(m_network.SelfAddress());
        if (self && query->Source() == self->HostOrder())
        {
            if (auto response = net::dns::TailnetDnsResponse::Build(m_network, packet))
            {
                if (forwardedDns != nullptr)
                {
                    constexpr std::uint8_t DnsResponseCodeRefused = 5;
                    const auto parsedResponse = net::packet::Ipv4UdpDatagram::Parse(*response);
                    if (parsedResponse && parsedResponse->Payload().size() >= 4 &&
                        (parsedResponse->Payload()[3] & 0x0fU) == DnsResponseCodeRefused)
                    {
                        forwardedDns->push_back(HostDnsQuery{
                            .Client = net::Endpoint(*self, query->SourcePort()),
                            .Payload = std::vector<std::uint8_t>(query->Payload().begin(),
                                                                query->Payload().end()),
                        });
                        return;
                    }
                }
                (void)delivery.Host(std::move(*response));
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
                                                std::vector<std::uint8_t> packet,
                                                base::TimeProvider::TimePoint now,
                                                const PacketDelivery& delivery)
{
    NodeReceiveResult result;
    if (const auto pong = net::packet::TsmpPacket::ParsePong(packet))
    {
        result.Ping = m_pings.CompleteTsmp(pong->Token(), pong->PeerApiPort(), now);
        return result;
    }
    if ((result.Dns = m_dns.CompletePacket(packet)))
    {
        return result;
    }
    if (m_filter.CheckInbound(packet, now) == FilterVerdict::Drop)
    {
        return result;
    }
    if (m_dispatch.HandlePeerPacket(peer, packet))
    {
        return result;
    }
    if (m_peerApiPort)
    {
        if (const auto pong = net::packet::TsmpPacket::BuildPong(packet, *m_peerApiPort))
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
