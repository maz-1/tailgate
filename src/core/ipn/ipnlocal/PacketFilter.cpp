#include "tailgate/ipn/ipnlocal/PacketFilter.h"

#include <algorithm>
#include <chrono>

#include <tailgate/net/packet/Ip.h>

namespace tailgate::ipn::ipnlocal
{
namespace
{

constexpr std::size_t MaxTrackedFlows = 1024;
constexpr std::uint8_t ProtoIcmpV4 = 1;
constexpr std::uint8_t ProtoTcp = 6;
constexpr std::uint8_t ProtoUdp = 17;
constexpr std::uint8_t ProtoIcmpV6 = 58;

constexpr auto TcpFlowTtl = std::chrono::seconds(120);
constexpr auto UdpFlowTtl = std::chrono::seconds(60);
constexpr auto IcmpFlowTtl = std::chrono::seconds(30);

constexpr std::uint16_t Read16(std::span<const std::uint8_t> data, std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[offset]) << 8U) |
                                      data[offset + 1]);
}

bool MatchesDefaultProtocol(std::uint8_t protocol) noexcept
{
    return protocol == ProtoIcmpV4 || protocol == ProtoTcp || protocol == ProtoUdp ||
           protocol == ProtoIcmpV6;
}

bool MatchesProtocolList(const std::vector<std::uint8_t>& protocols,
                         std::uint8_t protocol) noexcept
{
    if (protocols.empty())
    {
        return MatchesDefaultProtocol(protocol);
    }
    return std::ranges::find(protocols, protocol) != protocols.end();
}

bool MatchesAddress(const std::vector<net::IpRange>& ranges,
                    const net::IpAddress& address) noexcept
{
    return std::ranges::any_of(ranges,
                               [&](const net::IpRange& range)
                               {
                                   return range.Contains(address);
                               });
}

} // namespace

void PacketFilter::SetNetworkConfig(const types::netmap::NetworkConfig& config)
{
    m_rules.clear();
    m_enforceRules = config.HasPacketFilter();
    for (const auto& [name, chunk] : config.PacketFilters())
    {
        (void)name;
        m_rules.insert(m_rules.end(), chunk.begin(), chunk.end());
    }
}

void PacketFilter::SetShieldsUp(bool enabled) noexcept
{
    m_shieldsUp = enabled;
}

bool PacketFilter::ShieldsUp() const noexcept
{
    return m_shieldsUp;
}

void PacketFilter::PruneExpired(base::TimeProvider::TimePoint now)
{
    std::erase_if(m_flows,
                  [now](const TrackedFlow& flow)
                  {
                      return flow.ExpiresAt <= now;
                  });
}

void PacketFilter::TrackFlow(TrackedFlow flow)
{
    for (TrackedFlow& existing : m_flows)
    {
        if (existing.Protocol == flow.Protocol && existing.Local == flow.Local &&
            existing.Remote == flow.Remote && existing.LocalPort == flow.LocalPort &&
            existing.RemotePort == flow.RemotePort && existing.Identifier == flow.Identifier)
        {
            existing.ExpiresAt = flow.ExpiresAt;
            return;
        }
    }
    if (m_flows.size() >= MaxTrackedFlows)
    {
        m_flows.pop_front();
    }
    m_flows.push_back(std::move(flow));
}

bool PacketFilter::MatchesTrackedFlow(std::uint8_t protocol,
                                        const net::IpAddress& local,
                                        const net::IpAddress& remote,
                                        std::uint16_t localPort,
                                        std::uint16_t remotePort,
                                        std::uint16_t identifier,
                                        base::TimeProvider::TimePoint now,
                                        base::TimeProvider::Duration ttl)
{
    for (TrackedFlow& flow : m_flows)
    {
        if (flow.Protocol == protocol && flow.Local == local && flow.Remote == remote &&
            flow.LocalPort == localPort && flow.RemotePort == remotePort &&
            flow.Identifier == identifier && flow.ExpiresAt > now)
        {
            flow.ExpiresAt = now + ttl;
            return true;
        }
    }
    return false;
}

void PacketFilter::RecordOutbound(std::span<const std::uint8_t> packet,
                                  base::TimeProvider::TimePoint now)
{
    const auto envelope = net::packet::ParseIpEnvelope(packet);
    if (!envelope || !envelope->FirstFragment)
    {
        return;
    }
    PruneExpired(now);
    const std::size_t offset = envelope->PayloadOffset;
    if (envelope->Protocol == ProtoTcp && packet.size() >= offset + 14)
    {
        TrackFlow(TrackedFlow{
            .Protocol = ProtoTcp,
            .Local = envelope->Source,
            .Remote = envelope->Destination,
            .LocalPort = Read16(packet, offset),
            .RemotePort = Read16(packet, offset + 2),
            .Identifier = 0,
            .ExpiresAt = now + TcpFlowTtl,
        });
    }
    else if (envelope->Protocol == ProtoUdp && packet.size() >= offset + 8)
    {
        TrackFlow(TrackedFlow{
            .Protocol = ProtoUdp,
            .Local = envelope->Source,
            .Remote = envelope->Destination,
            .LocalPort = Read16(packet, offset),
            .RemotePort = Read16(packet, offset + 2),
            .Identifier = 0,
            .ExpiresAt = now + UdpFlowTtl,
        });
    }
    else if (envelope->Protocol == ProtoIcmpV4 && packet.size() >= offset + 8 &&
             packet[offset] == 8)
    {
        TrackFlow(TrackedFlow{
            .Protocol = ProtoIcmpV4,
            .Local = envelope->Source,
            .Remote = envelope->Destination,
            .LocalPort = 0,
            .RemotePort = 0,
            .Identifier = Read16(packet, offset + 4),
            .ExpiresAt = now + IcmpFlowTtl,
        });
    }
    else if (envelope->Protocol == ProtoIcmpV6 && packet.size() >= offset + 8 &&
             packet[offset] == 128)
    {
        TrackFlow(TrackedFlow{
            .Protocol = ProtoIcmpV6,
            .Local = envelope->Source,
            .Remote = envelope->Destination,
            .LocalPort = 0,
            .RemotePort = 0,
            .Identifier = Read16(packet, offset + 4),
            .ExpiresAt = now + IcmpFlowTtl,
        });
    }
}

FilterVerdict PacketFilter::CheckInbound(std::span<const std::uint8_t> packet,
                                         base::TimeProvider::TimePoint now)
{
    const auto envelope = net::packet::ParseIpEnvelope(packet);
    if (!envelope)
    {
        return FilterVerdict::Drop;
    }
    PruneExpired(now);

    const std::size_t offset = envelope->PayloadOffset;
    bool hasPorts = false;
    std::uint16_t srcPort = 0;
    std::uint16_t dstPort = 0;

    if (envelope->FirstFragment)
    {
        if (envelope->Protocol == ProtoTcp && packet.size() >= offset + 14)
        {
            hasPorts = true;
            srcPort = Read16(packet, offset);
            dstPort = Read16(packet, offset + 2);
            const std::uint8_t tcpFlags = packet[offset + 13];
            const bool bareSyn = (tcpFlags & 0x02U) != 0 && (tcpFlags & 0x10U) == 0;
            if (!bareSyn && MatchesTrackedFlow(ProtoTcp,
                                               envelope->Destination,
                                               envelope->Source,
                                               dstPort,
                                               srcPort,
                                               0,
                                               now,
                                               TcpFlowTtl))
            {
                return FilterVerdict::Accept;
            }
        }
        else if (envelope->Protocol == ProtoUdp && packet.size() >= offset + 8)
        {
            hasPorts = true;
            srcPort = Read16(packet, offset);
            dstPort = Read16(packet, offset + 2);
            if (MatchesTrackedFlow(ProtoUdp,
                                   envelope->Destination,
                                   envelope->Source,
                                   dstPort,
                                   srcPort,
                                   0,
                                   now,
                                   UdpFlowTtl))
            {
                return FilterVerdict::Accept;
            }
        }
        else if (envelope->Protocol == ProtoIcmpV4 && packet.size() >= offset + 8)
        {
            const std::uint8_t type = packet[offset];
            if (type == 3 || type == 11)
            {
                return FilterVerdict::Accept;
            }
            if (type == 0 && MatchesTrackedFlow(ProtoIcmpV4,
                                                envelope->Destination,
                                                envelope->Source,
                                                0,
                                                0,
                                                Read16(packet, offset + 4),
                                                now,
                                                IcmpFlowTtl))
            {
                return FilterVerdict::Accept;
            }
        }
        else if (envelope->Protocol == ProtoIcmpV6 && packet.size() >= offset + 8)
        {
            const std::uint8_t type = packet[offset];
            if (type == 1 || type == 2 || type == 3)
            {
                return FilterVerdict::Accept;
            }
            if (type == 129 && MatchesTrackedFlow(ProtoIcmpV6,
                                                  envelope->Destination,
                                                  envelope->Source,
                                                  0,
                                                  0,
                                                  Read16(packet, offset + 4),
                                                  now,
                                                  IcmpFlowTtl))
            {
                return FilterVerdict::Accept;
            }
        }
    }

    if (m_shieldsUp)
    {
        return FilterVerdict::Drop;
    }
    if (!m_enforceRules)
    {
        return FilterVerdict::Accept;
    }

    for (const auto& rule : m_rules)
    {
        if (!MatchesProtocolList(rule.IpProtocols, envelope->Protocol))
        {
            continue;
        }
        if (!MatchesAddress(rule.Sources, envelope->Source))
        {
            continue;
        }
        for (const auto& destination : rule.Destinations)
        {
            if (!destination.Addresses.Contains(envelope->Destination))
            {
                continue;
            }
            if (!envelope->FirstFragment)
            {
                if (destination.Ports.IsAny())
                {
                    return FilterVerdict::Accept;
                }
                continue;
            }
            if (hasPorts)
            {
                if (destination.Ports.Contains(dstPort))
                {
                    return FilterVerdict::Accept;
                }
            }
            else if (destination.Ports.IsAny())
            {
                return FilterVerdict::Accept;
            }
        }
    }
    return FilterVerdict::Drop;
}

} // namespace tailgate::ipn::ipnlocal
