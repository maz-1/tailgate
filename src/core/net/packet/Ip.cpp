#include "tailgate/net/packet/Ip.h"

#include <algorithm>
#include <array>

namespace tailgate::net::packet
{
namespace
{

constexpr std::size_t Ipv4HeaderLength = 20;
constexpr std::size_t Ipv6HeaderLength = 40;
constexpr std::uint8_t HopByHop = 0;
constexpr std::uint8_t Routing = 43;
constexpr std::uint8_t Fragment = 44;
constexpr std::uint8_t DestinationOptions = 60;
constexpr std::size_t MaximumExtensions = 16;

std::uint16_t Read16(std::span<const std::uint8_t> packet, std::size_t offset)
{
    return static_cast<std::uint16_t>((packet[offset] << 8) | packet[offset + 1]);
}

IpAddress ReadAddress(std::span<const std::uint8_t> bytes)
{
    if (bytes.size() == 4)
    {
        return IpAddress(Ipv4Address::FromOctets(bytes[0], bytes[1], bytes[2], bytes[3]));
    }
    std::array<std::uint8_t, 16> address{};
    std::ranges::copy(bytes, address.begin());
    return IpAddress::FromIpv6(address);
}

} // namespace

std::optional<IpEnvelope> ParseIpEnvelope(std::span<const std::uint8_t> packet)
{
    if (packet.empty())
    {
        return std::nullopt;
    }
    IpEnvelope result;
    if ((packet[0] >> 4) == 4)
    {
        if (packet.size() < Ipv4HeaderLength)
        {
            return std::nullopt;
        }
        result.PayloadOffset = (packet[0] & 15U) * 4U;
        if (result.PayloadOffset < Ipv4HeaderLength || result.PayloadOffset > packet.size() ||
            Read16(packet, 2) != packet.size())
        {
            return std::nullopt;
        }
        result.Source = ReadAddress(packet.subspan(12, 4));
        result.Destination = ReadAddress(packet.subspan(16, 4));
        result.Protocol = packet[9];
        constexpr std::uint16_t FragmentOffsetMask = 0x1fff;
        constexpr std::uint16_t MoreFragments = 0x2000;
        const auto flags = Read16(packet, 6);
        result.FirstFragment = (flags & FragmentOffsetMask) == 0;
        result.Fragmented = (flags & (FragmentOffsetMask | MoreFragments)) != 0;
        return result;
    }
    if ((packet[0] >> 4) != 6 || packet.size() < Ipv6HeaderLength ||
        Read16(packet, 4) + Ipv6HeaderLength != packet.size())
    {
        return std::nullopt;
    }
    result.Source = ReadAddress(packet.subspan(8, 16));
    result.Destination = ReadAddress(packet.subspan(24, 16));
    result.Protocol = packet[6];
    result.PayloadOffset = Ipv6HeaderLength;
    std::size_t extensions = 0;
    while (result.Protocol == HopByHop || result.Protocol == Routing ||
           result.Protocol == Fragment || result.Protocol == DestinationOptions)
    {
        if (++extensions > MaximumExtensions || packet.size() - result.PayloadOffset < 8)
        {
            return std::nullopt;
        }
        const auto offset = result.PayloadOffset;
        const bool fragment = result.Protocol == Fragment;
        const auto length = fragment ? 8U : (static_cast<unsigned>(packet[offset + 1]) + 1) * 8U;
        if (length > packet.size() - offset)
        {
            return std::nullopt;
        }
        result.Protocol = packet[offset];
        result.PayloadOffset += length;
        if (fragment)
        {
            result.FragmentProtocol = result.Protocol;
            constexpr std::uint16_t FragmentOffsetMask = 0xfff8;
            constexpr std::uint16_t MoreFragments = 1;
            const auto flags = Read16(packet, offset + 2);
            result.FirstFragment = (flags & FragmentOffsetMask) == 0;
            result.Fragmented = (flags & (FragmentOffsetMask | MoreFragments)) != 0;
            // A noninitial fragment does not contain the following header. Its
            // next-header value still identifies a directly fragmented TCP segment.
            if (!result.FirstFragment)
            {
                return result;
            }
        }
    }
    return result;
}

namespace
{

constexpr std::uint8_t UdpProtocol = 17;
constexpr std::size_t UdpHeaderLength = 8;

void AddChecksumBytes(std::uint32_t& sum, std::span<const std::uint8_t> bytes) noexcept
{
    for (std::size_t index = 0; index + 1 < bytes.size(); index += 2)
    {
        sum += (static_cast<std::uint32_t>(bytes[index]) << 8U) | bytes[index + 1];
    }
    if ((bytes.size() & 1U) != 0U)
    {
        sum += static_cast<std::uint32_t>(bytes.back()) << 8U;
    }
}

std::uint16_t ComputeIpv6UdpChecksum(std::span<const std::uint8_t> source,
                                     std::span<const std::uint8_t> destination,
                                     std::span<const std::uint8_t> udpSegment) noexcept
{
    std::uint32_t sum = 0;
    AddChecksumBytes(sum, source);
    AddChecksumBytes(sum, destination);
    const std::uint32_t udpLength = static_cast<std::uint32_t>(udpSegment.size());
    sum += (udpLength >> 16U) & 0xffffU;
    sum += udpLength & 0xffffU;
    sum += UdpProtocol;
    AddChecksumBytes(sum, udpSegment);
    while ((sum >> 16U) != 0U)
    {
        sum = (sum & 0xffffU) + (sum >> 16U);
    }
    const std::uint16_t checksum = static_cast<std::uint16_t>(~sum);
    return checksum == 0U ? static_cast<std::uint16_t>(0xffffU) : checksum;
}

} // namespace

Ipv6UdpDatagram::Ipv6UdpDatagram(IpAddress source,
                                 IpAddress destination,
                                 std::uint16_t sourcePort,
                                 std::uint16_t destinationPort,
                                 std::vector<std::uint8_t> payload)
    : m_source(source),
      m_destination(destination),
      m_sourcePort(sourcePort),
      m_destinationPort(destinationPort),
      m_payload(std::move(payload))
{
}

std::vector<std::uint8_t> Ipv6UdpDatagram::Build(const IpAddress& source,
                                                 const IpAddress& destination,
                                                 std::uint16_t sourcePort,
                                                 std::uint16_t destinationPort,
                                                 const std::vector<std::uint8_t>& payload)
{
    if (source.Family() != AddressFamily::Ipv6 || destination.Family() != AddressFamily::Ipv6)
    {
        return {};
    }
    const auto sourceBytes = source.Bytes();
    const auto destinationBytes = destination.Bytes();
    const std::size_t udpLength = UdpHeaderLength + payload.size();
    std::vector<std::uint8_t> packet(Ipv6HeaderLength + udpLength);
    packet[0] = 0x60;
    packet[4] = static_cast<std::uint8_t>(udpLength >> 8U);
    packet[5] = static_cast<std::uint8_t>(udpLength);
    packet[6] = UdpProtocol;
    packet[7] = 64;
    std::copy(sourceBytes.begin(), sourceBytes.end(), packet.begin() + 8);
    std::copy(destinationBytes.begin(), destinationBytes.end(), packet.begin() + 24);

    packet[Ipv6HeaderLength + 0] = static_cast<std::uint8_t>(sourcePort >> 8U);
    packet[Ipv6HeaderLength + 1] = static_cast<std::uint8_t>(sourcePort);
    packet[Ipv6HeaderLength + 2] = static_cast<std::uint8_t>(destinationPort >> 8U);
    packet[Ipv6HeaderLength + 3] = static_cast<std::uint8_t>(destinationPort);
    packet[Ipv6HeaderLength + 4] = static_cast<std::uint8_t>(udpLength >> 8U);
    packet[Ipv6HeaderLength + 5] = static_cast<std::uint8_t>(udpLength);
    std::copy(payload.begin(), payload.end(), packet.begin() + Ipv6HeaderLength + UdpHeaderLength);

    const std::uint16_t checksum = ComputeIpv6UdpChecksum(
        sourceBytes,
        destinationBytes,
        std::span<const std::uint8_t>(packet).subspan(Ipv6HeaderLength));
    packet[Ipv6HeaderLength + 6] = static_cast<std::uint8_t>(checksum >> 8U);
    packet[Ipv6HeaderLength + 7] = static_cast<std::uint8_t>(checksum);
    return packet;
}

std::optional<Ipv6UdpDatagram> Ipv6UdpDatagram::Parse(const std::vector<std::uint8_t>& packet)
{
    const auto envelope = ParseIpEnvelope(packet);
    if (!envelope || envelope->Source.Family() != AddressFamily::Ipv6 ||
        envelope->Fragmented || envelope->Protocol != UdpProtocol ||
        packet.size() < envelope->PayloadOffset + UdpHeaderLength)
    {
        return std::nullopt;
    }
    const auto udpOffset = envelope->PayloadOffset;
    const std::uint16_t udpLength = Read16(packet, udpOffset + 4);
    if (udpLength < UdpHeaderLength || udpOffset + udpLength != packet.size())
    {
        return std::nullopt;
    }
    return Ipv6UdpDatagram(envelope->Source,
                           envelope->Destination,
                           Read16(packet, udpOffset),
                           Read16(packet, udpOffset + 2),
                           std::vector<std::uint8_t>(packet.begin() + udpOffset + UdpHeaderLength,
                                                     packet.end()));
}

const IpAddress& Ipv6UdpDatagram::Source() const noexcept
{
    return m_source;
}

const IpAddress& Ipv6UdpDatagram::Destination() const noexcept
{
    return m_destination;
}

std::uint16_t Ipv6UdpDatagram::SourcePort() const noexcept
{
    return m_sourcePort;
}

std::uint16_t Ipv6UdpDatagram::DestinationPort() const noexcept
{
    return m_destinationPort;
}

const std::vector<std::uint8_t>& Ipv6UdpDatagram::Payload() const noexcept
{
    return m_payload;
}

} // namespace tailgate::net::packet
