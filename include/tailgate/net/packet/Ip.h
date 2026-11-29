#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <initializer_list>
#include <span>
#include <vector>

#include <tailgate/net/IpAddress.h>

namespace tailgate::net::packet
{

// Routing/authentication envelope only. Transport validation and reassembly
// remain the receiving TCP/IP stack's responsibility.
struct IpEnvelope
{
    IpAddress Source;
    IpAddress Destination;
    std::uint8_t Protocol = 0;
    std::size_t PayloadOffset = 0;
    bool Fragmented = false;
    bool FirstFragment = true;
    // IPv6 next-header value immediately after the fragment header, shared by
    // every fragment even when only the first can expose the final transport.
    std::optional<std::uint8_t> FragmentProtocol;
};

[[nodiscard]] std::optional<IpEnvelope> ParseIpEnvelope(std::span<const std::uint8_t> packet);

class Ipv6UdpDatagram
{
public:
    Ipv6UdpDatagram(IpAddress source,
                    IpAddress destination,
                    std::uint16_t sourcePort,
                    std::uint16_t destinationPort,
                    std::vector<std::uint8_t> payload);

    [[nodiscard]] static std::vector<std::uint8_t> Build(const IpAddress& source,
                                                         const IpAddress& destination,
                                                         std::uint16_t sourcePort,
                                                         std::uint16_t destinationPort,
                                                         std::span<const std::uint8_t> payload);
    [[nodiscard]] static std::vector<std::uint8_t> Build(const IpAddress& source,
                                                         const IpAddress& destination,
                                                         std::uint16_t sourcePort,
                                                         std::uint16_t destinationPort,
                                                         std::initializer_list<std::uint8_t> payload)
    {
        const std::vector<std::uint8_t> bytes(payload);
        return Build(source, destination, sourcePort, destinationPort, bytes);
    }
    [[nodiscard]] static std::optional<Ipv6UdpDatagram>
    Parse(std::span<const std::uint8_t> packet);

    [[nodiscard]] const IpAddress& Source() const noexcept;
    [[nodiscard]] const IpAddress& Destination() const noexcept;
    [[nodiscard]] std::uint16_t SourcePort() const noexcept;
    [[nodiscard]] std::uint16_t DestinationPort() const noexcept;
    [[nodiscard]] const std::vector<std::uint8_t>& Payload() const noexcept;

private:
    IpAddress m_source;
    IpAddress m_destination;
    std::uint16_t m_sourcePort = 0;
    std::uint16_t m_destinationPort = 0;
    std::vector<std::uint8_t> m_payload;
};

} // namespace tailgate::net::packet
