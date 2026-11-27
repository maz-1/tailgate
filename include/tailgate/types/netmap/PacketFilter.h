#pragma once

#include <cstdint>
#include <map>
#include <vector>

#include <tailgate/net/IpRange.h>

namespace tailgate::types::netmap
{

struct PortRange
{
    std::uint16_t First = 0;
    std::uint16_t Last = 0;

    [[nodiscard]] constexpr bool IsAny() const noexcept
    {
        return First == 0 && (Last == 0 || Last == 65535);
    }

    [[nodiscard]] constexpr bool Contains(std::uint16_t port) const noexcept
    {
        if (IsAny())
        {
            return true;
        }
        return First <= port && port <= Last;
    }

    [[nodiscard]] constexpr bool operator==(const PortRange&) const noexcept = default;
};

struct NetPortRange
{
    net::IpRange Addresses;
    PortRange Ports;
};

struct PacketFilterRule
{
    std::vector<net::IpRange> Sources;
    std::vector<NetPortRange> Destinations;
    // Empty protocol list matches Tailscale's default protocol set: ICMPv4 (1), TCP (6),
    // UDP (17), and ICMPv6 (58).
    std::vector<std::uint8_t> IpProtocols;
};

using NamedPacketFilters = std::map<std::string, std::vector<PacketFilterRule>>;

} // namespace tailgate::types::netmap
