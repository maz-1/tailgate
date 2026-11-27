#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include <tailgate/net/Endpoint.h>
#include <tailgate/net/Ipv4Address.h>

namespace tailgate::linux_frontend
{

struct GatewayPortMapReport
{
    bool NatPmpSupported = false;
    bool PcpSupported = false;
    std::optional<net::Ipv4Address> ExternalIpv4;
    std::uint16_t ExternalPort = 0;
};

[[nodiscard]] std::optional<net::Ipv4Address> ParseDefaultGatewayIpv4(std::string_view procRoute);
[[nodiscard]] GatewayPortMapReport ProbeGatewayPortMapping(std::uint16_t internalPort);

} // namespace tailgate::linux_frontend
