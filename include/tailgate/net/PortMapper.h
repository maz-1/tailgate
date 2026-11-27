#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <tailgate/net/Endpoint.h>
#include <tailgate/net/IpAddress.h>
#include <tailgate/net/Ipv4Address.h>

namespace tailgate::net
{

enum class PortMapProtocol : std::uint8_t
{
    Udp = 1,
    Tcp = 2,
};

struct NatPmpMappingResult
{
    std::uint16_t InternalPort = 0;
    std::uint16_t ExternalPort = 0;
    std::uint32_t LifetimeSeconds = 0;
};

struct PcpMapResult
{
    std::uint16_t InternalPort = 0;
    std::uint16_t ExternalPort = 0;
    std::uint32_t LifetimeSeconds = 0;
    IpAddress ExternalAddress;
};

[[nodiscard]] std::vector<std::uint8_t> BuildNatPmpPublicAddressRequest();
[[nodiscard]] std::optional<Ipv4Address>
ParseNatPmpPublicAddressResponse(const std::vector<std::uint8_t>& response);

[[nodiscard]] std::vector<std::uint8_t>
BuildNatPmpMappingRequest(PortMapProtocol protocol,
                          std::uint16_t internalPort,
                          std::uint16_t externalPort,
                          std::uint32_t lifetimeSeconds);
[[nodiscard]] std::optional<NatPmpMappingResult>
ParseNatPmpMappingResponse(const std::vector<std::uint8_t>& response, PortMapProtocol protocol);

[[nodiscard]] std::vector<std::uint8_t> BuildPcpMapRequest(const IpAddress& internalAddress,
                                                            std::array<std::uint8_t, 12> nonce,
                                                            std::uint8_t ipProtocol,
                                                            std::uint16_t internalPort,
                                                            std::uint16_t externalPort,
                                                            std::uint32_t lifetimeSeconds);
[[nodiscard]] std::optional<PcpMapResult>
ParsePcpMapResponse(const std::vector<std::uint8_t>& response,
                    std::array<std::uint8_t, 12> expectedNonce);

[[nodiscard]] std::string BuildSsdpDiscoverRequest();
[[nodiscard]] std::optional<std::string> ParseSsdpLocation(std::string_view response);
[[nodiscard]] std::string BuildUpnpAddPortMappingSoap(std::string_view internalIp,
                                                      std::uint16_t externalPort,
                                                      std::uint16_t internalPort,
                                                      std::string_view protocol,
                                                      std::uint32_t lifetimeSeconds,
                                                      std::string_view serviceType);
[[nodiscard]] std::optional<std::string> ParseUpnpExternalIpSoap(std::string_view soapXml);

} // namespace tailgate::net
