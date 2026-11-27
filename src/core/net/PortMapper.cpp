#include "tailgate/net/PortMapper.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <format>

#include <tailgate/base/Strings.h>

namespace tailgate::net
{
namespace
{

void AppendBe16(std::vector<std::uint8_t>& out, std::uint16_t v)
{
    out.push_back(static_cast<std::uint8_t>(v >> 8U));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}

void AppendBe32(std::vector<std::uint8_t>& out, std::uint32_t v)
{
    out.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}

std::uint16_t ReadBe16(const std::vector<std::uint8_t>& data, std::size_t off) noexcept
{
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[off]) << 8U) | data[off + 1]);
}

std::uint32_t ReadBe32(const std::vector<std::uint8_t>& data, std::size_t off) noexcept
{
    return (static_cast<std::uint32_t>(data[off]) << 24U) |
           (static_cast<std::uint32_t>(data[off + 1]) << 16U) |
           (static_cast<std::uint32_t>(data[off + 2]) << 8U) | data[off + 3];
}

void WriteMappedIpv6(const IpAddress& address, std::uint8_t* dst16) noexcept
{
    const auto bytes = address.Bytes();
    if (address.Family() == AddressFamily::Ipv4)
    {
        std::memset(dst16, 0, 10);
        dst16[10] = 0xFF;
        dst16[11] = 0xFF;
        std::memcpy(dst16 + 12, bytes.data(), 4);
        return;
    }
    std::memcpy(dst16, bytes.data(), 16);
}

IpAddress DecodeMappedIpv6(const std::uint8_t* src16) noexcept
{
    constexpr std::array<std::uint8_t, 12> kV4MappedPrefix{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    if (std::equal(kV4MappedPrefix.begin(), kV4MappedPrefix.end(), src16))
    {
        return IpAddress(
            Ipv4Address::FromOctets(src16[12], src16[13], src16[14], src16[15]));
    }
    std::array<std::uint8_t, 16> raw{};
    std::memcpy(raw.data(), src16, raw.size());
    return IpAddress::FromIpv6(raw);
}

} // namespace

std::vector<std::uint8_t> BuildNatPmpPublicAddressRequest()
{
    return {0x00, 0x00};
}

std::optional<Ipv4Address>
ParseNatPmpPublicAddressResponse(const std::vector<std::uint8_t>& response)
{
    if (response.size() < 12 || response[0] != 0x00 || response[1] != 0x80 ||
        ReadBe16(response, 2) != 0)
    {
        return std::nullopt;
    }
    return Ipv4Address::FromHostOrder(ReadBe32(response, 8));
}

std::vector<std::uint8_t> BuildNatPmpMappingRequest(PortMapProtocol protocol,
                                                    std::uint16_t internalPort,
                                                    std::uint16_t externalPort,
                                                    std::uint32_t lifetimeSeconds)
{
    std::vector<std::uint8_t> req;
    req.reserve(12);
    req.push_back(0x00);
    req.push_back(static_cast<std::uint8_t>(protocol));
    AppendBe16(req, 0);
    AppendBe16(req, internalPort);
    AppendBe16(req, externalPort);
    AppendBe32(req, lifetimeSeconds);
    return req;
}

std::optional<NatPmpMappingResult>
ParseNatPmpMappingResponse(const std::vector<std::uint8_t>& response, PortMapProtocol protocol)
{
    const std::uint8_t expectedOpcode =
        static_cast<std::uint8_t>(0x80U | static_cast<std::uint8_t>(protocol));
    if (response.size() < 16 || response[0] != 0x00 || response[1] != expectedOpcode ||
        ReadBe16(response, 2) != 0)
    {
        return std::nullopt;
    }
    return NatPmpMappingResult{
        .InternalPort = ReadBe16(response, 8),
        .ExternalPort = ReadBe16(response, 10),
        .LifetimeSeconds = ReadBe32(response, 12),
    };
}

std::vector<std::uint8_t> BuildPcpMapRequest(const IpAddress& internalAddress,
                                             std::array<std::uint8_t, 12> nonce,
                                             std::uint8_t ipProtocol,
                                             std::uint16_t internalPort,
                                             std::uint16_t externalPort,
                                             std::uint32_t lifetimeSeconds)
{
    // PCP header (24 bytes) + MAP opcode payload (36 bytes) = 60 bytes
    std::vector<std::uint8_t> req(60, 0);
    req[0] = 2; // version = 2
    req[1] = 1; // opcode = MAP (R=0)
    // lifetime [4..7]
    req[4] = static_cast<std::uint8_t>((lifetimeSeconds >> 24U) & 0xFFU);
    req[5] = static_cast<std::uint8_t>((lifetimeSeconds >> 16U) & 0xFFU);
    req[6] = static_cast<std::uint8_t>((lifetimeSeconds >> 8U) & 0xFFU);
    req[7] = static_cast<std::uint8_t>(lifetimeSeconds & 0xFFU);
    WriteMappedIpv6(internalAddress, req.data() + 8);
    // MAP payload at offset 24:
    std::memcpy(req.data() + 24, nonce.data(), nonce.size());
    req[36] = ipProtocol;
    req[40] = static_cast<std::uint8_t>(internalPort >> 8U);
    req[41] = static_cast<std::uint8_t>(internalPort & 0xFFU);
    req[42] = static_cast<std::uint8_t>(externalPort >> 8U);
    req[43] = static_cast<std::uint8_t>(externalPort & 0xFFU);
    return req;
}

std::optional<PcpMapResult> ParsePcpMapResponse(const std::vector<std::uint8_t>& response,
                                                std::array<std::uint8_t, 12> expectedNonce)
{
    if (response.size() < 60 || response[0] != 2 || response[1] != 0x81 || response[3] != 0)
    {
        return std::nullopt;
    }
    if (!std::equal(expectedNonce.begin(), expectedNonce.end(), response.begin() + 24))
    {
        return std::nullopt;
    }
    return PcpMapResult{
        .InternalPort = ReadBe16(response, 40),
        .ExternalPort = ReadBe16(response, 42),
        .LifetimeSeconds = ReadBe32(response, 4),
        .ExternalAddress = DecodeMappedIpv6(response.data() + 44),
    };
}

std::string BuildSsdpDiscoverRequest()
{
    return "M-SEARCH * HTTP/1.1\r\n"
           "HOST: 239.255.255.250:1900\r\n"
           "MAN: \"ssdp:discover\"\r\n"
           "MX: 1\r\n"
           "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
}

std::optional<std::string> ParseSsdpLocation(std::string_view response)
{
    std::size_t cursor = 0;
    while (cursor < response.size())
    {
        const std::size_t next = response.find("\r\n", cursor);
        const std::string_view line =
            next == std::string_view::npos ? response.substr(cursor)
                                           : response.substr(cursor, next - cursor);
        const std::size_t colon = line.find(':');
        if (colon != std::string_view::npos)
        {
            const std::string header =
                tailgate::base::ToLower(tailgate::base::Trim(line.substr(0, colon)));
            if (header == "location")
            {
                const std::string_view url = tailgate::base::Trim(line.substr(colon + 1));
                if (!url.empty())
                {
                    return std::string(url);
                }
            }
        }
        if (next == std::string_view::npos)
        {
            break;
        }
        cursor = next + 2;
    }
    return std::nullopt;
}

std::string BuildUpnpAddPortMappingSoap(std::string_view internalIp,
                                        std::uint16_t externalPort,
                                        std::uint16_t internalPort,
                                        std::string_view protocol,
                                        std::uint32_t lifetimeSeconds,
                                        std::string_view serviceType)
{
    return std::format(
        "<?xml version=\"1.0\"?>"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body>"
        "<u:AddPortMapping xmlns:u=\"{}\">"
        "<NewRemoteHost></NewRemoteHost>"
        "<NewExternalPort>{}</NewExternalPort>"
        "<NewProtocol>{}</NewProtocol>"
        "<NewInternalPort>{}</NewInternalPort>"
        "<NewInternalClient>{}</NewInternalClient>"
        "<NewEnabled>1</NewEnabled>"
        "<NewPortMappingDescription>tailgate</NewPortMappingDescription>"
        "<NewLeaseDuration>{}</NewLeaseDuration>"
        "</u:AddPortMapping>"
        "</s:Body></s:Envelope>",
        serviceType,
        externalPort,
        protocol,
        internalPort,
        internalIp,
        lifetimeSeconds);
}

std::optional<std::string> ParseUpnpExternalIpSoap(std::string_view soapXml)
{
    constexpr std::string_view kOpenTag = "<NewExternalIPAddress>";
    constexpr std::string_view kCloseTag = "</NewExternalIPAddress>";
    const std::size_t start = soapXml.find(kOpenTag);
    if (start == std::string_view::npos)
    {
        return std::nullopt;
    }
    const std::size_t valueStart = start + kOpenTag.size();
    const std::size_t end = soapXml.find(kCloseTag, valueStart);
    if (end == std::string_view::npos || end == valueStart)
    {
        return std::nullopt;
    }
    return std::string(tailgate::base::Trim(soapXml.substr(valueStart, end - valueStart)));
}

} // namespace tailgate::net
