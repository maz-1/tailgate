#include "PortMapClient.h"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fstream>
#include <sstream>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <tailgate/crypto/Crypto.h>
#include <tailgate/net/PortMapper.h>

#include "NetlinkRouter.h"
#include "UniqueFd.h"

namespace tailgate::linux_frontend
{
namespace
{

constexpr std::uint16_t NatPmpPcpPort = 5351;
constexpr int GatewayProbeTimeoutMs = 250;

[[nodiscard]] std::optional<std::vector<std::uint8_t>>
ExchangeUdp(int fd, const sockaddr_in& target, const std::vector<std::uint8_t>& request) noexcept
{
    if (sendto(fd,
               request.data(),
               request.size(),
               0,
               reinterpret_cast<const sockaddr*>(&target),
               sizeof(target)) != static_cast<ssize_t>(request.size()))
    {
        return std::nullopt;
    }
    pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
    if (poll(&pfd, 1, GatewayProbeTimeoutMs) <= 0 || (pfd.revents & POLLIN) == 0)
    {
        return std::nullopt;
    }
    std::vector<std::uint8_t> response(128);
    const ssize_t n = recv(fd, response.data(), response.size(), 0);
    if (n <= 0)
    {
        return std::nullopt;
    }
    response.resize(static_cast<std::size_t>(n));
    return response;
}

} // namespace

std::optional<net::Ipv4Address> ParseDefaultGatewayIpv4(std::string_view procRoute)
{
    std::istringstream routes{std::string(procRoute)};
    std::string line;
    std::getline(routes, line);
    while (std::getline(routes, line))
    {
        std::istringstream fields(line);
        std::string iface, destHex, gwHex, flagsHex;
        if (!(fields >> iface >> destHex >> gwHex >> flagsHex))
        {
            continue;
        }
        unsigned flags = 0;
        std::uint32_t gwNetOrder = 0;
        std::istringstream(flagsHex) >> std::hex >> flags;
        std::istringstream(gwHex) >> std::hex >> gwNetOrder;
        if (destHex == "00000000" && gwNetOrder != 0 && (flags & 0x0001U) != 0)
        {
            return net::Ipv4Address::FromHostOrder(ntohl(gwNetOrder));
        }
    }
    return std::nullopt;
}

GatewayPortMapReport ProbeGatewayPortMapping(std::uint16_t internalPort)
{
    GatewayPortMapReport report;
    std::ifstream routes("/proc/net/route");
    if (!routes)
    {
        return report;
    }
    const std::string content{std::istreambuf_iterator<char>(routes),
                              std::istreambuf_iterator<char>()};
    const std::optional<net::Ipv4Address> gateway = ParseDefaultGatewayIpv4(content);
    if (!gateway)
    {
        return report;
    }

    UniqueFd fd(socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (fd.Fd < 0)
    {
        return report;
    }
    ApplySocketFwMark(fd.Fd);

    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_addr.s_addr = htonl(gateway->HostOrder());
    target.sin_port = htons(NatPmpPcpPort);

    if (const auto addrResp = ExchangeUdp(fd.Fd, target, net::BuildNatPmpPublicAddressRequest()))
    {
        if (const auto extIp = net::ParseNatPmpPublicAddressResponse(*addrResp))
        {
            report.NatPmpSupported = true;
            report.ExternalIpv4 = extIp;
        }
    }
    if (internalPort != 0)
    {
        const auto key = crypto::GeneratePrivateKey();
        std::array<std::uint8_t, 12> nonce{};
        std::copy_n(key.begin(), nonce.size(), nonce.begin());
        const auto pcpReq = net::BuildPcpMapRequest(
            net::IpAddress(net::Ipv4Address::FromOctets(0, 0, 0, 0)),
            nonce,
            17,
            internalPort,
            internalPort,
            300);
        if (const auto pcpResp = ExchangeUdp(fd.Fd, target, pcpReq))
        {
            if (const auto parsed = net::ParsePcpMapResponse(*pcpResp, nonce))
            {
                report.PcpSupported = true;
                report.ExternalPort = parsed->ExternalPort;
                if (parsed->ExternalAddress.Family() == net::AddressFamily::Ipv4)
                {
                    const auto b = parsed->ExternalAddress.Bytes();
                    report.ExternalIpv4 = net::Ipv4Address::FromOctets(b[0], b[1], b[2], b[3]);
                }
            }
        }
    }
    return report;
}

} // namespace tailgate::linux_frontend
