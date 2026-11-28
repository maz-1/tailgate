#include "Network.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <format>
#include <fstream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if.h>
#include <linux/ipv6.h>
#include <net/route.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <tailgate/base/Strings.h>
#include <tailgate/net/Ipv4Address.h>
#include <tailgate/net/dns/ResolverConfig.h>
#include <tailgate/net/packet/IpPrefix.h>

#include "NetlinkRouter.h"
#include "impl/TcpResolver.h"

namespace tailgate::linux_frontend
{
namespace
{

std::atomic<int> ConfiguredUdpBufferKilobytes{-1};

std::optional<unsigned int> ParseHexUnsigned(std::string text)
{
    if (text.empty() || text.size() > sizeof(unsigned int) * 2)
    {
        return std::nullopt;
    }
    if (text.size() % 2 != 0)
    {
        text.insert(text.begin(), '0');
    }
    const std::optional<std::vector<std::uint8_t>> bytes = tailgate::base::HexDecode(text);
    if (!bytes)
    {
        return std::nullopt;
    }
    unsigned int result = 0;
    for (const std::uint8_t byte : *bytes)
    {
        result = (result << 8U) | byte;
    }
    return result;
}

} // namespace

void SetUdpSocketBufferKilobytes(int kilobytes)
{
    if (kilobytes > 0)
    {
        ConfiguredUdpBufferKilobytes.store(kilobytes, std::memory_order_relaxed);
    }
}

int UdpSocketBufferBytes()
{
    int kb = ConfiguredUdpBufferKilobytes.load(std::memory_order_relaxed);
    if (kb <= 0)
    {
        if (const char* env = std::getenv("TAILGATE_UDP_BUFFER_KB"); env != nullptr && env[0] != '\0')
        {
            char* end = nullptr;
            const long parsed = std::strtol(env, &end, 10);
            if (end != nullptr && *end == '\0' && parsed > 0 && parsed <= 65536)
            {
                kb = static_cast<int>(parsed);
            }
        }
    }
    if (kb <= 0)
    {
        kb = TAILGATE_DEFAULT_UDP_BUFFER_KB;
    }
    return kb * 1024;
}

AcceptFailureAction ClassifyAcceptFailure(int error, bool stopping) noexcept
{
    return !stopping && error == EINTR ? AcceptFailureAction::Retry : AcceptFailureAction::Stop;
}

void SetInterfaceAddress(const std::string& name, const std::string& address)
{
    UniqueFd fd(socket(AF_INET, SOCK_DGRAM, 0));
    if (fd.Fd < 0)
    {
        throw std::runtime_error("failed to open interface configuration socket");
    }
    ifreq request{};
    std::strncpy(request.ifr_name, name.c_str(), IFNAMSIZ - 1);
    sockaddr_in interfaceAddress{};
    interfaceAddress.sin_family = AF_INET;
    if (inet_pton(AF_INET, address.c_str(), &interfaceAddress.sin_addr) != 1)
    {
        throw std::runtime_error("invalid interface address: " + address);
    }
    std::memcpy(&request.ifr_addr, &interfaceAddress, sizeof(interfaceAddress));
    if (ioctl(fd.Fd, SIOCSIFADDR, &request) != 0)
    {
        throw std::runtime_error("SIOCSIFADDR failed: " + std::string(std::strerror(errno)));
    }
    sockaddr_in mask{};
    mask.sin_family = AF_INET;
    mask.sin_addr.s_addr = htonl(0xffffffffU);
    std::memcpy(&request.ifr_netmask, &mask, sizeof(mask));
    if (ioctl(fd.Fd, SIOCSIFNETMASK, &request) != 0 || ioctl(fd.Fd, SIOCGIFFLAGS, &request) != 0)
    {
        throw std::runtime_error("failed to configure interface: " +
                                 std::string(std::strerror(errno)));
    }
    request.ifr_flags = static_cast<short>(request.ifr_flags | IFF_UP | IFF_RUNNING);
    if (ioctl(fd.Fd, SIOCSIFFLAGS, &request) != 0)
    {
        throw std::runtime_error("SIOCSIFFLAGS failed: " + std::string(std::strerror(errno)));
    }
}

void SetInterfaceIpv6Address(const std::string& name, const std::string& address)
{
    UniqueFd fd(socket(AF_INET6, SOCK_DGRAM, 0));
    if (fd.Fd < 0)
    {
        throw std::runtime_error("failed to open IPv6 interface configuration socket");
    }
    ifreq request{};
    std::strncpy(request.ifr_name, name.c_str(), IFNAMSIZ - 1);
    if (ioctl(fd.Fd, SIOCGIFINDEX, &request) != 0)
    {
        throw std::runtime_error("SIOCGIFINDEX failed: " + std::string(std::strerror(errno)));
    }
    in6_ifreq ipv6{};
    if (inet_pton(AF_INET6, address.c_str(), &ipv6.ifr6_addr) != 1)
    {
        throw std::runtime_error("invalid IPv6 interface address: " + address);
    }
    ipv6.ifr6_prefixlen = 48;
    ipv6.ifr6_ifindex = request.ifr_ifindex;
    if (ioctl(fd.Fd, SIOCSIFADDR, &ipv6) != 0 && errno != EEXIST)
    {
        throw std::runtime_error("IPv6 SIOCSIFADDR failed: " + std::string(std::strerror(errno)));
    }
}

void SetInterfaceMtu(const std::string& name, int mtu)
{
    UniqueFd fd(socket(AF_INET, SOCK_DGRAM, 0));
    if (fd.Fd < 0)
    {
        throw std::runtime_error("failed to open interface configuration socket");
    }
    ifreq request{};
    std::strncpy(request.ifr_name, name.c_str(), IFNAMSIZ - 1);
    request.ifr_mtu = mtu;
    if (ioctl(fd.Fd, SIOCSIFMTU, &request) != 0)
    {
        throw std::runtime_error("SIOCSIFMTU failed: " + std::string(std::strerror(errno)));
    }
}

void AddRoute(const std::string& interfaceName, const tailgate::net::packet::Ipv4Prefix& prefix)
{
    NetlinkRouter router;
    router.AddRoute(interfaceName, tailgate::net::packet::IpPrefix::FromIpv4(prefix));
}

void RemoveRoute(const std::string& interfaceName, const tailgate::net::packet::Ipv4Prefix& prefix)
{
    NetlinkRouter router;
    router.RemoveRoute(interfaceName, tailgate::net::packet::IpPrefix::FromIpv4(prefix));
}

void ApplyRouteChanges(const std::string& interfaceName,
                       const tailgate::wgengine::router::Config& current,
                       const tailgate::wgengine::router::Config& next)
{
    NetlinkRouter router;
    for (const tailgate::net::packet::Ipv4Prefix& route : current.Routes())
    {
        if (std::find(next.Routes().begin(), next.Routes().end(), route) == next.Routes().end())
        {
            router.RemoveRoute(interfaceName, tailgate::net::packet::IpPrefix::FromIpv4(route));
        }
    }
    for (const tailgate::net::packet::Ipv4Prefix& route : next.Routes())
    {
        if (std::find(current.Routes().begin(), current.Routes().end(), route) ==
            current.Routes().end())
        {
            router.AddRoute(interfaceName, tailgate::net::packet::IpPrefix::FromIpv4(route));
        }
    }
    for (const tailgate::net::packet::IpPrefix& route : current.RoutesV6())
    {
        if (std::find(next.RoutesV6().begin(), next.RoutesV6().end(), route) ==
            next.RoutesV6().end())
        {
            router.RemoveRoute(interfaceName, route);
        }
    }
    for (const tailgate::net::packet::IpPrefix& route : next.RoutesV6())
    {
        if (std::find(current.RoutesV6().begin(), current.RoutesV6().end(), route) ==
            current.RoutesV6().end())
        {
            router.AddRoute(interfaceName, route);
        }
    }
}

void WriteResolver(const std::string& dnsResolver, const std::vector<std::string>& domains)
{
    std::ifstream input("/etc/resolv.conf", std::ios::binary);
    const std::string contents = input ? std::string{std::istreambuf_iterator<char>(input),
                                                     std::istreambuf_iterator<char>()}
                                       : std::string{};
    std::ofstream resolv("/etc/resolv.conf", std::ios::binary | std::ios::trunc);
    if (!resolv)
    {
        throw std::runtime_error("failed to write /etc/resolv.conf");
    }
    resolv << tailgate::net::dns::ApplyResolverSection(contents, dnsResolver, domains);
}

std::vector<std::string> ReadResolverAddresses()
{
    std::ifstream resolv("/etc/resolv.conf", std::ios::binary);
    if (!resolv)
    {
        return {};
    }
    const std::string contents{std::istreambuf_iterator<char>(resolv),
                               std::istreambuf_iterator<char>()};
    return tailgate::net::dns::ResolverAddresses(contents);
}

UniqueFd OpenUdpSocket()
{
    return OpenUdpSocket({});
}

UniqueFd OpenUdpSocket(const std::string& interfaceName)
{
    const int transportBufferBytes = UdpSocketBufferBytes();
    UniqueFd fd(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    if (fd.Fd >= 0)
    {
        ApplySocketFwMark(fd.Fd);
        (void)setsockopt(
            fd.Fd, SOL_SOCKET, SO_RCVBUF, &transportBufferBytes, sizeof(transportBufferBytes));
        (void)setsockopt(
            fd.Fd, SOL_SOCKET, SO_SNDBUF, &transportBufferBytes, sizeof(transportBufferBytes));
        const int flags = fcntl(fd.Fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd.Fd, F_SETFL, flags | O_NONBLOCK) != 0)
        {
            throw std::runtime_error("failed to configure UDP nonblocking mode: " +
                                     std::string(std::strerror(errno)));
        }
    }
    if (fd.Fd >= 0 && !interfaceName.empty() &&
        setsockopt(
            fd.Fd, SOL_SOCKET, SO_BINDTODEVICE, interfaceName.c_str(), interfaceName.size() + 1) !=
            0)
    {
        throw std::runtime_error("failed to bind UDP transport to " + interfaceName + ": " +
                                 std::string(std::strerror(errno)));
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    if (fd.Fd < 0 || bind(fd.Fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
    {
        throw std::runtime_error("failed to open UDP socket: " + std::string(std::strerror(errno)));
    }
    return fd;
}

std::string DefaultRouteInterface()
{
    std::ifstream routes("/proc/net/route");
    std::string line;
    std::getline(routes, line);
    while (std::getline(routes, line))
    {
        const std::vector<std::string> fields = tailgate::base::Split(line, " \t", true);
        const std::optional<unsigned int> flags =
            fields.size() >= 4 ? ParseHexUnsigned(fields[3]) : std::nullopt;
        if (flags && fields[1] == "00000000" && (*flags & RTF_UP) != 0)
        {
            return fields[0];
        }
    }
    throw std::runtime_error("failed to identify the default-route interface");
}

std::uint32_t InterfaceIpv4Address(const std::string& interfaceName)
{
    UniqueFd fd(socket(AF_INET, SOCK_DGRAM, 0));
    ifreq request{};
    std::strncpy(request.ifr_name, interfaceName.c_str(), IFNAMSIZ - 1);
    if (fd.Fd < 0 || ioctl(fd.Fd, SIOCGIFADDR, &request) != 0)
    {
        throw std::runtime_error("failed to read IPv4 address for " + interfaceName + ": " +
                                 std::string(std::strerror(errno)));
    }
    const auto* address = reinterpret_cast<const sockaddr_in*>(&request.ifr_addr);
    return ntohl(address->sin_addr.s_addr);
}

std::optional<tailgate::net::IpAddress> TryInterfaceUnderlayAddress(const std::string& interfaceName)
{
    UniqueFd fd(socket(AF_INET, SOCK_DGRAM, 0));
    ifreq request{};
    std::strncpy(request.ifr_name, interfaceName.c_str(), IFNAMSIZ - 1);
    if (fd.Fd >= 0 && ioctl(fd.Fd, SIOCGIFADDR, &request) == 0)
    {
        const auto* address = reinterpret_cast<const sockaddr_in*>(&request.ifr_addr);
        return tailgate::net::IpAddress(
            tailgate::net::Ipv4Address::FromHostOrder(ntohl(address->sin_addr.s_addr)));
    }
    ifaddrs* raw = nullptr;
    if (getifaddrs(&raw) != 0)
    {
        return std::nullopt;
    }
    const std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> owner(raw, &freeifaddrs);
    for (auto* entry = raw; entry != nullptr; entry = entry->ifa_next)
    {
        if (entry->ifa_addr == nullptr || entry->ifa_name == nullptr ||
            interfaceName != entry->ifa_name || entry->ifa_addr->sa_family != AF_INET6)
        {
            continue;
        }
        const auto* addr6 = reinterpret_cast<const sockaddr_in6*>(entry->ifa_addr);
        const auto& bytes = addr6->sin6_addr.s6_addr;
        const bool isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0U) == 0x80U;
        if (isLinkLocal || IN6_IS_ADDR_LOOPBACK(&addr6->sin6_addr) ||
            IN6_IS_ADDR_UNSPECIFIED(&addr6->sin6_addr))
        {
            continue;
        }
        std::array<std::uint8_t, 16> rawBytes{};
        std::copy_n(bytes, rawBytes.size(), rawBytes.begin());
        return tailgate::net::IpAddress::FromIpv6(rawBytes);
    }
    return std::nullopt;
}

tailgate::net::IpAddress InterfaceUnderlayAddress(const std::string& interfaceName)
{
    if (const auto address = TryInterfaceUnderlayAddress(interfaceName))
    {
        return *address;
    }
    throw std::runtime_error("failed to read IPv4 or IPv6 address for " + interfaceName);
}

std::uint16_t SocketPort(int fd)
{
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size) != 0)
    {
        throw std::runtime_error("failed to read UDP socket address: " +
                                 std::string(std::strerror(errno)));
    }
    return ntohs(address.sin_port);
}

bool TrySendUdp(int fd, const sockaddr_in& endpoint, const std::vector<std::uint8_t>& data)
{
    const ssize_t sent = sendto(fd,
                                data.data(),
                                data.size(),
                                MSG_DONTWAIT,
                                reinterpret_cast<const sockaddr*>(&endpoint),
                                sizeof(endpoint));
    if (sent == static_cast<ssize_t>(data.size()))
    {
        return true;
    }
    if (sent >= 0)
    {
        throw std::runtime_error("UDP send was truncated");
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)
    {
        return false;
    }
    throw std::runtime_error("UDP send failed: " + std::string(std::strerror(errno)));
}

void SendUdp(int fd, const sockaddr_in& endpoint, const std::vector<std::uint8_t>& data)
{
    (void)TrySendUdp(fd, endpoint, data);
}

std::optional<sockaddr_in> TryParseIpv4Endpoint(const std::string& endpoint)
{
    const std::size_t colon = endpoint.rfind(':');
    sockaddr_in address{};
    address.sin_family = AF_INET;
    if (colon == std::string::npos ||
        inet_pton(AF_INET, endpoint.substr(0, colon).c_str(), &address.sin_addr) != 1)
    {
        return std::nullopt;
    }
    const std::string portText = endpoint.substr(colon + 1);
    char* portEnd = nullptr;
    const unsigned long port = std::strtoul(portText.c_str(), &portEnd, 10);
    if (portText.empty() || portEnd == nullptr || *portEnd != '\0' || port > 65535)
    {
        return std::nullopt;
    }
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    return address;
}

sockaddr_in ParseIpv4Endpoint(const std::string& endpoint)
{
    const std::optional<sockaddr_in> address = TryParseIpv4Endpoint(endpoint);
    if (!address)
    {
        throw std::runtime_error("invalid IPv4 endpoint: " + endpoint);
    }
    return *address;
}

tailgate::net::Endpoint ResolveIpv4UdpEndpoint(const std::string& host, int port)
{
    if (port <= 0 || port > 65535)
    {
        throw std::runtime_error(std::format("invalid UDP port {} for {}", port, host));
    }
    const auto port16 = static_cast<std::uint16_t>(port);
    if (const auto address = tailgate::net::Ipv4Address::TryParse(host))
    {
        return tailgate::net::Endpoint(*address, port16);
    }
    impl::TcpResolver resolver;
    for (const auto& entry :
         resolver.Resolve(host, std::to_string(port), std::chrono::seconds(10), {}))
    {
        if (entry.Family == AF_INET)
        {
            const auto& ipv4 = reinterpret_cast<const sockaddr_in&>(entry.Address);
            return tailgate::net::Endpoint(
                tailgate::net::Ipv4Address::FromHostOrder(ntohl(ipv4.sin_addr.s_addr)), port16);
        }
    }
    throw std::runtime_error(std::format("failed to resolve STUN host {} to IPv4", host));
}

tailgate::net::Endpoint ResolveUdpEndpoint(const std::string& host, int port)
{
    if (port <= 0 || port > 65535)
    {
        throw std::runtime_error(std::format("invalid UDP port {} for {}", port, host));
    }
    const auto port16 = static_cast<std::uint16_t>(port);
    if (const auto address = tailgate::net::IpAddress::TryParse(host))
    {
        return tailgate::net::Endpoint(*address, port16);
    }
    impl::TcpResolver resolver;
    std::optional<tailgate::net::Endpoint> ipv6Fallback;
    for (const auto& entry :
         resolver.Resolve(host, std::to_string(port), std::chrono::seconds(10), {}))
    {
        if (entry.Family == AF_INET)
        {
            const auto& ipv4 = reinterpret_cast<const sockaddr_in&>(entry.Address);
            return tailgate::net::Endpoint(
                tailgate::net::Ipv4Address::FromHostOrder(ntohl(ipv4.sin_addr.s_addr)), port16);
        }
        if (entry.Family == AF_INET6 && !ipv6Fallback)
        {
            const auto& ipv6 = reinterpret_cast<const sockaddr_in6&>(entry.Address);
            std::array<std::uint8_t, 16> raw{};
            std::copy_n(ipv6.sin6_addr.s6_addr, raw.size(), raw.begin());
            ipv6Fallback =
                tailgate::net::Endpoint(tailgate::net::IpAddress::FromIpv6(raw), port16);
        }
    }
    if (ipv6Fallback)
    {
        return *ipv6Fallback;
    }
    throw std::runtime_error(std::format("failed to resolve UDP host {}", host));
}

std::vector<std::uint8_t> ReceiveUdp(int fd, sockaddr_in* source)
{
    std::vector<std::uint8_t> data(4096);
    socklen_t length = sizeof(*source);
    const ssize_t received = recvfrom(
        fd, data.data(), data.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(source), &length);
    if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
    {
        return {};
    }
    if (received < 0)
    {
        throw std::runtime_error("UDP receive failed: " + std::string(std::strerror(errno)));
    }
    data.resize(static_cast<std::size_t>(received));
    return data;
}

} // namespace tailgate::linux_frontend
