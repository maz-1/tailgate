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

void EnsureRoutes(const std::string& interfaceName,
                  const tailgate::wgengine::router::Config& desired)
{
    NetlinkRouter router;
    for (const tailgate::net::packet::Ipv4Prefix& route : desired.Routes())
    {
        router.AddRoute(interfaceName, tailgate::net::packet::IpPrefix::FromIpv4(route));
    }
    for (const tailgate::net::packet::IpPrefix& route : desired.RoutesV6())
    {
        router.AddRoute(interfaceName, route);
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
    const auto configureSocket = [&](int fd)
    {
        ApplySocketFwMark(fd);
        (void)setsockopt(
            fd, SOL_SOCKET, SO_RCVBUF, &transportBufferBytes, sizeof(transportBufferBytes));
        (void)setsockopt(
            fd, SOL_SOCKET, SO_SNDBUF, &transportBufferBytes, sizeof(transportBufferBytes));
        const int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
        {
            throw std::runtime_error("failed to configure UDP nonblocking mode: " +
                                     std::string(std::strerror(errno)));
        }
        if (!interfaceName.empty() &&
            setsockopt(
                fd, SOL_SOCKET, SO_BINDTODEVICE, interfaceName.c_str(), interfaceName.size() + 1) !=
                0)
        {
            throw std::runtime_error("failed to bind UDP transport to " + interfaceName + ": " +
                                     std::string(std::strerror(errno)));
        }
    };

    UniqueFd fd6(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    if (fd6.Fd >= 0)
    {
        const int v6Only = 0;
        if (setsockopt(fd6.Fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only, sizeof(v6Only)) == 0)
        {
            configureSocket(fd6.Fd);
            sockaddr_in6 address6{};
            address6.sin6_family = AF_INET6;
            address6.sin6_addr = in6addr_any;
            if (bind(fd6.Fd, reinterpret_cast<sockaddr*>(&address6), sizeof(address6)) == 0)
            {
                return fd6;
            }
        }
    }

    UniqueFd fd(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    if (fd.Fd < 0)
    {
        throw std::runtime_error("failed to open UDP socket: " + std::string(std::strerror(errno)));
    }
    configureSocket(fd.Fd);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd.Fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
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

std::vector<tailgate::net::IpAddress>
LocalInterfaceAddresses(const std::string& tailscaleInterface)
{
    std::vector<tailgate::net::IpAddress> result;
    ifaddrs* raw = nullptr;
    if (getifaddrs(&raw) != 0)
    {
        return result;
    }
    const std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> owner(raw, &freeifaddrs);
    for (auto* entry = raw; entry != nullptr; entry = entry->ifa_next)
    {
        if (entry->ifa_addr == nullptr || entry->ifa_name == nullptr ||
            (entry->ifa_flags & IFF_UP) == 0 || tailscaleInterface == entry->ifa_name)
        {
            continue;
        }
        if (entry->ifa_addr->sa_family == AF_INET)
        {
            const auto* address = reinterpret_cast<const sockaddr_in*>(entry->ifa_addr);
            const auto host = ntohl(address->sin_addr.s_addr);
            if ((host & 0xff000000U) == 0x7f000000U || host == 0)
            {
                continue;
            }
            result.push_back(
                tailgate::net::IpAddress(tailgate::net::Ipv4Address::FromHostOrder(host)));
            continue;
        }
        if (entry->ifa_addr->sa_family != AF_INET6)
        {
            continue;
        }
        const auto* address = reinterpret_cast<const sockaddr_in6*>(entry->ifa_addr);
        if (IN6_IS_ADDR_LOOPBACK(&address->sin6_addr) ||
            IN6_IS_ADDR_UNSPECIFIED(&address->sin6_addr) || IN6_IS_ADDR_LINKLOCAL(&address->sin6_addr))
        {
            continue;
        }
        std::array<std::uint8_t, 16> bytes{};
        std::copy_n(address->sin6_addr.s6_addr, bytes.size(), bytes.begin());
        result.push_back(tailgate::net::IpAddress::FromIpv6(bytes));
    }
    std::sort(result.begin(), result.end());
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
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
    sockaddr_storage address{};
    socklen_t size = sizeof(address);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size) != 0)
    {
        throw std::runtime_error("failed to read UDP socket address: " +
                                 std::string(std::strerror(errno)));
    }
    if (address.ss_family == AF_INET6)
    {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&address)->sin6_port);
    }
    return ntohs(reinterpret_cast<const sockaddr_in*>(&address)->sin_port);
}

namespace
{

bool TrySendUdpRaw(int fd,
                   const sockaddr* endpoint,
                   socklen_t endpointLength,
                   const std::vector<std::uint8_t>& data)
{
    const ssize_t sent =
        sendto(fd, data.data(), data.size(), MSG_DONTWAIT, endpoint, endpointLength);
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

tailgate::net::Endpoint DecodeSockaddrStorage(const sockaddr_storage& storage)
{
    if (storage.ss_family == AF_INET6)
    {
        const auto* addr6 = reinterpret_cast<const sockaddr_in6*>(&storage);
        const std::uint16_t port = ntohs(addr6->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr))
        {
            const auto* bytes = addr6->sin6_addr.s6_addr;
            return tailgate::net::Endpoint(
                tailgate::net::Ipv4Address::FromOctets(bytes[12], bytes[13], bytes[14], bytes[15]),
                port);
        }
        std::array<std::uint8_t, 16> raw{};
        std::copy_n(addr6->sin6_addr.s6_addr, raw.size(), raw.begin());
        return tailgate::net::Endpoint(tailgate::net::IpAddress::FromIpv6(raw), port);
    }
    const auto* addr4 = reinterpret_cast<const sockaddr_in*>(&storage);
    return tailgate::net::Endpoint(
        tailgate::net::Ipv4Address::FromHostOrder(ntohl(addr4->sin_addr.s_addr)),
        ntohs(addr4->sin_port));
}

} // namespace

bool TrySendUdp(int fd, const sockaddr_in& endpoint, const std::vector<std::uint8_t>& data)
{
    return TrySendUdpRaw(fd, reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint), data);
}

bool TrySendUdp(int fd,
                const tailgate::net::Endpoint& endpoint,
                const std::vector<std::uint8_t>& data)
{
    int domain = AF_INET;
    socklen_t domainLength = sizeof(domain);
    const bool socketIsIpv6 =
        getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &domainLength) == 0 && domain == AF_INET6;

    sockaddr_storage storage{};
    socklen_t length = 0;
    if (socketIsIpv6)
    {
        auto* addr6 = reinterpret_cast<sockaddr_in6*>(&storage);
        addr6->sin6_family = AF_INET6;
        addr6->sin6_port = htons(endpoint.Port());
        if (endpoint.Family() == tailgate::net::AddressFamily::Ipv6)
        {
            const auto bytes = endpoint.Ip().Bytes();
            std::copy_n(bytes.begin(), bytes.size(), addr6->sin6_addr.s6_addr);
        }
        else
        {
            addr6->sin6_addr.s6_addr[10] = 0xff;
            addr6->sin6_addr.s6_addr[11] = 0xff;
            const auto octets = endpoint.Address().Octets();
            std::copy_n(octets.begin(), octets.size(), addr6->sin6_addr.s6_addr + 12);
        }
        length = sizeof(sockaddr_in6);
    }
    else
    {
        if (endpoint.Family() == tailgate::net::AddressFamily::Ipv6)
        {
            throw std::runtime_error("cannot send IPv6 datagram over IPv4-only socket");
        }
        auto* addr4 = reinterpret_cast<sockaddr_in*>(&storage);
        addr4->sin_family = AF_INET;
        addr4->sin_addr.s_addr = htonl(endpoint.Address().HostOrder());
        addr4->sin_port = htons(endpoint.Port());
        length = sizeof(sockaddr_in);
    }
    return TrySendUdpRaw(fd, reinterpret_cast<const sockaddr*>(&storage), length, data);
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

std::vector<std::uint8_t> ReceiveUdp(int fd, tailgate::net::Endpoint* source)
{
    std::vector<std::uint8_t> data(4096);
    sockaddr_storage storage{};
    socklen_t length = sizeof(storage);
    const ssize_t received = recvfrom(
        fd, data.data(), data.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&storage), &length);
    if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
    {
        return {};
    }
    if (received < 0)
    {
        throw std::runtime_error("UDP receive failed: " + std::string(std::strerror(errno)));
    }
    if (source != nullptr)
    {
        *source = DecodeSockaddrStorage(storage);
    }
    data.resize(static_cast<std::size_t>(received));
    return data;
}

} // namespace tailgate::linux_frontend
