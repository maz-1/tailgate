#include "UnderlayResolver.h"

#include <algorithm>
#include <array>
#include <optional>
#include <system_error>

#include <arpa/inet.h>

#include "impl/TcpResolver.h"

namespace tailgate::linux_frontend
{

net::Endpoint UnderlayResolver::Resolve(const std::string& host,
                                        std::uint16_t port,
                                        const std::optional<std::string>&,
                                        std::stop_token cancellation)
{
    // The system resolver may be localhost/Quad100. Do not bind that DNS query to
    // a physical adapter; only the resulting STUN socket uses the underlay.
    impl::TcpResolver resolver;
    std::optional<net::Endpoint> ipv6Fallback;
    for (const auto& address :
         resolver.Resolve(host, std::to_string(port), std::chrono::seconds(10), cancellation))
    {
        if (address.Family == AF_INET)
        {
            const auto& ipv4 = reinterpret_cast<const sockaddr_in&>(address.Address);
            return net::Endpoint(net::Ipv4Address::FromHostOrder(ntohl(ipv4.sin_addr.s_addr)),
                                 port);
        }
        if (address.Family == AF_INET6 && !ipv6Fallback)
        {
            const auto& ipv6 = reinterpret_cast<const sockaddr_in6&>(address.Address);
            std::array<std::uint8_t, 16> raw{};
            std::copy_n(ipv6.sin6_addr.s6_addr, raw.size(), raw.begin());
            ipv6Fallback = net::Endpoint(net::IpAddress::FromIpv6(raw), port);
        }
    }
    if (ipv6Fallback)
    {
        return *ipv6Fallback;
    }
    throw std::system_error(std::make_error_code(std::errc::host_unreachable));
}

} // namespace tailgate::linux_frontend
