#include "tailgate/wgengine/router/Config.h"

#include <algorithm>
#include <optional>

#include <tailgate/net/Ipv4Address.h>

namespace tailgate::wgengine::router
{
namespace
{

constexpr tailgate::net::packet::Ipv4Prefix
    TailnetRoute(tailgate::net::Ipv4Address::FromOctets(100, 64, 0, 0).HostOrder(), 10);
// MagicDNS answers on 100.100.100.100 from inside the tunnel, so host queries need a route.
constexpr tailgate::net::packet::Ipv4Prefix
    MagicDnsHostRoute(tailgate::net::Ipv4Address::FromOctets(100, 100, 100, 100).HostOrder(), 32);
constexpr tailgate::net::packet::Ipv4Prefix
    LowerDefaultRoute(tailgate::net::Ipv4Address::FromOctets(0, 0, 0, 0).HostOrder(), 1);
constexpr tailgate::net::packet::Ipv4Prefix
    UpperDefaultRoute(tailgate::net::Ipv4Address::FromOctets(128, 0, 0, 0).HostOrder(), 1);

const tailgate::net::packet::IpPrefix& TailnetV6Route() noexcept
{
    static const tailgate::net::packet::IpPrefix kPrefix =
        *tailgate::net::packet::IpPrefix::TryParse("fd7a:115c:a1e0::/48");
    return kPrefix;
}

const tailgate::net::packet::IpPrefix& DefaultV6Route() noexcept
{
    static const tailgate::net::packet::IpPrefix kPrefix =
        *tailgate::net::packet::IpPrefix::TryParse("::/0");
    return kPrefix;
}

void AppendAddress(std::vector<std::string>& addresses, const std::string& address)
{
    if (!address.empty() &&
        std::find(addresses.begin(), addresses.end(), address) == addresses.end())
    {
        addresses.push_back(address);
    }
}

void AppendRoute(std::vector<tailgate::net::packet::Ipv4Prefix>& routes,
                 const tailgate::net::packet::Ipv4Prefix& route)
{
    if (route.PrefixLength() <= 32 &&
        std::find(routes.begin(), routes.end(), route) == routes.end())
    {
        routes.push_back(route);
    }
}

void AppendRouteV6(std::vector<tailgate::net::packet::IpPrefix>& routes,
                   const tailgate::net::packet::IpPrefix& route)
{
    if (route.Family() == tailgate::net::AddressFamily::Ipv6 && route.PrefixLength() <= 128 &&
        std::find(routes.begin(), routes.end(), route) == routes.end())
    {
        routes.push_back(route);
    }
}

} // namespace

Config Config::Build(const tailgate::types::netmap::NetworkConfig& networkMap,
                     const ConfigOptions& options)
{
    Config result;
    AppendAddress(result.m_localAddresses, networkMap.SelfAddress());
    for (const std::string& address : networkMap.SelfAddresses())
    {
        AppendAddress(result.m_localAddresses, address);
    }

    AppendRoute(result.m_routes, TailnetRoute);
    if (!networkMap.MagicDnsDomain().empty())
    {
        AppendRoute(result.m_routes, MagicDnsHostRoute);
    }
    if (options.RouteAllTraffic)
    {
        AppendRoute(result.m_routes, LowerDefaultRoute);
        AppendRoute(result.m_routes, UpperDefaultRoute);
    }
    if (const std::optional<tailgate::net::Ipv4Address> dnsResolver =
            tailgate::net::Ipv4Address::TryParse(networkMap.DnsResolver()))
    {
        AppendRoute(result.m_routes,
                    tailgate::net::packet::Ipv4Prefix(dnsResolver->HostOrder(), 32));
    }
    if (options.AcceptRoutes)
    {
        for (const tailgate::types::netmap::PeerConfig& peer : networkMap.Peers())
        {
            for (const tailgate::net::packet::Ipv4Prefix& route : peer.AllowedPrefixes())
            {
                if (route.PrefixLength() == 0 ||
                    (route.PrefixLength() >= TailnetRoute.PrefixLength() &&
                     TailnetRoute.Contains(route.Network())))
                {
                    continue;
                }
                AppendRoute(result.m_routes, route);
            }
        }
    }
    for (const tailgate::net::packet::Ipv4Prefix& route : options.AdditionalRoutes)
    {
        AppendRoute(result.m_routes, route);
    }
    std::sort(result.m_routes.begin(),
              result.m_routes.end(),
              [](const auto& left, const auto& right)
              {
                  return left.Network() < right.Network() ||
                         (left.Network() == right.Network() &&
                          left.PrefixLength() < right.PrefixLength());
              });

    const bool hasSelfV6 = std::any_of(result.m_localAddresses.begin(),
                                       result.m_localAddresses.end(),
                                       [](const std::string& addr)
                                       {
                                           return addr.find(':') != std::string::npos;
                                       });
    if (hasSelfV6)
    {
        AppendRouteV6(result.m_routesV6, TailnetV6Route());
    }
    if (options.RouteAllTraffic)
    {
        AppendRouteV6(result.m_routesV6, DefaultV6Route());
    }
    if (options.AcceptRoutes)
    {
        for (const tailgate::types::netmap::PeerConfig& peer : networkMap.Peers())
        {
            for (const tailgate::net::packet::IpPrefix& route : peer.AllowedIpPrefixes())
            {
                if (route.Family() != tailgate::net::AddressFamily::Ipv6 || route.IsDefault())
                {
                    continue;
                }
                if (route.PrefixLength() >= TailnetV6Route().PrefixLength() &&
                    TailnetV6Route().Contains(route.Network()))
                {
                    continue;
                }
                AppendRouteV6(result.m_routesV6, route);
            }
        }
    }
    std::sort(result.m_routesV6.begin(), result.m_routesV6.end());
    return result;
}

const std::vector<std::string>& Config::LocalAddresses() const noexcept
{
    return m_localAddresses;
}

const std::vector<tailgate::net::packet::Ipv4Prefix>& Config::Routes() const noexcept
{
    return m_routes;
}

const std::vector<tailgate::net::packet::IpPrefix>& Config::RoutesV6() const noexcept
{
    return m_routesV6;
}

} // namespace tailgate::wgengine::router
