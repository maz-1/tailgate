#include "tailgate/net/proxy/Socks5.h"

#include <algorithm>
#include <array>

namespace tailgate::net::proxy
{
namespace
{

constexpr std::uint8_t CmdConnect = 0x01;
constexpr std::uint8_t AtypIpv4 = 0x01;
constexpr std::uint8_t AtypDomain = 0x03;
constexpr std::uint8_t AtypIpv6 = 0x04;

Socks5GreetingResult InvalidSocks5Greeting() noexcept
{
    Socks5GreetingResult result;
    result.Status = Socks5ParseStatus::Invalid;
    return result;
}

Socks5ConnectResult InvalidSocks5Connect()
{
    Socks5ConnectResult result;
    result.Status = Socks5ParseStatus::Invalid;
    return result;
}

} // namespace

Socks5GreetingResult ParseSocks5Greeting(std::span<const std::uint8_t> data) noexcept
{
    if (data.empty())
    {
        return {};
    }
    if (data[0] != Socks5Version)
    {
        return InvalidSocks5Greeting();
    }
    if (data.size() < 2)
    {
        return {};
    }
    const std::size_t nmethods = data[1];
    if (nmethods == 0)
    {
        return InvalidSocks5Greeting();
    }
    if (data.size() < 2 + nmethods)
    {
        return {};
    }
    bool offersNoAuth = false;
    for (std::size_t index = 0; index < nmethods; ++index)
    {
        if (data[2 + index] == Socks5MethodNoAuth)
        {
            offersNoAuth = true;
            break;
        }
    }
    return Socks5GreetingResult{
        .Status = Socks5ParseStatus::Complete,
        .OffersNoAuth = offersNoAuth,
        .ConsumedBytes = 2 + nmethods,
    };
}

std::vector<std::uint8_t> BuildSocks5MethodSelection(std::uint8_t method)
{
    return {Socks5Version, method};
}

Socks5ConnectResult ParseSocks5ConnectRequest(std::span<const std::uint8_t> data)
{
    if (data.size() < 4)
    {
        return {};
    }
    if (data[0] != Socks5Version)
    {
        return InvalidSocks5Connect();
    }
    if (data[1] != CmdConnect)
    {
        return InvalidSocks5Connect();
    }
    const std::uint8_t atyp = data[3];
    std::string host;
    std::size_t addrEnd = 0;
    if (atyp == AtypIpv4)
    {
        addrEnd = 4 + 4;
        if (data.size() < addrEnd + 2)
        {
            return {};
        }
        host = Ipv4Address::FromOctets(data[4], data[5], data[6], data[7]).ToString();
    }
    else if (atyp == AtypDomain)
    {
        if (data.size() < 5)
        {
            return {};
        }
        const std::size_t len = data[4];
        addrEnd = 5 + len;
        if (len == 0 || data.size() < addrEnd + 2)
        {
            return len == 0 ? InvalidSocks5Connect() : Socks5ConnectResult{};
        }
        host.assign(reinterpret_cast<const char*>(data.data() + 5), len);
    }
    else if (atyp == AtypIpv6)
    {
        addrEnd = 4 + 16;
        if (data.size() < addrEnd + 2)
        {
            return {};
        }
        std::array<std::uint8_t, 16> raw{};
        std::copy_n(data.begin() + 4, 16, raw.begin());
        host = IpAddress::FromIpv6(raw).ToString();
    }
    else
    {
        return InvalidSocks5Connect();
    }

    const std::uint16_t port = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[addrEnd]) << 8U) | data[addrEnd + 1]);
    if (port == 0)
    {
        return InvalidSocks5Connect();
    }
    return Socks5ConnectResult{
        .Status = Socks5ParseStatus::Complete,
        .TargetHost = std::move(host),
        .TargetPort = port,
        .ConsumedBytes = addrEnd + 2,
    };
}

std::vector<std::uint8_t>
BuildSocks5Reply(std::uint8_t replyCode, const IpAddress& bindAddr, std::uint16_t bindPort)
{
    std::vector<std::uint8_t> out{Socks5Version, replyCode, 0x00};
    if (bindAddr.Family() == AddressFamily::Ipv6)
    {
        out.push_back(AtypIpv6);
        const auto bytes = bindAddr.Bytes();
        out.insert(out.end(), bytes.begin(), bytes.end());
    }
    else
    {
        out.push_back(AtypIpv4);
        const auto bytes = bindAddr.Bytes();
        out.insert(out.end(), bytes.begin(), bytes.end());
    }
    out.push_back(static_cast<std::uint8_t>(bindPort >> 8U));
    out.push_back(static_cast<std::uint8_t>(bindPort & 0xFFU));
    return out;
}

} // namespace tailgate::net::proxy
