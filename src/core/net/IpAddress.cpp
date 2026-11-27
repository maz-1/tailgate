#include "tailgate/net/IpAddress.h"

#include <algorithm>
#include <array>
#include <cstring>

#include <arpa/inet.h>

namespace tailgate::net
{

const char* IpAddressParseError::what() const noexcept
{
    return "invalid IP address";
}

IpAddress::IpAddress(Ipv4Address address) noexcept
{
    const auto bytes = address.Octets();
    std::ranges::copy(bytes, m_bytes.begin());
}

std::optional<IpAddress> IpAddress::TryParse(std::string_view text)
{
    if (const auto address = Ipv4Address::TryParse(text))
    {
        return IpAddress(*address);
    }
    // A tailnet address is unscoped. Never let a C parser accept only the prefix before a NUL.
    if (text.find(':') == std::string_view::npos ||
        text.find_first_not_of("0123456789abcdefABCDEF:.") != std::string_view::npos)
    {
        return std::nullopt;
    }
    std::array<std::uint8_t, 16> bytes{};
    if (inet_pton(AF_INET6, std::string(text).c_str(), bytes.data()) != 1)
    {
        return std::nullopt;
    }
    return FromIpv6(bytes);
}

IpAddress IpAddress::Parse(std::string_view text)
{
    const auto address = TryParse(text);
    if (!address)
    {
        throw IpAddressParseError();
    }
    return *address;
}

IpAddress IpAddress::FromIpv6(std::array<std::uint8_t, 16> bytes) noexcept
{
    IpAddress result;
    result.m_family = AddressFamily::Ipv6;
    result.m_bytes = bytes;
    return result;
}

AddressFamily IpAddress::Family() const noexcept
{
    return m_family;
}

std::span<const std::uint8_t> IpAddress::Bytes() const noexcept
{
    constexpr std::size_t Ipv4Size = 4;
    return std::span(m_bytes).first(m_family == AddressFamily::Ipv4 ? Ipv4Size : m_bytes.size());
}

std::string IpAddress::ToString() const
{
    if (m_family == AddressFamily::Ipv4)
    {
        return Ipv4Address::FromOctets(m_bytes[0], m_bytes[1], m_bytes[2], m_bytes[3]).ToString();
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    if (inet_ntop(AF_INET6, m_bytes.data(), text.data(), text.size()) == nullptr)
    {
        return {};
    }
    return text.data();
}

bool IpAddress::IsUnspecified() const noexcept
{
    return std::ranges::all_of(m_bytes,
                               [](std::uint8_t byte)
                               {
                                   return byte == 0;
                               });
}

} // namespace tailgate::net
