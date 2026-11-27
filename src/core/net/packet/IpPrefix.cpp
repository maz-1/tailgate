#include "tailgate/net/packet/IpPrefix.h"

#include <array>
#include <charconv>
#include <format>
#include <span>

namespace tailgate::net::packet
{
namespace
{

constexpr std::uint8_t MaxIpv4Prefix = 32;
constexpr std::uint8_t MaxIpv6Prefix = 128;

[[nodiscard]] IpAddress MaskAddress(const IpAddress& address, std::uint8_t prefixLength) noexcept
{
    const std::span<const std::uint8_t> raw = address.Bytes();
    if (address.Family() == AddressFamily::Ipv4)
    {
        std::uint32_t value = (static_cast<std::uint32_t>(raw[0]) << 24U) |
                              (static_cast<std::uint32_t>(raw[1]) << 16U) |
                              (static_cast<std::uint32_t>(raw[2]) << 8U) | raw[3];
        value &= PrefixMask(prefixLength);
        return IpAddress(Ipv4Address::FromHostOrder(value));
    }
    std::array<std::uint8_t, 16> masked{};
    for (std::size_t byteIndex = 0; byteIndex < masked.size(); ++byteIndex)
    {
        const std::size_t bitStart = byteIndex * 8U;
        if (prefixLength <= bitStart)
        {
            masked[byteIndex] = 0;
        }
        else if (prefixLength >= bitStart + 8U)
        {
            masked[byteIndex] = raw[byteIndex];
        }
        else
        {
            const std::uint8_t keepBits = static_cast<std::uint8_t>(prefixLength - bitStart);
            const std::uint8_t mask = static_cast<std::uint8_t>(0xFFU << (8U - keepBits));
            masked[byteIndex] = static_cast<std::uint8_t>(raw[byteIndex] & mask);
        }
    }
    return IpAddress::FromIpv6(masked);
}

} // namespace

IpPrefix::IpPrefix(IpAddress network, std::uint8_t prefixLength) noexcept
    : m_network(MaskAddress(network, prefixLength)), m_prefixLength(prefixLength)
{
}

std::optional<IpPrefix> IpPrefix::TryParse(std::string_view text)
{
    const std::size_t slash = text.find('/');
    const std::string_view ipText =
        slash == std::string_view::npos ? text : text.substr(0, slash);
    const std::optional<IpAddress> ip = IpAddress::TryParse(ipText);
    if (!ip)
    {
        return std::nullopt;
    }
    const std::uint8_t maxPrefix =
        ip->Family() == AddressFamily::Ipv4 ? MaxIpv4Prefix : MaxIpv6Prefix;
    if (slash == std::string_view::npos)
    {
        return IpPrefix(*ip, maxPrefix);
    }
    const std::string_view lenText = text.substr(slash + 1);
    if (lenText.empty())
    {
        return std::nullopt;
    }
    unsigned int parsedLength = 0;
    const auto [ptr, ec] =
        std::from_chars(lenText.data(), lenText.data() + lenText.size(), parsedLength);
    if (ec != std::errc{} || ptr != lenText.data() + lenText.size() || parsedLength > maxPrefix)
    {
        return std::nullopt;
    }
    return IpPrefix(*ip, static_cast<std::uint8_t>(parsedLength));
}

IpPrefix IpPrefix::FromIpv4(const Ipv4Prefix& prefix) noexcept
{
    return IpPrefix(IpAddress(Ipv4Address::FromHostOrder(prefix.Network())), prefix.PrefixLength());
}

bool IpPrefix::Contains(const IpAddress& address) const noexcept
{
    if (address.Family() != m_network.Family())
    {
        return false;
    }
    return MaskAddress(address, m_prefixLength) == m_network;
}

AddressFamily IpPrefix::Family() const noexcept
{
    return m_network.Family();
}

const IpAddress& IpPrefix::Network() const noexcept
{
    return m_network;
}

std::uint8_t IpPrefix::PrefixLength() const noexcept
{
    return m_prefixLength;
}

bool IpPrefix::IsDefault() const noexcept
{
    return m_prefixLength == 0;
}

std::optional<Ipv4Prefix> IpPrefix::ToIpv4() const noexcept
{
    if (m_network.Family() != AddressFamily::Ipv4 || m_prefixLength > MaxIpv4Prefix)
    {
        return std::nullopt;
    }
    const std::span<const std::uint8_t> bytes = m_network.Bytes();
    const std::uint32_t hostOrder = (static_cast<std::uint32_t>(bytes[0]) << 24U) |
                                    (static_cast<std::uint32_t>(bytes[1]) << 16U) |
                                    (static_cast<std::uint32_t>(bytes[2]) << 8U) | bytes[3];
    return Ipv4Prefix(hostOrder, m_prefixLength);
}

std::string IpPrefix::ToString() const
{
    return std::format("{}/{}", m_network.ToString(), m_prefixLength);
}

} // namespace tailgate::net::packet
