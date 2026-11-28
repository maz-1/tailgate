#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <tailgate/net/Ipv4Address.h>

namespace tailgate::net
{

enum class AddressFamily
{
    Ipv4,
    Ipv6,
};

class IpAddressParseError final : public std::exception
{
public:
    [[nodiscard]] const char* what() const noexcept override;
};

class IpAddress final
{
public:
    constexpr IpAddress() noexcept = default;
    constexpr explicit IpAddress(Ipv4Address address) noexcept
        : m_family(AddressFamily::Ipv4),
          m_bytes{address.Octets()[0], address.Octets()[1], address.Octets()[2], address.Octets()[3]}
    {
    }

    [[nodiscard]] static std::optional<IpAddress> TryParse(std::string_view text);
    [[nodiscard]] static IpAddress Parse(std::string_view text);
    [[nodiscard]] static IpAddress FromIpv6(std::array<std::uint8_t, 16> bytes) noexcept;
    [[nodiscard]] constexpr AddressFamily Family() const noexcept
    {
        return m_family;
    }
    [[nodiscard]] std::span<const std::uint8_t> Bytes() const noexcept;
    [[nodiscard]] std::string ToString() const;
    [[nodiscard]] bool IsUnspecified() const noexcept;
    [[nodiscard]] constexpr std::optional<Ipv4Address> ToIpv4() const noexcept
    {
        if (m_family != AddressFamily::Ipv4)
        {
            return std::nullopt;
        }
        return Ipv4Address::FromOctets(m_bytes[0], m_bytes[1], m_bytes[2], m_bytes[3]);
    }
    [[nodiscard]] constexpr bool IsPrivate() const noexcept
    {
        if (const auto ipv4 = ToIpv4())
        {
            return ipv4->IsPrivate();
        }
        const bool isUla = (m_bytes[0] & 0xfeU) == 0xfcU;
        const bool isLinkLocal = m_bytes[0] == 0xfeU && (m_bytes[1] & 0xc0U) == 0x80U;
        return isUla || isLinkLocal;
    }
    [[nodiscard]] constexpr bool IsLoopback() const noexcept
    {
        if (const auto ipv4 = ToIpv4())
        {
            return ipv4->IsLoopback();
        }
        for (std::size_t index = 0; index + 1 < m_bytes.size(); ++index)
        {
            if (m_bytes[index] != 0)
            {
                return false;
            }
        }
        return m_bytes[15] == 1;
    }
    [[nodiscard]] bool operator==(const IpAddress&) const noexcept = default;
    [[nodiscard]] std::strong_ordering operator<=>(const IpAddress&) const noexcept = default;

private:
    AddressFamily m_family = AddressFamily::Ipv4;
    std::array<std::uint8_t, 16> m_bytes{};
};

} // namespace tailgate::net
