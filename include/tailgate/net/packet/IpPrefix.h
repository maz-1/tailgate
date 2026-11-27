#pragma once

#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <tailgate/net/IpAddress.h>
#include <tailgate/net/packet/Ipv4.h>

namespace tailgate::net::packet
{

class IpPrefix final
{
public:
    constexpr IpPrefix() noexcept = default;
    IpPrefix(IpAddress network, std::uint8_t prefixLength) noexcept;

    [[nodiscard]] static std::optional<IpPrefix> TryParse(std::string_view text);
    [[nodiscard]] static IpPrefix FromIpv4(const Ipv4Prefix& prefix) noexcept;

    [[nodiscard]] bool Contains(const IpAddress& address) const noexcept;
    [[nodiscard]] AddressFamily Family() const noexcept;
    [[nodiscard]] const IpAddress& Network() const noexcept;
    [[nodiscard]] std::uint8_t PrefixLength() const noexcept;
    [[nodiscard]] bool IsDefault() const noexcept;
    [[nodiscard]] std::optional<Ipv4Prefix> ToIpv4() const noexcept;
    [[nodiscard]] std::string ToString() const;

    [[nodiscard]] bool operator==(const IpPrefix&) const noexcept = default;
    [[nodiscard]] std::strong_ordering operator<=>(const IpPrefix&) const noexcept = default;

private:
    IpAddress m_network;
    std::uint8_t m_prefixLength = 0;
};

} // namespace tailgate::net::packet
