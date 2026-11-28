#pragma once

#include <cstdint>
#include <exception>
#include <optional>
#include <string>
#include <string_view>

#include <tailgate/net/IpAddress.h>
#include <tailgate/net/Ipv4Address.h>

namespace tailgate::net
{

class EndpointParseError final : public std::exception
{
public:
    [[nodiscard]] const char* what() const noexcept override
    {
        return "invalid endpoint";
    }
};

class Endpoint final
{
public:
    constexpr Endpoint() noexcept = default;

    constexpr Endpoint(Ipv4Address address, std::uint16_t port) noexcept
        : m_address(address), m_port(port)
    {
    }

    constexpr Endpoint(IpAddress address, std::uint16_t port) noexcept
        : m_address(address), m_port(port)
    {
    }

    [[nodiscard]] static std::optional<Endpoint> TryParse(std::string_view text) noexcept;
    [[nodiscard]] static Endpoint Parse(std::string_view text);
    [[nodiscard]] std::string ToString() const;
    [[nodiscard]] bool operator==(const Endpoint&) const = default;

    [[nodiscard]] constexpr const IpAddress& Ip() const noexcept
    {
        return m_address;
    }

    [[nodiscard]] constexpr AddressFamily Family() const noexcept
    {
        return m_address.Family();
    }

    [[nodiscard]] constexpr std::optional<Ipv4Address> Ipv4() const noexcept
    {
        return m_address.ToIpv4();
    }

    [[nodiscard]] constexpr Ipv4Address Address() const noexcept
    {
        return m_address.ToIpv4().value_or(Ipv4Address{});
    }

    [[nodiscard]] constexpr std::uint16_t Port() const noexcept
    {
        return m_port;
    }

private:
    IpAddress m_address;
    std::uint16_t m_port = 0;
};

} // namespace tailgate::net
