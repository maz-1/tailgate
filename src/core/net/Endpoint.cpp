#include "tailgate/net/Endpoint.h"

#include <charconv>
#include <format>
#include <limits>

namespace tailgate::net
{
namespace
{

std::optional<std::uint16_t> ParsePort(std::string_view portText) noexcept
{
    unsigned int port = 0;
    const std::from_chars_result parsed =
        std::from_chars(portText.data(), portText.data() + portText.size(), port);
    if (portText.empty() || parsed.ec != std::errc{} ||
        parsed.ptr != portText.data() + portText.size() ||
        port > std::numeric_limits<std::uint16_t>::max())
    {
        return std::nullopt;
    }
    return static_cast<std::uint16_t>(port);
}

} // namespace

std::optional<Endpoint> Endpoint::TryParse(std::string_view text) noexcept
{
    try
    {
        if (text.empty())
        {
            return std::nullopt;
        }
        if (text.front() == '[')
        {
            const std::size_t close = text.find(']');
            if (close == std::string_view::npos || close + 2 >= text.size() ||
                text[close + 1] != ':')
            {
                return std::nullopt;
            }
            const std::optional<IpAddress> address = IpAddress::TryParse(text.substr(1, close - 1));
            const std::optional<std::uint16_t> port = ParsePort(text.substr(close + 2));
            if (!address || address->Family() != AddressFamily::Ipv6 || !port)
            {
                return std::nullopt;
            }
            return Endpoint(*address, *port);
        }
        const std::size_t separator = text.find(':');
        if (separator == std::string_view::npos || text.rfind(':') != separator)
        {
            return std::nullopt;
        }
        const std::optional<Ipv4Address> address = Ipv4Address::TryParse(text.substr(0, separator));
        const std::optional<std::uint16_t> port = ParsePort(text.substr(separator + 1));
        if (!address || !port)
        {
            return std::nullopt;
        }
        return Endpoint(*address, *port);
    }
    catch (...)
    {
        return std::nullopt;
    }
}

Endpoint Endpoint::Parse(std::string_view text)
{
    const std::optional<Endpoint> result = TryParse(text);
    if (!result)
    {
        throw EndpointParseError();
    }
    return *result;
}

std::string Endpoint::ToString() const
{
    if (m_address.Family() == AddressFamily::Ipv6)
    {
        return std::format("[{}]:{}", m_address.ToString(), m_port);
    }
    return std::format("{}:{}", m_address.ToString(), m_port);
}

} // namespace tailgate::net
