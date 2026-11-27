#include "tailgate/control/base/ControlServerUrl.h"

#include <algorithm>
#include <cctype>
#include <format>
#include <stdexcept>

#include <tailgate/base/Strings.h>
#include <tailgate/control/base/ControlHandshake.h>

namespace tailgate::control::base
{

ControlServerUrl ControlServerUrl::Parse(std::string_view url)
{
    const std::string_view trimmed = tailgate::base::Trim(url);
    ControlServerUrl result;
    if (trimmed.empty())
    {
        result.m_scheme = "https";
        result.m_host = ControlHandshake::DefaultHost;
        result.m_service = ControlHandshake::TlsService;
        result.m_hostHeader = result.m_host;
        result.m_normalizedUrl = std::format("https://{}", result.m_host);
        result.m_useTls = true;
        result.m_isDefault = true;
        return result;
    }

    const bool hasControlChar = std::any_of(trimmed.begin(),
                                            trimmed.end(),
                                            [](char ch)
                                            {
                                                const auto value = static_cast<unsigned char>(ch);
                                                return value <= 0x20 || value == 0x7f || ch == '\\';
                                            });
    if (hasControlChar)
    {
        throw std::invalid_argument("control server URL contains invalid characters");
    }

    std::string_view rest = trimmed;
    const std::size_t schemeEnd = trimmed.find("://");
    if (schemeEnd != std::string_view::npos)
    {
        const std::string scheme = tailgate::base::ToLower(trimmed.substr(0, schemeEnd));
        if (scheme == "https")
        {
            result.m_scheme = "https";
            result.m_useTls = true;
        }
        else if (scheme == "http")
        {
            result.m_scheme = "http";
            result.m_useTls = false;
        }
        else
        {
            throw std::invalid_argument("control server URL must use http:// or https://");
        }
        rest = trimmed.substr(schemeEnd + 3);
    }
    else
    {
        result.m_scheme = "https";
        result.m_useTls = true;
    }

    if (rest.find_first_of("?#") != std::string_view::npos || rest.find('@') != std::string_view::npos)
    {
        throw std::invalid_argument("control server URL must not contain credentials or query");
    }

    const std::size_t slash = rest.find('/');
    if (slash != std::string_view::npos)
    {
        const std::string_view path = rest.substr(slash);
        if (path != "/")
        {
            throw std::invalid_argument("control server URL must not include a path");
        }
        rest = rest.substr(0, slash);
    }

    if (rest.empty())
    {
        throw std::invalid_argument("control server URL is missing a host");
    }

    std::string host;
    std::string port;
    if (rest.front() == '[')
    {
        const std::size_t closeBracket = rest.find(']');
        if (closeBracket == std::string_view::npos || closeBracket == 1)
        {
            throw std::invalid_argument("control server URL has invalid IPv6 host");
        }
        host = tailgate::base::ToLower(rest.substr(1, closeBracket - 1));
        const std::string_view afterBracket = rest.substr(closeBracket + 1);
        if (!afterBracket.empty())
        {
            if (afterBracket.front() != ':' || afterBracket.size() == 1)
            {
                throw std::invalid_argument("control server URL has invalid port");
            }
            port = std::string(afterBracket.substr(1));
        }
    }
    else
    {
        const std::size_t firstColon = rest.find(':');
        if (firstColon != rest.rfind(':'))
        {
            throw std::invalid_argument("control server URL must wrap IPv6 literals in brackets");
        }
        host = tailgate::base::ToLower(rest.substr(0, firstColon));
        if (firstColon != std::string_view::npos)
        {
            port = std::string(rest.substr(firstColon + 1));
            if (port.empty())
            {
                throw std::invalid_argument("control server URL has empty port");
            }
        }
    }

    if (host.empty() || host.front() == '.' || host.back() == '.' ||
        host.find("..") != std::string::npos)
    {
        throw std::invalid_argument("control server URL has invalid host");
    }

    if (!port.empty())
    {
        if (!std::all_of(port.begin(),
                         port.end(),
                         [](char ch)
                         {
                             return std::isdigit(static_cast<unsigned char>(ch)) != 0;
                         }))
        {
            throw std::invalid_argument("control server URL port must be numeric");
        }
        const int parsedPort = std::stoi(port);
        if (parsedPort <= 0 || parsedPort > 65535)
        {
            throw std::invalid_argument("control server URL port out of range");
        }
        result.m_service = std::to_string(parsedPort);
    }
    else
    {
        result.m_service =
            result.m_useTls ? ControlHandshake::TlsService : ControlHandshake::PlaintextService;
    }

    result.m_host = host;
    const std::string bracketedHost =
        host.find(':') != std::string::npos ? std::format("[{}]", host) : host;
    const std::string defaultPort =
        result.m_useTls ? ControlHandshake::TlsService : ControlHandshake::PlaintextService;
    result.m_hostHeader =
        result.m_service == defaultPort ? bracketedHost : std::format("{}:{}", bracketedHost, result.m_service);
    result.m_normalizedUrl = std::format("{}://{}", result.m_scheme, result.m_hostHeader);
    result.m_isDefault = result.m_useTls && result.m_host == ControlHandshake::DefaultHost &&
                         result.m_service == ControlHandshake::TlsService;
    return result;
}

const std::string& ControlServerUrl::Scheme() const noexcept
{
    return m_scheme;
}

const std::string& ControlServerUrl::Host() const noexcept
{
    return m_host;
}

const std::string& ControlServerUrl::Service() const noexcept
{
    return m_service;
}

const std::string& ControlServerUrl::HostHeader() const noexcept
{
    return m_hostHeader;
}

const std::string& ControlServerUrl::NormalizedUrl() const noexcept
{
    return m_normalizedUrl;
}

bool ControlServerUrl::UseTls() const noexcept
{
    return m_useTls;
}

bool ControlServerUrl::IsDefault() const noexcept
{
    return m_isDefault;
}

} // namespace tailgate::control::base
