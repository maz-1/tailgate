#include "HttpProxy.h"

#include <charconv>
#include <cstdlib>
#include <format>

#include <tailgate/base/Strings.h>
#include <tailgate/crypto/Base64.h>
#include <tailgate/net/IpAddress.h>
#include <tailgate/net/packet/IpPrefix.h>

namespace tailgate::linux_frontend::impl
{
namespace
{

std::string FirstNonEmptyEnv(std::initializer_list<const char*> names)
{
    for (const char* name : names)
    {
        if (const char* value = std::getenv(name); value != nullptr && value[0] != '\0')
        {
            return value;
        }
    }
    return {};
}

} // namespace

std::optional<HttpProxyEndpoint> ParseHttpProxyUrl(std::string_view url)
{
    url = tailgate::base::Trim(url);
    if (url.empty())
    {
        return std::nullopt;
    }
    bool isHttpsProxy = false;
    if (url.starts_with("http://"))
    {
        url.remove_prefix(7);
    }
    else if (url.starts_with("https://"))
    {
        isHttpsProxy = true;
        url.remove_prefix(8);
    }
    else if (url.find("://") != std::string_view::npos)
    {
        return std::nullopt;
    }
    if (const std::size_t slash = url.find('/'); slash != std::string_view::npos)
    {
        url = url.substr(0, slash);
    }
    std::string basicAuth;
    if (const std::size_t at = url.rfind('@'); at != std::string_view::npos)
    {
        const std::string_view creds = url.substr(0, at);
        url.remove_prefix(at + 1);
        const std::vector<std::uint8_t> rawCreds(creds.begin(), creds.end());
        basicAuth = tailgate::crypto::Base64Encode(rawCreds);
    }
    if (url.empty())
    {
        return std::nullopt;
    }

    std::string host;
    std::string port;
    if (url.front() == '[')
    {
        const std::size_t close = url.find(']');
        if (close == std::string_view::npos || close == 1)
        {
            return std::nullopt;
        }
        host = std::string(url.substr(1, close - 1));
        const std::string_view rest = url.substr(close + 1);
        if (!rest.empty())
        {
            if (rest.front() != ':' || rest.size() == 1)
            {
                return std::nullopt;
            }
            port = std::string(rest.substr(1));
        }
    }
    else
    {
        const std::size_t colon = url.rfind(':');
        if (colon != std::string_view::npos && url.find(':') == colon)
        {
            host = std::string(url.substr(0, colon));
            port = std::string(url.substr(colon + 1));
        }
        else
        {
            host = std::string(url);
        }
    }
    if (host.empty())
    {
        return std::nullopt;
    }
    if (port.empty())
    {
        port = isHttpsProxy ? "443" : "8080";
    }
    return HttpProxyEndpoint{
        .Host = std::move(host),
        .Port = std::move(port),
        .BasicAuthorization = std::move(basicAuth),
    };
}

bool ShouldBypassProxy(std::string_view targetHost, std::string_view noProxyList)
{
    const std::string loweredTarget = tailgate::base::ToLower(tailgate::base::Trim(targetHost));
    if (loweredTarget.empty())
    {
        return true;
    }
    if (loweredTarget == "localhost" || loweredTarget == "127.0.0.1" || loweredTarget == "::1")
    {
        return true;
    }
    if (noProxyList.empty())
    {
        return false;
    }
    const std::optional<tailgate::net::IpAddress> targetIp =
        tailgate::net::IpAddress::TryParse(loweredTarget);

    for (const std::string& rawEntry : tailgate::base::Split(noProxyList, ",", true))
    {
        const std::string entry = tailgate::base::ToLower(tailgate::base::Trim(rawEntry));
        if (entry.empty())
        {
            continue;
        }
        if (entry == "*")
        {
            return true;
        }
        if (targetIp)
        {
            if (const auto prefix = tailgate::net::packet::IpPrefix::TryParse(entry))
            {
                if (prefix->Contains(*targetIp))
                {
                    return true;
                }
            }
        }
        std::string_view pattern(entry);
        const std::size_t colon = pattern.rfind(':');
        if (colon != std::string_view::npos && pattern.find(':') == colon)
        {
            pattern = pattern.substr(0, colon);
        }
        if (loweredTarget == pattern)
        {
            return true;
        }
        const std::string_view dotted = pattern.starts_with('.') ? pattern : std::string_view{};
        if (!dotted.empty() && loweredTarget.ends_with(dotted))
        {
            return true;
        }
        if (!pattern.starts_with('.') && loweredTarget.size() > pattern.size() &&
            loweredTarget[loweredTarget.size() - pattern.size() - 1] == '.' &&
            loweredTarget.ends_with(pattern))
        {
            return true;
        }
    }
    return false;
}

std::optional<HttpProxyEndpoint> ResolveHttpProxyFromEnv(std::string_view targetHost, bool isHttps)
{
    const std::string noProxy = FirstNonEmptyEnv({"NO_PROXY", "no_proxy"});
    if (ShouldBypassProxy(targetHost, noProxy))
    {
        return std::nullopt;
    }
    const std::string raw = isHttps
                                ? FirstNonEmptyEnv({"HTTPS_PROXY", "https_proxy", "ALL_PROXY",
                                                    "all_proxy", "HTTP_PROXY", "http_proxy"})
                                : FirstNonEmptyEnv({"HTTP_PROXY", "http_proxy", "ALL_PROXY",
                                                    "all_proxy"});
    return ParseHttpProxyUrl(raw);
}

std::string BuildConnectRequest(std::string_view targetHost,
                                std::string_view targetPort,
                                std::string_view basicAuth)
{
    const std::string authority = targetHost.find(':') != std::string_view::npos
                                      ? std::format("[{}]:{}", targetHost, targetPort)
                                      : std::format("{}:{}", targetHost, targetPort);
    std::string req = std::format("CONNECT {} HTTP/1.1\r\nHost: {}\r\n", authority, authority);
    if (!basicAuth.empty())
    {
        req += std::format("Proxy-Authorization: Basic {}\r\n", basicAuth);
    }
    req += "\r\n";
    return req;
}

int ParseConnectStatusCode(std::string_view headers)
{
    const std::size_t lineEnd = headers.find("\r\n");
    const std::string_view statusLine =
        lineEnd == std::string_view::npos ? headers : headers.substr(0, lineEnd);
    const std::size_t space = statusLine.find(' ');
    if (space == std::string_view::npos)
    {
        return 0;
    }
    std::string_view rest = tailgate::base::Trim(statusLine.substr(space + 1));
    const std::size_t nextSpace = rest.find(' ');
    if (nextSpace != std::string_view::npos)
    {
        rest = rest.substr(0, nextSpace);
    }
    int code = 0;
    const auto [ptr, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), code);
    if (ec != std::errc{} || ptr != rest.data() + rest.size())
    {
        return 0;
    }
    return code;
}

} // namespace tailgate::linux_frontend::impl
