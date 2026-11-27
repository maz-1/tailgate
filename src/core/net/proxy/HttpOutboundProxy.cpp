#include "tailgate/net/proxy/HttpOutboundProxy.h"

#include <charconv>
#include <format>

#include <tailgate/base/Strings.h>

namespace tailgate::net::proxy
{
namespace
{

bool ParseHostAndPort(std::string_view authority,
                      std::uint16_t defaultPort,
                      std::string& outHost,
                      std::uint16_t& outPort)
{
    authority = tailgate::base::Trim(authority);
    if (authority.empty())
    {
        return false;
    }
    std::string_view hostView;
    std::string_view portView;
    if (authority.front() == '[')
    {
        const std::size_t close = authority.find(']');
        if (close == std::string_view::npos || close == 1)
        {
            return false;
        }
        hostView = authority.substr(1, close - 1);
        const std::string_view rest = authority.substr(close + 1);
        if (!rest.empty())
        {
            if (rest.front() != ':' || rest.size() == 1)
            {
                return false;
            }
            portView = rest.substr(1);
        }
    }
    else
    {
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos && authority.find(':') == colon)
        {
            hostView = authority.substr(0, colon);
            portView = authority.substr(colon + 1);
        }
        else
        {
            hostView = authority;
        }
    }
    if (hostView.empty())
    {
        return false;
    }
    std::uint16_t port = defaultPort;
    if (!portView.empty())
    {
        unsigned int parsed = 0;
        const auto [ptr, ec] =
            std::from_chars(portView.data(), portView.data() + portView.size(), parsed);
        if (ec != std::errc{} || ptr != portView.data() + portView.size() || parsed == 0 ||
            parsed > 65535)
        {
            return false;
        }
        port = static_cast<std::uint16_t>(parsed);
    }
    if (port == 0)
    {
        return false;
    }
    outHost = std::string(hostView);
    outPort = port;
    return true;
}

HttpProxyClientRequest InvalidHttpProxyRequest()
{
    HttpProxyClientRequest result;
    result.Status = HttpProxyParseStatus::Invalid;
    return result;
}

} // namespace

HttpProxyClientRequest ParseHttpProxyClientRequest(std::span<const std::uint8_t> data)
{
    const std::string_view view(reinterpret_cast<const char*>(data.data()), data.size());
    const std::size_t headerEnd = view.find("\r\n\r\n");
    if (headerEnd == std::string_view::npos)
    {
        if (view.size() > 32768)
        {
            return InvalidHttpProxyRequest();
        }
        return {};
    }
    const std::size_t consumed = headerEnd + 4;
    const std::string_view headerBlock = view.substr(0, headerEnd);
    const std::size_t firstLineEnd = headerBlock.find("\r\n");
    const std::string_view requestLine =
        firstLineEnd == std::string_view::npos ? headerBlock : headerBlock.substr(0, firstLineEnd);

    const std::size_t firstSpace = requestLine.find(' ');
    const std::size_t secondSpace =
        firstSpace == std::string_view::npos ? std::string_view::npos
                                             : requestLine.find(' ', firstSpace + 1);
    if (firstSpace == std::string_view::npos || secondSpace == std::string_view::npos)
    {
        return InvalidHttpProxyRequest();
    }
    const std::string_view method = requestLine.substr(0, firstSpace);
    const std::string_view target = requestLine.substr(firstSpace + 1, secondSpace - firstSpace - 1);
    const std::string_view version = tailgate::base::Trim(requestLine.substr(secondSpace + 1));
    if (method.empty() || target.empty() || !version.starts_with("HTTP/1."))
    {
        return InvalidHttpProxyRequest();
    }

    if (method == "CONNECT")
    {
        std::string host;
        std::uint16_t port = 0;
        if (!ParseHostAndPort(target, 0, host, port))
        {
            return InvalidHttpProxyRequest();
        }
        return HttpProxyClientRequest{
            .Status = HttpProxyParseStatus::Complete,
            .IsConnect = true,
            .TargetHost = std::move(host),
            .TargetPort = port,
            .ForwardedHeaders = {},
            .ConsumedBytes = consumed,
        };
    }

    // Standard HTTP forward proxy request: METHOD http://host[:port]/path HTTP/1.1
    std::string_view rest = target;
    if (rest.starts_with("http://"))
    {
        rest.remove_prefix(7);
    }
    else
    {
        return InvalidHttpProxyRequest();
    }
    const std::size_t pathStart = rest.find('/');
    const std::string_view authority =
        pathStart == std::string_view::npos ? rest : rest.substr(0, pathStart);
    const std::string_view path =
        pathStart == std::string_view::npos ? std::string_view("/") : rest.substr(pathStart);

    std::string host;
    std::uint16_t port = 80;
    if (!ParseHostAndPort(authority, 80, host, port))
    {
        return InvalidHttpProxyRequest();
    }

    std::string forwarded = std::format("{} {} HTTP/1.1\r\n", method, path);
    if (firstLineEnd != std::string_view::npos)
    {
        std::size_t cursor = firstLineEnd + 2;
        while (cursor < headerBlock.size())
        {
            const std::size_t next = headerBlock.find("\r\n", cursor);
            const std::string_view line =
                next == std::string_view::npos ? headerBlock.substr(cursor)
                                               : headerBlock.substr(cursor, next - cursor);
            const std::size_t colon = line.find(':');
            if (colon != std::string_view::npos)
            {
                const std::string name =
                    tailgate::base::ToLower(tailgate::base::Trim(line.substr(0, colon)));
                if (name != "proxy-connection" && name != "proxy-authorization" &&
                    name != "connection")
                {
                    forwarded += std::string(line) + "\r\n";
                }
            }
            if (next == std::string_view::npos)
            {
                break;
            }
            cursor = next + 2;
        }
    }
    forwarded += "Connection: close\r\n\r\n";

    return HttpProxyClientRequest{
        .Status = HttpProxyParseStatus::Complete,
        .IsConnect = false,
        .TargetHost = std::move(host),
        .TargetPort = port,
        .ForwardedHeaders = std::move(forwarded),
        .ConsumedBytes = consumed,
    };
}

std::string BuildHttpProxyConnectOk()
{
    return "HTTP/1.1 200 Connection Established\r\n\r\n";
}

std::string BuildHttpProxyError(int status, std::string_view reason)
{
    return std::format(
        "HTTP/1.1 {} {}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", status, reason);
}

} // namespace tailgate::net::proxy
