#include "tailgate/net/dns/Doh.h"

#include <charconv>
#include <format>

#include <tailgate/base/Strings.h>

namespace tailgate::net::dns
{
namespace
{

std::optional<std::vector<std::uint8_t>> DecodeChunked(std::string_view body)
{
    std::vector<std::uint8_t> out;
    std::size_t cursor = 0;
    while (cursor < body.size())
    {
        const std::size_t lineEnd = body.find("\r\n", cursor);
        if (lineEnd == std::string_view::npos)
        {
            return std::nullopt;
        }
        std::string_view sizeToken = body.substr(cursor, lineEnd - cursor);
        if (const std::size_t semi = sizeToken.find(';'); semi != std::string_view::npos)
        {
            sizeToken = sizeToken.substr(0, semi);
        }
        sizeToken = tailgate::base::Trim(sizeToken);
        if (sizeToken.empty())
        {
            return std::nullopt;
        }
        std::size_t chunkLen = 0;
        const auto [ptr, ec] =
            std::from_chars(sizeToken.data(), sizeToken.data() + sizeToken.size(), chunkLen, 16);
        if (ec != std::errc{} || ptr != sizeToken.data() + sizeToken.size())
        {
            return std::nullopt;
        }
        cursor = lineEnd + 2;
        if (chunkLen == 0)
        {
            return out;
        }
        if (cursor + chunkLen + 2 > body.size())
        {
            return std::nullopt;
        }
        out.insert(out.end(),
                   body.begin() + static_cast<std::ptrdiff_t>(cursor),
                   body.begin() + static_cast<std::ptrdiff_t>(cursor + chunkLen));
        cursor += chunkLen + 2;
    }
    return std::nullopt;
}

} // namespace

bool IsDohResolverUrl(std::string_view resolver) noexcept
{
    return tailgate::base::Trim(resolver).starts_with("https://");
}

std::optional<DohEndpoint> ParseDohUrl(std::string_view url)
{
    url = tailgate::base::Trim(url);
    if (!url.starts_with("https://"))
    {
        return std::nullopt;
    }
    url.remove_prefix(8);
    if (url.empty())
    {
        return std::nullopt;
    }
    const std::size_t slash = url.find('/');
    const std::string_view authority = slash == std::string_view::npos ? url : url.substr(0, slash);
    std::string path =
        slash == std::string_view::npos ? "/dns-query" : std::string(url.substr(slash));
    if (const std::size_t hash = path.find('#'); hash != std::string::npos)
    {
        path.resize(hash);
    }

    std::string host;
    std::string port = "443";
    if (authority.front() == '[')
    {
        const std::size_t close = authority.find(']');
        if (close == std::string_view::npos || close == 1)
        {
            return std::nullopt;
        }
        host = std::string(authority.substr(1, close - 1));
        const std::string_view rest = authority.substr(close + 1);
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
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos && authority.find(':') == colon)
        {
            host = std::string(authority.substr(0, colon));
            port = std::string(authority.substr(colon + 1));
        }
        else
        {
            host = std::string(authority);
        }
    }
    if (host.empty() || port.empty())
    {
        return std::nullopt;
    }
    return DohEndpoint{.Host = std::move(host), .Port = std::move(port), .Path = std::move(path)};
}

std::vector<std::uint8_t> BuildDohPostRequest(const DohEndpoint& endpoint,
                                              std::span<const std::uint8_t> dnsWireQuery)
{
    const std::string hostHeader =
        endpoint.Port == "443"
            ? (endpoint.Host.find(':') != std::string::npos ? std::format("[{}]", endpoint.Host)
                                                            : endpoint.Host)
            : (endpoint.Host.find(':') != std::string::npos
                   ? std::format("[{}]:{}", endpoint.Host, endpoint.Port)
                   : std::format("{}:{}", endpoint.Host, endpoint.Port));
    const std::string head = std::format(
        "POST {} HTTP/1.1\r\n"
        "Host: {}\r\n"
        "Accept: application/dns-message\r\n"
        "Content-Type: application/dns-message\r\n"
        "Content-Length: {}\r\n"
        "Connection: close\r\n\r\n",
        endpoint.Path,
        hostHeader,
        dnsWireQuery.size());
    std::vector<std::uint8_t> req(head.begin(), head.end());
    req.insert(req.end(), dnsWireQuery.begin(), dnsWireQuery.end());
    return req;
}

std::optional<std::vector<std::uint8_t>>
ParseDohHttpResponse(std::span<const std::uint8_t> rawHttpResponse)
{
    const std::string_view view(reinterpret_cast<const char*>(rawHttpResponse.data()),
                                rawHttpResponse.size());
    const std::size_t headerEnd = view.find("\r\n\r\n");
    if (headerEnd == std::string_view::npos)
    {
        return std::nullopt;
    }
    const std::string_view headerBlock = view.substr(0, headerEnd);
    const std::size_t lineEnd = headerBlock.find("\r\n");
    const std::string_view statusLine =
        lineEnd == std::string_view::npos ? headerBlock : headerBlock.substr(0, lineEnd);
    const std::size_t sp = statusLine.find(' ');
    if (sp == std::string_view::npos)
    {
        return std::nullopt;
    }
    int statusCode = 0;
    const std::string_view afterSpace = tailgate::base::Trim(statusLine.substr(sp + 1));
    const auto [ptr, ec] = std::from_chars(
        afterSpace.data(), afterSpace.data() + afterSpace.size(), statusCode);
    if (ec != std::errc{} || statusCode != 200)
    {
        return std::nullopt;
    }
    (void)ptr;

    bool chunked = false;
    std::optional<std::size_t> contentLength;
    if (lineEnd != std::string_view::npos)
    {
        std::size_t cursor = lineEnd + 2;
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
                const std::string val =
                    tailgate::base::ToLower(tailgate::base::Trim(line.substr(colon + 1)));
                if (name == "transfer-encoding" && val.find("chunked") != std::string::npos)
                {
                    chunked = true;
                }
                else if (name == "content-length")
                {
                    std::size_t len = 0;
                    const auto [lp, lec] = std::from_chars(val.data(), val.data() + val.size(), len);
                    if (lec == std::errc{} && lp == val.data() + val.size())
                    {
                        contentLength = len;
                    }
                }
            }
            if (next == std::string_view::npos)
            {
                break;
            }
            cursor = next + 2;
        }
    }

    const std::string_view body = view.substr(headerEnd + 4);
    if (chunked)
    {
        return DecodeChunked(body);
    }
    if (contentLength)
    {
        if (body.size() < *contentLength)
        {
            return std::nullopt;
        }
        return std::vector<std::uint8_t>(
            body.begin(), body.begin() + static_cast<std::ptrdiff_t>(*contentLength));
    }
    return std::vector<std::uint8_t>(body.begin(), body.end());
}

} // namespace tailgate::net::dns
