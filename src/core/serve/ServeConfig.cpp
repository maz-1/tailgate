#include "tailgate/serve/ServeConfig.h"

#include <charconv>
#include <format>

#include <tailgate/base/Strings.h>

namespace tailgate::serve
{
namespace
{

bool ParsePort(std::string_view text, std::uint16_t& port)
{
    unsigned int value = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc{} || ptr != text.data() + text.size() || value == 0 || value > 65535)
    {
        return false;
    }
    port = static_cast<std::uint16_t>(value);
    return true;
}

} // namespace

std::optional<ServeConfig> ParseServeTarget(std::string_view target, std::uint16_t listenPort)
{
    target = tailgate::base::Trim(target);
    if (target.empty() || listenPort == 0)
    {
        return std::nullopt;
    }
    if (target.starts_with("http://"))
    {
        target.remove_prefix(7);
    }
    else if (target.find("://") != std::string_view::npos)
    {
        return std::nullopt;
    }

    std::string pathPrefix = "/";
    if (const std::size_t slash = target.find('/'); slash != std::string_view::npos)
    {
        pathPrefix = std::string(target.substr(slash));
        target = target.substr(0, slash);
    }

    ServeConfig cfg;
    cfg.ListenPort = listenPort;
    cfg.PathPrefix = std::move(pathPrefix);

    std::uint16_t barePort = 0;
    if (ParsePort(target, barePort))
    {
        cfg.LocalPort = barePort;
        return cfg;
    }

    if (target.front() == '[')
    {
        const std::size_t close = target.find(']');
        if (close == std::string_view::npos || close + 1 >= target.size() ||
            target[close + 1] != ':')
        {
            return std::nullopt;
        }
        cfg.LocalHost = std::string(target.substr(1, close - 1));
        if (cfg.LocalHost.empty() || !ParsePort(target.substr(close + 2), cfg.LocalPort))
        {
            return std::nullopt;
        }
        return cfg;
    }

    const std::size_t colon = target.rfind(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 >= target.size())
    {
        return std::nullopt;
    }
    cfg.LocalHost = std::string(target.substr(0, colon));
    if (cfg.LocalHost == "localhost")
    {
        cfg.LocalHost = "127.0.0.1";
    }
    if (!ParsePort(target.substr(colon + 1), cfg.LocalPort))
    {
        return std::nullopt;
    }
    return cfg;
}

std::string RewriteForwardedHttpRequest(std::string_view rawHttpHead,
                                        std::string_view clientIp,
                                        std::string_view proto,
                                        std::string_view tailscaleUserLogin,
                                        std::string_view tailscaleUserName)
{
    const std::size_t firstLineEnd = rawHttpHead.find("\r\n");
    const std::string_view requestLine =
        firstLineEnd == std::string_view::npos ? rawHttpHead : rawHttpHead.substr(0, firstLineEnd);

    std::string result(requestLine);
    result += "\r\n";

    if (firstLineEnd != std::string_view::npos)
    {
        std::size_t cursor = firstLineEnd + 2;
        while (cursor < rawHttpHead.size())
        {
            const std::size_t next = rawHttpHead.find("\r\n", cursor);
            const std::string_view line =
                next == std::string_view::npos ? rawHttpHead.substr(cursor)
                                               : rawHttpHead.substr(cursor, next - cursor);
            if (!line.empty())
            {
                const std::size_t colon = line.find(':');
                bool strip = false;
                if (colon != std::string_view::npos)
                {
                    const std::string name =
                        tailgate::base::ToLower(tailgate::base::Trim(line.substr(0, colon)));
                    // Strip spoofable proxy/identity headers before injecting trusted values.
                    strip = name == "connection" || name == "x-forwarded-for" ||
                            name == "x-forwarded-proto" || name == "tailscale-user-login" ||
                            name == "tailscale-user-name";
                }
                if (!strip)
                {
                    result += std::string(line) + "\r\n";
                }
            }
            if (next == std::string_view::npos)
            {
                break;
            }
            cursor = next + 2;
        }
    }
    if (!clientIp.empty())
    {
        result += std::format("X-Forwarded-For: {}\r\n", clientIp);
    }
    if (!proto.empty())
    {
        result += std::format("X-Forwarded-Proto: {}\r\n", proto);
    }
    if (!tailscaleUserLogin.empty())
    {
        result += std::format("Tailscale-User-Login: {}\r\n", tailscaleUserLogin);
    }
    if (!tailscaleUserName.empty())
    {
        result += std::format("Tailscale-User-Name: {}\r\n", tailscaleUserName);
    }
    result += "Connection: close\r\n\r\n";
    return result;
}

} // namespace tailgate::serve
