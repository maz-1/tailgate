#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace tailgate::serve
{

struct ServeConfig
{
    std::uint16_t ListenPort = 80;
    std::string LocalHost = "127.0.0.1";
    std::uint16_t LocalPort = 0;
    std::string PathPrefix = "/";
    bool UseTls = false;
};

[[nodiscard]] std::optional<ServeConfig> ParseServeTarget(std::string_view target,
                                                          std::uint16_t listenPort = 80);

[[nodiscard]] std::string RewriteForwardedHttpRequest(std::string_view rawHttpHead,
                                                      std::string_view clientIp,
                                                      std::string_view proto,
                                                      std::string_view tailscaleUserLogin,
                                                      std::string_view tailscaleUserName,
                                                      std::string_view targetBasePath = "/");

} // namespace tailgate::serve
