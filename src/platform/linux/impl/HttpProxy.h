#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace tailgate::linux_frontend::impl
{

struct HttpProxyEndpoint
{
    std::string Host;
    std::string Port;
    std::string BasicAuthorization;
};

[[nodiscard]] std::optional<HttpProxyEndpoint> ParseHttpProxyUrl(std::string_view url);
[[nodiscard]] bool ShouldBypassProxy(std::string_view targetHost, std::string_view noProxyList);
[[nodiscard]] std::optional<HttpProxyEndpoint> ResolveHttpProxyFromEnv(std::string_view targetHost,
                                                                       bool isHttps);
[[nodiscard]] std::string BuildConnectRequest(std::string_view targetHost,
                                              std::string_view targetPort,
                                              std::string_view basicAuth = {});
[[nodiscard]] int ParseConnectStatusCode(std::string_view headers);

} // namespace tailgate::linux_frontend::impl
