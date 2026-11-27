#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace tailgate::net::proxy
{

enum class HttpProxyParseStatus
{
    Complete,
    NeedsMore,
    Invalid,
};

struct HttpProxyClientRequest
{
    HttpProxyParseStatus Status = HttpProxyParseStatus::NeedsMore;
    bool IsConnect = false;
    std::string TargetHost;
    std::uint16_t TargetPort = 0;
    std::string ForwardedHeaders;
    std::size_t ConsumedBytes = 0;
};

[[nodiscard]] HttpProxyClientRequest
ParseHttpProxyClientRequest(std::span<const std::uint8_t> data);
[[nodiscard]] std::string BuildHttpProxyConnectOk();
[[nodiscard]] std::string BuildHttpProxyError(int status, std::string_view reason);

} // namespace tailgate::net::proxy
