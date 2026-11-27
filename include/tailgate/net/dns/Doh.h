#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tailgate::net::dns
{

struct DohEndpoint
{
    std::string Host;
    std::string Port = "443";
    std::string Path = "/dns-query";
};

[[nodiscard]] bool IsDohResolverUrl(std::string_view resolver) noexcept;
[[nodiscard]] std::optional<DohEndpoint> ParseDohUrl(std::string_view url);
[[nodiscard]] std::vector<std::uint8_t> BuildDohPostRequest(const DohEndpoint& endpoint,
                                                              std::span<const std::uint8_t> dnsWireQuery);
[[nodiscard]] std::optional<std::vector<std::uint8_t>>
ParseDohHttpResponse(std::span<const std::uint8_t> rawHttpResponse);

} // namespace tailgate::net::dns
