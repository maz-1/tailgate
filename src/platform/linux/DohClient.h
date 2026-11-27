#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace tailgate::linux_frontend
{

struct DohReply
{
    std::uint16_t WireId = 0;
    std::vector<std::uint8_t> Payload;
};

// RFC 8484 HTTP/1.1 POST over TLS 1.3 + System/Embedded CA trust store (respecting HTTP_PROXY).
[[nodiscard]] std::optional<std::vector<std::uint8_t>>
ExecuteDohQuery(const std::string& dohUrl,
                const std::vector<std::uint8_t>& wireQuery,
                const std::string& networkInterface = {},
                int timeoutMs = 4000);

} // namespace tailgate::linux_frontend
