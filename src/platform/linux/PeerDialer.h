#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <tailgate/Status.h>

#include "UniqueFd.h"

namespace tailgate::linux_frontend
{

[[nodiscard]] std::optional<std::string> ResolveTailnetPeerAddress(const tailgate::Status& status,
                                                                   std::string_view target);

[[nodiscard]] std::pair<std::string, std::uint16_t> ParseHostPort(std::string_view spec);

[[nodiscard]] UniqueFd ConnectTcpHostPort(std::string_view host,
                                          std::uint16_t port,
                                          int timeoutMs = 10000);

[[nodiscard]] UniqueFd OpenPeerTcpConnection(const tailgate::Status& status,
                                             std::string_view target,
                                             std::uint16_t port,
                                             std::string_view socks5Override = {},
                                             int timeoutMs = 10000);

void RelayBidirectionalFd(int inputFd, int outputFd, int remoteFd);

} // namespace tailgate::linux_frontend
