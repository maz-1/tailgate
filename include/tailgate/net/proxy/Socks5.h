#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <tailgate/net/IpAddress.h>

namespace tailgate::net::proxy
{

enum class Socks5ParseStatus
{
    Complete,
    NeedsMore,
    Invalid,
};

struct Socks5GreetingResult
{
    Socks5ParseStatus Status = Socks5ParseStatus::NeedsMore;
    bool OffersNoAuth = false;
    std::size_t ConsumedBytes = 0;
};

struct Socks5ConnectResult
{
    Socks5ParseStatus Status = Socks5ParseStatus::NeedsMore;
    std::string TargetHost;
    std::uint16_t TargetPort = 0;
    std::size_t ConsumedBytes = 0;
};

struct Socks5MethodSelectionResult
{
    Socks5ParseStatus Status = Socks5ParseStatus::NeedsMore;
    std::uint8_t SelectedMethod = 0xFF;
    std::size_t ConsumedBytes = 0;
};

struct Socks5ReplyResult
{
    Socks5ParseStatus Status = Socks5ParseStatus::NeedsMore;
    std::uint8_t ReplyCode = 0xFF;
    std::size_t ConsumedBytes = 0;
};

inline constexpr std::uint8_t Socks5Version = 0x05;
inline constexpr std::uint8_t Socks5MethodNoAuth = 0x00;
inline constexpr std::uint8_t Socks5MethodNoAcceptable = 0xFF;
inline constexpr std::uint8_t Socks5ReplySucceeded = 0x00;
inline constexpr std::uint8_t Socks5ReplyGeneralFailure = 0x01;
inline constexpr std::uint8_t Socks5ReplyConnectionNotAllowed = 0x02;
inline constexpr std::uint8_t Socks5ReplyNetworkUnreachable = 0x03;
inline constexpr std::uint8_t Socks5ReplyHostUnreachable = 0x04;
inline constexpr std::uint8_t Socks5ReplyConnectionRefused = 0x05;
inline constexpr std::uint8_t Socks5ReplyCommandNotSupported = 0x07;
inline constexpr std::uint8_t Socks5ReplyAddressTypeNotSupported = 0x08;

[[nodiscard]] Socks5GreetingResult ParseSocks5Greeting(std::span<const std::uint8_t> data) noexcept;
[[nodiscard]] std::vector<std::uint8_t> BuildSocks5MethodSelection(std::uint8_t method);
[[nodiscard]] Socks5ConnectResult ParseSocks5ConnectRequest(std::span<const std::uint8_t> data);
[[nodiscard]] std::vector<std::uint8_t>
BuildSocks5Reply(std::uint8_t replyCode, const IpAddress& bindAddr, std::uint16_t bindPort);

[[nodiscard]] std::vector<std::uint8_t> BuildSocks5Greeting();
[[nodiscard]] Socks5MethodSelectionResult
ParseSocks5MethodSelection(std::span<const std::uint8_t> data) noexcept;
[[nodiscard]] std::vector<std::uint8_t>
BuildSocks5ConnectRequest(std::string_view host, std::uint16_t port);
[[nodiscard]] Socks5ReplyResult ParseSocks5Reply(std::span<const std::uint8_t> data) noexcept;

} // namespace tailgate::net::proxy
