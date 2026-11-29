#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <tailgate/crypto/Random.h>
#include <tailgate/net/Endpoint.h>
#include <tailgate/net/IpAddress.h>

namespace tailgate::net::stun
{

struct MappedEndpoint
{
    tailgate::net::IpAddress Address;
    std::uint16_t Port = 0;

    [[nodiscard]] std::string ToString() const;
    [[nodiscard]] bool operator==(const MappedEndpoint&) const noexcept = default;
};

class TransactionId final
{
public:
    static constexpr std::size_t Size = 12;

    constexpr TransactionId() noexcept = default;

    explicit constexpr TransactionId(std::array<std::uint8_t, Size> value) noexcept : m_value(value)
    {
    }

    [[nodiscard]] static TransactionId Generate(tailgate::crypto::Random& random);
    [[nodiscard]] std::vector<std::uint8_t> BuildBindingRequest() const;
    [[nodiscard]] std::optional<MappedEndpoint>
    ParseMappedEndpoint(std::span<const std::uint8_t> response) const;
    [[nodiscard]] std::optional<tailgate::net::Endpoint>
    ParseMappedIpv4Endpoint(std::span<const std::uint8_t> response) const;

    [[nodiscard]] constexpr auto begin() const noexcept
    {
        return m_value.begin();
    }

    [[nodiscard]] constexpr auto end() const noexcept
    {
        return m_value.end();
    }

    [[nodiscard]] constexpr std::size_t size() const noexcept
    {
        return m_value.size();
    }

    [[nodiscard]] constexpr bool operator==(const TransactionId&) const noexcept = default;

private:
    std::array<std::uint8_t, Size> m_value{};
};

} // namespace tailgate::net::stun
