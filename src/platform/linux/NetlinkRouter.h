#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <tailgate/net/packet/IpPrefix.h>

namespace tailgate::linux_frontend
{

inline constexpr std::uint32_t TailgateRouteTable = 52;
inline constexpr std::uint32_t TailgateFwMark = 0x80000U;
inline constexpr std::uint32_t TailgateFwMarkMask = 0x80000U;
inline constexpr std::uint32_t PrioritySuppressMain = 5210;
inline constexpr std::uint32_t PriorityFwMarkBypass = 5230;
inline constexpr std::uint32_t PriorityTailgateTable = 5250;

[[nodiscard]] std::vector<std::uint8_t>
BuildNetlinkRouteMessage(std::uint16_t nlmsgType,
                         std::uint16_t nlmsgFlags,
                         const net::packet::IpPrefix& prefix,
                         unsigned int ifindex,
                         std::uint32_t tableId,
                         std::uint32_t seq);

[[nodiscard]] std::vector<std::uint8_t>
BuildNetlinkRuleMessage(std::uint16_t nlmsgType,
                        std::uint16_t nlmsgFlags,
                        int family,
                        std::uint32_t priority,
                        std::uint32_t tableId,
                        std::optional<std::uint32_t> fwmark,
                        std::uint32_t fwmask,
                        std::optional<std::uint32_t> suppressPrefixLen,
                        std::uint32_t seq);

[[nodiscard]] int ParseNetlinkAckError(std::span<const std::uint8_t> response,
                                       std::uint32_t expectedSeq) noexcept;

void ApplySocketFwMark(int fd) noexcept;

class NetlinkRouter final
{
public:
    void AddRoute(const std::string& interfaceName, const net::packet::IpPrefix& prefix);
    void RemoveRoute(const std::string& interfaceName, const net::packet::IpPrefix& prefix);
    void EnsurePolicyRules(bool allowLanAccess, bool enableIpv6);
    void RemovePolicyRules(bool enableIpv6);

private:
    std::uint32_t m_seq = 1;
};

} // namespace tailgate::linux_frontend
