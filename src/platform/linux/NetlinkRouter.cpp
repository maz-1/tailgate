#include "NetlinkRouter.h"

#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <stdexcept>

#include <linux/fib_rules.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>

#include "UniqueFd.h"

#ifndef FRA_SUPPRESS_PREFIXLEN
#define FRA_SUPPRESS_PREFIXLEN 14
#endif

namespace tailgate::linux_frontend
{
namespace
{

constexpr std::size_t AlignNl(std::size_t len) noexcept
{
    return (len + NLMSG_ALIGNTO - 1U) & ~(std::size_t{NLMSG_ALIGNTO} - 1U);
}

void AppendAttr(std::vector<std::uint8_t>& msg,
                std::uint16_t type,
                const void* payload,
                std::size_t payloadSize)
{
    const std::size_t attrOffset = msg.size();
    const std::size_t rtaLen = RTA_LENGTH(payloadSize);
    msg.resize(attrOffset + RTA_ALIGN(rtaLen), 0);
    rtattr rta{};
    rta.rta_len = static_cast<unsigned short>(rtaLen);
    rta.rta_type = type;
    std::memcpy(msg.data() + attrOffset, &rta, sizeof(rta));
    if (payloadSize > 0 && payload != nullptr)
    {
        std::memcpy(msg.data() + attrOffset + RTA_LENGTH(0), payload, payloadSize);
    }
    auto* nlh = reinterpret_cast<nlmsghdr*>(msg.data());
    nlh->nlmsg_len = static_cast<std::uint32_t>(msg.size());
}

void AppendU32Attr(std::vector<std::uint8_t>& msg, std::uint16_t type, std::uint32_t value)
{
    AppendAttr(msg, type, &value, sizeof(value));
}

int SendNetlinkRequest(const std::vector<std::uint8_t>& request, std::uint32_t seq)
{
    UniqueFd fd(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
    if (fd.Fd < 0)
    {
        return -errno;
    }
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (bind(fd.Fd, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0)
    {
        return -errno;
    }

    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    const ssize_t sent = sendto(fd.Fd,
                                request.data(),
                                request.size(),
                                0,
                                reinterpret_cast<const sockaddr*>(&kernel),
                                sizeof(kernel));
    if (sent < 0 || static_cast<std::size_t>(sent) != request.size())
    {
        return sent < 0 ? -errno : -EIO;
    }

    std::array<std::uint8_t, 4096> buffer{};
    while (true)
    {
        const ssize_t received = recv(fd.Fd, buffer.data(), buffer.size(), 0);
        if (received < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return -errno;
        }
        if (received == 0)
        {
            return -EIO;
        }
        return ParseNetlinkAckError(
            std::span<const std::uint8_t>(buffer.data(), static_cast<std::size_t>(received)), seq);
    }
}

unsigned int ResolveInterfaceIndex(const std::string& interfaceName)
{
    const unsigned int idx = if_nametoindex(interfaceName.c_str());
    if (idx == 0)
    {
        throw std::runtime_error(
            std::format("if_nametoindex failed for {}: {}", interfaceName, std::strerror(errno)));
    }
    return idx;
}

} // namespace

std::vector<std::uint8_t> BuildNetlinkRouteMessage(std::uint16_t nlmsgType,
                                                   std::uint16_t nlmsgFlags,
                                                   const net::packet::IpPrefix& prefix,
                                                   unsigned int ifindex,
                                                   std::uint32_t tableId,
                                                   std::uint32_t seq)
{
    const std::size_t headerLen = AlignNl(sizeof(nlmsghdr)) + AlignNl(sizeof(rtmsg));
    std::vector<std::uint8_t> msg(headerLen, 0);

    nlmsghdr nlh{};
    nlh.nlmsg_len = static_cast<std::uint32_t>(msg.size());
    nlh.nlmsg_type = nlmsgType;
    nlh.nlmsg_flags = nlmsgFlags;
    nlh.nlmsg_seq = seq;
    std::memcpy(msg.data(), &nlh, sizeof(nlh));

    const bool isV6 = prefix.Family() == net::AddressFamily::Ipv6;
    rtmsg rtm{};
    rtm.rtm_family = static_cast<unsigned char>(isV6 ? AF_INET6 : AF_INET);
    rtm.rtm_dst_len = prefix.PrefixLength();
    rtm.rtm_table = static_cast<unsigned char>(tableId <= 255 ? tableId : RT_TABLE_UNSPEC);
    rtm.rtm_protocol = RTPROT_BOOT;
    rtm.rtm_scope = RT_SCOPE_UNIVERSE;
    rtm.rtm_type = RTN_UNICAST;
    std::memcpy(msg.data() + AlignNl(sizeof(nlmsghdr)), &rtm, sizeof(rtm));

    if (prefix.PrefixLength() > 0)
    {
        const auto bytes = prefix.Network().Bytes();
        AppendAttr(msg, RTA_DST, bytes.data(), isV6 ? 16 : 4);
    }
    AppendU32Attr(msg, RTA_OIF, static_cast<std::uint32_t>(ifindex));
    AppendU32Attr(msg, RTA_TABLE, tableId);
    return msg;
}

std::vector<std::uint8_t>
BuildNetlinkRuleMessage(std::uint16_t nlmsgType,
                        std::uint16_t nlmsgFlags,
                        int family,
                        std::uint32_t priority,
                        std::uint32_t tableId,
                        std::optional<std::uint32_t> fwmark,
                        std::uint32_t fwmask,
                        std::optional<std::uint32_t> suppressPrefixLen,
                        std::uint32_t seq)
{
    const std::size_t headerLen = AlignNl(sizeof(nlmsghdr)) + AlignNl(sizeof(fib_rule_hdr));
    std::vector<std::uint8_t> msg(headerLen, 0);

    nlmsghdr nlh{};
    nlh.nlmsg_len = static_cast<std::uint32_t>(msg.size());
    nlh.nlmsg_type = nlmsgType;
    nlh.nlmsg_flags = nlmsgFlags;
    nlh.nlmsg_seq = seq;
    std::memcpy(msg.data(), &nlh, sizeof(nlh));

    fib_rule_hdr frh{};
    frh.family = static_cast<std::uint8_t>(family);
    frh.table = static_cast<std::uint8_t>(tableId <= 255 ? tableId : RT_TABLE_UNSPEC);
    frh.action = FR_ACT_TO_TBL;
    std::memcpy(msg.data() + AlignNl(sizeof(nlmsghdr)), &frh, sizeof(frh));

    AppendU32Attr(msg, FRA_PRIORITY, priority);
    AppendU32Attr(msg, FRA_TABLE, tableId);
    if (fwmark.has_value())
    {
        AppendU32Attr(msg, FRA_FWMARK, *fwmark);
        AppendU32Attr(msg, FRA_FWMASK, fwmask);
    }
    if (suppressPrefixLen.has_value())
    {
        AppendU32Attr(msg, FRA_SUPPRESS_PREFIXLEN, *suppressPrefixLen);
    }
    return msg;
}

int ParseNetlinkAckError(std::span<const std::uint8_t> response, std::uint32_t expectedSeq) noexcept
{
    std::size_t offset = 0;
    while (offset + sizeof(nlmsghdr) <= response.size())
    {
        nlmsghdr nlh{};
        std::memcpy(&nlh, response.data() + offset, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(nlmsghdr) || offset + nlh.nlmsg_len > response.size())
        {
            return -EPROTO;
        }
        if (nlh.nlmsg_seq == expectedSeq && nlh.nlmsg_type == NLMSG_ERROR &&
            nlh.nlmsg_len >= sizeof(nlmsghdr) + sizeof(nlmsgerr))
        {
            nlmsgerr err{};
            std::memcpy(&err, response.data() + offset + sizeof(nlmsghdr), sizeof(err));
            return err.error;
        }
        offset += AlignNl(nlh.nlmsg_len);
    }
    return -EPROTO;
}

void ApplySocketFwMark(int fd) noexcept
{
    if (fd < 0)
    {
        return;
    }
    const std::uint32_t mark = TailgateFwMark;
    (void)setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
}

void NetlinkRouter::AddRoute(const std::string& interfaceName, const net::packet::IpPrefix& prefix)
{
    const unsigned int ifindex = ResolveInterfaceIndex(interfaceName);
    const std::uint32_t seq = m_seq++;
    const std::vector<std::uint8_t> req =
        BuildNetlinkRouteMessage(RTM_NEWROUTE,
                                 NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                                 prefix,
                                 ifindex,
                                 TailgateRouteTable,
                                 seq);
    const int err = SendNetlinkRequest(req, seq);
    if (err != 0 && err != -EEXIST)
    {
        throw std::runtime_error(std::format(
            "netlink add route {} failed: {}", prefix.ToString(), std::strerror(-err)));
    }
}

void NetlinkRouter::RemoveRoute(const std::string& interfaceName,
                                const net::packet::IpPrefix& prefix)
{
    const unsigned int ifindex = ResolveInterfaceIndex(interfaceName);
    const std::uint32_t seq = m_seq++;
    const std::vector<std::uint8_t> req = BuildNetlinkRouteMessage(
        RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, prefix, ifindex, TailgateRouteTable, seq);
    const int err = SendNetlinkRequest(req, seq);
    if (err != 0 && err != -ESRCH && err != -ENOENT)
    {
        throw std::runtime_error(std::format(
            "netlink remove route {} failed: {}", prefix.ToString(), std::strerror(-err)));
    }
}

void NetlinkRouter::EnsurePolicyRules(bool allowLanAccess, bool enableIpv6)
{
    const auto applyFamily = [&](int family)
    {
        if (allowLanAccess)
        {
            const std::uint32_t seq = m_seq++;
            const int err =
                SendNetlinkRequest(BuildNetlinkRuleMessage(RTM_NEWRULE,
                                                           NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE |
                                                               NLM_F_EXCL,
                                                           family,
                                                           PrioritySuppressMain,
                                                           RT_TABLE_MAIN,
                                                           std::nullopt,
                                                           0,
                                                           0U,
                                                           seq),
                                   seq);
            if (err != 0 && err != -EEXIST && err != -EOPNOTSUPP)
            {
                throw std::runtime_error(
                    std::format("netlink suppress rule failed: {}", std::strerror(-err)));
            }
        }
        else
        {
            const std::uint32_t seq = m_seq++;
            (void)SendNetlinkRequest(BuildNetlinkRuleMessage(RTM_DELRULE,
                                                             NLM_F_REQUEST | NLM_F_ACK,
                                                             family,
                                                             PrioritySuppressMain,
                                                             RT_TABLE_MAIN,
                                                             std::nullopt,
                                                             0,
                                                             0U,
                                                             seq),
                                     seq);
        }

        const std::uint32_t fwSeq = m_seq++;
        const int fwErr =
            SendNetlinkRequest(BuildNetlinkRuleMessage(RTM_NEWRULE,
                                                       NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE |
                                                           NLM_F_EXCL,
                                                       family,
                                                       PriorityFwMarkBypass,
                                                       RT_TABLE_MAIN,
                                                       TailgateFwMark,
                                                       TailgateFwMarkMask,
                                                       std::nullopt,
                                                       fwSeq),
                               fwSeq);
        if (fwErr != 0 && fwErr != -EEXIST && fwErr != -EOPNOTSUPP)
        {
            throw std::runtime_error(
                std::format("netlink fwmark rule failed: {}", std::strerror(-fwErr)));
        }

        const std::uint32_t tblSeq = m_seq++;
        const int tblErr =
            SendNetlinkRequest(BuildNetlinkRuleMessage(RTM_NEWRULE,
                                                       NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE |
                                                           NLM_F_EXCL,
                                                       family,
                                                       PriorityTailgateTable,
                                                       TailgateRouteTable,
                                                       std::nullopt,
                                                       0,
                                                       std::nullopt,
                                                       tblSeq),
                               tblSeq);
        if (tblErr != 0 && tblErr != -EEXIST && tblErr != -EOPNOTSUPP)
        {
            throw std::runtime_error(
                std::format("netlink table rule failed: {}", std::strerror(-tblErr)));
        }
    };

    applyFamily(AF_INET);
    if (enableIpv6)
    {
        applyFamily(AF_INET6);
    }
}

void NetlinkRouter::RemovePolicyRules(bool enableIpv6)
{
    const auto removeFamily = [&](int family)
    {
        const std::uint32_t s1 = m_seq++;
        (void)SendNetlinkRequest(BuildNetlinkRuleMessage(RTM_DELRULE,
                                                         NLM_F_REQUEST | NLM_F_ACK,
                                                         family,
                                                         PrioritySuppressMain,
                                                         RT_TABLE_MAIN,
                                                         std::nullopt,
                                                         0,
                                                         0U,
                                                         s1),
                                 s1);
        const std::uint32_t s2 = m_seq++;
        (void)SendNetlinkRequest(BuildNetlinkRuleMessage(RTM_DELRULE,
                                                         NLM_F_REQUEST | NLM_F_ACK,
                                                         family,
                                                         PriorityFwMarkBypass,
                                                         RT_TABLE_MAIN,
                                                         TailgateFwMark,
                                                         TailgateFwMarkMask,
                                                         std::nullopt,
                                                         s2),
                                 s2);
        const std::uint32_t s3 = m_seq++;
        (void)SendNetlinkRequest(BuildNetlinkRuleMessage(RTM_DELRULE,
                                                         NLM_F_REQUEST | NLM_F_ACK,
                                                         family,
                                                         PriorityTailgateTable,
                                                         TailgateRouteTable,
                                                         std::nullopt,
                                                         0,
                                                         std::nullopt,
                                                         s3),
                                 s3);
    };

    removeFamily(AF_INET);
    if (enableIpv6)
    {
        removeFamily(AF_INET6);
    }
}

} // namespace tailgate::linux_frontend
