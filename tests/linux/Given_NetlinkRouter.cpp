#include <array>
#include <cerrno>
#include <cstring>
#include <vector>

#include <gtest/gtest.h>
#include <linux/fib_rules.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>

#include <tailgate/net/packet/IpPrefix.h>

#include "NetlinkRouter.h"

using tailgate::linux_frontend::BuildNetlinkRouteMessage;
using tailgate::linux_frontend::BuildNetlinkRuleMessage;
using tailgate::linux_frontend::ParseNetlinkAckError;
using tailgate::linux_frontend::PriorityFwMarkBypass;
using tailgate::linux_frontend::PrioritySuppressMain;
using tailgate::linux_frontend::PriorityTailgateTable;
using tailgate::linux_frontend::TailgateFwMark;
using tailgate::linux_frontend::TailgateFwMarkMask;
using tailgate::linux_frontend::TailgateRouteTable;
using tailgate::net::packet::IpPrefix;

TEST(Given_NetlinkRouter, When_BuildingIpv4AndIpv6RouteMessages_Then_HeadersAndAttributesAreValid)
{
    const auto v4Prefix = IpPrefix::TryParse("10.42.0.0/16").value();
    const std::vector<std::uint8_t> v4Msg = BuildNetlinkRouteMessage(
        RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, v4Prefix, 7, TailgateRouteTable, 11);
    ASSERT_GE(v4Msg.size(), sizeof(nlmsghdr) + sizeof(rtmsg));
    nlmsghdr v4Nlh{};
    rtmsg v4Rtm{};
    std::memcpy(&v4Nlh, v4Msg.data(), sizeof(v4Nlh));
    std::memcpy(&v4Rtm, v4Msg.data() + NLMSG_ALIGN(sizeof(nlmsghdr)), sizeof(v4Rtm));
    EXPECT_EQ(v4Nlh.nlmsg_type, RTM_NEWROUTE);
    EXPECT_EQ(v4Nlh.nlmsg_seq, 11U);
    EXPECT_EQ(v4Nlh.nlmsg_len, v4Msg.size());
    EXPECT_EQ(v4Rtm.rtm_family, AF_INET);
    EXPECT_EQ(v4Rtm.rtm_dst_len, 16U);
    EXPECT_EQ(v4Rtm.rtm_table, TailgateRouteTable);

    const auto v6Prefix = IpPrefix::TryParse("2001:db8:1::/48").value();
    const std::vector<std::uint8_t> v6Msg = BuildNetlinkRouteMessage(
        RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, v6Prefix, 7, TailgateRouteTable, 12);
    ASSERT_GE(v6Msg.size(), sizeof(nlmsghdr) + sizeof(rtmsg));
    nlmsghdr v6Nlh{};
    rtmsg v6Rtm{};
    std::memcpy(&v6Nlh, v6Msg.data(), sizeof(v6Nlh));
    std::memcpy(&v6Rtm, v6Msg.data() + NLMSG_ALIGN(sizeof(nlmsghdr)), sizeof(v6Rtm));
    EXPECT_EQ(v6Nlh.nlmsg_type, RTM_DELROUTE);
    EXPECT_EQ(v6Nlh.nlmsg_seq, 12U);
    EXPECT_EQ(v6Rtm.rtm_family, AF_INET6);
    EXPECT_EQ(v6Rtm.rtm_dst_len, 48U);
}

TEST(Given_NetlinkRouter, When_BuildingPolicyRules_Then_PriorityAndActionAreEncoded)
{
    const std::vector<std::uint8_t> suppressRule = BuildNetlinkRuleMessage(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        AF_INET,
        PrioritySuppressMain,
        RT_TABLE_MAIN,
        std::nullopt,
        0,
        0U,
        1);
    ASSERT_GE(suppressRule.size(), sizeof(nlmsghdr) + sizeof(fib_rule_hdr));
    fib_rule_hdr suppressHdr{};
    std::memcpy(&suppressHdr, suppressRule.data() + NLMSG_ALIGN(sizeof(nlmsghdr)), sizeof(suppressHdr));
    EXPECT_EQ(suppressHdr.family, AF_INET);
    EXPECT_EQ(suppressHdr.table, RT_TABLE_MAIN);
    EXPECT_EQ(suppressHdr.action, FR_ACT_TO_TBL);

    const std::vector<std::uint8_t> fwmarkRule = BuildNetlinkRuleMessage(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        AF_INET6,
        PriorityFwMarkBypass,
        RT_TABLE_MAIN,
        TailgateFwMark,
        TailgateFwMarkMask,
        std::nullopt,
        2);
    ASSERT_GT(fwmarkRule.size(), suppressRule.size() - 4);

    const std::vector<std::uint8_t> lookupRule = BuildNetlinkRuleMessage(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        AF_INET,
        PriorityTailgateTable,
        TailgateRouteTable,
        std::nullopt,
        0,
        std::nullopt,
        3);
    fib_rule_hdr lookupHdr{};
    std::memcpy(&lookupHdr, lookupRule.data() + NLMSG_ALIGN(sizeof(nlmsghdr)), sizeof(lookupHdr));
    EXPECT_EQ(lookupHdr.table, TailgateRouteTable);
}

TEST(Given_NetlinkRouter, When_ParsingNetlinkAck_Then_ErrorCodeAndSequenceAreChecked)
{
    std::vector<std::uint8_t> buf(sizeof(nlmsghdr) + sizeof(nlmsgerr), 0);
    nlmsghdr nlh{};
    nlh.nlmsg_len = static_cast<std::uint32_t>(buf.size());
    nlh.nlmsg_type = NLMSG_ERROR;
    nlh.nlmsg_seq = 42;
    nlmsgerr err{};
    err.error = -EEXIST;
    std::memcpy(buf.data(), &nlh, sizeof(nlh));
    std::memcpy(buf.data() + sizeof(nlh), &err, sizeof(err));

    EXPECT_EQ(ParseNetlinkAckError(buf, 42), -EEXIST);
    EXPECT_EQ(ParseNetlinkAckError(buf, 99), -EPROTO);

    err.error = 0;
    std::memcpy(buf.data() + sizeof(nlh), &err, sizeof(err));
    EXPECT_EQ(ParseNetlinkAckError(buf, 42), 0);
}
