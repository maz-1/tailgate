#include <gtest/gtest.h>

#include <tailgate/net/IpAddress.h>
#include <tailgate/net/packet/IpPrefix.h>

using tailgate::net::AddressFamily;
using tailgate::net::IpAddress;
using tailgate::net::packet::IpPrefix;

TEST(Given_IpPrefix, When_ParsingValidIpv4AndIpv6Cidrs_Then_HostBitsAreMasked)
{
    const auto v4 = IpPrefix::TryParse("10.20.30.45/24");
    ASSERT_TRUE(v4.has_value());
    EXPECT_EQ(v4->Family(), AddressFamily::Ipv4);
    EXPECT_EQ(v4->PrefixLength(), 24);
    EXPECT_EQ(v4->ToString(), "10.20.30.0/24");
    EXPECT_FALSE(v4->IsDefault());

    const auto v6 = IpPrefix::TryParse("2001:db8:1:2::99/64");
    ASSERT_TRUE(v6.has_value());
    EXPECT_EQ(v6->Family(), AddressFamily::Ipv6);
    EXPECT_EQ(v6->PrefixLength(), 64);
    EXPECT_EQ(v6->ToString(), "2001:db8:1:2::/64");
    EXPECT_FALSE(v6->IsDefault());
}

TEST(Given_IpPrefix, When_CheckingMembershipAndDefaultRoutes_Then_FamilyAndMaskMatch)
{
    const auto v4 = IpPrefix::TryParse("192.168.50.0/24");
    const auto v6 = IpPrefix::TryParse("fd7a:115c:a1e0::/48");
    ASSERT_TRUE(v4.has_value());
    ASSERT_TRUE(v6.has_value());

    EXPECT_TRUE(v4->Contains(IpAddress::TryParse("192.168.50.99").value()));
    EXPECT_FALSE(v4->Contains(IpAddress::TryParse("192.168.51.1").value()));
    EXPECT_FALSE(v4->Contains(IpAddress::TryParse("2001:db8::1").value()));

    EXPECT_TRUE(v6->Contains(IpAddress::TryParse("fd7a:115c:a1e0:0001::1").value()));
    EXPECT_FALSE(v6->Contains(IpAddress::TryParse("2001:db8::1").value()));

    const auto defaultV4 = IpPrefix::TryParse("0.0.0.0/0");
    const auto defaultV6 = IpPrefix::TryParse("::/0");
    ASSERT_TRUE(defaultV4.has_value());
    ASSERT_TRUE(defaultV6.has_value());
    EXPECT_TRUE(defaultV4->IsDefault());
    EXPECT_TRUE(defaultV6->IsDefault());
    EXPECT_TRUE(defaultV4->ToIpv4().has_value());
    EXPECT_FALSE(defaultV6->ToIpv4().has_value());
    EXPECT_EQ(IpPrefix::FromIpv4(defaultV4->ToIpv4().value()), *defaultV4);
}

TEST(Given_IpPrefix, When_ParsingInvalidPrefix_Then_NulloptIsReturnedAndOrderingIsStrict)
{
    EXPECT_FALSE(IpPrefix::TryParse("").has_value());
    EXPECT_FALSE(IpPrefix::TryParse("not-a-prefix").has_value());
    EXPECT_FALSE(IpPrefix::TryParse("10.0.0.1/").has_value());
    EXPECT_FALSE(IpPrefix::TryParse("10.0.0.1/33").has_value());
    EXPECT_FALSE(IpPrefix::TryParse("::1/129").has_value());
    const auto hostPrefix = IpPrefix::TryParse("10.0.0.1");
    ASSERT_TRUE(hostPrefix.has_value());
    EXPECT_EQ(hostPrefix->ToString(), "10.0.0.1/32");

    const auto a = IpPrefix::TryParse("10.0.0.0/8").value();
    const auto b = IpPrefix::TryParse("10.0.0.0/16").value();
    EXPECT_LT(a, b);
}
