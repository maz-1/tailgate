#include <array>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/net/IpAddress.h>
#include <tailgate/net/proxy/Socks5.h>

using namespace tailgate::net::proxy;

TEST(Given_Socks5, When_ParsingGreeting_Then_HandlesPartialValidAndBadVersions)
{
    const std::array<std::uint8_t, 2> partial{0x05, 0x02};
    EXPECT_EQ(ParseSocks5Greeting(partial).Status, Socks5ParseStatus::NeedsMore);

    const std::array<std::uint8_t, 4> badVersion{0x04, 0x02, 0x00, 0x02};
    EXPECT_EQ(ParseSocks5Greeting(badVersion).Status, Socks5ParseStatus::Invalid);

    const std::array<std::uint8_t, 4> noAuthGreeting{0x05, 0x02, 0x02, 0x00};
    const auto ok = ParseSocks5Greeting(noAuthGreeting);
    EXPECT_EQ(ok.Status, Socks5ParseStatus::Complete);
    EXPECT_TRUE(ok.OffersNoAuth);
    EXPECT_EQ(ok.ConsumedBytes, 4U);

    const std::array<std::uint8_t, 3> userPassOnly{0x05, 0x01, 0x02};
    const auto rejected = ParseSocks5Greeting(userPassOnly);
    EXPECT_EQ(rejected.Status, Socks5ParseStatus::Complete);
    EXPECT_FALSE(rejected.OffersNoAuth);
    EXPECT_EQ(rejected.ConsumedBytes, 3U);

    const auto sel = BuildSocks5MethodSelection(Socks5MethodNoAuth);
    EXPECT_EQ(sel, (std::vector<std::uint8_t>{0x05, 0x00}));
}

TEST(Given_Socks5, When_ParsingConnectRequests_Then_Ipv4DomainAndIpv6AreDecoded)
{
    // IPv4 CONNECT 100.64.0.2:8080 (0x1F90)
    const std::vector<std::uint8_t> ipv4Req{0x05, 0x01, 0x00, 0x01, 100, 64, 0, 2, 0x1F, 0x90};
    const auto ipv4 = ParseSocks5ConnectRequest(ipv4Req);
    EXPECT_EQ(ipv4.Status, Socks5ParseStatus::Complete);
    EXPECT_EQ(ipv4.TargetHost, "100.64.0.2");
    EXPECT_EQ(ipv4.TargetPort, 8080);
    EXPECT_EQ(ipv4.ConsumedBytes, ipv4Req.size());

    // Domain CONNECT web.tailnet.ts.net:443 (0x01BB)
    const std::string domain = "web.tailnet.ts.net";
    std::vector<std::uint8_t> domReq{0x05, 0x01, 0x00, 0x03, static_cast<std::uint8_t>(domain.size())};
    domReq.insert(domReq.end(), domain.begin(), domain.end());
    domReq.push_back(0x01);
    domReq.push_back(0xBB);
    const auto dom = ParseSocks5ConnectRequest(domReq);
    EXPECT_EQ(dom.Status, Socks5ParseStatus::Complete);
    EXPECT_EQ(dom.TargetHost, domain);
    EXPECT_EQ(dom.TargetPort, 443);

    // IPv6 CONNECT [fd7a:115c:a1e0::1]:22
    const std::vector<std::uint8_t> v6Req{
        0x05, 0x01, 0x00, 0x04, 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0,
        0,    0,    0,    0,    0,    0,    0,    1,    0x00, 0x16,
    };
    const auto v6 = ParseSocks5ConnectRequest(v6Req);
    EXPECT_EQ(v6.Status, Socks5ParseStatus::Complete);
    EXPECT_EQ(v6.TargetHost, "fd7a:115c:a1e0::1");
    EXPECT_EQ(v6.TargetPort, 22);

    // Non-CONNECT command (UDP ASSOCIATE = 0x03)
    auto nonConnect = ipv4Req;
    nonConnect[1] = 0x03;
    EXPECT_EQ(ParseSocks5ConnectRequest(nonConnect).Status, Socks5ParseStatus::Invalid);

    const auto reply = BuildSocks5Reply(
        Socks5ReplySucceeded, tailgate::net::IpAddress::Parse("127.0.0.1"), 1080);
    ASSERT_EQ(reply.size(), 10U);
    EXPECT_EQ(reply[0], 0x05);
    EXPECT_EQ(reply[1], 0x00);
    EXPECT_EQ(reply[3], 0x01);
    EXPECT_EQ(reply[8], 0x04);
    EXPECT_EQ(reply[9], 0x38);
}

TEST(Given_Socks5, When_BuildingAndParsingClientMessages_Then_RoundTripsMatchRfc1928)
{
    EXPECT_EQ(BuildSocks5Greeting(), (std::vector<std::uint8_t>{0x05, 0x01, 0x00}));

    const std::array<std::uint8_t, 2> methodOk{0x05, 0x00};
    const auto method = ParseSocks5MethodSelection(methodOk);
    EXPECT_EQ(method.Status, Socks5ParseStatus::Complete);
    EXPECT_EQ(method.SelectedMethod, Socks5MethodNoAuth);
    EXPECT_EQ(method.ConsumedBytes, 2U);

    const auto ipv4Req = BuildSocks5ConnectRequest("100.64.0.2", 8080);
    const auto parsedIpv4 = ParseSocks5ConnectRequest(ipv4Req);
    EXPECT_EQ(parsedIpv4.Status, Socks5ParseStatus::Complete);
    EXPECT_EQ(parsedIpv4.TargetHost, "100.64.0.2");
    EXPECT_EQ(parsedIpv4.TargetPort, 8080);

    const auto v6Req = BuildSocks5ConnectRequest("[fd7a:115c:a1e0::1]", 22);
    const auto parsedV6 = ParseSocks5ConnectRequest(v6Req);
    EXPECT_EQ(parsedV6.Status, Socks5ParseStatus::Complete);
    EXPECT_EQ(parsedV6.TargetHost, "fd7a:115c:a1e0::1");
    EXPECT_EQ(parsedV6.TargetPort, 22);

    const auto domReq = BuildSocks5ConnectRequest("web.tailnet.ts.net", 443);
    const auto parsedDom = ParseSocks5ConnectRequest(domReq);
    EXPECT_EQ(parsedDom.Status, Socks5ParseStatus::Complete);
    EXPECT_EQ(parsedDom.TargetHost, "web.tailnet.ts.net");
    EXPECT_EQ(parsedDom.TargetPort, 443);

    const auto serverReply = BuildSocks5Reply(
        Socks5ReplySucceeded, tailgate::net::IpAddress::Parse("127.0.0.1"), 1055);
    const auto parsedReply = ParseSocks5Reply(serverReply);
    EXPECT_EQ(parsedReply.Status, Socks5ParseStatus::Complete);
    EXPECT_EQ(parsedReply.ReplyCode, Socks5ReplySucceeded);
    EXPECT_EQ(parsedReply.ConsumedBytes, serverReply.size());
}
