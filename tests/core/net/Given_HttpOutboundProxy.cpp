#include <cstdint>
#include <span>
#include <string>

#include <gtest/gtest.h>

#include <tailgate/net/proxy/HttpOutboundProxy.h>

using namespace tailgate::net::proxy;

namespace
{

std::span<const std::uint8_t> AsBytes(std::string_view text)
{
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

} // namespace

TEST(Given_HttpOutboundProxy, When_ParsingConnectRequests_Then_HostPortAndStatusAreDecoded)
{
    const std::string partial = "CONNECT example.ts.net:443 HTTP/1.1\r\n";
    EXPECT_EQ(ParseHttpProxyClientRequest(AsBytes(partial)).Status, HttpProxyParseStatus::NeedsMore);

    const std::string connectReq =
        "CONNECT web.tailnet.ts.net:443 HTTP/1.1\r\nHost: web.tailnet.ts.net:443\r\n\r\n";
    const auto parsed = ParseHttpProxyClientRequest(AsBytes(connectReq));
    EXPECT_EQ(parsed.Status, HttpProxyParseStatus::Complete);
    EXPECT_TRUE(parsed.IsConnect);
    EXPECT_EQ(parsed.TargetHost, "web.tailnet.ts.net");
    EXPECT_EQ(parsed.TargetPort, 443);
    EXPECT_EQ(parsed.ConsumedBytes, connectReq.size());

    const std::string v6Connect =
        "CONNECT [fd7a:115c::1]:8443 HTTP/1.1\r\nHost: [fd7a:115c::1]:8443\r\n\r\n";
    const auto parsedV6 = ParseHttpProxyClientRequest(AsBytes(v6Connect));
    EXPECT_EQ(parsedV6.Status, HttpProxyParseStatus::Complete);
    EXPECT_TRUE(parsedV6.IsConnect);
    EXPECT_EQ(parsedV6.TargetHost, "fd7a:115c::1");
    EXPECT_EQ(parsedV6.TargetPort, 8443);
}

TEST(Given_HttpOutboundProxy, When_ParsingAbsoluteGetRequest_Then_ProxyHeadersAreStripped)
{
    const std::string getReq =
        "GET http://service.tailnet.ts.net:8080/health?v=1 HTTP/1.1\r\n"
        "Host: service.tailnet.ts.net:8080\r\n"
        "Proxy-Connection: keep-alive\r\n"
        "X-Custom: ok\r\n\r\n";
    const auto parsed = ParseHttpProxyClientRequest(AsBytes(getReq));
    EXPECT_EQ(parsed.Status, HttpProxyParseStatus::Complete);
    EXPECT_FALSE(parsed.IsConnect);
    EXPECT_EQ(parsed.TargetHost, "service.tailnet.ts.net");
    EXPECT_EQ(parsed.TargetPort, 8080);
    EXPECT_EQ(parsed.ConsumedBytes, getReq.size());
    EXPECT_NE(parsed.ForwardedHeaders.find("GET /health?v=1 HTTP/1.1\r\n"), std::string::npos);
    EXPECT_EQ(parsed.ForwardedHeaders.find("Proxy-Connection"), std::string::npos);
    EXPECT_NE(parsed.ForwardedHeaders.find("X-Custom: ok\r\n"), std::string::npos);

    EXPECT_NE(BuildHttpProxyConnectOk().find("200"), std::string::npos);
    EXPECT_NE(BuildHttpProxyError(502, "Bad Gateway").find("502 Bad Gateway"), std::string::npos);
}
