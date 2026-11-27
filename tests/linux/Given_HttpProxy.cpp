#include <gtest/gtest.h>

#include "impl/HttpProxy.h"

using tailgate::linux_frontend::impl::BuildConnectRequest;
using tailgate::linux_frontend::impl::ParseConnectStatusCode;
using tailgate::linux_frontend::impl::ParseHttpProxyUrl;
using tailgate::linux_frontend::impl::ShouldBypassProxy;

TEST(Given_HttpProxy, When_ParsingProxyUrls_Then_SchemeHostPortAndBasicAuthAreExtracted)
{
    const auto withAuth = ParseHttpProxyUrl("http://user:pass@proxy.corp.local:3128/");
    ASSERT_TRUE(withAuth.has_value());
    EXPECT_EQ(withAuth->Host, "proxy.corp.local");
    EXPECT_EQ(withAuth->Port, "3128");
    EXPECT_EQ(withAuth->BasicAuthorization, "dXNlcjpwYXNz");

    const auto bareHost = ParseHttpProxyUrl("proxy.internal");
    ASSERT_TRUE(bareHost.has_value());
    EXPECT_EQ(bareHost->Host, "proxy.internal");
    EXPECT_EQ(bareHost->Port, "8080");
    EXPECT_TRUE(bareHost->BasicAuthorization.empty());

    const auto ipv6 = ParseHttpProxyUrl("https://[fd00::1]:8443");
    ASSERT_TRUE(ipv6.has_value());
    EXPECT_EQ(ipv6->Host, "fd00::1");
    EXPECT_EQ(ipv6->Port, "8443");

    EXPECT_FALSE(ParseHttpProxyUrl("socks5://127.0.0.1:1080").has_value());
    EXPECT_FALSE(ParseHttpProxyUrl("").has_value());
}

TEST(Given_HttpProxy, When_EvaluatingNoProxyRules_Then_CidrsDomainsAndWildcardsMatch)
{
    EXPECT_TRUE(ShouldBypassProxy("localhost", ""));
    EXPECT_TRUE(ShouldBypassProxy("127.0.0.1", ""));
    EXPECT_TRUE(ShouldBypassProxy("::1", ""));
    EXPECT_FALSE(ShouldBypassProxy("controlplane.tailscale.com", ""));

    constexpr const char* kRules = "10.0.0.0/8, .corp.example, internal.local:8080";
    EXPECT_TRUE(ShouldBypassProxy("10.20.30.40", kRules));
    EXPECT_FALSE(ShouldBypassProxy("192.168.1.10", kRules));
    EXPECT_TRUE(ShouldBypassProxy("derp.corp.example", kRules));
    EXPECT_TRUE(ShouldBypassProxy("internal.local", kRules));
    EXPECT_FALSE(ShouldBypassProxy("other.example.com", kRules));
    EXPECT_TRUE(ShouldBypassProxy("anything.example.com", "*"));
}

TEST(Given_HttpProxy, When_FormattingConnectAndParsingStatus_Then_HeadersMatchHttp11)
{
    const std::string req = BuildConnectRequest("controlplane.tailscale.com", "443", "dXNlcjpwYXNz");
    EXPECT_NE(req.find("CONNECT controlplane.tailscale.com:443 HTTP/1.1\r\n"), std::string::npos);
    EXPECT_NE(req.find("Host: controlplane.tailscale.com:443\r\n"), std::string::npos);
    EXPECT_NE(req.find("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"), std::string::npos);

    EXPECT_EQ(ParseConnectStatusCode("HTTP/1.1 200 Connection established\r\n\r\n"), 200);
    EXPECT_EQ(ParseConnectStatusCode("HTTP/1.0 407 Proxy Authentication Required\r\n\r\n"), 407);
    EXPECT_EQ(ParseConnectStatusCode("GARBAGE"), 0);
}
