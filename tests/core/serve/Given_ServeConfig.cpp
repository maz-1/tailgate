#include <string>

#include <gtest/gtest.h>

#include <tailgate/serve/ServeConfig.h>

using namespace tailgate::serve;

TEST(Given_ServeConfig, When_ParsingServeTargets_Then_LocalHostPortAndPathAreExtracted)
{
    const auto httpTarget = ParseServeTarget("http://127.0.0.1:8080", 80);
    ASSERT_TRUE(httpTarget.has_value());
    EXPECT_EQ(httpTarget->ListenPort, 80);
    EXPECT_EQ(httpTarget->LocalHost, "127.0.0.1");
    EXPECT_EQ(httpTarget->LocalPort, 8080);
    EXPECT_EQ(httpTarget->PathPrefix, "/");

    const auto withPath = ParseServeTarget("http://localhost:3000/api", 8081);
    ASSERT_TRUE(withPath.has_value());
    EXPECT_EQ(withPath->ListenPort, 8081);
    EXPECT_EQ(withPath->LocalHost, "127.0.0.1");
    EXPECT_EQ(withPath->LocalPort, 3000);
    EXPECT_EQ(withPath->PathPrefix, "/api");

    const auto barePort = ParseServeTarget("5000", 80);
    ASSERT_TRUE(barePort.has_value());
    EXPECT_EQ(barePort->LocalHost, "127.0.0.1");
    EXPECT_EQ(barePort->LocalPort, 5000);

    EXPECT_FALSE(ParseServeTarget("", 80).has_value());
    EXPECT_FALSE(ParseServeTarget("https://localhost:3000", 80).has_value());
    EXPECT_FALSE(ParseServeTarget("127.0.0.1:0", 80).has_value());
}

TEST(Given_ServeConfig, When_RewritingForwardedHttpRequest_Then_IdentityHeadersAreSanitizedAndSet)
{
    const std::string raw =
        "GET /status HTTP/1.1\r\n"
        "Host: app.tailnet.ts.net\r\n"
        "X-Forwarded-For: 9.9.9.9\r\n"
        "Tailscale-User-Login: spoof@evil.com\r\n"
        "Tailscale-User-Name: Spoofed\r\n"
        "Accept: */*\r\n\r\n";

    const std::string rewritten = RewriteForwardedHttpRequest(
        raw, "100.64.0.7", "http", "alice@example.com", "Alice Example");

    EXPECT_EQ(rewritten.find("9.9.9.9"), std::string::npos);
    EXPECT_EQ(rewritten.find("spoof@evil.com"), std::string::npos);
    EXPECT_EQ(rewritten.find("Spoofed"), std::string::npos);
    EXPECT_NE(rewritten.find("X-Forwarded-For: 100.64.0.7\r\n"), std::string::npos);
    EXPECT_NE(rewritten.find("X-Forwarded-Proto: http\r\n"), std::string::npos);
    EXPECT_NE(rewritten.find("Tailscale-User-Login: alice@example.com\r\n"), std::string::npos);
    EXPECT_NE(rewritten.find("Tailscale-User-Name: Alice Example\r\n"), std::string::npos);
    EXPECT_NE(rewritten.find("Accept: */*\r\n"), std::string::npos);
}

TEST(Given_ServeConfig, When_TargetBasePathIsSet_Then_RequestUriPrefixIsPrepended)
{
    const std::string raw =
        "GET /health?verbose=1 HTTP/1.1\r\n"
        "Host: gw.tailnet.ts.net\r\n\r\n";

    const std::string prefixed = RewriteForwardedHttpRequest(
        raw, "100.64.0.2", "http", "bob@example.com", "Bob", "/api");
    EXPECT_TRUE(prefixed.starts_with("GET /api/health?verbose=1 HTTP/1.1\r\n"));

    const std::string rootReq = RewriteForwardedHttpRequest(
        "GET / HTTP/1.1\r\nHost: gw.tailnet.ts.net\r\n\r\n",
        "100.64.0.2",
        "http",
        {},
        {},
        "/api/");
    EXPECT_TRUE(rootReq.starts_with("GET /api HTTP/1.1\r\n"));
}
