#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/net/dns/Doh.h>

using namespace tailgate::net::dns;

TEST(Given_Doh, When_ParsingResolverUrls_Then_SchemeHostPortAndPathAreValidated)
{
    EXPECT_TRUE(IsDohResolverUrl("https://dns.quad9.net/dns-query"));
    EXPECT_FALSE(IsDohResolverUrl("http://1.1.1.1/dns-query"));
    EXPECT_FALSE(IsDohResolverUrl("1.1.1.1"));

    const auto parsed = ParseDohUrl("https://dns.example.ts.net:8443/custom-dns");
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->Host, "dns.example.ts.net");
    EXPECT_EQ(parsed->Port, "8443");
    EXPECT_EQ(parsed->Path, "/custom-dns");

    const auto defPort = ParseDohUrl("https://cloudflare-dns.com/dns-query");
    ASSERT_TRUE(defPort.has_value());
    EXPECT_EQ(defPort->Host, "cloudflare-dns.com");
    EXPECT_EQ(defPort->Port, "443");
    EXPECT_EQ(defPort->Path, "/dns-query");
}

TEST(Given_Doh, When_BuildingAndParsingDohHttpMessages_Then_ContentLengthAndChunkedWork)
{
    const DohEndpoint endpoint{.Host = "dns.example.com", .Port = "443", .Path = "/dns-query"};
    const std::vector<std::uint8_t> query{0x12, 0x34, 0x01, 0x00};
    const auto reqBytes = BuildDohPostRequest(endpoint, query);
    const std::string reqStr(reqBytes.begin(), reqBytes.end());

    EXPECT_NE(reqStr.find("POST /dns-query HTTP/1.1\r\n"), std::string::npos);
    EXPECT_NE(reqStr.find("Content-Type: application/dns-message\r\n"), std::string::npos);
    EXPECT_NE(reqStr.find("Content-Length: 4\r\n"), std::string::npos);

    const std::string okResp =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/dns-message\r\n"
        "Content-Length: 4\r\n\r\n"
        "\x12\x34\x81\x80";
    const auto decoded = ParseDohHttpResponse(
        {reinterpret_cast<const std::uint8_t*>(okResp.data()), okResp.size()});
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(*decoded, (std::vector<std::uint8_t>{0x12, 0x34, 0x81, 0x80}));

    const std::string chunkedResp =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "2\r\n\x12\x34\r\n2\r\n\x81\x80\r\n0\r\n\r\n";
    const auto chunked = ParseDohHttpResponse(
        {reinterpret_cast<const std::uint8_t*>(chunkedResp.data()), chunkedResp.size()});
    ASSERT_TRUE(chunked.has_value());
    EXPECT_EQ(*chunked, (std::vector<std::uint8_t>{0x12, 0x34, 0x81, 0x80}));

    const std::string errorResp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    EXPECT_FALSE(ParseDohHttpResponse(
                     {reinterpret_cast<const std::uint8_t*>(errorResp.data()), errorResp.size()})
                     .has_value());
}
