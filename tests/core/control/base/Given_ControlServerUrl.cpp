#include <stdexcept>

#include <gtest/gtest.h>

#include <tailgate/control/base/ControlServerUrl.h>

namespace
{

using tailgate::control::base::ControlServerUrl;

TEST(Given_ControlServerUrl, When_EmptyOrDefaultTailscaleUrl_Then_MarkedAsDefaultHttps443)
{
    for (const auto url : {"", "https://controlplane.tailscale.com", "https://controlplane.tailscale.com/"})
    {
        const ControlServerUrl parsed = ControlServerUrl::Parse(url);
        EXPECT_TRUE(parsed.IsDefault());
        EXPECT_TRUE(parsed.UseTls());
        EXPECT_EQ(parsed.Host(), "controlplane.tailscale.com");
        EXPECT_EQ(parsed.Service(), "443");
        EXPECT_EQ(parsed.HostHeader(), "controlplane.tailscale.com");
        EXPECT_EQ(parsed.NormalizedUrl(), "https://controlplane.tailscale.com");
    }
}

TEST(Given_ControlServerUrl, When_CustomHttpsOrHttpWithPort_Then_FieldsAreExtracted)
{
    const ControlServerUrl headscale = ControlServerUrl::Parse("https://headscale.example.com:8443/");
    EXPECT_FALSE(headscale.IsDefault());
    EXPECT_TRUE(headscale.UseTls());
    EXPECT_EQ(headscale.Scheme(), "https");
    EXPECT_EQ(headscale.Host(), "headscale.example.com");
    EXPECT_EQ(headscale.Service(), "8443");
    EXPECT_EQ(headscale.HostHeader(), "headscale.example.com:8443");
    EXPECT_EQ(headscale.NormalizedUrl(), "https://headscale.example.com:8443");

    const ControlServerUrl httpPlain = ControlServerUrl::Parse("http://192.168.1.50:8080");
    EXPECT_FALSE(httpPlain.IsDefault());
    EXPECT_FALSE(httpPlain.UseTls());
    EXPECT_EQ(httpPlain.Scheme(), "http");
    EXPECT_EQ(httpPlain.Host(), "192.168.1.50");
    EXPECT_EQ(httpPlain.Service(), "8080");
    EXPECT_EQ(httpPlain.HostHeader(), "192.168.1.50:8080");
    EXPECT_EQ(httpPlain.NormalizedUrl(), "http://192.168.1.50:8080");
}

TEST(Given_ControlServerUrl, When_BareHostOrIpv6Literal_Then_HttpsAndBracketsNormalized)
{
    const ControlServerUrl bare = ControlServerUrl::Parse("ctrl.local");
    EXPECT_FALSE(bare.IsDefault());
    EXPECT_TRUE(bare.UseTls());
    EXPECT_EQ(bare.Host(), "ctrl.local");
    EXPECT_EQ(bare.Service(), "443");
    EXPECT_EQ(bare.NormalizedUrl(), "https://ctrl.local");

    const ControlServerUrl ipv6 = ControlServerUrl::Parse("http://[::1]:8080");
    EXPECT_FALSE(ipv6.UseTls());
    EXPECT_EQ(ipv6.Host(), "::1");
    EXPECT_EQ(ipv6.Service(), "8080");
    EXPECT_EQ(ipv6.HostHeader(), "[::1]:8080");
    EXPECT_EQ(ipv6.NormalizedUrl(), "http://[::1]:8080");
}

TEST(Given_ControlServerUrl, When_InvalidSchemeOrPort_Then_ParseThrows)
{
    EXPECT_THROW((void)ControlServerUrl::Parse("ftp://headscale.example.com"), std::invalid_argument);
    EXPECT_THROW((void)ControlServerUrl::Parse("https://headscale.example.com:99999"), std::invalid_argument);
    EXPECT_THROW((void)ControlServerUrl::Parse("https:///path"), std::invalid_argument);
}

} // namespace
