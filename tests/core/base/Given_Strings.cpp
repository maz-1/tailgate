#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/base/Strings.h>

TEST(Given_Strings, When_StringWithTrailingWhitespaceAndTrimmingEnd_Then_RemovesWhitespace)
{
    constexpr std::string_view value = "response body \t\r\n";

    const std::string_view result = tailgate::base::TrimEnd(value);

    EXPECT_EQ(result, "response body");
}

TEST(Given_Strings, When_StringWithLeadingWhitespaceAndTrimmingEnd_Then_PreservesLeadingWhitespace)
{
    constexpr std::string_view value = "\t response body";

    const std::string_view result = tailgate::base::TrimEnd(value);

    EXPECT_EQ(result, value);
}

TEST(Given_Strings, When_StringWithoutTrailingWhitespaceAndTrimmingEnd_Then_PreservesString)
{
    constexpr std::string_view value = "response body";

    const std::string_view result = tailgate::base::TrimEnd(value);

    EXPECT_EQ(result, value);
}

TEST(Given_Strings, When_WhitespaceOnlyStringAndTrimmingEnd_Then_ReturnsEmptyString)
{
    constexpr std::string_view value = " \t\r\n\f\v";

    const std::string_view result = tailgate::base::TrimEnd(value);

    EXPECT_TRUE(result.empty());
}

TEST(Given_Strings, When_TrimmingAndLowercasing_Then_WhitespaceAndCaseAreNormalized)
{
    EXPECT_EQ(tailgate::base::Trim(" \tHello World\r\n "), "Hello World");
    EXPECT_EQ(tailgate::base::ToLower("TaIlGaTe.COM"), "tailgate.com");

    std::string mutableText = "AbCd123";
    tailgate::base::ToLowerInPlace(mutableText);
    EXPECT_EQ(mutableText, "abcd123");
}

TEST(Given_Strings, When_JoiningAndSplitting_Then_TokensMatchExpectedBehavior)
{
    EXPECT_EQ(tailgate::base::Join({"a", "b", "c"}, ", "), "a, b, c");
    EXPECT_EQ(tailgate::base::Join({}, ", "), "");
    EXPECT_EQ(tailgate::base::Split("a\nb\n", "\n"), (std::vector<std::string>{"a", "b", ""}));
    EXPECT_EQ(tailgate::base::Split("  foo \t  bar\tbaz  ", " \t", true),
              (std::vector<std::string>{"foo", "bar", "baz"}));
}

TEST(Given_Strings, When_EncodingAndDecodingHex_Then_ValidInputsRoundTripAndInvalidFail)
{
    const std::array<std::uint8_t, 4> bytes{0x00, 0x0f, 0xa5, 0xff};
    EXPECT_EQ(tailgate::base::HexEncodeLower(bytes), "000fa5ff");

    const auto decoded = tailgate::base::HexDecode("000Fa5Ff");
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(*decoded, (std::vector<std::uint8_t>{0x00, 0x0f, 0xa5, 0xff}));
    EXPECT_FALSE(tailgate::base::HexDecode("abc").has_value());
    EXPECT_FALSE(tailgate::base::HexDecode("zz").has_value());
}
