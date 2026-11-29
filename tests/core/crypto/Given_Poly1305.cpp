#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>
#include <sodium.h>

#include "crypto/impl/Poly1305.h"

namespace
{

// RFC 8439 section 2.5.2.
constexpr std::array<std::uint8_t, 32> RfcKey{
    0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52,
    0xfe, 0x42, 0xd5, 0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d,
    0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b};

constexpr std::array<std::uint8_t, 16> RfcTag{
    0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
    0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9};

const char RfcMessage[] = "Cryptographic Forum Research Group";

void FillDeterministic(std::vector<std::uint8_t>& buffer, std::uint8_t seed, std::uint8_t salt)
{
    std::uint32_t state = 0x9e3779b9U ^ seed ^ (static_cast<std::uint32_t>(salt) << 8U);
    for (std::uint8_t& value : buffer)
    {
        state = (state * 1664525U) + 1013904223U;
        value = static_cast<std::uint8_t>(state >> 24U);
    }
}

template <typename Backend>
std::array<std::uint8_t, 16> Tag(const std::uint8_t* key,
                                 const std::vector<std::uint8_t>& message)
{
    Backend mac;
    mac.Init(key);
    mac.Update(message.data(), message.size());
    std::array<std::uint8_t, 16> tag{};
    mac.Finish(tag.data());
    mac.Clear();
    return tag;
}

template <typename Backend>
std::array<std::uint8_t, 16> TagInChunks(const std::uint8_t* key,
                                         const std::vector<std::uint8_t>& message)
{
    Backend mac;
    mac.Init(key);
    // Odd chunk sizes exercise the partial-block buffering on both sides of the update boundary.
    std::size_t offset = 0;
    std::size_t chunk = 1;
    while (offset < message.size())
    {
        const std::size_t take = std::min(chunk, message.size() - offset);
        mac.Update(message.data() + offset, take);
        offset += take;
        chunk = (chunk * 3U) + 1U;
        chunk %= 37U;
        if (chunk == 0)
        {
            chunk = 1;
        }
    }
    std::array<std::uint8_t, 16> tag{};
    mac.Finish(tag.data());
    return tag;
}

} // namespace

TEST(Given_Poly1305, When_Rfc8439VectorIsHashed_Then_BothBackendsMatchThePublishedTag)
{
    std::vector<std::uint8_t> message(std::begin(RfcMessage), std::end(RfcMessage) - 1);

    const auto tag32 = Tag<tailgate::crypto::detail::Poly1305_32>(RfcKey.data(), message);
    EXPECT_EQ(tag32, RfcTag);

#if defined(__SIZEOF_INT128__)
    const auto tag64 = Tag<tailgate::crypto::detail::Poly1305_64>(RfcKey.data(), message);
    EXPECT_EQ(tag64, RfcTag);
#endif
}

TEST(Given_Poly1305, When_MessageLengthsVary_Then_ThirtyTwoBitLimbsMatchLibsodium)
{
    ASSERT_GE(sodium_init(), 0);
    constexpr std::array<std::size_t, 16> Sizes{
        0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 129, 255, 1400, 4096};
    for (const std::size_t size : Sizes)
    {
        for (std::uint8_t seed = 0; seed < 3; ++seed)
        {
            std::array<std::uint8_t, 32> key{};
            std::vector<std::uint8_t> keyBytes(key.begin(), key.end());
            FillDeterministic(keyBytes, seed, 1);
            std::copy(keyBytes.begin(), keyBytes.end(), key.begin());
            std::vector<std::uint8_t> message(size, 0);
            FillDeterministic(message, seed, 2);

            std::array<std::uint8_t, 16> reference{};
            ASSERT_EQ(crypto_onetimeauth_poly1305(
                          reference.data(), message.data(), message.size(), key.data()),
                      0);

            const auto ours = Tag<tailgate::crypto::detail::Poly1305_32>(key.data(), message);
            EXPECT_EQ(ours, reference) << "size=" << size << " seed=" << static_cast<int>(seed);

#if defined(__SIZEOF_INT128__)
            const auto ours64 = Tag<tailgate::crypto::detail::Poly1305_64>(key.data(), message);
            EXPECT_EQ(ours64, reference) << "size=" << size << " seed=" << static_cast<int>(seed);
#endif
        }
    }
}

TEST(Given_Poly1305, When_MessageArrivesInOddChunks_Then_TagMatchesSingleUpdate)
{
    ASSERT_GE(sodium_init(), 0);
    std::vector<std::uint8_t> keyBytes(32, 0);
    FillDeterministic(keyBytes, 5, 3);
    for (const std::size_t size : {std::size_t{0}, std::size_t{1}, std::size_t{16}, std::size_t{37},
                                   std::size_t{64}, std::size_t{300}})
    {
        std::vector<std::uint8_t> message(size, 0);
        FillDeterministic(message, static_cast<std::uint8_t>(size), 4);

        std::array<std::uint8_t, 16> reference{};
        ASSERT_EQ(crypto_onetimeauth_poly1305(
                      reference.data(), message.data(), message.size(), keyBytes.data()),
                  0);

        const auto chunked =
            TagInChunks<tailgate::crypto::detail::Poly1305_32>(keyBytes.data(), message);
        EXPECT_EQ(chunked, reference) << "size=" << size;
    }
}
