#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>
#include <sodium.h>

#include <tailgate/crypto/Chacha20Poly1305.h>

namespace
{

using tailgate::crypto::AeadNonceSize;
using tailgate::crypto::AeadTagSize;

constexpr std::array<std::size_t, 14> Sizes{
    0, 1, 3, 15, 16, 17, 63, 64, 65, 127, 128, 255, 1400, 4096};

void FillDeterministic(std::vector<std::uint8_t>& buffer, std::uint8_t seed)
{
    std::uint32_t state = 0x9e3779b9U ^ seed;
    for (std::uint8_t& value : buffer)
    {
        state = (state * 1664525U) + 1013904223U;
        value = static_cast<std::uint8_t>(state >> 24U);
    }
}

TEST(Given_Chacha20Poly1305, When_Encrypting_Then_MatchesLibsodium)
{
    ASSERT_GE(sodium_init(), 0);
    for (const std::size_t size : Sizes)
    {
        for (std::uint8_t seed = 0; seed < 3; ++seed)
        {
            std::array<std::uint8_t, tailgate::crypto::AeadKeySize> key{};
            std::array<std::uint8_t, AeadNonceSize> nonce{};
            std::vector<std::uint8_t> plaintext(size, 0);
            FillDeterministic(plaintext, seed);
            std::vector<std::uint8_t> keyBytes(key.begin(), key.end());
            std::vector<std::uint8_t> nonceBytes(nonce.begin(), nonce.end());
            FillDeterministic(keyBytes, static_cast<std::uint8_t>(seed + 11));
            FillDeterministic(nonceBytes, static_cast<std::uint8_t>(seed + 29));
            std::copy(keyBytes.begin(), keyBytes.end(), key.begin());
            std::copy(nonceBytes.begin(), nonceBytes.end(), nonce.begin());

            std::vector<std::uint8_t> ours(size + AeadTagSize, 0);
            tailgate::crypto::Chacha20Poly1305Encrypt(
                ours.data(), plaintext.data(), size, key.data(), nonce.data());

            std::vector<std::uint8_t> reference(size + AeadTagSize, 0);
            unsigned long long written = 0;
            ASSERT_EQ(crypto_aead_chacha20poly1305_ietf_encrypt(reference.data(),
                                                                &written,
                                                                plaintext.data(),
                                                                static_cast<unsigned long long>(size),
                                                                nullptr,
                                                                0,
                                                                nullptr,
                                                                nonce.data(),
                                                                key.data()),
                      0);
            ASSERT_EQ(written, static_cast<unsigned long long>(size + AeadTagSize));

            EXPECT_EQ(ours, reference) << "size=" << size << " seed=" << static_cast<int>(seed);
        }
    }
}

TEST(Given_Chacha20Poly1305, When_EncryptingBatch_Then_EachFrameMatchesLibsodium)
{
    ASSERT_GE(sodium_init(), 0);
    constexpr std::size_t Count = 9;
    for (const std::size_t size : Sizes)
    {
        std::array<std::uint8_t, tailgate::crypto::AeadKeySize> key{};
        std::array<std::array<std::uint8_t, AeadNonceSize>, Count> nonces{};
        std::array<std::vector<std::uint8_t>, Count> plaintexts;
        std::array<std::vector<std::uint8_t>, Count> encrypted;
        std::array<tailgate::crypto::Chacha20Poly1305BatchItem, Count> items{};
        for (std::size_t lane = 0; lane < Count; ++lane)
        {
            nonces[lane][0] = static_cast<std::uint8_t>(lane);
            const auto laneSize = size + (lane == 4 ? 1U : 0U);
            plaintexts[lane].resize(laneSize);
            FillDeterministic(plaintexts[lane], static_cast<std::uint8_t>(lane));
            encrypted[lane] = plaintexts[lane];
            encrypted[lane].resize(laneSize + AeadTagSize);
            items[lane] = {.Output = encrypted[lane].data(),
                           .Input = encrypted[lane].data(),
                           .InputSize = laneSize,
                           .Nonce = nonces[lane].data()};
        }
        tailgate::crypto::Chacha20Poly1305EncryptBatch(items, key.data());
        for (std::size_t lane = 0; lane < Count; ++lane)
        {
            std::vector<std::uint8_t> expected(plaintexts[lane].size() + AeadTagSize);
            unsigned long long written = 0;
            ASSERT_EQ(crypto_aead_chacha20poly1305_ietf_encrypt(
                          expected.data(), &written, plaintexts[lane].data(), plaintexts[lane].size(),
                          nullptr, 0, nullptr, nonces[lane].data(), key.data()), 0);
            EXPECT_EQ(encrypted[lane], expected) << "size=" << size << " lane=" << lane;
        }
    }
}

TEST(Given_Chacha20Poly1305, When_DecryptingUntamperedCiphertext_Then_RestoresPlaintext)
{
    ASSERT_GE(sodium_init(), 0);
    for (const std::size_t size : Sizes)
    {
        std::vector<std::uint8_t> key(tailgate::crypto::AeadKeySize, 0);
        std::vector<std::uint8_t> nonce(AeadNonceSize, 0);
        std::vector<std::uint8_t> plaintext(size, 0);
        FillDeterministic(key, static_cast<std::uint8_t>(size));
        FillDeterministic(nonce, static_cast<std::uint8_t>(size + 1));
        FillDeterministic(plaintext, static_cast<std::uint8_t>(size + 2));
        std::vector<std::uint8_t> ciphertext(size + AeadTagSize, 0);
        tailgate::crypto::Chacha20Poly1305Encrypt(
            ciphertext.data(), plaintext.data(), size, key.data(), nonce.data());

        std::vector<std::uint8_t> decrypted(size + 1, 0xff);
        const bool authentic = tailgate::crypto::Chacha20Poly1305Decrypt(
            decrypted.data(), ciphertext.data(), ciphertext.size(), key.data(), nonce.data());

        ASSERT_TRUE(authentic) << "size=" << size;
        EXPECT_EQ(std::vector<std::uint8_t>(decrypted.begin(), decrypted.begin() + size),
                  plaintext);
    }
}

TEST(Given_Chacha20Poly1305, When_CiphertextOrTagIsTampered_Then_AuthenticationFails)
{
    ASSERT_GE(sodium_init(), 0);
    constexpr std::size_t Size = 1400;
    std::vector<std::uint8_t> key(tailgate::crypto::AeadKeySize, 7);
    std::vector<std::uint8_t> nonce(AeadNonceSize, 9);
    std::vector<std::uint8_t> plaintext(Size, 4);
    std::vector<std::uint8_t> ciphertext(Size + AeadTagSize, 0);
    tailgate::crypto::Chacha20Poly1305Encrypt(
        ciphertext.data(), plaintext.data(), Size, key.data(), nonce.data());

    for (const std::size_t offset : {std::size_t{0}, Size / 2, Size, Size + AeadTagSize - 1})
    {
        std::vector<std::uint8_t> tampered = ciphertext;
        tampered[offset] ^= 0x01U;
        std::vector<std::uint8_t> decrypted(Size, 0);
        EXPECT_FALSE(tailgate::crypto::Chacha20Poly1305Decrypt(
            decrypted.data(), tampered.data(), tampered.size(), key.data(), nonce.data()))
            << "offset=" << offset;
    }

    std::vector<std::uint8_t> truncated(Size + AeadTagSize - 1, 0);
    std::copy(ciphertext.begin(), ciphertext.begin() + Size + AeadTagSize - 1, truncated.begin());
    std::vector<std::uint8_t> decrypted(Size, 0);
    EXPECT_FALSE(tailgate::crypto::Chacha20Poly1305Decrypt(
        decrypted.data(), truncated.data(), truncated.size(), key.data(), nonce.data()));
}

TEST(Given_Chacha20Poly1305, When_AeadTagOnly_Then_HandlesEmptyPayload)
{
    std::vector<std::uint8_t> key(tailgate::crypto::AeadKeySize, 3);
    std::vector<std::uint8_t> nonce(AeadNonceSize, 5);
    std::array<std::uint8_t, AeadTagSize> tag{};
    tailgate::crypto::Chacha20Poly1305Encrypt(tag.data(), nullptr, 0, key.data(), nonce.data());

    std::uint8_t unused = 0;
    EXPECT_TRUE(tailgate::crypto::Chacha20Poly1305Decrypt(
        &unused, tag.data(), tag.size(), key.data(), nonce.data()));
    EXPECT_EQ(unused, 0);

    std::uint8_t single = 0;
    EXPECT_FALSE(tailgate::crypto::Chacha20Poly1305Decrypt(
        &single, tag.data(), AeadTagSize - 1, key.data(), nonce.data()));
}

} // namespace
