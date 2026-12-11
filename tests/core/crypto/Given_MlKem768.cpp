#include <array>
#include <span>
#include <stdexcept>

#include <gtest/gtest.h>
#include <sodium.h>

namespace
{

template <std::size_t N>
auto Bytes(const char (&hex)[N])
{
    static_assert(N % 2 == 1);
    std::array<unsigned char, (N - 1) / 2> out{};
    if (sodium_hex2bin(out.data(), out.size(), hex, N - 1, nullptr, nullptr, nullptr) != 0)
    {
        throw std::logic_error("Invalid test vector");
    }
    return out;
}

auto Sha256(std::span<const unsigned char> input)
{
    std::array<unsigned char, crypto_hash_sha256_BYTES> digest{};
    crypto_hash_sha256(digest.data(), input.data(), input.size());
    return digest;
}

using EncapsulationKey = std::array<unsigned char, crypto_kem_mlkem768_PUBLICKEYBYTES>;
using DecapsulationKey = std::array<unsigned char, crypto_kem_mlkem768_SECRETKEYBYTES>;
using Ciphertext = std::array<unsigned char, crypto_kem_mlkem768_CIPHERTEXTBYTES>;
using Secret = std::array<unsigned char, crypto_kem_mlkem768_SHAREDSECRETBYTES>;
static_assert(EncapsulationKey{}.size() == 1184 && Ciphertext{}.size() == 1088 &&
              Secret{}.size() == 32 && crypto_kem_mlkem768_SEEDBYTES == 64);

// Independent NIST ACVP vectors, internalProjection.json, ML-KEM-{keyGen,encapDecap}-FIPS203,
// tgId=2, tcId=26 in both files. Hashing the longer outputs avoids storing redundant fixtures.
// https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files
TEST(Given_MlKem768, When_GeneratingKeyFromAcvpSeed_Then_BothSerializedKeysMatch)
{
    const auto seed = Bytes("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb"
                            "c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05");
    EncapsulationKey ek{};
    DecapsulationKey dk{};
    ASSERT_GE(sodium_init(), 0);
    ASSERT_EQ(crypto_kem_mlkem768_seed_keypair(ek.data(), dk.data(), seed.data()), 0);
    EXPECT_EQ(Sha256(ek), Bytes("1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165"));
    EXPECT_EQ(Sha256(dk), Bytes("c9080ab64d442e821563837d4212f611ee0f7cdeca271e7f9623a4c7dd2c5a6a"));
}

TEST(Given_MlKem768, When_EncapsulatingAcvpInput_Then_CiphertextAndSecretMatch)
{
    const auto ek = Bytes(
        "018a1fc1e2bd2c86099ca1558111661dfc88832419cbeb09e5353c0d210fe7b8460807938f694247b9ab59f302410884"
        "8586ad27e376fc4abca36a300463015b470e819abd6da451a00ca1a4ca85fdab1c348b0640c03f64225e475957e515c2"
        "091c4c7b7c0307662a734cc9c39a6dbf3085a7a671cbc45e4124560d4b9acef99bcbf4364fb59ef725bf7e68c41cc52d"
        "df788ab70c08bcb8723442484bdb4ead3863a3ccc385c83d466aac1920a825c1208384059fac353516cd259cba5bb13f"
        "8052ca89c4c8cf032906442d623c3fad02112a176576dc0af3c2b0f52cb33d69178d09ceba52a641c87b21338c66f1b0"
        "f8c7a39ce46a4c33047f0a5d0f34b3857461dc073e3b4c8e73e453c8e09f9c2b283d349e304c8d1f4a73b45026b8477e"
        "217a0ba28669410b913928ccdb03aefd0c8b4ae5c8c4165e1802c334d68f53f5bfd86aa1ef432e83b8ab34157a27e782"
        "37c81ba70c8ed21827fe2849c5271f443218b112b4fec66095b74a64cba9a9c07713fcc646025787182d03589e209a5e"
        "b671833bea59f6493fa4643393e34579e88aed44c5bb77c9fd6b8f4e214227f825f8e22135530d94c19ec309509da094"
        "f9b3a9272117617132d0f16c7d78bb56145b3bd26be33ac68379a4ef81bf348bc6f4f9178c4a85411b5cebcc02de10c0"
        "db133b2b64c96154b4ce48bb77acb130f3005f90810e4a8c02ca81a9178a19d81cd3a120920088b18322962980a0c376"
        "7d49a5b29313e8c65875675774f5b34c2a2a03ac2ab11595eae43e1d2c3d5fc753da454cfbca3601aba7a130cff84a6e"
        "a82526fda8c2e267a39e054ce43167e3b7a90b6088646c786e0a3c0d4a4e0d24279ca857f0539ede0a2536acbd1fe25d"
        "b105a174babb2f5b462ef05b4b61818db60d261a95737b0659c376d2589f787a1f5187cea0d44578192829ac8cb9089d"
        "d5d95e03388e86600294869a88b8583c49c3013a7a9012997aa31441409a64c611541c3e70b55d28fa83dd4b6d02ab33"
        "14724fb2b60b38f5cdb6f647ec067c80697b8bf1b7f0ab8753919d90b24966497d2e46b6952966cfbca43296ba4ed215"
        "14f991aef705a39a02efe86d1dc547622c48176716565036ff54923758218ec0872fa0643382a3fe5392cb326b47bcc1"
        "3d5a16956c93330b44f4345314b5c80adc00e3427ba3a62b39e5579781591f71925c7bbe246a0aae119b1865751feb27"
        "d280bd316013002496b9f7929869b308f76cc5590a96f54bb0dac28a323831a251b2e65da3415272e91bb03453b71275"
        "beec997318b08c327248208a9d7ba3d8e94d5f31c1f4f0476dc48ad5473fb6662243d71c9939926d6783f774bd723718"
        "8b0b585b4315fa209b2e78980ff8586372cb926a0ed97a018ad1c3e0820abbb05d97e6cf7f42b160d874e27037163a62"
        "9d2b1e84851cee2793720113faf8b79fa3abf232448b71cba6e931120bceaa1363fb678985a20802bc6fb5a2c846ba1c"
        "404cbe0a1b9da6c482b00a288df11d47c906aec63281b170e775bc7555a50f49c8cae3698bb372a447242ac22a836cc4"
        "519b7b53ba1ec02b583a4320f39a4ee2ac80da994e989c8c88891c22c720c2e700d8a43d859a1c302b58ba31a8c0e0ab"
        "cbbbb57626cb6aea0f9898c3d99d7754bdaea7c07b21f23b899db09539e4a021");
    static_assert(ek.size() == EncapsulationKey{}.size());
    const auto m = Bytes("e6fdbf2bfa64beeac0fc8b546bdf79004a222e0aa372258f1f403246603258de");
    Ciphertext ciphertext{};
    Secret secret{};
    ASSERT_GE(sodium_init(), 0);
    ASSERT_EQ(crypto_kem_mlkem768_enc_deterministic(ciphertext.data(), secret.data(), ek.data(),
                                                    m.data()), 0);
    EXPECT_EQ(Sha256(ciphertext),
              Bytes("bae62bf4f1e6fbdab0942c3fba15d785e21b7eec37d82ed4bfce24baddc91a70"));
    EXPECT_EQ(secret, Bytes("35ef26ba6059871449db4367b76aac203869e75362f6e6af7864af6e0de22c88"));
}

TEST(Given_MlKem768, When_Decapsulating_Then_RecoversSecretOnlyForIntactCiphertext)
{
    EncapsulationKey ek{};
    DecapsulationKey dk{};
    Ciphertext ciphertext{};
    Secret sent{}, received{};
    ASSERT_GE(sodium_init(), 0);
    ASSERT_EQ(crypto_kem_mlkem768_keypair(ek.data(), dk.data()), 0);
    ASSERT_EQ(crypto_kem_mlkem768_enc(ciphertext.data(), sent.data(), ek.data()), 0);
    ASSERT_EQ(crypto_kem_mlkem768_dec(received.data(), ciphertext.data(), dk.data()), 0);
    EXPECT_EQ(received, sent);

    // FIPS 203 implicit rejection returns a different secret, not an error status.
    ciphertext.front() ^= 1U;
    ASSERT_EQ(crypto_kem_mlkem768_dec(received.data(), ciphertext.data(), dk.data()), 0);
    EXPECT_NE(received, sent);
}

} // namespace
