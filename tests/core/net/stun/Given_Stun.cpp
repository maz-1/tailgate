#include <algorithm>
#include <array>

#include <gtest/gtest.h>

#include <tailgate/crypto/Crypto.h>
#include <tailgate/net/stun/Stun.h>

#include "fakes/crypto/FakeRandom.h"

TEST(Given_Stun, When_StunTransactionAndBuildingRequest_Then_TailscaleSoftwareAndFingerprintMatch)
{
    const tailgate::net::stun::TransactionId transaction{};

    const std::vector<std::uint8_t> request = transaction.BuildBindingRequest();

    EXPECT_EQ(tailgate::crypto::BytesToHex(request.data(), request.size()),
              "000100142112a442000000000000000000000000802200087461696c6e6f6465"
              "80280004fc8ee1af");
}

TEST(Given_Stun, When_StunIpv4ResponseAndParsing_Then_MappedEndpointIsReturned)
{
    const tailgate::net::stun::TransactionId transaction(std::array<std::uint8_t, 12>{
        0xeb, 0xc2, 0xd3, 0x6e, 0xf4, 0x71, 0x21, 0x7c, 0x4f, 0x3e, 0x30, 0x8e});
    const std::vector<std::uint8_t> response{
        0x01, 0x01, 0x00, 0x14, 0x21, 0x12, 0xa4, 0x42, 0xeb, 0xc2, 0xd3, 0x6e, 0xf4, 0x71,
        0x21, 0x7c, 0x4f, 0x3e, 0x30, 0x8e, 0x80, 0x22, 0x00, 0x01, 0x61, 0x00, 0x00, 0x00,
        0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xce, 0x66, 0x5e, 0x12, 0xa4, 0x43};

    const std::optional<tailgate::net::Endpoint> endpoint =
        transaction.ParseMappedIpv4Endpoint(response);
    ASSERT_TRUE(endpoint);

    EXPECT_EQ(endpoint->Address(), tailgate::net::Ipv4Address::FromOctets(127, 0, 0, 1));
    EXPECT_EQ(endpoint->Port(), 61300);
    EXPECT_EQ(endpoint->ToString(), "127.0.0.1:61300");
}

TEST(Given_Stun, When_StunIpv6XorMappedResponse_Then_MappedIpv6EndpointIsReturned)
{
    const tailgate::net::stun::TransactionId transaction(std::array<std::uint8_t, 12>{
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0});
    // Target address: 2001:0db8::1, port: 41641 (0xa2a9)
    // XOR port: 0xa2a9 ^ 0x2112 = 0x83bb
    // XOR mask = 21 12 a4 42 | 10 20 30 40 50 60 70 80 90 a0 b0 c0
    // Address  = 20 01 0d b8 | 00 00 00 00 00 00 00 00 00 00 00 01
    // Xored    = 01 13 a9 fa | 10 20 30 40 50 60 70 80 90 a0 b0 c1
    const std::vector<std::uint8_t> response{
        0x01, 0x01, 0x00, 0x18, 0x21, 0x12, 0xa4, 0x42, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
        0x80, 0x90, 0xa0, 0xb0, 0xc0, 0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0x83, 0xbb, 0x01, 0x13,
        0xa9, 0xfa, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc1};

    const std::optional<tailgate::net::stun::MappedEndpoint> endpoint =
        transaction.ParseMappedEndpoint(response);
    ASSERT_TRUE(endpoint.has_value());
    EXPECT_EQ(endpoint->Address.Family(), tailgate::net::AddressFamily::Ipv6);
    EXPECT_EQ(endpoint->Address.ToString(), "2001:db8::1");
    EXPECT_EQ(endpoint->Port, 41641);
}
