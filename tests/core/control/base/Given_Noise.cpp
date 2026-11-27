#include <algorithm>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/control/base/Noise.h>

TEST(Given_Noise, When_NoiseInitiatorAndWritingMessage1_Then_FrameShapeMatchesTs2021)
{
    tailgate::crypto::Bytes32 machinePrivate{};
    tailgate::crypto::Bytes32 ephemeralPrivate{};
    machinePrivate[0] = 1;
    ephemeralPrivate[0] = 2;

    tailgate::control::base::NoiseInitiator noise(machinePrivate, ephemeralPrivate);
    const std::vector<std::uint8_t> message = noise.WriteMessage1();
    const std::vector<std::uint8_t> prefix(
        message.begin(), message.begin() + std::min(message.size(), std::size_t{5}));

    EXPECT_EQ(message.size(), 101U);
    EXPECT_EQ(prefix, (std::vector<std::uint8_t>{0, 131, 1, 0, 96}));
}

TEST(Given_Noise, When_CustomServerPublicKeyUsed_Then_Message1BindsDifferentServerKey)
{
    tailgate::crypto::Bytes32 machinePrivate{};
    tailgate::crypto::Bytes32 ephemeralPrivate{};
    tailgate::crypto::Bytes32 customServer{};
    machinePrivate[0] = 1;
    ephemeralPrivate[0] = 2;
    customServer[0] = 99;

    tailgate::control::base::NoiseInitiator defaultNoise(machinePrivate, ephemeralPrivate);
    tailgate::control::base::NoiseInitiator customNoise(machinePrivate, ephemeralPrivate, customServer);

    EXPECT_NE(defaultNoise.WriteMessage1(), customNoise.WriteMessage1());
}
