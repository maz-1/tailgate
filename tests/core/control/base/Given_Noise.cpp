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
    EXPECT_EQ(prefix, (std::vector<std::uint8_t>{0, 152, 1, 0, 96}));
}

TEST(Given_Noise, When_WritingMessage1_Then_TranscriptBindsAdvertisedControlVersion)
{
    tailgate::crypto::Bytes32 machinePrivate{}, ephemeralPrivate{};
    for (std::size_t i = 0; i < machinePrivate.size(); ++i)
    {
        machinePrivate[i] = static_cast<std::uint8_t>(i);
        ephemeralPrivate[i] = static_cast<std::uint8_t>(i + 32);
    }
    tailgate::control::base::NoiseInitiator noise(machinePrivate, ephemeralPrivate);
    // Independent TS2021 v152 IK transcript using the default control public key. Checking the
    // full first message detects prologue/header mismatches a frame shape check cannot catch.
    EXPECT_EQ(noise.WriteMessage1(), tailgate::crypto::HexToBytes(
        "0098010060358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254"
        "cdc17a45363a717bdd0dcd1bd8be4ab3ed4d4b1013b1d4b93c4ca1af3819e805f95406555f"
        "94406a6f5343123540092605d072ec86123e39393eebf585f6f3bc"));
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
