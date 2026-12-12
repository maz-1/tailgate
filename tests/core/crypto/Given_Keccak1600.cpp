#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <random>

#include <gtest/gtest.h>
#include <sodium.h>
#include <sodium/crypto_core_keccak1600.h>

namespace
{

using Lanes = std::array<std::uint64_t, 25>;
using Bytes = std::array<unsigned char, 200>;

// FIPS 202, section 3.2. Generate iota constants and rho offsets from the specification,
// rather than sharing the tables, lane mapping or code of the assembly generator.
std::uint64_t NextConstant(std::uint8_t& lfsr)
{
    std::uint64_t constant = 0;
    for (int bit = 1; bit <= 64; bit *= 2)
    {
        constant ^= std::uint64_t{lfsr & 1U} << (bit - 1);
        lfsr = static_cast<std::uint8_t>((lfsr << 1) ^ ((lfsr & 0x80) ? 0x71 : 0));
    }
    return constant;
}

Lanes Permute(Lanes a, int rounds)
{
    std::uint8_t lfsr = 1;
    for (int round = 0; round < 24; ++round)
    {
        const auto constant = NextConstant(lfsr);
        if (round < 24 - rounds) // Keccak-p[1600,12] uses the last twelve rounds.
        {
            continue;
        }
        std::array<std::uint64_t, 5> parity{};
        for (int i = 0; i < 25; ++i)
        {
            parity[i % 5] ^= a[i];
        }
        for (int i = 0; i < 25; ++i)
        {
            a[i] ^= parity[(i + 4) % 5] ^ std::rotl(parity[(i + 1) % 5], 1);
        }

        Lanes b{};
        b[0] = a[0];
        int x = 1, y = 0;
        for (int t = 0; t < 24; ++t)
        {
            const int nextY = (2 * x + 3 * y) % 5;
            b[y + 5 * nextY] = std::rotl(a[x + 5 * y], (t + 1) * (t + 2) / 2);
            x = y;
            y = nextY;
        }
        for (int row = 0; row < 25; row += 5)
        {
            for (int col = 0; col < 5; ++col)
            {
                a[row + col] = b[row + col] ^ (~b[row + (col + 1) % 5] & b[row + (col + 2) % 5]);
            }
        }
        a[0] ^= constant;
    }
    return a;
}

Bytes Serialize(const Lanes& lanes)
{
    Bytes bytes{};
    for (std::size_t i = 0; i < bytes.size(); ++i)
    {
        bytes[i] = static_cast<unsigned char>(lanes[i / 8] >> (8 * (i % 8)));
    }
    return bytes;
}

void CheckPermutation(int rounds, void (*permute)(crypto_core_keccak1600_state*))
{
    ASSERT_GE(sodium_init(), 0);
    std::mt19937_64 random(0x1600);
    for (int trial = 0; trial < 66; ++trial)
    {
        Lanes lanes{};
        for (auto& lane : lanes)
        {
            lane = trial == 0 ? 0 : trial == 1 ? UINT64_MAX : random();
        }
        const auto input = Serialize(lanes);
        crypto_core_keccak1600_state state{};
        crypto_core_keccak1600_init(&state);
        crypto_core_keccak1600_xor_bytes(&state, input.data(), 0, input.size());
        permute(&state);
        Bytes output{};
        crypto_core_keccak1600_extract_bytes(&state, output.data(), 0, output.size());
        ASSERT_EQ(output, Serialize(Permute(lanes, rounds))) << "trial=" << trial;
    }
}

TEST(Given_Keccak1600, When_Permuting24Rounds_Then_MatchesFips202)
{
    CheckPermutation(24, crypto_core_keccak1600_permute_24);
}

TEST(Given_Keccak1600, When_Permuting12Rounds_Then_MatchesFips202)
{
    CheckPermutation(12, crypto_core_keccak1600_permute_12);
}

} // namespace
