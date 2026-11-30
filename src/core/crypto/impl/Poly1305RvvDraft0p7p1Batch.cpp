#include "Poly1305RvvDraft0p7p1Batch.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" void TailgatePoly1305RvvDraft0p7p1Blocks4(std::uint32_t h[5][4],
                                           const std::uint32_t r[5][4],
                                           const std::uint8_t* const inputs[4],
                                           std::size_t blocks) noexcept;

namespace tailgate::crypto::detail
{
namespace
{

constexpr std::uint32_t LimbMask = 0x3ffffffU;

std::uint32_t Load32(const std::uint8_t* bytes) noexcept
{
    std::uint32_t value = 0;
    std::memcpy(&value, bytes, sizeof(value));
    return value;
}

void Store32(std::uint8_t* bytes, std::uint32_t value) noexcept
{
    std::memcpy(bytes, &value, sizeof(value));
}

void Finish(const std::uint32_t h[5][4],
            unsigned lane,
            const std::uint8_t* key,
            std::uint8_t* tag) noexcept
{
    std::uint32_t h0 = h[0][lane];
    std::uint32_t h1 = h[1][lane];
    std::uint32_t h2 = h[2][lane];
    std::uint32_t h3 = h[3][lane];
    std::uint32_t h4 = h[4][lane];
    std::uint32_t carry = h1 >> 26U;
    h1 &= LimbMask;
    h2 += carry;
    carry = h2 >> 26U;
    h2 &= LimbMask;
    h3 += carry;
    carry = h3 >> 26U;
    h3 &= LimbMask;
    h4 += carry;
    carry = h4 >> 26U;
    h4 &= LimbMask;
    h0 += carry * 5U;
    carry = h0 >> 26U;
    h0 &= LimbMask;
    h1 += carry;

    std::uint32_t g0 = h0 + 5U;
    carry = g0 >> 26U;
    g0 &= LimbMask;
    std::uint32_t g1 = h1 + carry;
    carry = g1 >> 26U;
    g1 &= LimbMask;
    std::uint32_t g2 = h2 + carry;
    carry = g2 >> 26U;
    g2 &= LimbMask;
    std::uint32_t g3 = h3 + carry;
    carry = g3 >> 26U;
    g3 &= LimbMask;
    const std::uint32_t g4 = h4 + carry - (1U << 26U);
    const std::uint32_t select = (g4 >> 31U) - 1U;
    const std::uint32_t inverse = ~select;
    h0 = (h0 & inverse) | (g0 & select);
    h1 = (h1 & inverse) | (g1 & select);
    h2 = (h2 & inverse) | (g2 & select);
    h3 = (h3 & inverse) | (g3 & select);
    h4 = (h4 & inverse) | (g4 & select);

    const std::uint32_t words[4] = {h0 | (h1 << 26U),
                                    (h1 >> 6U) | (h2 << 20U),
                                    (h2 >> 12U) | (h3 << 14U),
                                    (h3 >> 18U) | (h4 << 8U)};
    std::uint64_t sum = 0;
    for (unsigned index = 0; index < 4; ++index)
    {
        sum = std::uint64_t(words[index]) + Load32(key + 16 + index * 4) + (sum >> 32U);
        Store32(tag + index * 4, static_cast<std::uint32_t>(sum));
    }
}

} // namespace

void Poly1305RvvDraft0p7p1Batch4(const std::uint8_t* const keys[4],
                  const std::uint8_t* const ciphertexts[4],
                  std::size_t size,
                  std::uint8_t* const tags[4]) noexcept
{
    std::uint32_t r[5][4]{};
    std::uint32_t h[5][4]{};
    for (unsigned lane = 0; lane < 4; ++lane)
    {
        const auto* key = keys[lane];
        r[0][lane] = Load32(key) & LimbMask;
        r[1][lane] = (Load32(key + 3) >> 2U) & 0x3ffff03U;
        r[2][lane] = (Load32(key + 6) >> 4U) & 0x3ffc0ffU;
        r[3][lane] = (Load32(key + 9) >> 6U) & 0x3f03fffU;
        r[4][lane] = (Load32(key + 12) >> 8U) & 0xfffffU;
    }
    const std::size_t fullBlocks = size / 16;
    if (fullBlocks != 0)
    {
        TailgatePoly1305RvvDraft0p7p1Blocks4(h, r, ciphertexts, fullBlocks);
    }
    if (const std::size_t remainder = size % 16; remainder != 0)
    {
        std::uint8_t tail[4][16]{};
        const std::uint8_t* tails[4] = {tail[0], tail[1], tail[2], tail[3]};
        for (unsigned lane = 0; lane < 4; ++lane)
        {
            std::memcpy(tail[lane], ciphertexts[lane] + fullBlocks * 16, remainder);
        }
        TailgatePoly1305RvvDraft0p7p1Blocks4(h, r, tails, 1);
    }
    std::uint8_t lengths[4][16]{};
    const std::uint8_t* finalBlocks[4] = {lengths[0], lengths[1], lengths[2], lengths[3]};
    const auto length = static_cast<std::uint64_t>(size);
    for (unsigned lane = 0; lane < 4; ++lane)
    {
        std::memcpy(lengths[lane] + 8, &length, sizeof(length));
    }
    TailgatePoly1305RvvDraft0p7p1Blocks4(h, r, finalBlocks, 1);
    for (unsigned lane = 0; lane < 4; ++lane)
    {
        Finish(h, lane, keys[lane], tags[lane]);
    }
    // These arrays contain derived one-time keys and accumulators.
    for (unsigned row = 0; row < 5; ++row)
    {
        for (unsigned lane = 0; lane < 4; ++lane)
        {
            static_cast<volatile std::uint32_t&>(r[row][lane]) = 0;
            static_cast<volatile std::uint32_t&>(h[row][lane]) = 0;
        }
    }
}

} // namespace tailgate::crypto::detail
