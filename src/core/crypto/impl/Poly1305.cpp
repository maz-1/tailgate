#include "Poly1305.h"

#include <algorithm>
#include <cstring>
#include <iterator>

#if defined(TAILGATE_POLY1305_DSPR2)
extern "C" void TailgatePoly1305DspMultiply(const std::uint32_t* h,
                                            const std::uint32_t* r,
                                            const std::uint32_t* s,
                                            std::uint64_t* d) noexcept;
#endif

namespace tailgate::crypto::detail
{
namespace
{

// Little-endian targets throughout, so a memcpy gives the compiler one unaligned load/store
// instead of four byte operations.
inline std::uint32_t Load32(const std::uint8_t* bytes) noexcept
{
    std::uint32_t value = 0;
    std::memcpy(&value, bytes, sizeof(value));
    return value;
}

inline std::uint64_t Load64(const std::uint8_t* bytes) noexcept
{
    std::uint64_t value = 0;
    std::memcpy(&value, bytes, sizeof(value));
    return value;
}

inline void Store32(std::uint8_t* bytes, std::uint32_t value) noexcept
{
    std::memcpy(bytes, &value, sizeof(value));
}

inline void Store64(std::uint8_t* bytes, std::uint64_t value) noexcept
{
    std::memcpy(bytes, &value, sizeof(value));
}

constexpr std::uint32_t Limb26Mask = 0x3ffffffU;
constexpr std::uint64_t Limb44Mask = 0xfffffffffffULL;
constexpr std::uint64_t Limb42Mask = 0x3ffffffffffULL;

} // namespace

void Poly1305_32::Block(const std::uint8_t* block, std::uint32_t highBit) noexcept
{
    const std::uint32_t h0 = H[0] + (Load32(block) & Limb26Mask);
    const std::uint32_t h1 = H[1] + ((Load32(block + 3) >> 2U) & Limb26Mask);
    const std::uint32_t h2 = H[2] + ((Load32(block + 6) >> 4U) & Limb26Mask);
    const std::uint32_t h3 = H[3] + ((Load32(block + 9) >> 6U) & Limb26Mask);
    const std::uint32_t h4 = H[4] + ((Load32(block + 12) >> 8U) | highBit);

    std::uint64_t d[5]{};
#if defined(TAILGATE_POLY1305_DSPR2)
    // MT7621: spread the five outputs over the four DSP accumulators.
    const std::uint32_t h[5] = {h0, h1, h2, h3, h4};
    const std::uint32_t s[5] = {0, R[1] * 5U, R[2] * 5U, R[3] * 5U, R[4] * 5U};
    TailgatePoly1305DspMultiply(h, R, s, d);
#else
    const std::uint32_t r0 = R[0];
    const std::uint32_t r1 = R[1];
    const std::uint32_t r2 = R[2];
    const std::uint32_t r3 = R[3];
    const std::uint32_t r4 = R[4];
    const std::uint32_t s1 = r1 * 5U;
    const std::uint32_t s2 = r2 * 5U;
    const std::uint32_t s3 = r3 * 5U;
    const std::uint32_t s4 = r4 * 5U;

    d[0] = (static_cast<std::uint64_t>(h0) * r0) + (static_cast<std::uint64_t>(h1) * s4) +
           (static_cast<std::uint64_t>(h2) * s3) + (static_cast<std::uint64_t>(h3) * s2) +
           (static_cast<std::uint64_t>(h4) * s1);
    d[1] = (static_cast<std::uint64_t>(h0) * r1) + (static_cast<std::uint64_t>(h1) * r0) +
           (static_cast<std::uint64_t>(h2) * s4) + (static_cast<std::uint64_t>(h3) * s3) +
           (static_cast<std::uint64_t>(h4) * s2);
    d[2] = (static_cast<std::uint64_t>(h0) * r2) + (static_cast<std::uint64_t>(h1) * r1) +
           (static_cast<std::uint64_t>(h2) * r0) + (static_cast<std::uint64_t>(h3) * s4) +
           (static_cast<std::uint64_t>(h4) * s3);
    d[3] = (static_cast<std::uint64_t>(h0) * r3) + (static_cast<std::uint64_t>(h1) * r2) +
           (static_cast<std::uint64_t>(h2) * r1) + (static_cast<std::uint64_t>(h3) * r0) +
           (static_cast<std::uint64_t>(h4) * s4);
    d[4] = (static_cast<std::uint64_t>(h0) * r4) + (static_cast<std::uint64_t>(h1) * r3) +
           (static_cast<std::uint64_t>(h2) * r2) + (static_cast<std::uint64_t>(h3) * r1) +
           (static_cast<std::uint64_t>(h4) * r0);
#endif

    std::uint32_t carry = static_cast<std::uint32_t>(d[0] >> 26U);
    H[0] = static_cast<std::uint32_t>(d[0]) & Limb26Mask;
    d[1] += carry;
    carry = static_cast<std::uint32_t>(d[1] >> 26U);
    H[1] = static_cast<std::uint32_t>(d[1]) & Limb26Mask;
    d[2] += carry;
    carry = static_cast<std::uint32_t>(d[2] >> 26U);
    H[2] = static_cast<std::uint32_t>(d[2]) & Limb26Mask;
    d[3] += carry;
    carry = static_cast<std::uint32_t>(d[3] >> 26U);
    H[3] = static_cast<std::uint32_t>(d[3]) & Limb26Mask;
    d[4] += carry;
    carry = static_cast<std::uint32_t>(d[4] >> 26U);
    H[4] = static_cast<std::uint32_t>(d[4]) & Limb26Mask;
    H[0] += carry * 5U;
    carry = H[0] >> 26U;
    H[0] &= Limb26Mask;
    H[1] += carry;
}

void Poly1305_32::Init(const std::uint8_t* key) noexcept
{
    R[0] = Load32(key) & Limb26Mask;
    R[1] = (Load32(key + 3) >> 2U) & 0x3ffff03U;
    R[2] = (Load32(key + 6) >> 4U) & 0x3ffc0ffU;
    R[3] = (Load32(key + 9) >> 6U) & 0x3f03fffU;
    R[4] = (Load32(key + 12) >> 8U) & 0x00fffffU;
    Pad[0] = Load32(key + 16);
    Pad[1] = Load32(key + 20);
    Pad[2] = Load32(key + 24);
    Pad[3] = Load32(key + 28);
    std::fill(std::begin(H), std::end(H), 0U);
    Leftover = 0;
}

void Poly1305_32::Update(const std::uint8_t* data, std::size_t size) noexcept
{
    constexpr std::uint32_t FullBlockHighBit = 1U << 24U;
    if (Leftover != 0)
    {
        const std::size_t needed = sizeof(Buffer) - Leftover;
        const std::size_t taken = std::min(needed, size);
        std::memcpy(Buffer + Leftover, data, taken);
        Leftover += taken;
        data += taken;
        size -= taken;
        if (Leftover < sizeof(Buffer))
        {
            return;
        }
        Block(Buffer, FullBlockHighBit);
        Leftover = 0;
    }
    while (size >= sizeof(Buffer))
    {
        Block(data, FullBlockHighBit);
        data += sizeof(Buffer);
        size -= sizeof(Buffer);
    }
    if (size != 0)
    {
        std::memcpy(Buffer, data, size);
        Leftover = size;
    }
}

void Poly1305_32::Finish(std::uint8_t* tag) noexcept
{
    if (Leftover != 0)
    {
        Buffer[Leftover] = 1;
        std::fill(Buffer + Leftover + 1, Buffer + sizeof(Buffer), 0);
        Block(Buffer, 0);
    }

    std::uint32_t h0 = H[0];
    std::uint32_t h1 = H[1];
    std::uint32_t h2 = H[2];
    std::uint32_t h3 = H[3];
    std::uint32_t h4 = H[4];
    std::uint32_t carry = h1 >> 26U;
    h1 &= Limb26Mask;
    h2 += carry;
    carry = h2 >> 26U;
    h2 &= Limb26Mask;
    h3 += carry;
    carry = h3 >> 26U;
    h3 &= Limb26Mask;
    h4 += carry;
    carry = h4 >> 26U;
    h4 &= Limb26Mask;
    h0 += carry * 5U;
    carry = h0 >> 26U;
    h0 &= Limb26Mask;
    h1 += carry;

    // Compute h + -p and keep it only when h >= p.
    std::uint32_t g0 = h0 + 5U;
    carry = g0 >> 26U;
    g0 &= Limb26Mask;
    std::uint32_t g1 = h1 + carry;
    carry = g1 >> 26U;
    g1 &= Limb26Mask;
    std::uint32_t g2 = h2 + carry;
    carry = g2 >> 26U;
    g2 &= Limb26Mask;
    std::uint32_t g3 = h3 + carry;
    carry = g3 >> 26U;
    g3 &= Limb26Mask;
    std::uint32_t g4 = h4 + carry - (1U << 26U);
    const std::uint32_t select = (g4 >> 31U) - 1U;
    const std::uint32_t inverse = ~select;
    g0 &= select;
    g1 &= select;
    g2 &= select;
    g3 &= select;
    g4 &= select;
    h0 = (h0 & inverse) | g0;
    h1 = (h1 & inverse) | g1;
    h2 = (h2 & inverse) | g2;
    h3 = (h3 & inverse) | g3;
    h4 = (h4 & inverse) | g4;

    // Reduce to four 32-bit words, then add the pad modulo 2^128.
    const std::uint32_t w0 = (h0 | (h1 << 26U));
    const std::uint32_t w1 = ((h1 >> 6U) | (h2 << 20U));
    const std::uint32_t w2 = ((h2 >> 12U) | (h3 << 14U));
    const std::uint32_t w3 = ((h3 >> 18U) | (h4 << 8U));

    std::uint64_t sum = static_cast<std::uint64_t>(w0) + Pad[0];
    Store32(tag, static_cast<std::uint32_t>(sum));
    sum = static_cast<std::uint64_t>(w1) + Pad[1] + (sum >> 32U);
    Store32(tag + 4, static_cast<std::uint32_t>(sum));
    sum = static_cast<std::uint64_t>(w2) + Pad[2] + (sum >> 32U);
    Store32(tag + 8, static_cast<std::uint32_t>(sum));
    sum = static_cast<std::uint64_t>(w3) + Pad[3] + (sum >> 32U);
    Store32(tag + 12, static_cast<std::uint32_t>(sum));
}

void Poly1305_32::Clear() noexcept
{
    std::fill(std::begin(R), std::end(R), 0U);
    std::fill(std::begin(H), std::end(H), 0U);
    std::fill(std::begin(Pad), std::end(Pad), 0U);
    std::fill(std::begin(Buffer), std::end(Buffer), 0U);
    Leftover = 0;
}

#if defined(__SIZEOF_INT128__)

namespace
{

// GCC/Clang extension; the pedantic warning is expected and harmless here.
__extension__ typedef unsigned __int128 U128;

} // namespace

void Poly1305_64::Block(const std::uint8_t* block, std::uint64_t highBit) noexcept
{
    const std::uint64_t low = Load64(block);
    const std::uint64_t high = Load64(block + 8);
    H[0] += low & Limb44Mask;
    H[1] += ((low >> 44U) | (high << 20U)) & Limb44Mask;
    H[2] += ((high >> 24U) & Limb42Mask) | highBit;

    const std::uint64_t r0 = R[0];
    const std::uint64_t r1 = R[1];
    const std::uint64_t r2 = R[2];
    const std::uint64_t s1 = r1 * 20U;
    const std::uint64_t s2 = r2 * 20U;

    const U128 d0 = (static_cast<U128>(H[0]) * r0) + (static_cast<U128>(H[1]) * s2) +
                    (static_cast<U128>(H[2]) * s1);
    const U128 d1 = (static_cast<U128>(H[0]) * r1) + (static_cast<U128>(H[1]) * r0) +
                    (static_cast<U128>(H[2]) * s2);
    const U128 d2 = (static_cast<U128>(H[0]) * r2) + (static_cast<U128>(H[1]) * r1) +
                    (static_cast<U128>(H[2]) * r0);

    std::uint64_t carry = static_cast<std::uint64_t>(d0 >> 44U);
    H[0] = static_cast<std::uint64_t>(d0) & Limb44Mask;
    const U128 middle = d1 + carry;
    carry = static_cast<std::uint64_t>(middle >> 44U);
    H[1] = static_cast<std::uint64_t>(middle) & Limb44Mask;
    const U128 top = d2 + carry;
    carry = static_cast<std::uint64_t>(top >> 42U);
    H[2] = static_cast<std::uint64_t>(top) & Limb42Mask;
    H[0] += carry * 5U;
    H[1] += H[0] >> 44U;
    H[0] &= Limb44Mask;
}

void Poly1305_64::Init(const std::uint8_t* key) noexcept
{
    const std::uint64_t low = Load64(key);
    const std::uint64_t high = Load64(key + 8);
    R[0] = low & 0xffc0fffffffULL;
    R[1] = ((low >> 44U) | (high << 20U)) & 0xfffffc0ffffULL;
    R[2] = (high >> 24U) & 0x00ffffffc0fULL;
    Pad[0] = Load64(key + 16);
    Pad[1] = Load64(key + 24);
    H[0] = 0;
    H[1] = 0;
    H[2] = 0;
    Leftover = 0;
}

void Poly1305_64::Update(const std::uint8_t* data, std::size_t size) noexcept
{
    constexpr std::uint64_t FullBlockHighBit = 1ULL << 40U;
    if (Leftover != 0)
    {
        const std::size_t needed = sizeof(Buffer) - Leftover;
        const std::size_t taken = std::min(needed, size);
        std::memcpy(Buffer + Leftover, data, taken);
        Leftover += taken;
        data += taken;
        size -= taken;
        if (Leftover < sizeof(Buffer))
        {
            return;
        }
        Block(Buffer, FullBlockHighBit);
        Leftover = 0;
    }
    while (size >= sizeof(Buffer))
    {
        Block(data, FullBlockHighBit);
        data += sizeof(Buffer);
        size -= sizeof(Buffer);
    }
    if (size != 0)
    {
        std::memcpy(Buffer, data, size);
        Leftover = size;
    }
}

void Poly1305_64::Finish(std::uint8_t* tag) noexcept
{
    if (Leftover != 0)
    {
        Buffer[Leftover] = 1;
        std::fill(Buffer + Leftover + 1, Buffer + sizeof(Buffer), 0);
        Block(Buffer, 0);
    }

    std::uint64_t carry = H[1] >> 44U;
    H[1] &= Limb44Mask;
    H[2] += carry;
    carry = H[2] >> 42U;
    H[2] &= Limb42Mask;
    H[0] += carry * 5U;
    carry = H[0] >> 44U;
    H[0] &= Limb44Mask;
    H[1] += carry;
    carry = H[1] >> 44U;
    H[1] &= Limb44Mask;
    H[2] += carry;
    carry = H[2] >> 42U;
    H[2] &= Limb42Mask;
    H[0] += carry * 5U;
    carry = H[0] >> 44U;
    H[0] &= Limb44Mask;
    H[1] += carry;

    // Compute H + -p and keep it only when H >= p.
    std::uint64_t g0 = H[0] + 5U;
    carry = g0 >> 44U;
    g0 &= Limb44Mask;
    std::uint64_t g1 = H[1] + carry;
    carry = g1 >> 44U;
    g1 &= Limb44Mask;
    std::uint64_t g2 = H[2] + carry - (1ULL << 42U);
    const std::uint64_t select = (g2 >> 63U) - 1U;
    g0 &= select;
    g1 &= select;
    g2 &= select;
    const std::uint64_t inverse = ~select;
    H[0] = (H[0] & inverse) | g0;
    H[1] = (H[1] & inverse) | g1;
    H[2] = (H[2] & inverse) | g2;

    const std::uint64_t low = H[0] | (H[1] << 44U);
    const std::uint64_t high = (H[1] >> 20U) | (H[2] << 24U);
    const U128 sum = static_cast<U128>(low) + Pad[0];
    Store64(tag, static_cast<std::uint64_t>(sum));
    Store64(tag + 8,
            static_cast<std::uint64_t>(high) + Pad[1] + static_cast<std::uint64_t>(sum >> 64U));
}

void Poly1305_64::Clear() noexcept
{
    std::fill(std::begin(R), std::end(R), 0U);
    std::fill(std::begin(H), std::end(H), 0U);
    std::fill(std::begin(Pad), std::end(Pad), 0U);
    std::fill(std::begin(Buffer), std::end(Buffer), 0U);
    Leftover = 0;
}

#endif // __SIZEOF_INT128__

} // namespace tailgate::crypto::detail
