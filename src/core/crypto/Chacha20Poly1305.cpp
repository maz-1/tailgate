#include <tailgate/crypto/Chacha20Poly1305.h>

#include <algorithm>
#include <array>
#include <cstring>

#include "impl/Poly1305.h"
#if defined(TAILGATE_AEAD_RVV_DRAFT_0P7P1_C906)
#include "impl/Poly1305RvvDraft0p7p1Batch.h"
#endif

#if defined(TAILGATE_AEAD_RVV_DRAFT_0P7P1_C906)
// Built from impl/Chacha20RvvDraft0p7p1.cpp through the rvv-rollback pipeline
// (see cmake/RvvRollback.cmake):
// four blocks of keystream per call, one 32-bit lane per block.
extern "C" void TailgateChacha20RvvDraft0p7p1(std::uint8_t* output,
                                             const std::uint32_t* state) noexcept;
#endif

#if defined(TAILGATE_AEAD_MIPS32R2)
// impl/Chacha20Mips32.S: one scalar ChaCha20 block per call, MIPS32r2 ROTR throughout.
extern "C" void TailgateChacha20Mips32(std::uint8_t* output, const std::uint32_t* state) noexcept;
#endif

// Four ChaCha20 blocks share every round, so a quarter round is applied lane-wise over four
// independent messages. Keeping the state transposed lets the compiler emit one vector operation
// per statement instead of one per lane. This only helps where the target actually has a vector
// unit the compiler can use (NEON on armv7/arm64, SSE2/AVX2 on x86, RVV on riscv64); on plain
// scalar cores the extra state spills to the stack and ends up slower than the single-block form.
//
// The selection is independent of __SIZEOF_INT128__ on purpose: armv7 has NEON but no 128-bit
// integers, and it must still get the four-block kernel.
#if defined(__ARM_NEON) || defined(__SSE2__) || defined(__AVX2__) || \
    (defined(__riscv) && defined(__riscv_vector))
#define TAILGATE_AEAD_PARALLEL_BLOCKS 1
#endif

namespace tailgate::crypto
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

inline void Store32(std::uint8_t* bytes, std::uint32_t value) noexcept
{
    std::memcpy(bytes, &value, sizeof(value));
}

constexpr std::uint32_t Rotl(std::uint32_t value, int shift) noexcept
{
    return (value << shift) | (value >> (32 - shift));
}

#if defined(TAILGATE_AEAD_PARALLEL_BLOCKS)
using Vector = std::uint32_t[4];

inline void QuarterRound(Vector& a, Vector& b, Vector& c, Vector& d) noexcept
{
    for (std::size_t lane = 0; lane < 4; ++lane)
    {
        a[lane] += b[lane];
        d[lane] ^= a[lane];
        d[lane] = Rotl(d[lane], 16);
        c[lane] += d[lane];
        b[lane] ^= c[lane];
        b[lane] = Rotl(b[lane], 12);
        a[lane] += b[lane];
        d[lane] ^= a[lane];
        d[lane] = Rotl(d[lane], 8);
        c[lane] += d[lane];
        b[lane] ^= c[lane];
        b[lane] = Rotl(b[lane], 7);
    }
}
#else
inline void QuarterRound(std::uint32_t& a,
                         std::uint32_t& b,
                         std::uint32_t& c,
                         std::uint32_t& d) noexcept
{
    a += b;
    d ^= a;
    d = Rotl(d, 16);
    c += d;
    b ^= c;
    b = Rotl(b, 12);
    a += b;
    d ^= a;
    d = Rotl(d, 8);
    c += d;
    b ^= c;
    b = Rotl(b, 7);
}
#endif

#if defined(TAILGATE_AEAD_PARALLEL_BLOCKS)
void Rounds(Vector (&state)[16]) noexcept
#else
void Rounds(std::uint32_t (&state)[16]) noexcept
#endif
{
    for (int round = 0; round < 10; ++round)
    {
        QuarterRound(state[0], state[4], state[8], state[12]);
        QuarterRound(state[1], state[5], state[9], state[13]);
        QuarterRound(state[2], state[6], state[10], state[14]);
        QuarterRound(state[3], state[7], state[11], state[15]);
        QuarterRound(state[0], state[5], state[10], state[15]);
        QuarterRound(state[1], state[6], state[11], state[12]);
        QuarterRound(state[2], state[7], state[8], state[13]);
        QuarterRound(state[3], state[4], state[9], state[14]);
    }
}

// Writes the keystream of `blocks` consecutive blocks (at most four) into `output`.
void ChaCha20Keystream(std::uint8_t* output,
                       const std::uint8_t* key,
                       const std::uint8_t* nonce,
                       std::uint32_t counter,
                       std::size_t blocks) noexcept
{
    static constexpr std::uint32_t Constants[4] = {
        0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U};
    std::uint32_t initial[16];
    initial[0] = Constants[0];
    initial[1] = Constants[1];
    initial[2] = Constants[2];
    initial[3] = Constants[3];
    for (std::size_t word = 0; word < 8; ++word)
    {
        initial[4 + word] = Load32(key + (word * 4));
    }
    for (std::size_t word = 0; word < 3; ++word)
    {
        initial[13 + word] = Load32(nonce + (word * 4));
    }
    initial[12] = counter;

#if defined(TAILGATE_AEAD_RVV_DRAFT_0P7P1_C906)
    if (blocks == 4)
    {
        TailgateChacha20RvvDraft0p7p1(output, initial);
        return;
    }
#endif
#if defined(TAILGATE_AEAD_MIPS32R2)
    // The MIPS kernel produces one block per call; the caller-side loop keeps the four-block shape
    // of the other backends without duplicating the round code in assembly.
    for (std::size_t block = 0; block < blocks; ++block)
    {
        initial[12] = counter + static_cast<std::uint32_t>(block);
        TailgateChacha20Mips32(output + (block * 64), initial);
    }
    return;
#endif
#if defined(TAILGATE_AEAD_PARALLEL_BLOCKS)
    Vector state[16];
    Vector origin[16];
    for (std::size_t lane = 0; lane < 4; ++lane)
    {
        for (std::size_t word = 0; word < 16; ++word)
        {
            state[word][lane] = initial[word];
            origin[word][lane] = initial[word];
        }
        state[12][lane] = counter + static_cast<std::uint32_t>(lane);
        origin[12][lane] = state[12][lane];
    }
    Rounds(state);
    for (std::size_t lane = 0; lane < blocks; ++lane)
    {
        for (std::size_t word = 0; word < 16; ++word)
        {
            Store32(output + (lane * 64) + (word * 4), state[word][lane] + origin[word][lane]);
        }
    }
#else
    for (std::size_t block = 0; block < blocks; ++block)
    {
        const std::uint32_t blockCounter = counter + static_cast<std::uint32_t>(block);
        std::uint32_t state[16];
        std::memcpy(state, initial, sizeof(state));
        state[12] = blockCounter;
        Rounds(state);
        for (std::size_t word = 0; word < 16; ++word)
        {
            const std::uint32_t sum =
                state[word] + (word == 12 ? blockCounter : initial[word]);
            Store32(output + (block * 64) + (word * 4), sum);
        }
    }
#endif
}

// XORs `size` bytes with the ChaCha20 keystream starting at block counter 1 (block 0 keys
// Poly1305 in the AEAD construction). In-place operation is supported.
void ChaCha20Xor(std::uint8_t* output,
                 const std::uint8_t* input,
                 std::size_t size,
                 const std::uint8_t* key,
                 const std::uint8_t* nonce) noexcept
{
    alignas(32) std::uint8_t keystream[256];
    std::uint32_t counter = 1;
    std::size_t offset = 0;
    while (offset < size)
    {
        const std::size_t remaining = size - offset;
        const std::size_t chunk = std::min<std::size_t>(remaining, sizeof(keystream));
        const std::size_t blocks = (chunk + 63U) / 64U;
        ChaCha20Keystream(keystream, key, nonce, counter, blocks);
        const std::size_t words = chunk / sizeof(std::uint32_t);
        for (std::size_t word = 0; word < words; ++word)
        {
            const std::size_t index = word * sizeof(std::uint32_t);
            Store32(output + offset + index,
                    Load32(input + offset + index) ^ Load32(keystream + index));
        }
        for (std::size_t index = words * sizeof(std::uint32_t); index < chunk; ++index)
        {
            output[offset + index] = input[offset + index] ^ keystream[index];
        }
        offset += chunk;
        counter += static_cast<std::uint32_t>(blocks);
    }
}

// 64-bit limbs where the compiler has 128-bit integers, otherwise the 26-bit limb form. Both
// produce identical tags; only the multiply schedule differs.
#if defined(__SIZEOF_INT128__) && !TAILGATE_AEAD_POLY1305_32
using Poly1305 = tailgate::crypto::detail::Poly1305_64;
#else
using Poly1305 = tailgate::crypto::detail::Poly1305_32;
#endif

// MAC over ciphertext || zero padding to a 16-byte boundary || lengths (AAD length 0).
void AccumulateTag(Poly1305& mac, const std::uint8_t* ciphertext, std::size_t size) noexcept
{
    static constexpr std::uint8_t Zeros[16]{};
    mac.Update(ciphertext, size);
    const std::size_t padding = (sizeof(Zeros) - (size % sizeof(Zeros))) % sizeof(Zeros);
    if (padding != 0)
    {
        mac.Update(Zeros, padding);
    }
    // AAD length (0) and ciphertext length, both 64-bit little-endian.
    std::uint8_t lengths[16]{};
    const std::uint64_t length = static_cast<std::uint64_t>(size);
    std::memcpy(lengths + 8, &length, sizeof(length));
    mac.Update(lengths, sizeof(lengths));
}

bool ConstantTimeEqual(const std::uint8_t* left, const std::uint8_t* right, std::size_t size) noexcept
{
    volatile std::uint8_t difference = 0;
    for (std::size_t index = 0; index < size; ++index)
    {
        difference = static_cast<std::uint8_t>(difference | (left[index] ^ right[index]));
    }
    return difference == 0;
}

} // namespace

void Chacha20Poly1305Encrypt(std::uint8_t* output,
                             const std::uint8_t* input,
                             std::size_t inputSize,
                             const std::uint8_t* key,
                             const std::uint8_t* nonce) noexcept
{
    alignas(32) std::uint8_t polyKey[64];
    ChaCha20Keystream(polyKey, key, nonce, 0, 1);
    ChaCha20Xor(output, input, inputSize, key, nonce);

    Poly1305 mac;
    mac.Init(polyKey);
    AccumulateTag(mac, output, inputSize);
    mac.Finish(output + inputSize);
    mac.Clear();

    std::fill(std::begin(polyKey), std::end(polyKey), 0);
}

void Chacha20Poly1305EncryptBatch(std::span<const Chacha20Poly1305BatchItem> items,
                                  const std::uint8_t* key) noexcept
{
    std::size_t index = 0;
    while (index < items.size())
    {
#if defined(TAILGATE_AEAD_RVV_DRAFT_0P7P1_C906)
        constexpr std::size_t Lanes = 4;
        if (items.size() - index >= Lanes &&
            items[index].InputSize == items[index + 1].InputSize &&
            items[index].InputSize == items[index + 2].InputSize &&
            items[index].InputSize == items[index + 3].InputSize)
        {
            alignas(32) std::uint8_t polyKeys[Lanes][64]{};
            const std::uint8_t* keys[Lanes]{};
            const std::uint8_t* ciphertexts[Lanes]{};
            std::uint8_t* tags[Lanes]{};
            for (std::size_t lane = 0; lane < Lanes; ++lane)
            {
                const auto& item = items[index + lane];
                ChaCha20Keystream(polyKeys[lane], key, item.Nonce, 0, 1);
                ChaCha20Xor(item.Output, item.Input, item.InputSize, key, item.Nonce);
                keys[lane] = polyKeys[lane];
                ciphertexts[lane] = item.Output;
                tags[lane] = item.Output + item.InputSize;
            }
            detail::Poly1305RvvDraft0p7p1Batch4(keys, ciphertexts, items[index].InputSize, tags);
            for (auto& polyKey : polyKeys)
            {
                for (auto& byte : polyKey)
                {
                    static_cast<volatile std::uint8_t&>(byte) = 0;
                }
            }
            index += Lanes;
            continue;
        }
#endif
        const auto& item = items[index++];
        Chacha20Poly1305Encrypt(item.Output, item.Input, item.InputSize, key, item.Nonce);
    }
}

bool Chacha20Poly1305Decrypt(std::uint8_t* output,
                             const std::uint8_t* input,
                             std::size_t inputSize,
                             const std::uint8_t* key,
                             const std::uint8_t* nonce) noexcept
{
    if (inputSize < AeadTagSize)
    {
        return false;
    }
    const std::size_t size = inputSize - AeadTagSize;
    alignas(32) std::uint8_t polyKey[64];
    ChaCha20Keystream(polyKey, key, nonce, 0, 1);

    Poly1305 mac;
    mac.Init(polyKey);
    AccumulateTag(mac, input, size);
    std::array<std::uint8_t, AeadTagSize> expected{};
    mac.Finish(expected.data());
    mac.Clear();
    const bool authentic = ConstantTimeEqual(expected.data(), input + size, AeadTagSize);
    if (!authentic)
    {
        std::fill(std::begin(polyKey), std::end(polyKey), 0);
        std::fill(expected.begin(), expected.end(), 0);
        return false;
    }
    ChaCha20Xor(output, input, size, key, nonce);

    std::fill(std::begin(polyKey), std::end(polyKey), 0);
    std::fill(expected.begin(), expected.end(), 0);
    return true;
}

} // namespace tailgate::crypto
