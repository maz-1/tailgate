#include <tailgate/crypto/Chacha20Poly1305.h>

#include <algorithm>
#include <array>
#include <cstring>

#if !defined(__SIZEOF_INT128__)
#include <sodium.h>
#endif

#if defined(TAILGATE_AEAD_RVV_C906)
// Built from impl/Chacha20Rvv.cpp through the rvv-rollback pipeline (see cmake/RvvRollback.cmake):
// four blocks of keystream per call, one 32-bit lane per block.
extern "C" void TailgateChacha20Rvv(std::uint8_t* output, const std::uint32_t* state) noexcept;
#endif

namespace tailgate::crypto
{
namespace
{

#if defined(__SIZEOF_INT128__)

// GCC/Clang extension; the pedantic warning is expected and harmless here.
__extension__ typedef unsigned __int128 U128;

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

constexpr std::uint32_t Rotl(std::uint32_t value, int shift) noexcept
{
    return (value << shift) | (value >> (32 - shift));
}

// Four ChaCha20 blocks share every round, so a quarter round is applied lane-wise over four
// independent messages. Keeping the state transposed lets the compiler emit one vector operation
// per statement instead of one per lane. Only worthwhile where the target actually has a vector
// unit the compiler can use; on plain scalar cores the extra state spills to the stack and ends up
// several times slower than the single-block form below.
#if defined(__ARM_NEON) || defined(__SSE2__) || defined(__AVX2__) || \
    (defined(__riscv) && defined(__riscv_vector))
#define TAILGATE_AEAD_PARALLEL_BLOCKS 1
#endif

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
#endif // TAILGATE_AEAD_PARALLEL_BLOCKS

#if !defined(TAILGATE_AEAD_PARALLEL_BLOCKS)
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

void Rounds(std::uint32_t (&state)[16]) noexcept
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
#endif // !TAILGATE_AEAD_PARALLEL_BLOCKS

#if defined(TAILGATE_AEAD_PARALLEL_BLOCKS)
void Rounds(Vector (&state)[16]) noexcept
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
#endif // TAILGATE_AEAD_PARALLEL_BLOCKS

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

#if defined(TAILGATE_AEAD_RVV_C906)
    if (blocks == 4)
    {
        TailgateChacha20Rvv(output, initial);
        return;
    }
#endif
#if defined(TAILGATE_AEAD_PARALLEL_BLOCKS)
    Vector state[16];
    Vector origin[16];
    for (std::size_t lane = 0; lane < 4; ++lane)
    {
        for (std::size_t word = 0; word < 12; ++word)
        {
            state[word][lane] = initial[word];
            origin[word][lane] = initial[word];
        }
        for (std::size_t word = 12; word < 16; ++word)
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
// Poly1305 in the AEAD construction).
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

// Poly1305 with 64-bit limbs (44/44/42 bits), which is roughly twice as fast as the 32-bit
// reference version on 64-bit targets.
struct Poly1305State
{
    std::uint64_t R[3]{};
    std::uint64_t H[3]{};
    std::uint64_t Pad[2]{};
    std::uint8_t Buffer[16]{};
    std::size_t Leftover = 0;
};

inline void Poly1305Block(Poly1305State& state,
                          const std::uint8_t* block,
                          std::uint64_t highBit) noexcept
{
    const std::uint64_t low = Load64(block);
    const std::uint64_t high = Load64(block + 8);
    state.H[0] += low & 0xfffffffffffULL;
    state.H[1] += ((low >> 44U) | (high << 20U)) & 0xfffffffffffULL;
    state.H[2] += ((high >> 24U) & 0x3ffffffffffULL) | highBit;

    const std::uint64_t r0 = state.R[0];
    const std::uint64_t r1 = state.R[1];
    const std::uint64_t r2 = state.R[2];
    const std::uint64_t s1 = r1 * 20U;
    const std::uint64_t s2 = r2 * 20U;

    const U128 d0 = (static_cast<U128>(state.H[0]) * r0) +
                    (static_cast<U128>(state.H[1]) * s2) +
                    (static_cast<U128>(state.H[2]) * s1);
    const U128 d1 = (static_cast<U128>(state.H[0]) * r1) +
                    (static_cast<U128>(state.H[1]) * r0) +
                    (static_cast<U128>(state.H[2]) * s2);
    const U128 d2 = (static_cast<U128>(state.H[0]) * r2) +
                    (static_cast<U128>(state.H[1]) * r1) +
                    (static_cast<U128>(state.H[2]) * r0);

    std::uint64_t carry = static_cast<std::uint64_t>(d0 >> 44U);
    state.H[0] = static_cast<std::uint64_t>(d0) & 0xfffffffffffULL;
    const U128 middle = d1 + carry;
    carry = static_cast<std::uint64_t>(middle >> 44U);
    state.H[1] = static_cast<std::uint64_t>(middle) & 0xfffffffffffULL;
    const U128 top = d2 + carry;
    carry = static_cast<std::uint64_t>(top >> 42U);
    state.H[2] = static_cast<std::uint64_t>(top) & 0x3ffffffffffULL;
    state.H[0] += carry * 5U;
    state.H[1] += state.H[0] >> 44U;
    state.H[0] &= 0xfffffffffffULL;
}

void Poly1305Init(Poly1305State& state, const std::uint8_t* key) noexcept
{
    const std::uint64_t low = Load64(key);
    const std::uint64_t high = Load64(key + 8);
    state.R[0] = low & 0xffc0fffffffULL;
    state.R[1] = ((low >> 44U) | (high << 20U)) & 0xfffffc0ffffULL;
    state.R[2] = (high >> 24U) & 0x00ffffffc0fULL;
    state.Pad[0] = Load64(key + 16);
    state.Pad[1] = Load64(key + 24);
    state.H[0] = 0;
    state.H[1] = 0;
    state.H[2] = 0;
    state.Leftover = 0;
}

void Poly1305Update(Poly1305State& state, const std::uint8_t* data, std::size_t size) noexcept
{
    constexpr std::uint64_t FullBlockHighBit = 1ULL << 40U;
    if (state.Leftover != 0)
    {
        const std::size_t needed = sizeof(state.Buffer) - state.Leftover;
        const std::size_t taken = std::min(needed, size);
        std::memcpy(state.Buffer + state.Leftover, data, taken);
        state.Leftover += taken;
        data += taken;
        size -= taken;
        if (state.Leftover < sizeof(state.Buffer))
        {
            return;
        }
        Poly1305Block(state, state.Buffer, FullBlockHighBit);
        state.Leftover = 0;
    }
    while (size >= sizeof(state.Buffer))
    {
        Poly1305Block(state, data, FullBlockHighBit);
        data += sizeof(state.Buffer);
        size -= sizeof(state.Buffer);
    }
    if (size != 0)
    {
        std::memcpy(state.Buffer, data, size);
        state.Leftover = size;
    }
}

void Poly1305Final(Poly1305State& state, std::uint8_t* tag) noexcept
{
    if (state.Leftover != 0)
    {
        state.Buffer[state.Leftover] = 1;
        std::fill(state.Buffer + state.Leftover + 1, state.Buffer + sizeof(state.Buffer), 0);
        Poly1305Block(state, state.Buffer, 0);
    }

    std::uint64_t carry = state.H[1] >> 44U;
    state.H[1] &= 0xfffffffffffULL;
    state.H[2] += carry;
    carry = state.H[2] >> 42U;
    state.H[2] &= 0x3ffffffffffULL;
    state.H[0] += carry * 5U;
    carry = state.H[0] >> 44U;
    state.H[0] &= 0xfffffffffffULL;
    state.H[1] += carry;
    carry = state.H[1] >> 44U;
    state.H[1] &= 0xfffffffffffULL;
    state.H[2] += carry;
    carry = state.H[2] >> 42U;
    state.H[2] &= 0x3ffffffffffULL;
    state.H[0] += carry * 5U;
    carry = state.H[0] >> 44U;
    state.H[0] &= 0xfffffffffffULL;
    state.H[1] += carry;

    // Compute H + -p and keep it only when H >= p.
    std::uint64_t g0 = state.H[0] + 5U;
    carry = g0 >> 44U;
    g0 &= 0xfffffffffffULL;
    std::uint64_t g1 = state.H[1] + carry;
    carry = g1 >> 44U;
    g1 &= 0xfffffffffffULL;
    std::uint64_t g2 = state.H[2] + carry - (1ULL << 42U);
    const std::uint64_t mask = (g2 >> 63U) - 1U;
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    const std::uint64_t inverse = ~mask;
    state.H[0] = (state.H[0] & inverse) | g0;
    state.H[1] = (state.H[1] & inverse) | g1;
    state.H[2] = (state.H[2] & inverse) | g2;

    const std::uint64_t low = state.H[0] | (state.H[1] << 44U);
    const std::uint64_t high = (state.H[1] >> 20U) | (state.H[2] << 24U);
    const U128 sum = static_cast<U128>(low) + state.Pad[0];
    Store64(tag, static_cast<std::uint64_t>(sum));
    Store64(tag + 8,
            static_cast<std::uint64_t>(high) + state.Pad[1] +
                static_cast<std::uint64_t>(sum >> 64U));
}

// MAC over ciphertext || zero padding to a 16-byte boundary || lengths (AAD length 0).
void AccumulateTag(Poly1305State& mac, const std::uint8_t* ciphertext, std::size_t size) noexcept
{
    static constexpr std::uint8_t Zeros[16]{};
    Poly1305Update(mac, ciphertext, size);
    const std::size_t padding = (sizeof(Zeros) - (size % sizeof(Zeros))) % sizeof(Zeros);
    if (padding != 0)
    {
        Poly1305Update(mac, Zeros, padding);
    }
    std::uint8_t lengths[16]{};
    Store64(lengths + 8, size);
    Poly1305Update(mac, lengths, sizeof(lengths));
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

#endif // __SIZEOF_INT128__

} // namespace

void Chacha20Poly1305Encrypt(std::uint8_t* output,
                             const std::uint8_t* input,
                             std::size_t inputSize,
                             const std::uint8_t* key,
                             const std::uint8_t* nonce) noexcept
{
#if defined(__SIZEOF_INT128__)
    alignas(32) std::uint8_t polyKey[64];
    ChaCha20Keystream(polyKey, key, nonce, 0, 1);
    ChaCha20Xor(output, input, inputSize, key, nonce);

    Poly1305State mac;
    Poly1305Init(mac, polyKey);
    AccumulateTag(mac, output, inputSize);
    Poly1305Final(mac, output + inputSize);

    std::fill(std::begin(polyKey), std::end(polyKey), 0);
    std::fill(std::begin(mac.R), std::end(mac.R), 0);
    std::fill(std::begin(mac.H), std::end(mac.H), 0);
    std::fill(std::begin(mac.Pad), std::end(mac.Pad), 0);
#else
    unsigned long long written = 0;
    (void)crypto_aead_chacha20poly1305_ietf_encrypt(output,
                                                   &written,
                                                   input,
                                                   static_cast<unsigned long long>(inputSize),
                                                   nullptr,
                                                   0,
                                                   nullptr,
                                                   nonce,
                                                   key);
#endif
}

bool Chacha20Poly1305Decrypt(std::uint8_t* output,
                             const std::uint8_t* input,
                             std::size_t inputSize,
                             const std::uint8_t* key,
                             const std::uint8_t* nonce) noexcept
{
#if defined(__SIZEOF_INT128__)
    if (inputSize < AeadTagSize)
    {
        return false;
    }
    const std::size_t size = inputSize - AeadTagSize;
    alignas(32) std::uint8_t polyKey[64];
    ChaCha20Keystream(polyKey, key, nonce, 0, 1);

    Poly1305State mac;
    Poly1305Init(mac, polyKey);
    AccumulateTag(mac, input, size);
    std::uint8_t expected[AeadTagSize];
    Poly1305Final(mac, expected);
    const bool authentic = ConstantTimeEqual(expected, input + size, AeadTagSize);
    if (!authentic)
    {
        return false;
    }
    ChaCha20Xor(output, input, size, key, nonce);

    std::fill(std::begin(polyKey), std::end(polyKey), 0);
    std::fill(std::begin(expected), std::end(expected), 0);
    std::fill(std::begin(mac.R), std::end(mac.R), 0);
    std::fill(std::begin(mac.H), std::end(mac.H), 0);
    std::fill(std::begin(mac.Pad), std::end(mac.Pad), 0);
    return true;
#else
    unsigned long long written = 0;
    return crypto_aead_chacha20poly1305_ietf_decrypt(output,
                                                     &written,
                                                     nullptr,
                                                     input,
                                                     static_cast<unsigned long long>(inputSize),
                                                     nullptr,
                                                     0,
                                                     nonce,
                                                     key) == 0;
#endif
}

} // namespace tailgate::crypto
