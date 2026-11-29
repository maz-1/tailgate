#pragma once

#include <cstddef>
#include <cstdint>

namespace tailgate::crypto::detail
{

// Poly1305 with 26-bit limbs (5 x std::uint32_t). Every multiply is a 32x32 -> 64 operation, so no
// __int128 is required: this is the backend for armv7, mipsel and i686, and the reference form the
// DSP r2 kernel accelerates.
class Poly1305_32 final
{
public:
    Poly1305_32() noexcept = default;

    void Init(const std::uint8_t* key) noexcept;
    void Update(const std::uint8_t* data, std::size_t size) noexcept;
    void Finish(std::uint8_t* tag) noexcept;
    // Zeroes the key material and accumulator state.
    void Clear() noexcept;

private:
    void Block(const std::uint8_t* block, std::uint32_t highBit) noexcept;

    std::uint32_t R[5]{};
    std::uint32_t H[5]{};
    std::uint32_t Pad[4]{};
    std::uint8_t Buffer[16]{};
    std::size_t Leftover = 0;
};

#if defined(__SIZEOF_INT128__)

// Poly1305 with 44/44/42-bit limbs, roughly twice as fast as the 32-bit form on 64-bit targets.
class Poly1305_64 final
{
public:
    Poly1305_64() noexcept = default;

    void Init(const std::uint8_t* key) noexcept;
    void Update(const std::uint8_t* data, std::size_t size) noexcept;
    void Finish(std::uint8_t* tag) noexcept;
    // Zeroes the key material and accumulator state.
    void Clear() noexcept;

private:
    void Block(const std::uint8_t* block, std::uint64_t highBit) noexcept;

    std::uint64_t R[3]{};
    std::uint64_t H[3]{};
    std::uint64_t Pad[2]{};
    std::uint8_t Buffer[16]{};
    std::size_t Leftover = 0;
};

#endif // __SIZEOF_INT128__

} // namespace tailgate::crypto::detail
