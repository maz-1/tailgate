#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace tailgate::crypto
{

inline constexpr std::size_t AeadKeySize = 32;
inline constexpr std::size_t AeadNonceSize = 12;
inline constexpr std::size_t AeadTagSize = 16;

// ChaCha20-Poly1305 as described by RFC 8439 with an empty associated-data field, which is the
// only shape WireGuard transport frames need. The ChaCha20 core runs four blocks at a time in a
// transposed layout so compilers can keep the round function in vector registers (RISC-V V, NEON,
// SSE2), and Poly1305 uses 64-bit limbs instead of the 32-bit reference version.
//
// The result is byte-for-byte identical to crypto_aead_chacha20poly1305_ietf_encrypt() from
// libsodium for the same key, nonce, and plaintext.
void Chacha20Poly1305Encrypt(std::uint8_t* output,
                             const std::uint8_t* input,
                             std::size_t inputSize,
                             const std::uint8_t* key,
                             const std::uint8_t* nonce) noexcept;

struct Chacha20Poly1305BatchItem
{
    std::uint8_t* Output;
    const std::uint8_t* Input;
    std::size_t InputSize;
    const std::uint8_t* Nonce;
};

// Each item may encrypt in place; storage for different items must not overlap.
void Chacha20Poly1305EncryptBatch(std::span<const Chacha20Poly1305BatchItem> items,
                                  const std::uint8_t* key) noexcept;

// inputSize counts the trailing 16-byte tag. output only holds a valid plaintext when the call
// returns true; a failed tag leaves output unspecified and the caller must drop the packet.
[[nodiscard]] bool Chacha20Poly1305Decrypt(std::uint8_t* output,
                                           const std::uint8_t* input,
                                           std::size_t inputSize,
                                           const std::uint8_t* key,
                                           const std::uint8_t* nonce) noexcept;

} // namespace tailgate::crypto
