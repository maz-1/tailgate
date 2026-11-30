#pragma once

#include <cstddef>
#include <cstdint>

namespace tailgate::crypto::detail
{

// Four independent empty-AAD Poly1305 authentications over ciphertexts of the same length.
void Poly1305RvvBatch4(const std::uint8_t* const keys[4],
                       const std::uint8_t* const ciphertexts[4],
                       std::size_t size,
                       std::uint8_t* const tags[4]) noexcept;

} // namespace tailgate::crypto::detail
