#pragma once

#include <stdint.h>

// The patched libsodium C translation unit and the C++ kernels share this ABI.
#ifdef __cplusplus
extern "C" {
#define TAILGATE_NTT_NOEXCEPT noexcept
#else
#define TAILGATE_NTT_NOEXCEPT
#endif

int TailgateRvvAvailable(void) TAILGATE_NTT_NOEXCEPT;
void TailgateMlKemNttRvv(int16_t* coeffs) TAILGATE_NTT_NOEXCEPT;
void TailgateMlKemInvNttRvv(int16_t* coeffs) TAILGATE_NTT_NOEXCEPT;

#ifdef __cplusplus
}
#endif
#undef TAILGATE_NTT_NOEXCEPT
