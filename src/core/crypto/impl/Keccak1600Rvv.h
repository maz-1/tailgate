#pragma once

#include <stdint.h>

// Each vector register holds the same 64-bit Keccak lane from two independent
// states. Words are host-order integers, not serialized SHAKE bytes.
typedef struct {
    uint64_t words[25][2];
} TailgateKeccakPair;

#ifdef __cplusplus
extern "C" {
#define TAILGATE_KECCAK_NOEXCEPT noexcept
#else
#define TAILGATE_KECCAK_NOEXCEPT
#endif

// Only the probe may be called before the CPU and OS have been checked.
int TailgateKeccakRvvAvailable(void) TAILGATE_KECCAK_NOEXCEPT;
void TailgateKeccakF1600x2Rvv(TailgateKeccakPair* pair) TAILGATE_KECCAK_NOEXCEPT;

#ifdef __cplusplus
}
#endif
#undef TAILGATE_KECCAK_NOEXCEPT
