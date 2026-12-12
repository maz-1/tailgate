#pragma once

// Included in the pinned ML-KEM C translation unit after rej_uniform(). Keep
// libsodium's sampler and its final unpaired XOF; only batch independent public
// SHAKE128 streams. No secret noise seeds or key material enter this path.
#include "Keccak1600Rvv.h"

_Static_assert(MLKEM768_K == 3 && crypto_xof_shake128_BLOCKBYTES == 168,
               "Recheck matrix batching and SHAKE128 padding for this parameter set");

static void
tailgate_matrix_pair(int16_t *out0, int16_t *out1, const unsigned char seed[32],
                     unsigned int first, int transposed)
{
    TailgateKeccakPair state = {0};
    unsigned char block[crypto_xof_shake128_BLOCKBYTES];
    int16_t *out[2] = {out0, out1};
    unsigned int count[2] = {0, 0};

    for (unsigned int w = 0; w < 4; ++w) {
        state.words[w][0] = state.words[w][1] = LOAD64_LE(seed + w * 8);
    }
    for (unsigned int s = 0; s < 2; ++s) {
        const unsigned int row = (first + s) / MLKEM768_K;
        const unsigned int col = (first + s) % MLKEM768_K;
        // SHAKE128(rho || x || y), with the SHAKE suffix at byte 34 and the
        // final pad bit at byte 167. Each message fits in a single rate block.
        state.words[4][s] = (transposed ? row : col) | ((transposed ? col : row) << 8) |
                            (0x1fU << 16);
        state.words[20][s] = UINT64_C(1) << 63;
    }

    // Each rate block contains exactly 56 complete rejection-sampling triples.
    // The two public streams may fill at different times; never restart either.
    do {
        TailgateKeccakF1600x2Rvv(&state);
        for (unsigned int s = 0; s < 2; ++s) {
            if (count[s] == MLKEM768_N) {
                continue;
            }
            for (unsigned int w = 0; w < sizeof block / 8; ++w) {
                STORE64_LE(block + w * 8, state.words[w][s]);
            }
            count[s] += rej_uniform(out[s] + count[s], MLKEM768_N - count[s], block, sizeof block);
        }
    } while (count[0] < MLKEM768_N || count[1] < MLKEM768_N);
}

static void
tailgate_matrix_pairs(polyvec *a, const unsigned char seed[32], int transposed)
{
    for (unsigned int p = 0; p < MLKEM768_K * MLKEM768_K - 1; p += 2) {
        tailgate_matrix_pair(a[p / MLKEM768_K].vec[p % MLKEM768_K].coeffs,
                             a[(p + 1) / MLKEM768_K].vec[(p + 1) % MLKEM768_K].coeffs,
                             seed, p, transposed);
    }
}
