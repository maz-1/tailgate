#include "Keccak1600Rvv.h"

#include <cstddef>
#include <cstdint>
#include <riscv_vector.h>

#if defined(__riscv_vector) && defined(__GNUC__) && !defined(__clang__)
// Hoisting rotations before register allocation makes GCC 14 spill live vector
// words on every round. Keep scheduling after allocation, where it is safe.
#pragma GCC optimize("no-schedule-insns")
#endif

namespace
{

using Word = vuint64m1_t;
constexpr std::size_t Vl = 2;
constexpr std::uint64_t RoundConstants[] = {
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

__attribute__((always_inline)) inline Word Xor(Word a, Word b)
{
    return __riscv_vxor_vv_u64m1(a, b, Vl);
}

template <unsigned N>
__attribute__((always_inline)) inline Word Rotate(Word a)
{
    static_assert(N > 0 && N < 64);
    return __riscv_vor_vv_u64m1(__riscv_vsll_vx_u64m1(a, N, Vl),
                                __riscv_vsrl_vx_u64m1(a, 64 - N, Vl), Vl);
}

__attribute__((always_inline)) inline Word Parity(Word a, Word b, Word c, Word d, Word e)
{
    return Xor(Xor(a, b), Xor(Xor(c, d), e));
}

__attribute__((always_inline)) inline void Theta(Word& a, Word& b, Word& c, Word& d, Word& e, Word left, Word right)
{
    const Word delta = Xor(left, Rotate<1>(right));
    a = Xor(a, delta);
    b = Xor(b, delta);
    c = Xor(c, delta);
    d = Xor(d, delta);
    e = Xor(e, delta);
}

__attribute__((always_inline)) inline Word ChiLane(Word a, Word b, Word c)
{
    return Xor(a, __riscv_vand_vv_u64m1(__riscv_vnot_v_u64m1(b, Vl), c, Vl));
}

__attribute__((always_inline)) inline void Chi(Word& a, Word& b, Word& c, Word& d, Word& e)
{
    const Word first = a, second = b;
    a = ChiLane(a, b, c);
    b = ChiLane(b, c, d);
    c = ChiLane(c, d, e);
    d = ChiLane(d, e, first);
    e = ChiLane(e, first, second);
}

} // namespace

#if defined(__riscv_vector)
extern "C" std::size_t TailgateKeccakVlen64() noexcept
{
    // Ask for e64 specifically: an equivalent VLMAX at e8/mf8 would neither
    // test 64-bit lane support nor be representable on the draft target.
    std::size_t lanes;
    asm volatile("vsetvli %0, zero, e64, m1, ta, ma" : "=r"(lanes));
    return lanes;
}
#endif

// FIPS 202 Keccak-f[1600] x 2. The state never needs a vector gather or a
// cross-element shuffle: rho and pi are rotations and register renaming.
extern "C" void TailgateKeccakF1600x2Rvv(TailgateKeccakPair* pair) noexcept
{
    // RVV types are sizeless. Name the 25 words explicitly so the compiler can
    // keep them live across rounds, with five column parities and two temporaries.
#define LOAD(i) Word a##i = __riscv_vle64_v_u64m1(pair->words[i], Vl)
    LOAD(0);  LOAD(1);  LOAD(2);  LOAD(3);  LOAD(4);
    LOAD(5);  LOAD(6);  LOAD(7);  LOAD(8);  LOAD(9);
    LOAD(10); LOAD(11); LOAD(12); LOAD(13); LOAD(14);
    LOAD(15); LOAD(16); LOAD(17); LOAD(18); LOAD(19);
    LOAD(20); LOAD(21); LOAD(22); LOAD(23); LOAD(24);
#undef LOAD

    // A compact round loop matters on cores with a small instruction cache.
#pragma GCC unroll 1
    for (const auto rc : RoundConstants)
    {
        const Word c0 = Parity(a0, a5, a10, a15, a20);
        const Word c1 = Parity(a1, a6, a11, a16, a21);
        const Word c2 = Parity(a2, a7, a12, a17, a22);
        const Word c3 = Parity(a3, a8, a13, a18, a23);
        const Word c4 = Parity(a4, a9, a14, a19, a24);
        Theta(a0, a5, a10, a15, a20, c4, c1);
        Theta(a1, a6, a11, a16, a21, c0, c2);
        Theta(a2, a7, a12, a17, a22, c1, c3);
        Theta(a3, a8, a13, a18, a23, c2, c4);
        Theta(a4, a9, a14, a19, a24, c3, c0);

        // Walk pi's 24-cycle backwards to avoid a second state. Word 0 is fixed.
        const Word saved = a1;
        a1 = Rotate<44>(a6);
        a6 = Rotate<20>(a9);
        a9 = Rotate<61>(a22);
        a22 = Rotate<39>(a14);
        a14 = Rotate<18>(a20);
        a20 = Rotate<62>(a2);
        a2 = Rotate<43>(a12);
        a12 = Rotate<25>(a13);
        a13 = Rotate<8>(a19);
        a19 = Rotate<56>(a23);
        a23 = Rotate<41>(a15);
        a15 = Rotate<27>(a4);
        a4 = Rotate<14>(a24);
        a24 = Rotate<2>(a21);
        a21 = Rotate<55>(a8);
        a8 = Rotate<45>(a16);
        a16 = Rotate<36>(a5);
        a5 = Rotate<28>(a3);
        a3 = Rotate<21>(a18);
        a18 = Rotate<15>(a17);
        a17 = Rotate<10>(a11);
        a11 = Rotate<6>(a7);
        a7 = Rotate<3>(a10);
        a10 = Rotate<1>(saved);

        Chi(a0, a1, a2, a3, a4);
        Chi(a5, a6, a7, a8, a9);
        Chi(a10, a11, a12, a13, a14);
        Chi(a15, a16, a17, a18, a19);
        Chi(a20, a21, a22, a23, a24);
        a0 = __riscv_vxor_vx_u64m1(a0, rc, Vl);
    }

#define STORE(i) __riscv_vse64_v_u64m1(pair->words[i], a##i, Vl)
    STORE(0);  STORE(1);  STORE(2);  STORE(3);  STORE(4);
    STORE(5);  STORE(6);  STORE(7);  STORE(8);  STORE(9);
    STORE(10); STORE(11); STORE(12); STORE(13); STORE(14);
    STORE(15); STORE(16); STORE(17); STORE(18); STORE(19);
    STORE(20); STORE(21); STORE(22); STORE(23); STORE(24);
#undef STORE
}
