// Four independent Poly1305 accumulators for RVV 0.7.1. The caller supplies complete
// 16-byte blocks and clamped keys as transposed 26-bit limbs.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <riscv_vector.h>

static std::uint32_t Load32(const std::uint8_t* p)
{
    std::uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}

// C906 rejects a narrowing operation when the destination overlaps the wide input.
// Early-clobber forces separate registers before the RVV 1.0 instruction is rolled back.
template <unsigned Shift>
static inline vuint32m1_t Narrow(vuint64m2_t value) noexcept
{
    vuint32m1_t result;
    asm volatile("vnsrl.wi %0, %1, %2" : "=&vr"(result) : "vr"(value), "i"(Shift));
    return result;
}

extern "C" void TailgatePoly1305RvvDraft0p7p1Blocks4(std::uint32_t h[5][4],
                                           const std::uint32_t r[5][4],
                                           const std::uint8_t* const in[4],
                                           std::size_t blocks) noexcept
{
    constexpr std::size_t vl = 4;
    auto h0 = __riscv_vle32_v_u32m1(h[0], vl), h1 = __riscv_vle32_v_u32m1(h[1], vl);
    auto h2 = __riscv_vle32_v_u32m1(h[2], vl), h3 = __riscv_vle32_v_u32m1(h[3], vl),
         h4 = __riscv_vle32_v_u32m1(h[4], vl);
    const auto r0 = __riscv_vle32_v_u32m1(r[0], vl), r1 = __riscv_vle32_v_u32m1(r[1], vl);
    const auto r2 = __riscv_vle32_v_u32m1(r[2], vl), r3 = __riscv_vle32_v_u32m1(r[3], vl),
               r4 = __riscv_vle32_v_u32m1(r[4], vl);
    const auto s1 = __riscv_vmul_vx_u32m1(r1, 5, vl), s2 = __riscv_vmul_vx_u32m1(r2, 5, vl);
    const auto s3 = __riscv_vmul_vx_u32m1(r3, 5, vl), s4 = __riscv_vmul_vx_u32m1(r4, 5, vl);
    constexpr std::uint32_t mask = 0x3ffffffU;
    for (std::size_t n = 0; n < blocks; ++n)
    {
        std::uint32_t words[5][4];
        for (unsigned l = 0; l < 4; ++l)
        {
            const auto* b = in[l] + n * 16;
            words[0][l] = Load32(b) & mask;
            words[1][l] = (Load32(b + 3) >> 2) & mask;
            words[2][l] = (Load32(b + 6) >> 4) & mask;
            words[3][l] = (Load32(b + 9) >> 6) & mask;
            words[4][l] = (Load32(b + 12) >> 8) | (1U << 24);
        }
        h0 = __riscv_vadd_vv_u32m1(h0, __riscv_vle32_v_u32m1(words[0], vl), vl);
        h1 = __riscv_vadd_vv_u32m1(h1, __riscv_vle32_v_u32m1(words[1], vl), vl);
        h2 = __riscv_vadd_vv_u32m1(h2, __riscv_vle32_v_u32m1(words[2], vl), vl);
        h3 = __riscv_vadd_vv_u32m1(h3, __riscv_vle32_v_u32m1(words[3], vl), vl);
        h4 = __riscv_vadd_vv_u32m1(h4, __riscv_vle32_v_u32m1(words[4], vl), vl);
#define SUM(a0, b0, a1, b1, a2, b2, a3, b3, a4, b4)                                                \
    __riscv_vwmaccu_vv_u64m2(                                                                      \
        __riscv_vwmaccu_vv_u64m2(                                                                  \
            __riscv_vwmaccu_vv_u64m2(                                                              \
                __riscv_vwmaccu_vv_u64m2(__riscv_vwmulu_vv_u64m2(a0, b0, vl), a1, b1, vl),         \
                a2,                                                                                \
                b2,                                                                                \
                vl),                                                                               \
            a3,                                                                                    \
            b3,                                                                                    \
            vl),                                                                                   \
        a4,                                                                                        \
        b4,                                                                                        \
        vl)
        auto d0 = SUM(h0, r0, h1, s4, h2, s3, h3, s2, h4, s1);
        auto d1 = SUM(h0, r1, h1, r0, h2, s4, h3, s3, h4, s2);
        auto d2 = SUM(h0, r2, h1, r1, h2, r0, h3, s4, h4, s3);
        auto d3 = SUM(h0, r3, h1, r2, h2, r1, h3, r0, h4, s4);
        auto d4 = SUM(h0, r4, h1, r3, h2, r2, h3, r1, h4, r0);
#undef SUM
        auto c = Narrow<26>(d0);
        h0 = __riscv_vand_vx_u32m1(Narrow<0>(d0), mask, vl);
        d1 = __riscv_vwaddu_wv_u64m2(d1, c, vl);
        c = Narrow<26>(d1);
        h1 = __riscv_vand_vx_u32m1(Narrow<0>(d1), mask, vl);
        d2 = __riscv_vwaddu_wv_u64m2(d2, c, vl);
        c = Narrow<26>(d2);
        h2 = __riscv_vand_vx_u32m1(Narrow<0>(d2), mask, vl);
        d3 = __riscv_vwaddu_wv_u64m2(d3, c, vl);
        c = Narrow<26>(d3);
        h3 = __riscv_vand_vx_u32m1(Narrow<0>(d3), mask, vl);
        d4 = __riscv_vwaddu_wv_u64m2(d4, c, vl);
        c = Narrow<26>(d4);
        h4 = __riscv_vand_vx_u32m1(Narrow<0>(d4), mask, vl);
        h0 = __riscv_vadd_vv_u32m1(h0, __riscv_vmul_vx_u32m1(c, 5, vl), vl);
        c = __riscv_vsrl_vx_u32m1(h0, 26, vl);
        h0 = __riscv_vand_vx_u32m1(h0, mask, vl);
        h1 = __riscv_vadd_vv_u32m1(h1, c, vl);
    }
    __riscv_vse32_v_u32m1(h[0], h0, vl);
    __riscv_vse32_v_u32m1(h[1], h1, vl);
    __riscv_vse32_v_u32m1(h[2], h2, vl);
    __riscv_vse32_v_u32m1(h[3], h3, vl);
    __riscv_vse32_v_u32m1(h[4], h4, vl);
}
