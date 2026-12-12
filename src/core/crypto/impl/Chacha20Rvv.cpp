// Four-way vectorised ChaCha20. Each lane holds the same state word from a different block.

#include <cstddef>
#include <cstdint>

#include <riscv_vector.h>

namespace
{

constexpr std::size_t Lanes = 4;
constexpr std::size_t BlockBytes = 64;

inline vuint32m1_t Rotl(vuint32m1_t value, std::uint32_t shift, std::size_t vl)
{
    const vuint32m1_t left = __riscv_vsll_vx_u32m1(value, shift, vl);
    const vuint32m1_t right = __riscv_vsrl_vx_u32m1(value, 32U - shift, vl);
    return __riscv_vor_vv_u32m1(left, right, vl);
}

inline void QuarterRound(vuint32m1_t& a,
                         vuint32m1_t& b,
                         vuint32m1_t& c,
                         vuint32m1_t& d,
                         std::size_t vl)
{
    a = __riscv_vadd_vv_u32m1(a, b, vl);
    d = Rotl(__riscv_vxor_vv_u32m1(d, a, vl), 16, vl);
    c = __riscv_vadd_vv_u32m1(c, d, vl);
    b = Rotl(__riscv_vxor_vv_u32m1(b, c, vl), 12, vl);
    a = __riscv_vadd_vv_u32m1(a, b, vl);
    d = Rotl(__riscv_vxor_vv_u32m1(d, a, vl), 8, vl);
    c = __riscv_vadd_vv_u32m1(c, d, vl);
    b = Rotl(__riscv_vxor_vv_u32m1(b, c, vl), 7, vl);
}

} // namespace

extern "C" std::size_t TailgateRvvVlen32() noexcept
{
    // GCC can fold vsetvlmax_e32m1 into e8/mf4. That has the same VLMAX on
    // RVV 1.0, but the C906 has no fractional LMUL. Probe the actual shape.
    std::size_t lanes;
    asm volatile("vsetvli %0, zero, e32, m1, ta, ma" : "=r"(lanes));
    return lanes;
}

// `state` holds the 16 ChaCha20 words, with state[12] set to the counter of the first block.
extern "C" void TailgateChacha20Rvv(std::uint8_t* output,
                                   const std::uint32_t* state) noexcept
{
    const std::size_t vl = Lanes;
    const vuint32m1_t laneIndex = __riscv_vid_v_u32m1(vl);
    const std::uint32_t counter = state[12];
    const vuint32m1_t counterVector = __riscv_vadd_vx_u32m1(laneIndex, counter, vl);

    vuint32m1_t x0 = __riscv_vmv_v_x_u32m1(state[0], vl);
    vuint32m1_t x1 = __riscv_vmv_v_x_u32m1(state[1], vl);
    vuint32m1_t x2 = __riscv_vmv_v_x_u32m1(state[2], vl);
    vuint32m1_t x3 = __riscv_vmv_v_x_u32m1(state[3], vl);
    vuint32m1_t x4 = __riscv_vmv_v_x_u32m1(state[4], vl);
    vuint32m1_t x5 = __riscv_vmv_v_x_u32m1(state[5], vl);
    vuint32m1_t x6 = __riscv_vmv_v_x_u32m1(state[6], vl);
    vuint32m1_t x7 = __riscv_vmv_v_x_u32m1(state[7], vl);
    vuint32m1_t x8 = __riscv_vmv_v_x_u32m1(state[8], vl);
    vuint32m1_t x9 = __riscv_vmv_v_x_u32m1(state[9], vl);
    vuint32m1_t x10 = __riscv_vmv_v_x_u32m1(state[10], vl);
    vuint32m1_t x11 = __riscv_vmv_v_x_u32m1(state[11], vl);
    vuint32m1_t x12 = counterVector;
    vuint32m1_t x13 = __riscv_vmv_v_x_u32m1(state[13], vl);
    vuint32m1_t x14 = __riscv_vmv_v_x_u32m1(state[14], vl);
    vuint32m1_t x15 = __riscv_vmv_v_x_u32m1(state[15], vl);

    for (int round = 0; round < 10; ++round)
    {
        QuarterRound(x0, x4, x8, x12, vl);
        QuarterRound(x1, x5, x9, x13, vl);
        QuarterRound(x2, x6, x10, x14, vl);
        QuarterRound(x3, x7, x11, x15, vl);
        QuarterRound(x0, x5, x10, x15, vl);
        QuarterRound(x1, x6, x11, x12, vl);
        QuarterRound(x2, x7, x8, x13, vl);
        QuarterRound(x3, x4, x9, x14, vl);
    }

    // Lane L of word W belongs at byte (L * 64) + (W * 4): one strided store per word.
    auto* base = reinterpret_cast<std::uint32_t*>(output);
    __riscv_vsse32_v_u32m1(base + 0, BlockBytes, __riscv_vadd_vx_u32m1(x0, state[0], vl), vl);
    __riscv_vsse32_v_u32m1(base + 1, BlockBytes, __riscv_vadd_vx_u32m1(x1, state[1], vl), vl);
    __riscv_vsse32_v_u32m1(base + 2, BlockBytes, __riscv_vadd_vx_u32m1(x2, state[2], vl), vl);
    __riscv_vsse32_v_u32m1(base + 3, BlockBytes, __riscv_vadd_vx_u32m1(x3, state[3], vl), vl);
    __riscv_vsse32_v_u32m1(base + 4, BlockBytes, __riscv_vadd_vx_u32m1(x4, state[4], vl), vl);
    __riscv_vsse32_v_u32m1(base + 5, BlockBytes, __riscv_vadd_vx_u32m1(x5, state[5], vl), vl);
    __riscv_vsse32_v_u32m1(base + 6, BlockBytes, __riscv_vadd_vx_u32m1(x6, state[6], vl), vl);
    __riscv_vsse32_v_u32m1(base + 7, BlockBytes, __riscv_vadd_vx_u32m1(x7, state[7], vl), vl);
    __riscv_vsse32_v_u32m1(base + 8, BlockBytes, __riscv_vadd_vx_u32m1(x8, state[8], vl), vl);
    __riscv_vsse32_v_u32m1(base + 9, BlockBytes, __riscv_vadd_vx_u32m1(x9, state[9], vl), vl);
    __riscv_vsse32_v_u32m1(base + 10, BlockBytes, __riscv_vadd_vx_u32m1(x10, state[10], vl), vl);
    __riscv_vsse32_v_u32m1(base + 11, BlockBytes, __riscv_vadd_vx_u32m1(x11, state[11], vl), vl);
    __riscv_vsse32_v_u32m1(base + 12, BlockBytes, __riscv_vadd_vv_u32m1(x12, counterVector, vl), vl);
    __riscv_vsse32_v_u32m1(base + 13, BlockBytes, __riscv_vadd_vx_u32m1(x13, state[13], vl), vl);
    __riscv_vsse32_v_u32m1(base + 14, BlockBytes, __riscv_vadd_vx_u32m1(x14, state[14], vl), vl);
    __riscv_vsse32_v_u32m1(base + 15, BlockBytes, __riscv_vadd_vx_u32m1(x15, state[15], vl), vl);
}
