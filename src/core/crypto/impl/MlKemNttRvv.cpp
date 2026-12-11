// ML-KEM-768 forward NTT, 16-bit lanes only: the C906 traps on vwmul, so montgomery_reduce is
// rebuilt from vmul (low half) and vmulh (signed high half). Since t is chosen so that
// (a - t*q) is divisible by 2^16, the low halves cancel and no borrow is needed:
//   result = a_hi - (t*q)_hi
#include <cstddef>
#include <cstdint>
#include <riscv_vector.h>

namespace {
constexpr std::int16_t QInv = -3327;  // 62209 mod 2^16
constexpr std::int16_t Q = 3329;

const std::int16_t Zetas[128] = {
    2285, 2571, 2970, 1812, 1493, 1422, 287,  202,  3158, 622,  1577, 182,  962,  2127, 1855, 1468,
    573,  2004, 264,  383,  2500, 1458, 1727, 3199, 2648, 1017, 732,  608,  1787, 411,  3124, 1758,
    1223, 652,  2777, 1015, 2036, 1491, 3047, 1785, 516,  3321, 3009, 2663, 1711, 2167, 126,  1469,
    2476, 3239, 3058, 830,  107,  1908, 3082, 2378, 2931, 961,  1821, 2604, 448,  2264, 677,  2054,
    2226, 430,  555,  843,  2078, 871,  1550, 105,  422,  587,  177,  3094, 3038, 2869, 1574, 1653,
    3083, 778,  1159, 3182, 2552, 1483, 2727, 1119, 1739, 644,  2457, 349,  418,  329,  3173, 3254,
    817,  1097, 603,  610,  1322, 2044, 1864, 384,  2114, 3193, 1218, 1994, 2455, 220,  2142, 1670,
    2144, 1799, 2051, 794,  1819, 2475, 2459, 478,  3221, 3021, 996,  991,  958,  1869, 1522, 1628,
};

template <int Len>
__attribute__((noinline)) void VectorLayer(std::int16_t* r, const std::int16_t*& zp) noexcept
{
    constexpr std::size_t vl = 8;
    for (int start = 0; start < 256; start += 2 * Len) {
        const std::int16_t zeta = *zp++;
        for (int j = 0; j < Len; j += 8) {
            const vint16m1_t a = __riscv_vle16_v_i16m1(r + start + j + Len, vl);
            const vint16m1_t b = __riscv_vle16_v_i16m1(r + start + j, vl);
            const vint16m1_t lo = __riscv_vmul_vx_i16m1(a, zeta, vl);
            const vint16m1_t hi = __riscv_vmulh_vx_i16m1(a, zeta, vl);
            const vint16m1_t t = __riscv_vmul_vx_i16m1(lo, QInv, vl);
            const vint16m1_t qh = __riscv_vmulh_vx_i16m1(t, Q, vl);
            const vint16m1_t m = __riscv_vsub_vv_i16m1(hi, qh, vl);
            __riscv_vse16_v_i16m1(r + start + j + Len, __riscv_vsub_vv_i16m1(b, m, vl), vl);
            __riscv_vse16_v_i16m1(r + start + j, __riscv_vadd_vv_i16m1(b, m, vl), vl);
        }
    }
}

__attribute__((optimize("no-tree-vectorize"))) void ScalarLayer(std::int16_t* r, const std::int16_t*& zp, int len) noexcept
{
    for (int start = 0; start < 256; start += 2 * len) {
        const std::int16_t zeta = *zp++;
        for (int j = start; j < start + len; j++) {
            const std::int32_t prod = static_cast<std::int32_t>(zeta) * r[j + len];
            std::int16_t       t = static_cast<std::int16_t>(static_cast<std::uint16_t>(prod) * 62209U);
            t = static_cast<std::int16_t>((prod - static_cast<std::int32_t>(t) * 3329) >> 16);
            const std::int16_t b = r[j];
            r[j + len] = static_cast<std::int16_t>(b - t);
            r[j] = static_cast<std::int16_t>(b + t);
        }
    }
}
} // namespace

extern "C" void TailgateMlKemNttRvv(std::int16_t* coeffs) noexcept
{
    const std::int16_t* zp = Zetas + 1;
    VectorLayer<128>(coeffs, zp);
    VectorLayer<64>(coeffs, zp);
    VectorLayer<32>(coeffs, zp);
    VectorLayer<16>(coeffs, zp);
    VectorLayer<8>(coeffs, zp);
    ScalarLayer(coeffs, zp, 4);
    ScalarLayer(coeffs, zp, 2);
}

// ---------------------------------------------------------------------------------------------
// Inverse NTT. barrett_reduce(s) = s - ((s * 20159) >> 26) * q stays inside 16-bit lanes:
// (s * 20159) >> 26 is just the signed high half shifted by 10, and the final product is only
// needed modulo 2^16 because the reduced value fits in int16.
namespace
{

__attribute__((optimize("no-tree-vectorize"))) void InvScalarLayer(std::int16_t* r,
                                                                    const std::int16_t*& zp,
                                                                    int len) noexcept
{
    for (int start = 0; start < 256; start += 2 * len) {
        const std::int16_t zeta = *zp--;
        for (int j = start; j < start + len; j++) {
            const std::int16_t t = r[j];
            const std::int32_t sum = static_cast<std::int32_t>(t) + r[j + len];
            std::int16_t       bt = static_cast<std::int16_t>((sum * 20159) >> 26);
            bt = static_cast<std::int16_t>(sum - static_cast<std::int32_t>(bt) * 3329);
            const std::int32_t prod = static_cast<std::int32_t>(zeta) * (r[j + len] - t);
            std::int16_t       m = static_cast<std::int16_t>(static_cast<std::uint16_t>(prod) * 62209U);
            m = static_cast<std::int16_t>((prod - static_cast<std::int32_t>(m) * 3329) >> 16);
            r[j] = bt;
            r[j + len] = m;
        }
    }
}

template <int Len>
__attribute__((noinline)) void InvVectorLayer(std::int16_t* r, const std::int16_t*& zp) noexcept
{
    constexpr std::size_t vl = 8;
    for (int start = 0; start < 256; start += 2 * Len) {
        const std::int16_t zeta = *zp--;
        for (int j = 0; j < Len; j += 8) {
            const vint16m1_t t = __riscv_vle16_v_i16m1(r + start + j, vl);
            const vint16m1_t u = __riscv_vle16_v_i16m1(r + start + j + Len, vl);
            const vint16m1_t s = __riscv_vadd_vv_i16m1(t, u, vl);
            const vint16m1_t bt =
                __riscv_vsra_vx_i16m1(__riscv_vmulh_vx_i16m1(s, 20159, vl), 10, vl);
            const vint16m1_t b = __riscv_vsub_vv_i16m1(s, __riscv_vmul_vx_i16m1(bt, Q, vl), vl);

            const vint16m1_t d = __riscv_vsub_vv_i16m1(u, t, vl);
            const vint16m1_t lo = __riscv_vmul_vx_i16m1(d, zeta, vl);
            const vint16m1_t hi = __riscv_vmulh_vx_i16m1(d, zeta, vl);
            const vint16m1_t tt = __riscv_vmul_vx_i16m1(lo, QInv, vl);
            const vint16m1_t m = __riscv_vsub_vv_i16m1(hi, __riscv_vmulh_vx_i16m1(tt, Q, vl), vl);

            __riscv_vse16_v_i16m1(r + start + j, b, vl);
            __riscv_vse16_v_i16m1(r + start + j + Len, m, vl);
        }
    }
}

} // namespace

extern "C" void TailgateMlKemInvNttRvv(std::int16_t* coeffs) noexcept
{
    const std::int16_t* zp = Zetas + 127;
    InvScalarLayer(coeffs, zp, 2);
    InvScalarLayer(coeffs, zp, 4);
    InvVectorLayer<8>(coeffs, zp);
    InvVectorLayer<16>(coeffs, zp);
    InvVectorLayer<32>(coeffs, zp);
    InvVectorLayer<64>(coeffs, zp);
    InvVectorLayer<128>(coeffs, zp);

    constexpr std::size_t vl = 8;
    for (int j = 0; j < 256; j += 8) {
        const vint16m1_t a = __riscv_vle16_v_i16m1(coeffs + j, vl);
        const vint16m1_t lo = __riscv_vmul_vx_i16m1(a, 1441, vl);
        const vint16m1_t hi = __riscv_vmulh_vx_i16m1(a, 1441, vl);
        const vint16m1_t tt = __riscv_vmul_vx_i16m1(lo, QInv, vl);
        __riscv_vse16_v_i16m1(coeffs + j,
                              __riscv_vsub_vv_i16m1(hi, __riscv_vmulh_vx_i16m1(tt, Q, vl), vl), vl);
    }
}
