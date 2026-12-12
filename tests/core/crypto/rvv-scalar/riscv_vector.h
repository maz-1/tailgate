#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>

// Only the unmasked e16/m1 operations used by MlKemNttRvv.cpp, with VLEN=128.
// Narrow each result independently: a fused scalar expression would hide lane overflow.
using vint16m1_t = std::array<std::int16_t, 8>;

inline void RequireFullVector(std::size_t vl)
{
    if (vl != vint16m1_t{}.size())
    {
        std::abort();
    }
}

inline vint16m1_t __riscv_vle16_v_i16m1(const std::int16_t* src, std::size_t vl)
{
    RequireFullVector(vl);
    vint16m1_t result;
    std::copy_n(src, vl, result.begin());
    return result;
}

inline void __riscv_vse16_v_i16m1(std::int16_t* dst, vint16m1_t src, std::size_t vl)
{
    RequireFullVector(vl);
    std::copy_n(src.begin(), vl, dst);
}

inline vint16m1_t __riscv_vmul_vx_i16m1(vint16m1_t a, std::int16_t b, std::size_t vl)
{
    RequireFullVector(vl);
    for (auto& lane : a)
    {
        lane = static_cast<std::int16_t>(lane * b);
    }
    return a;
}

inline vint16m1_t __riscv_vmulh_vx_i16m1(vint16m1_t a, std::int16_t b, std::size_t vl)
{
    RequireFullVector(vl);
    for (auto& lane : a)
    {
        lane = static_cast<std::int16_t>((lane * b) >> 16);
    }
    return a;
}

inline vint16m1_t __riscv_vsra_vx_i16m1(vint16m1_t a, unsigned int shift, std::size_t vl)
{
    RequireFullVector(vl);
    for (auto& lane : a)
    {
        lane = static_cast<std::int16_t>(lane >> shift);
    }
    return a;
}

inline vint16m1_t __riscv_vadd_vv_i16m1(vint16m1_t a, vint16m1_t b, std::size_t vl)
{
    RequireFullVector(vl);
    for (std::size_t i = 0; i < vl; ++i)
    {
        a[i] = static_cast<std::int16_t>(a[i] + b[i]);
    }
    return a;
}

inline vint16m1_t __riscv_vsub_vv_i16m1(vint16m1_t a, vint16m1_t b, std::size_t vl)
{
    RequireFullVector(vl);
    for (std::size_t i = 0; i < vl; ++i)
    {
        a[i] = static_cast<std::int16_t>(a[i] - b[i]);
    }
    return a;
}
