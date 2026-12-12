#include <array>
#include <cstdint>
#include <cstdlib>
#include <random>

#include <gtest/gtest.h>

#include "crypto/impl/MlKemNttRvv.h"
#if defined(TAILGATE_TEST_NATIVE_RVV)
#include "crypto/impl/RvvSupport.h"
#endif

namespace
{

constexpr int Q = 3329;
using Polynomial = std::array<std::int16_t, 256>;

int Root(int i, bool inverse)
{
    int reversed = 0;
    for (int bit = 0; bit < 7; ++bit)
    {
        reversed = 2 * reversed + (i & 1);
        i >>= 1;
    }
    const int exponent = 2 * reversed + 1;
    int root = 1;
    for (int j = 0; j < (inverse ? 256 - exponent : exponent); ++j)
    {
        root = (root * 17) % Q;
    }
    return root;
}

// FIPS 203 section 4.3: evaluate the even and odd polynomials directly at the 128 roots.
// This is intentionally quadratic: no butterfly, zeta table or Montgomery reduction is shared
// with either kernel. The inverse uses the transposed matrix of reciprocal powers, scaled by
// 2^16 / 128 because libsodium's inverse returns Montgomery-domain coefficients.
Polynomial Reference(const Polynomial& input, bool inverse)
{
    Polynomial result{};
    for (int i = 0; i < 128; ++i)
    {
        const int root = Root(i, inverse);
        int factor = inverse ? 65536 / 128 : 1;
        for (int j = 0; j < 128; ++j)
        {
            const int src = 2 * (inverse ? i : j);
            const int dst = 2 * (inverse ? j : i);
            for (int k = 0; k < 2; ++k)
            {
                result[dst + k] = static_cast<std::int16_t>((result[dst + k] + factor * input[src + k]) % Q);
            }
            factor = (factor * root) % Q;
        }
    }
    return result;
}

void CheckTransform(void (*transform)(std::int16_t*), bool inverse)
{
    std::mt19937 random(0x203);
    for (int trial = 0; trial < 70; ++trial)
    {
        Polynomial input{};
        switch (trial)
        {
        case 0: break;
        case 1: input.fill(Q - 1); break;
        case 2: input.fill(1 - Q); break;
        case 3: input.front() = 1; break;
        case 4: input.back() = 1; break;
        default:
            for (int i = 0; i < 256; ++i)
            {
                input[i] = trial == 5 ? (i % 2 == 0 ? Q - 1 : 1 - Q)
                                      : static_cast<int>(random() % (2 * Q - 1)) - (Q - 1);
            }
        }
        const auto expected = Reference(input, inverse);
        auto actual = input;
        transform(actual.data());
        for (int i = 0; i < 256; ++i)
        {
            // The optimized kernels use lazy representatives; check both the residue and range.
            ASSERT_LT(std::abs(actual[i]), inverse ? Q : 8 * Q) << "trial=" << trial << " i=" << i;
            ASSERT_EQ((actual[i] - expected[i]) % Q, 0) << "trial=" << trial << " i=" << i;
        }
    }
}

class Given_MlKemNttRvv : public ::testing::Test
{
#if defined(TAILGATE_TEST_NATIVE_RVV)
    void SetUp() override
    {
        const bool available = tailgate::crypto::detail::RvvAvailable();
        ASSERT_EQ(TailgateRvvAvailable() != 0, available);
        if (!available)
        {
            GTEST_SKIP() << "The CPU or OS does not support the selected RVV kernel";
        }
    }
#endif
};

TEST_F(Given_MlKemNttRvv, When_Transforming_Then_MatchesDirectEvaluation)
{
    CheckTransform(TailgateMlKemNttRvv, false);
}

TEST_F(Given_MlKemNttRvv, When_Inverting_Then_MatchesDirectEvaluation)
{
    CheckTransform(TailgateMlKemInvNttRvv, true);
}

} // namespace
