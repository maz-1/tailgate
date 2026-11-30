#include <gtest/gtest.h>

#include "crypto/impl/RvvSupport.h"

using tailgate::crypto::detail::RvvCpuFeatures;
using tailgate::crypto::detail::RvvCpuSupports;

TEST(RvvSupport, SelectsTheCompatibleInstructionEncoding)
{
    const RvvCpuFeatures standard{true, true, true, false, false};
    const RvvCpuFeatures vendor{false, true, false, true, true};
    const RvvCpuFeatures legacy{true, false, false, false, false};
    const RvvCpuFeatures scalar{false, true, false, false, false};
    const RvvCpuFeatures other{true, true, false, true, false};

    EXPECT_TRUE(RvvCpuSupports(standard, false));
    EXPECT_FALSE(RvvCpuSupports(standard, true));
    EXPECT_FALSE(RvvCpuSupports(vendor, false));
    EXPECT_TRUE(RvvCpuSupports(vendor, true));
    EXPECT_FALSE(RvvCpuSupports(legacy, false));
    EXPECT_TRUE(RvvCpuSupports(legacy, true));
    EXPECT_FALSE(RvvCpuSupports(scalar, false));
    EXPECT_FALSE(RvvCpuSupports(scalar, true));
    EXPECT_FALSE(RvvCpuSupports(other, true));
}
