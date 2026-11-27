#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/base/PacketPool.h>

TEST(Given_PacketPool, When_ReleasingBuffer_Then_SubsequentAcquireReusesPooledCapacity)
{
    tailgate::base::PacketPool pool(4, 2048);

    std::vector<std::uint8_t> first = pool.Acquire(128);
    ASSERT_EQ(first.size(), 128U);
    EXPECT_EQ(first.capacity(), 2048U);
    first[0] = 0xAA;
    pool.Release(std::move(first));
    EXPECT_EQ(pool.PooledCount(), 1U);

    std::vector<std::uint8_t> second = pool.Acquire(64);
    EXPECT_EQ(second.size(), 64U);
    EXPECT_EQ(second.capacity(), 2048U);
    EXPECT_EQ(pool.PooledCount(), 0U);
}

TEST(Given_PacketPool, When_PoolIsFullOrBufferOversized_Then_ExcessBuffersAreDropped)
{
    tailgate::base::PacketPool pool(2, 1024);
    EXPECT_EQ(pool.MaxSlots(), 2U);

    std::vector<std::uint8_t> b1 = pool.Acquire(100);
    std::vector<std::uint8_t> b2 = pool.Acquire(100);
    std::vector<std::uint8_t> b3 = pool.Acquire(100);
    pool.Release(std::move(b1));
    pool.Release(std::move(b2));
    pool.Release(std::move(b3));
    EXPECT_EQ(pool.PooledCount(), 2U);

    std::vector<std::uint8_t> oversized(2048, 0);
    ASSERT_GE(oversized.capacity(), 2048U);
    pool.Release(std::move(oversized));
    EXPECT_EQ(pool.PooledCount(), 2U);
}
