#include <atomic>
#include <cstddef>
#include <memory>
#include <stdexcept>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/base/TaskPool.h>

namespace
{

using tailgate::base::TaskPool;

} // namespace

TEST(Given_TaskPool, When_NoWorkersAreConfigured_Then_TasksRunInlineInOrder)
{
    TaskPool pool(0);
    std::vector<std::size_t> order;

    pool.Run(16,
             [&](std::size_t index)
             {
                 order.push_back(index);
             });

    EXPECT_EQ(pool.Workers(), 0U);
    ASSERT_EQ(order.size(), 16U);
    for (std::size_t index = 0; index < order.size(); ++index)
    {
        EXPECT_EQ(order[index], index);
    }
}

TEST(Given_TaskPool, When_WorkersRunABatch_Then_EveryIndexRunsExactlyOnce)
{
    TaskPool pool(4);
    constexpr std::size_t Count = 64;
    const std::unique_ptr<std::atomic<int>[]> seen(new std::atomic<int>[Count]);

    pool.Run(Count,
             [&](std::size_t index)
             {
                 seen[index].fetch_add(1, std::memory_order_relaxed);
             });
    for (std::size_t index = 0; index < Count; ++index)
    {
        EXPECT_EQ(seen[index].load(std::memory_order_relaxed), 1) << "index=" << index;
    }

    // A second batch must reuse the same threads and reset the per-run state.
    for (std::size_t index = 0; index < Count; ++index)
    {
        seen[index].store(0, std::memory_order_relaxed);
    }
    pool.Run(Count,
             [&](std::size_t index)
             {
                 seen[index].fetch_add(2, std::memory_order_relaxed);
             });
    for (std::size_t index = 0; index < Count; ++index)
    {
        EXPECT_EQ(seen[index].load(std::memory_order_relaxed), 2) << "index=" << index;
    }
}

TEST(Given_TaskPool, When_ABatchIsEmpty_Then_NothingRuns)
{
    TaskPool pool(2);
    std::atomic<int> calls{0};

    pool.Run(0,
             [&](std::size_t)
             {
                 calls.fetch_add(1);
             });

    EXPECT_EQ(calls.load(), 0);
}

TEST(Given_TaskPool, When_ATaskThrows_Then_TheErrorPropagatesAndThePoolStaysUsable)
{
    TaskPool pool(2);
    std::atomic<int> calls{0};

    EXPECT_THROW(pool.Run(8,
                          [&](std::size_t index)
                          {
                              calls.fetch_add(1);
                              if (index == 3)
                              {
                                  throw std::runtime_error("batch failure");
                              }
                          }),
                 std::runtime_error);

    calls.store(0);
    pool.Run(8,
             [&](std::size_t)
             {
                 calls.fetch_add(1);
             });
    EXPECT_EQ(calls.load(), 8);
}
