#include <chrono>

#include <gtest/gtest.h>

#include "StatusSchedule.h"

using namespace std::chrono_literals;
using tailgate::linux_frontend::StatusSchedule;

TEST(Given_StatusSchedule, When_StatusIsUnchanged_Then_RefreshesEveryThirtySeconds)
{
    const StatusSchedule::TimePoint start{};
    StatusSchedule schedule(start);
    EXPECT_FALSE(schedule.ShouldSubmit(start + 10s, false, false));
    EXPECT_FALSE(schedule.ShouldSubmit(start + 20s, false, false));
    EXPECT_TRUE(schedule.ShouldSubmit(start + 30s, false, false));
    schedule.Submitted(start + 30s);
    EXPECT_FALSE(schedule.ShouldSubmit(start + 40s, false, false));
}

TEST(Given_StatusSchedule, When_StatusChangesOrPathChanges_Then_PublishesPromptly)
{
    const StatusSchedule::TimePoint start{};
    StatusSchedule schedule(start);
    EXPECT_FALSE(schedule.ShouldSubmit(start + 9s, true, false));
    EXPECT_TRUE(schedule.ShouldSubmit(start + 10s, true, false));
    schedule.Submitted(start + 10s);
    EXPECT_TRUE(schedule.ShouldSubmit(start + 11s, false, true));
    schedule.Submitted(start + 11s);
    EXPECT_FALSE(schedule.ShouldSubmit(start + 20s, true, false));
    EXPECT_TRUE(schedule.ShouldSubmit(start + 21s, true, false));
}