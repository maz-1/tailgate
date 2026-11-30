#pragma once

#include <chrono>

#include <tailgate/base/TimeProvider.h>

namespace tailgate::linux_frontend
{

// Check for changes every ten seconds and periodically refresh unchanged status.
class StatusSchedule final
{
public:
    using TimePoint = tailgate::base::TimeProvider::TimePoint;

    explicit StatusSchedule(TimePoint now) : m_nextCheck(now + CheckInterval), m_lastSubmission(now)
    {
    }

    [[nodiscard]] bool CheckDue(TimePoint now) const noexcept
    {
        return now >= m_nextCheck;
    }

    [[nodiscard]] bool ShouldSubmit(TimePoint now, bool changed, bool urgent) noexcept
    {
        if (!urgent && !CheckDue(now))
        {
            return false;
        }
        m_nextCheck = now + CheckInterval;
        return urgent || changed || now - m_lastSubmission >= IdleInterval;
    }

    void Submitted(TimePoint now) noexcept
    {
        m_lastSubmission = now;
    }

private:
    static constexpr auto CheckInterval = std::chrono::seconds(10);
    static constexpr auto IdleInterval = std::chrono::seconds(30);
    TimePoint m_nextCheck;
    TimePoint m_lastSubmission;
};

} // namespace tailgate::linux_frontend