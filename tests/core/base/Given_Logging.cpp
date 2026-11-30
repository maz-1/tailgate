#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/base/Logger.h>

namespace tailgate::test
{
namespace
{

struct LogEntry
{
    tailgate::base::LogLevel Level = tailgate::base::LogLevel::Trace;
    std::string Component;
    std::string Message;
};

class Given_Logging : public ::testing::Test
{
protected:
    void SetUp() override
    {
        tailgate::base::SetMinimumLogLevel(tailgate::base::LogLevel::Trace);
        tailgate::base::SetLogSink(
            [this](tailgate::base::LogLevel level,
                   const std::string& component,
                   const std::string& message)
            {
                m_entries.push_back(LogEntry{
                    .Level = level,
                    .Component = component,
                    .Message = message,
                });
            });
    }

    void TearDown() override
    {
        tailgate::base::SetLogSink({});
        tailgate::base::SetMinimumLogLevel(tailgate::base::LogLevel::Trace);
    }

    std::vector<LogEntry> m_entries;
};

TEST_F(Given_Logging, When_LoggerLogsFormattedMessage_Then_SinkReceivesComponentAndMessage)
{
    tailgate::base::Logger logger("test-component");

    logger.Log(tailgate::base::LogLevel::Info, "peer {} uses port {}", "example", 41641);

    ASSERT_EQ(m_entries.size(), 1U);
    EXPECT_EQ(m_entries[0].Level, tailgate::base::LogLevel::Info);
    EXPECT_EQ(m_entries[0].Component, "test-component");
    EXPECT_EQ(m_entries[0].Message, "peer example uses port 41641");
}

TEST_F(Given_Logging, When_SeverityHelpersLog_Then_SinkReceivesMatchingLevels)
{
    tailgate::base::Logger logger("test-component");

    logger.LogTrace("trace");
    logger.LogDebug("debug");
    logger.LogInfo("info");
    logger.LogWarning("warning");
    logger.LogError("error");

    std::vector<tailgate::base::LogLevel> expected;
#if TAILGATE_LOG_TRACE
    expected.push_back(tailgate::base::LogLevel::Trace);
#endif
#if TAILGATE_LOG_DEBUG
    expected.push_back(tailgate::base::LogLevel::Debug);
#endif
    expected.push_back(tailgate::base::LogLevel::Info);
    expected.push_back(tailgate::base::LogLevel::Warning);
    expected.push_back(tailgate::base::LogLevel::Error);
    ASSERT_EQ(m_entries.size(), expected.size());
    for (std::size_t i = 0; i < expected.size(); ++i)
    {
        EXPECT_EQ(m_entries[i].Level, expected[i]);
    }
}

TEST_F(Given_Logging, When_MessageIsBelowMinimumLevel_Then_SinkDoesNotReceiveIt)
{
    tailgate::base::Logger logger("test-component");
    tailgate::base::SetMinimumLogLevel(tailgate::base::LogLevel::Warning);

    logger.LogDebug("discarded {}", "message");

    EXPECT_TRUE(m_entries.empty());
}

TEST_F(Given_Logging, When_LevelIsFiltered_Then_FormattingIsSkipped)
{
    tailgate::base::Logger logger("test-component");
    tailgate::base::SetMinimumLogLevel(tailgate::base::LogLevel::Warning);
    // A negative dynamic width throws if formatting is attempted.
    EXPECT_NO_THROW(logger.LogInfo("{:>{}}", "message", -1));
    EXPECT_THROW(logger.LogWarning("{:>{}}", "message", -1), std::format_error);
    EXPECT_TRUE(m_entries.empty());
}

TEST_F(Given_Logging, When_LogLevelsAreConfigured_Then_EnabledReflectsBothFilters)
{
    using tailgate::base::IsLogEnabled;
    using tailgate::base::LogLevel;
    EXPECT_EQ(IsLogEnabled(LogLevel::Trace), TAILGATE_LOG_TRACE != 0);
    EXPECT_EQ(IsLogEnabled(LogLevel::Debug), TAILGATE_LOG_DEBUG != 0);
    tailgate::base::SetMinimumLogLevel(LogLevel::Warning);
    EXPECT_FALSE(IsLogEnabled(LogLevel::Info));
    EXPECT_TRUE(IsLogEnabled(LogLevel::Warning));
}

} // namespace
} // namespace tailgate::test
