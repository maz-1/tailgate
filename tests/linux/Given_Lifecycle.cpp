#include <chrono>
#include <cstdlib>
#include <cstring>
#include <future>
#include <optional>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

#include <gtest/gtest.h>

#include "Lifecycle.h"

#include "LinuxTestEnvironment.h"

namespace
{

class ScopedEnvironmentVariable final
{
public:
    ScopedEnvironmentVariable(std::string name, const std::string& value) : m_name(std::move(name))
    {
        if (const char* previous = std::getenv(m_name.c_str()))
        {
            m_previous = previous;
        }
        (void)setenv(m_name.c_str(), value.c_str(), 1);
    }

    ~ScopedEnvironmentVariable()
    {
        if (m_previous)
        {
            (void)setenv(m_name.c_str(), m_previous->c_str(), 1);
        }
        else
        {
            (void)unsetenv(m_name.c_str());
        }
    }

    ScopedEnvironmentVariable(const ScopedEnvironmentVariable&) = delete;
    ScopedEnvironmentVariable& operator=(const ScopedEnvironmentVariable&) = delete;

private:
    std::string m_name;
    std::optional<std::string> m_previous;
};

std::optional<std::string> ReceiveNotification(int descriptor)
{
    pollfd readiness{.fd = descriptor, .events = POLLIN, .revents = 0};
    if (poll(&readiness, 1, 1000) <= 0)
    {
        return std::nullopt;
    }
    char buffer[1024]{};
    const ssize_t received = recv(descriptor, buffer, sizeof(buffer) - 1, 0);
    if (received <= 0)
    {
        return std::nullopt;
    }
    return std::string(buffer, static_cast<std::size_t>(received));
}

} // namespace

TEST(Given_Lifecycle, When_StopIsRequestedDuringWait_Then_WaitCompletesPromptly)
{
    tailgate::linux_frontend::Lifecycle::ClearStop();
    tailgate::linux_frontend::Lifecycle::ClearReload();
    tailgate::linux_frontend::Lifecycle::Initialize();
    std::promise<void> entered;
    std::promise<bool> completed;
    std::future<void> enteredFuture = entered.get_future();
    std::future<bool> completedFuture = completed.get_future();
    std::jthread waiter(
        [&]()
        {
            entered.set_value();
            completed.set_value(
                tailgate::linux_frontend::Lifecycle::WaitForChange(std::chrono::seconds(2)));
        });
    enteredFuture.wait();

    tailgate::linux_frontend::Lifecycle::RequestStop();
    const std::future_status status = completedFuture.wait_for(std::chrono::seconds(1));
    const bool retry = status == std::future_status::ready ? completedFuture.get() : true;
    tailgate::linux_frontend::Lifecycle::ClearStop();

    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_FALSE(retry);
}

TEST(Given_Lifecycle, When_ReloadIsRequestedDuringWait_Then_WaitCompletesPromptly)
{
    tailgate::linux_frontend::Lifecycle::ClearStop();
    tailgate::linux_frontend::Lifecycle::ClearReload();
    tailgate::linux_frontend::Lifecycle::Initialize();
    std::promise<void> entered;
    std::promise<bool> completed;
    std::future<void> enteredFuture = entered.get_future();
    std::future<bool> completedFuture = completed.get_future();
    std::jthread waiter(
        [&]()
        {
            entered.set_value();
            completed.set_value(
                tailgate::linux_frontend::Lifecycle::WaitForChange(std::chrono::seconds(2)));
        });
    enteredFuture.wait();

    tailgate::linux_frontend::Lifecycle::RequestReload();
    const std::future_status status = completedFuture.wait_for(std::chrono::seconds(1));
    const bool retry = status == std::future_status::ready ? completedFuture.get() : true;
    tailgate::linux_frontend::Lifecycle::ClearReload();

    EXPECT_EQ(status, std::future_status::ready);
    EXPECT_FALSE(retry);
}

TEST(Given_Lifecycle, When_WatchdogUsecConfigured_Then_HeartbeatIsHalfTheWatchdogPeriod)
{
    tailgate::test::LinuxTestHome home("lifecycle-watchdog");
    const ScopedEnvironmentVariable notifySocket("NOTIFY_SOCKET",
                                                 (home.Path() / "notify.sock").string());
    const ScopedEnvironmentVariable watchdogUsec("WATCHDOG_USEC", "60000000");
    const ScopedEnvironmentVariable watchdogPid("WATCHDOG_PID", std::to_string(getpid()));

    const auto interval = tailgate::linux_frontend::Lifecycle::WatchdogInterval();

    ASSERT_TRUE(interval.has_value());
    EXPECT_EQ(*interval, std::chrono::seconds(30));
}

TEST(Given_Lifecycle, When_WatchdogIntervalIsShorterThanOneSecond_Then_HeartbeatIsClamped)
{
    tailgate::test::LinuxTestHome home("lifecycle-watchdog-floor");
    const ScopedEnvironmentVariable notifySocket("NOTIFY_SOCKET",
                                                 (home.Path() / "notify.sock").string());
    const ScopedEnvironmentVariable watchdogUsec("WATCHDOG_USEC", "1000");

    const auto interval = tailgate::linux_frontend::Lifecycle::WatchdogInterval();

    ASSERT_TRUE(interval.has_value());
    EXPECT_EQ(*interval, std::chrono::seconds(1));
}

TEST(Given_Lifecycle, When_WatchdogBelongsToAnotherProcess_Then_HeartbeatIsDisabled)
{
    tailgate::test::LinuxTestHome home("lifecycle-watchdog-pid");
    const ScopedEnvironmentVariable notifySocket("NOTIFY_SOCKET",
                                                 (home.Path() / "notify.sock").string());
    const ScopedEnvironmentVariable watchdogUsec("WATCHDOG_USEC", "60000000");
    const ScopedEnvironmentVariable watchdogPid("WATCHDOG_PID", "2147483646");

    EXPECT_FALSE(tailgate::linux_frontend::Lifecycle::WatchdogInterval().has_value());
}

TEST(Given_Lifecycle, When_NoWatchdogUsecIsConfigured_Then_HeartbeatIsDisabled)
{
    tailgate::test::LinuxTestHome home("lifecycle-watchdog-absent");
    const ScopedEnvironmentVariable notifySocket("NOTIFY_SOCKET",
                                                 (home.Path() / "notify.sock").string());

    EXPECT_FALSE(tailgate::linux_frontend::Lifecycle::WatchdogInterval().has_value());
}

TEST(Given_Lifecycle, When_ServiceManagerSocketConfigured_Then_WatchdogAndStatusAreDelivered)
{
    tailgate::test::LinuxTestHome home("lifecycle-notify");
    const std::string socketPath = (home.Path() / "notify.sock").string();
    const int server = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(server, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    ASSERT_LT(socketPath.size(), sizeof(address.sun_path));
    std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
    ASSERT_EQ(bind(server, reinterpret_cast<const sockaddr*>(&address), sizeof(address)), 0);

    {
        const ScopedEnvironmentVariable notifySocket("NOTIFY_SOCKET", socketPath);
        tailgate::linux_frontend::Lifecycle::NotifyWatchdog();
        tailgate::linux_frontend::Lifecycle::PublishStatus("Running: peer\nsecond line");
        tailgate::linux_frontend::Lifecycle::PublishStatus("");

        const auto heartbeat = ReceiveNotification(server);
        const auto status = ReceiveNotification(server);
        const auto empty = ReceiveNotification(server);

        ASSERT_TRUE(heartbeat.has_value());
        ASSERT_TRUE(status.has_value());
        EXPECT_EQ(*heartbeat, "WATCHDOG=1\n");
        EXPECT_EQ(*status, "STATUS=Running: peer second line\n");
        EXPECT_FALSE(empty.has_value()) << "empty status must not be published";
    }
    close(server);
}
