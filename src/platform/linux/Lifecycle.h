#pragma once

#include <atomic>
#include <chrono>
#include <csignal>
#include <optional>
#include <string_view>

namespace tailgate::linux_frontend
{

class Lifecycle final
{
public:
    Lifecycle() = delete;

    static void Initialize();
    static void RequestStop() noexcept;
    static void RequestReload() noexcept;
    [[nodiscard]] static bool WaitForChange(std::chrono::milliseconds timeout);

    [[nodiscard]] static bool Stopping() noexcept;
    [[nodiscard]] static bool Reloading() noexcept;
    static void ClearStop() noexcept;
    static void ClearReload() noexcept;

    static void BeginStartup(std::sig_atomic_t daemonPid) noexcept;
    static void EndStartup() noexcept;
    static void InterruptStartup() noexcept;
    [[nodiscard]] static bool StartupInterrupted() noexcept;
    static void NotifyServiceManager(std::string_view state) noexcept;

    // Service-manager supervision, compatible with systemd's sd_notify/sd_watchdog_enabled.
    // Returns the heartbeat period requested through WATCHDOG_USEC (half the configured
    // WatchdogSec, at least one second) or nothing when no watchdog is configured.
    [[nodiscard]] static std::optional<std::chrono::milliseconds> WatchdogInterval() noexcept;
    static void NotifyWatchdog() noexcept;
    static void PublishStatus(std::string_view status) noexcept;

private:
    static std::atomic<std::sig_atomic_t> m_stopRequested;
    static std::atomic<std::sig_atomic_t> m_reloadRequested;
    static std::atomic<std::sig_atomic_t> m_startupInterrupted;
    static std::atomic<std::sig_atomic_t> m_startupDaemonPid;
};

} // namespace tailgate::linux_frontend
