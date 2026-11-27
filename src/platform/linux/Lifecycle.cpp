#include "Lifecycle.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <system_error>

#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace tailgate::linux_frontend
{

namespace
{

volatile std::sig_atomic_t WakeDescriptor = -1;

void Wake() noexcept
{
    if (WakeDescriptor < 0)
    {
        return;
    }
    constexpr std::uint64_t Increment = 1;
    const ssize_t ignored = write(WakeDescriptor, &Increment, sizeof(Increment));
    (void)ignored;
}

void DrainWake() noexcept
{
    std::uint64_t value = 0;
    while (read(WakeDescriptor, &value, sizeof(value)) == sizeof(value))
    {
    }
}

} // namespace

// These flags are shared with worker threads as well as asynchronous signal handlers.
static_assert(std::atomic<std::sig_atomic_t>::is_always_lock_free);

std::atomic<std::sig_atomic_t> Lifecycle::m_stopRequested = 0;
std::atomic<std::sig_atomic_t> Lifecycle::m_reloadRequested = 0;
std::atomic<std::sig_atomic_t> Lifecycle::m_startupInterrupted = 0;
std::atomic<std::sig_atomic_t> Lifecycle::m_startupDaemonPid = 0;

void Lifecycle::Initialize()
{
    if (WakeDescriptor >= 0)
    {
        return;
    }
    WakeDescriptor = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (WakeDescriptor < 0)
    {
        throw std::system_error(
            errno, std::generic_category(), "failed to initialize lifecycle wake descriptor");
    }
}

void Lifecycle::RequestStop() noexcept
{
    m_stopRequested = 1;
    Wake();
}

void Lifecycle::RequestReload() noexcept
{
    m_reloadRequested = 1;
    Wake();
}

bool Lifecycle::WaitForChange(std::chrono::milliseconds timeout)
{
    Initialize();
    if (Stopping() || Reloading())
    {
        return false;
    }
    if (timeout <= std::chrono::milliseconds::zero())
    {
        return true;
    }
    DrainWake();
    if (Stopping() || Reloading())
    {
        return false;
    }
    const auto bounded = std::min<std::int64_t>(timeout.count(), std::numeric_limits<int>::max());
    pollfd descriptor{.fd = WakeDescriptor, .events = POLLIN, .revents = 0};
    int result = 0;
    do
    {
        result = poll(&descriptor, 1, static_cast<int>(bounded));
    } while (result < 0 && errno == EINTR && !Stopping() && !Reloading());
    if (result < 0 && errno == EINTR && (Stopping() || Reloading()))
    {
        return false;
    }
    if (result < 0)
    {
        throw std::system_error(errno, std::generic_category(), "lifecycle wait failed");
    }
    if (result > 0)
    {
        DrainWake();
    }
    return !Stopping() && !Reloading();
}

bool Lifecycle::Stopping() noexcept
{
    return m_stopRequested != 0;
}

bool Lifecycle::Reloading() noexcept
{
    return m_reloadRequested != 0;
}

void Lifecycle::ClearStop() noexcept
{
    m_stopRequested = 0;
}

void Lifecycle::ClearReload() noexcept
{
    m_reloadRequested = 0;
}

void Lifecycle::BeginStartup(std::sig_atomic_t daemonPid) noexcept
{
    m_startupInterrupted = 0;
    m_startupDaemonPid = daemonPid;
}

void Lifecycle::EndStartup() noexcept
{
    m_startupDaemonPid = 0;
}

void Lifecycle::InterruptStartup() noexcept
{
    m_startupInterrupted = 1;
    const auto daemonPid = m_startupDaemonPid.load();
    if (daemonPid > 0)
    {
        kill(static_cast<pid_t>(daemonPid), SIGTERM);
    }
}

bool Lifecycle::StartupInterrupted() noexcept
{
    return m_startupInterrupted != 0;
}

void Lifecycle::NotifyServiceManager(std::string_view state) noexcept
{
    const char* socketPath = std::getenv("NOTIFY_SOCKET");
    if (socketPath == nullptr || socketPath[0] == '\0' || state.empty())
    {
        return;
    }
    if (socketPath[0] != '/' && socketPath[0] != '@')
    {
        return;
    }
    const std::size_t length = std::strlen(socketPath);
    sockaddr_un address{};
    if (length >= sizeof(address.sun_path))
    {
        return;
    }
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, socketPath, length);
    if (socketPath[0] == '@')
    {
        address.sun_path[0] = '\0';
    }
    const socklen_t addressLength =
        static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + length +
                               (socketPath[0] == '@' ? 0U : 1U));
    const int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        return;
    }
    (void)sendto(fd,
                 state.data(),
                 state.size(),
                 MSG_NOSIGNAL,
                 reinterpret_cast<const sockaddr*>(&address),
                 addressLength);
    close(fd);
}

} // namespace tailgate::linux_frontend
