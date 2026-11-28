#include "SshClient.h"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

#include "PeerDialer.h"

namespace tailgate::linux_frontend
{
namespace
{

bool WriteAllFd(int fd, std::span<const std::uint8_t> data, bool isSocket) noexcept
{
    std::size_t offset = 0;
    while (offset < data.size())
    {
        const ssize_t n = isSocket
                              ? send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL)
                              : write(fd, data.data() + offset, data.size() - offset);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
                pollfd pfd{.fd = fd, .events = POLLOUT, .revents = 0};
                if (poll(&pfd, 1, 5000) <= 0)
                {
                    return false;
                }
                continue;
            }
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

class RawTerminalGuard final
{
public:
    explicit RawTerminalGuard(int fd) : m_fd(fd)
    {
        if (m_fd >= 0 && isatty(m_fd) == 1 && tcgetattr(m_fd, &m_saved) == 0)
        {
            termios raw = m_saved;
            cfmakeraw(&raw);
            if (tcsetattr(m_fd, TCSAFLUSH, &raw) == 0)
            {
                m_active = true;
            }
        }
    }

    ~RawTerminalGuard()
    {
        if (m_active)
        {
            (void)tcsetattr(m_fd, TCSAFLUSH, &m_saved);
        }
    }

    RawTerminalGuard(const RawTerminalGuard&) = delete;
    RawTerminalGuard& operator=(const RawTerminalGuard&) = delete;

private:
    int m_fd = -1;
    termios m_saved{};
    bool m_active = false;
};

[[nodiscard]] std::optional<ssh::SshPtySpec> DetectTerminalSize(int fd)
{
    if (fd < 0 || isatty(fd) != 1)
    {
        return std::nullopt;
    }
    ssh::SshPtySpec spec;
    if (const char* term = std::getenv("TERM"); term != nullptr && *term != '\0')
    {
        spec.Term = term;
    }
    winsize ws{};
    if (ioctl(fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0)
    {
        spec.Columns = ws.ws_col;
        spec.Rows = ws.ws_row;
    }
    return spec;
}

} // namespace

int RunSshClientOnFd(int socketFd,
                     int inputFd,
                     int outputFd,
                     int errorFd,
                     const ssh::SshClientOptions& options)
{
    bool writeFailed = false;
    ssh::SshClientSession session(
        options,
        ssh::SshClientCallbacks{
            .OnBanner =
                [&](std::string_view banner)
            {
                const int target = errorFd >= 0 ? errorFd : outputFd;
                if (target >= 0 && !banner.empty())
                {
                    (void)WriteAllFd(
                        target,
                        std::span<const std::uint8_t>(
                            reinterpret_cast<const std::uint8_t*>(banner.data()), banner.size()),
                        false);
                }
            },
            .OnStdout =
                [&](std::span<const std::uint8_t> data)
            {
                if (outputFd >= 0 && !WriteAllFd(outputFd, data, false))
                {
                    writeFailed = true;
                }
            },
            .OnStderr =
                [&](std::span<const std::uint8_t> data)
            {
                const int target = errorFd >= 0 ? errorFd : outputFd;
                if (target >= 0)
                {
                    (void)WriteAllFd(target, data, false);
                }
            },
            .OnExitStatus = {},
            .OnClose = {},
        });

    const std::vector<std::uint8_t> initial = session.Start();
    if (!WriteAllFd(socketFd, initial, true))
    {
        throw std::runtime_error("failed to send initial SSH handshake");
    }

    bool inputOpen = inputFd >= 0;
    std::array<std::uint8_t, 8192> buffer{};
    while (!session.Closed() && !writeFailed)
    {
        std::array<pollfd, 2> fds{};
        nfds_t nfds = 0;
        fds[nfds++] = pollfd{.fd = socketFd, .events = POLLIN, .revents = 0};
        if (inputOpen && session.Ready())
        {
            fds[nfds++] = pollfd{.fd = inputFd, .events = POLLIN, .revents = 0};
        }
        const int ready = poll(fds.data(), nfds, -1);
        if (ready < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            throw std::system_error(errno, std::generic_category());
        }
        for (nfds_t idx = 0; idx < nfds; ++idx)
        {
            if ((fds[idx].revents & (POLLIN | POLLHUP | POLLERR)) == 0)
            {
                continue;
            }
            if (fds[idx].fd == socketFd)
            {
                const ssize_t n = recv(socketFd, buffer.data(), buffer.size(), 0);
                if (n < 0 && errno == EINTR)
                {
                    continue;
                }
                if (n <= 0)
                {
                    session.Close();
                    break;
                }
                (void)session.Feed(
                    std::span<const std::uint8_t>(buffer.data(), static_cast<std::size_t>(n)));
                const std::vector<std::uint8_t> outgoing = session.TakeOutput();
                if (!outgoing.empty() && !WriteAllFd(socketFd, outgoing, true))
                {
                    session.Close();
                    break;
                }
            }
            else if (fds[idx].fd == inputFd)
            {
                const ssize_t n = read(inputFd, buffer.data(), buffer.size());
                if (n < 0 && errno == EINTR)
                {
                    continue;
                }
                if (n <= 0)
                {
                    inputOpen = false;
                    session.SendChannelEof();
                }
                else
                {
                    session.SendChannelData(
                        std::span<const std::uint8_t>(buffer.data(), static_cast<std::size_t>(n)));
                }
                const std::vector<std::uint8_t> outgoing = session.TakeOutput();
                if (!outgoing.empty() && !WriteAllFd(socketFd, outgoing, true))
                {
                    session.Close();
                    break;
                }
            }
        }
    }
    const std::vector<std::uint8_t> trailing = session.TakeOutput();
    if (!trailing.empty())
    {
        (void)WriteAllFd(socketFd, trailing, true);
    }
    if (!session.Error().empty())
    {
        throw std::runtime_error(session.Error());
    }
    return session.ExitCode();
}

int RunSshClient(const tailgate::Status& status, const cli::SshOptions& options)
{
    std::string username = options.Username;
    if (username.empty())
    {
        if (const char* envUser = std::getenv("USER"); envUser != nullptr && *envUser != '\0')
        {
            username = envUser;
        }
        else if (const char* envLog = std::getenv("LOGNAME");
                 envLog != nullptr && *envLog != '\0')
        {
            username = envLog;
        }
        else
        {
            username = "root";
        }
    }

    UniqueFd sock = OpenPeerTcpConnection(status, options.Target, 22, options.Socks5Server);
    ssh::SshClientOptions clientOptions{
        .Username = std::move(username),
        .Command = options.Command,
        .Pty = options.Command.empty() ? DetectTerminalSize(STDIN_FILENO) : std::nullopt,
        .VerifyHostKey = {},
    };
    std::optional<RawTerminalGuard> rawGuard;
    if (clientOptions.Pty)
    {
        rawGuard.emplace(STDIN_FILENO);
    }
    return RunSshClientOnFd(sock.Fd, STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO, clientOptions);
}

} // namespace tailgate::linux_frontend
