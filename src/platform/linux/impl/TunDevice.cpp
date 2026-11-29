#include "TunDevice.h"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <system_error>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <tailgate/wgengine/tstun/Device.h>

namespace tailgate::linux_frontend::impl
{

TunDevice::TunDevice(std::shared_ptr<PacketDescriptorProvider> descriptorProvider,
                     std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> eventRegistry)
    : m_descriptorProvider(std::move(descriptorProvider)),
      m_eventRegistry(std::move(eventRegistry))
{
}

TunDevice::~TunDevice()
{
    Close();
}

bool TunDevice::Open(const tailgate::wgengine::tstun::DeviceOptions& options)
{
    if (m_userspaceMode || m_descriptor.Fd >= 0 || options.ReadinessToken.Value == 0)
    {
        return false;
    }
    if (options.Name == "userspace-networking")
    {
        m_userspaceMode = true;
        return true;
    }
    m_descriptor = m_descriptorProvider->Open(options.Name);
    struct stat status{};
    if (fstat(m_descriptor.Fd, &status) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    m_isSocket = S_ISSOCK(status.st_mode);
    // A borrowed socket can share its file description with a blocking producer.
    // Per-call flags keep this adapter nonblocking without changing that producer.
    if (!m_isSocket)
    {
        const int flags = fcntl(m_descriptor.Fd, F_GETFL, 0);
        if (flags < 0 || fcntl(m_descriptor.Fd, F_SETFL, flags | O_NONBLOCK) != 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
    }
    m_eventHandle =
        m_eventRegistry->Register(m_descriptor.Fd,
                                  tailgate::linux_frontend::event::EventInterest::Readable,
                                  options.ReadinessToken);
    return true;
}

tailgate::wgengine::tstun::DeviceReadResult TunDevice::TryRead(std::size_t maximumPacketSize)
{
    if (m_userspaceMode)
    {
        return {};
    }
    // Read straight into pooled storage: the data plane receives a view, so a frame costs no copy
    // and the block goes back to the pool once the packet has been sent.
    if (!m_readBuffer.Valid() || m_readBuffer.Capacity() < maximumPacketSize)
    {
        m_readBuffer = tailgate::types::nettype::PacketBuffer::Reserve(maximumPacketSize);
    }
    m_readBuffer.Resize(maximumPacketSize);
    const ssize_t size =
        m_isSocket
            ? recv(m_descriptor.Fd, m_readBuffer.Data(), maximumPacketSize, MSG_DONTWAIT | MSG_TRUNC)
            : read(m_descriptor.Fd, m_readBuffer.Data(), maximumPacketSize);
    if (size < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
    {
        return {};
    }
    if (size < 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    if (size == 0)
    {
        return tailgate::wgengine::tstun::DeviceReadResult{
            .Result = tailgate::wgengine::tstun::DeviceIoResult::Closed,
            .Packet = {},
        };
    }
    if (static_cast<std::size_t>(size) > maximumPacketSize)
    {
        throw std::system_error(std::make_error_code(std::errc::message_size));
    }
    return tailgate::wgengine::tstun::DeviceReadResult{
        .Result = tailgate::wgengine::tstun::DeviceIoResult::Complete,
        .Packet = m_readBuffer.TakeHead(static_cast<std::size_t>(size)),
    };
}

tailgate::wgengine::tstun::DeviceIoResult
TunDevice::TryWrite(std::span<const std::uint8_t> packet)
{
    if (m_userspaceMode)
    {
        return tailgate::wgengine::tstun::DeviceIoResult::Complete;
    }
    const ssize_t size =
        m_isSocket
            ? send(m_descriptor.Fd, packet.data(), packet.size(), MSG_DONTWAIT | MSG_NOSIGNAL)
            : write(m_descriptor.Fd, packet.data(), packet.size());
    if (size < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
    {
        return tailgate::wgengine::tstun::DeviceIoResult::WouldBlock;
    }
    if (size < 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    if (size == 0)
    {
        return tailgate::wgengine::tstun::DeviceIoResult::Closed;
    }
    if (static_cast<std::size_t>(size) != packet.size())
    {
        throw std::system_error(std::make_error_code(std::errc::io_error));
    }
    return tailgate::wgengine::tstun::DeviceIoResult::Complete;
}

void TunDevice::SetWriteInterest(bool enabled)
{
    if (m_descriptor.Fd < 0 || m_writeInterest == enabled)
    {
        return;
    }
    const tailgate::linux_frontend::event::EventInterest interest =
        enabled ? tailgate::linux_frontend::event::EventInterest::Readable |
                      tailgate::linux_frontend::event::EventInterest::Writable
                : tailgate::linux_frontend::event::EventInterest::Readable;
    m_eventHandle.Modify(interest);
    m_writeInterest = enabled;
}

void TunDevice::Close() noexcept
{
    m_eventHandle.Reset();
    m_descriptor.Reset();
    m_writeInterest = false;
    m_isSocket = false;
    m_userspaceMode = false;
}

} // namespace tailgate::linux_frontend::impl
