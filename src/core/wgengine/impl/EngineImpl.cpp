#include "EngineImpl.h"

#include <algorithm>
#include <iterator>
#include <stdexcept>
#include <utility>

namespace tailgate::wgengine::impl
{

EngineImpl::EngineImpl(tailgate::base::EventLoop& eventLoop,
                       tailgate::wgengine::magicsock::Connection& connection,
                       tailgate::wgengine::tstun::Device& device) noexcept
    : m_eventLoop(eventLoop), m_connection(connection), m_device(device)
{
}

void EngineImpl::Reset() noexcept
{
    m_device.Close();
    m_connection.Close();
    m_eventLoop.DiscardPostedEvents(m_deviceToken);
    m_deviceToken = {};
    m_deviceOpen = false;
    m_pendingPackets.clear();
    m_pendingBytes = 0;
    m_writeWakePending = false;
}

bool EngineImpl::PacketDeviceOpen() const noexcept
{
    return m_deviceOpen;
}

bool EngineImpl::OpenPacketDevice(const tailgate::wgengine::tstun::DeviceOptions& options)
{
    if (m_deviceOpen || options.ReadinessToken.Value == 0)
    {
        return false;
    }
    if (!m_device.Open(options))
    {
        return false;
    }
    m_deviceOpen = true;
    m_deviceToken = options.ReadinessToken;
    m_logger.LogDebug("opened packet device name={}", options.Name);
    return true;
}

PacketWriteResult EngineImpl::WritePacket(std::span<const std::uint8_t> packet)
{
    if (!m_deviceOpen)
    {
        return PacketWriteResult::Unavailable;
    }
    if (!m_pendingPackets.empty())
    {
        return QueuePacket(packet) ? PacketWriteResult::Queued : PacketWriteResult::Dropped;
    }
    const tailgate::wgengine::tstun::DeviceIoResult written = m_device.TryWrite(packet);
    if (written == tailgate::wgengine::tstun::DeviceIoResult::Complete)
    {
        return PacketWriteResult::Written;
    }
    if (written == tailgate::wgengine::tstun::DeviceIoResult::Closed)
    {
        return PacketWriteResult::Unavailable;
    }
    return QueuePacket(packet) ? PacketWriteResult::Queued : PacketWriteResult::Dropped;
}

EngineWaitResult EngineImpl::Wait(std::size_t maximumEvents,
                                  std::size_t maximumDatagramsPerSocket,
                                  std::size_t maximumDatagramSize)
{
    return Process(m_eventLoop.Wait(maximumEvents), maximumDatagramsPerSocket, maximumDatagramSize);
}

EngineWaitResult EngineImpl::Wait(const tailgate::base::WaitToken& waitToken,
                                  std::size_t maximumEvents,
                                  std::size_t maximumDatagramsPerSocket,
                                  std::size_t maximumDatagramSize)
{
    return Process(
        m_eventLoop.Wait(waitToken, maximumEvents), maximumDatagramsPerSocket, maximumDatagramSize);
}

EngineWaitResult EngineImpl::Process(tailgate::base::EventWaitResult ready,
                                     std::size_t maximumDatagramsPerSocket,
                                     std::size_t maximumDatagramSize)
{
    constexpr std::size_t MaximumCompletionEvents = 64;
    auto completions = m_eventLoop.TakePostedEvents(MaximumCompletionEvents);
    for (const auto& completion : completions)
    {
        if (completion.Token == m_deviceToken &&
            tailgate::base::HasReadiness(completion.Readiness, tailgate::base::EventReadiness::Writable))
        {
            m_writeWakePending = false;
        }
    }
    ready.Events.insert(ready.Events.end(), completions.begin(), completions.end());
    EngineWaitResult result{
        .Status = ready.Status,
        .Datagrams = {},
        .Packets = {},
        .Failures = {},
        .PlatformEvents = {},
    };
    std::size_t writeBudget = MaximumWriteBurst;
    for (const tailgate::base::Event& event : ready.Events)
    {
        tailgate::wgengine::magicsock::Connection::EventResult processed =
            m_connection.ProcessEvent(event, maximumDatagramsPerSocket, maximumDatagramSize);
        if (!processed.Handled)
        {
            if (!ProcessDevice(
                    event, maximumDatagramsPerSocket, maximumDatagramSize, writeBudget, result))
            {
                result.PlatformEvents.push_back(event);
            }
            continue;
        }
        result.Datagrams.insert(result.Datagrams.end(),
                                std::make_move_iterator(processed.Datagrams.begin()),
                                std::make_move_iterator(processed.Datagrams.end()));
        if (processed.Status != tailgate::wgengine::magicsock::Connection::EventStatus::Ready)
        {
            result.Failures.push_back(EngineEventFailure{
                .Status = processed.Status,
            });
        }
    }
    return result;
}

bool EngineImpl::QueuePacket(std::span<const std::uint8_t> packet)
{
    while (!m_pendingPackets.empty() && (m_pendingPackets.size() >= MaximumPendingPackets ||
                                         m_pendingBytes + packet.size() > MaximumPendingBytes))
    {
        m_pendingBytes -= m_pendingPackets.front().size();
        m_pendingPackets.pop_front();
        m_logger.LogWarning("packet-device queue limit reached; dropping oldest packet");
    }
    if (packet.size() > MaximumPendingBytes)
    {
        m_logger.LogWarning("packet exceeds packet-device queue limit; dropping packet");
        return false;
    }
    m_pendingBytes += packet.size();
    // Only the would-block path materialises a copy; the steady state writes straight to the device.
    m_pendingPackets.emplace_back(packet.begin(), packet.end());
    m_device.SetWriteInterest(true);
    // Do not rely solely on EPOLL_CTL_MOD taking effect before the next wait. Posting a synthetic
    // Writable event guarantees the queue is reconsidered even if interest bookkeeping is stale.
    RequestWriteWake();
    m_logger.LogDebug("packet-device queued bytes={} pending={} wake=writable",
                      packet.size(),
                      m_pendingPackets.size());
    return true;
}

void EngineImpl::RequestWriteWake()
{
    if (!m_writeWakePending)
    {
        m_writeWakePending = true;
        m_eventLoop.Post(
            tailgate::base::Event{.Token = m_deviceToken,
                                  .Readiness = tailgate::base::EventReadiness::Writable});
    }
}

tailgate::wgengine::tstun::DeviceIoResult EngineImpl::FlushPackets(std::size_t& budget)
{
    while (!m_pendingPackets.empty() && budget != 0)
    {
        const tailgate::wgengine::tstun::DeviceIoResult written =
            m_device.TryWrite(m_pendingPackets.front());
        if (written != tailgate::wgengine::tstun::DeviceIoResult::Complete)
        {
            m_logger.LogTrace("packet-device flush status={} pending={} bytes={}",
                              written == tailgate::wgengine::tstun::DeviceIoResult::WouldBlock
                                  ? "would-block"
                                  : "closed",
                              m_pendingPackets.size(),
                              m_pendingBytes);
            return written;
        }
        m_pendingBytes -= m_pendingPackets.front().size();
        m_pendingPackets.pop_front();
        --budget;
    }
    if (!m_pendingPackets.empty())
    {
        // Continue on the next event-loop pass, leaving room for other ready events.
        RequestWriteWake();
        return tailgate::wgengine::tstun::DeviceIoResult::Complete;
    }
    m_device.SetWriteInterest(false);
    m_logger.LogTrace("packet-device flush complete pending={} bytes={}",
                      m_pendingPackets.size(),
                      m_pendingBytes);
    return tailgate::wgengine::tstun::DeviceIoResult::Complete;
}

bool EngineImpl::ProcessDevice(const tailgate::base::Event& event,
                               std::size_t maximumPackets,
                               std::size_t maximumPacketSize,
                               std::size_t& writeBudget,
                               EngineWaitResult& result)
{
    if (!m_deviceOpen || event.Token != m_deviceToken)
    {
        return false;
    }
    if (tailgate::base::HasReadiness(event.Readiness, tailgate::base::EventReadiness::Error))
    {
        throw std::runtime_error("packet device reported an I/O error");
    }
    if (tailgate::base::HasReadiness(event.Readiness, tailgate::base::EventReadiness::Closed))
    {
        throw std::runtime_error("packet device closed");
    }
    if (tailgate::base::HasReadiness(event.Readiness, tailgate::base::EventReadiness::Writable) &&
        writeBudget != 0 &&
        FlushPackets(writeBudget) == tailgate::wgengine::tstun::DeviceIoResult::Closed)
    {
        throw std::runtime_error("packet device closed during write");
    }
    if (!tailgate::base::HasReadiness(event.Readiness, tailgate::base::EventReadiness::Readable))
    {
        return true;
    }
    for (std::size_t index = 0; index < maximumPackets; ++index)
    {
        tailgate::wgengine::tstun::DeviceReadResult packet = m_device.TryRead(maximumPacketSize);
        if (packet.Result == tailgate::wgengine::tstun::DeviceIoResult::WouldBlock)
        {
            break;
        }
        if (packet.Result == tailgate::wgengine::tstun::DeviceIoResult::Closed)
        {
            throw std::runtime_error("packet device closed during read");
        }
        result.Packets.push_back(std::move(packet.Packet));
    }
    return true;
}

void EngineImpl::Wake() noexcept
{
    m_eventLoop.Wake();
}

} // namespace tailgate::wgengine::impl
