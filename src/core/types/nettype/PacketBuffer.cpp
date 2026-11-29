#include <tailgate/types/nettype/PacketBuffer.h>

#include <algorithm>
#include <mutex>
#include <utility>
#include <vector>

namespace tailgate::types::nettype
{
namespace
{

// The pool keeps at most TAILGATE_PACKET_POOL_SLOTS blocks of MaximumPooledCapacity bytes, matching
// the TUN read budget the old PacketPool used. Reachable from several threads (the session worker
// and the platform event loop), so it is mutex protected; the critical section is a vector
// push/pop of a pointer.
constexpr std::size_t MaximumPooledBlocks = TAILGATE_PACKET_POOL_SLOTS;

std::mutex& PoolMutex() noexcept
{
    static std::mutex mutex;
    return mutex;
}

std::vector<std::uint8_t*>& PooledBlocks() noexcept
{
    static std::vector<std::uint8_t*> blocks;
    return blocks;
}

std::uint8_t* AcquireBlock(std::size_t capacity)
{
    if (capacity == PacketBuffer::MaximumPooledCapacity)
    {
        std::lock_guard lock(PoolMutex());
        std::vector<std::uint8_t*>& pool = PooledBlocks();
        if (!pool.empty())
        {
            std::uint8_t* block = pool.back();
            pool.pop_back();
            return block;
        }
    }
    // `new std::uint8_t[n]` leaves trivial elements uninitialised, which is what a receive buffer
    // wants: any zero-fill here would cost as much as the copy it replaces.
    return new std::uint8_t[capacity];
}

void ReleaseBlock(std::uint8_t* block, std::size_t capacity) noexcept
{
    if (block == nullptr)
    {
        return;
    }
    if (capacity == PacketBuffer::MaximumPooledCapacity)
    {
        std::lock_guard lock(PoolMutex());
        std::vector<std::uint8_t*>& pool = PooledBlocks();
        if (pool.size() < MaximumPooledBlocks)
        {
            pool.push_back(block);
            return;
        }
    }
    delete[] block;
}

} // namespace

struct PacketBuffer::Storage
{
    Storage(std::uint8_t* block, std::size_t capacity) noexcept : Block(block), Capacity(capacity)
    {
    }

    ~Storage()
    {
        ReleaseBlock(Block, Capacity);
    }

    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;

    std::uint8_t* Block = nullptr;
    std::size_t Capacity = 0;
};

PacketBuffer::PacketBuffer(std::shared_ptr<Storage> storage,
                           std::size_t offset,
                           std::size_t size) noexcept
    : m_storage(std::move(storage)), m_offset(offset), m_size(size)
{
}

PacketBuffer::PacketBuffer(std::initializer_list<std::uint8_t> bytes)
    : PacketBuffer(CopyFrom(std::span<const std::uint8_t>(bytes.begin(), bytes.size())))
{
}

PacketBuffer::PacketBuffer(std::vector<std::uint8_t> bytes)
    : PacketBuffer(CopyFrom(std::span<const std::uint8_t>(bytes)))
{
}

PacketBuffer PacketBuffer::Reserve(std::size_t capacity)
{
    const std::size_t blockSize = std::max(capacity, MaximumPooledCapacity);
    return PacketBuffer(std::make_shared<Storage>(AcquireBlock(blockSize), blockSize), 0, 0);
}

PacketBuffer PacketBuffer::CopyFrom(std::span<const std::uint8_t> bytes)
{
    PacketBuffer buffer = Reserve(bytes.size());
    std::copy(bytes.begin(), bytes.end(), buffer.Data());
    buffer.Resize(bytes.size());
    return buffer;
}

std::uint8_t* PacketBuffer::Data() noexcept
{
    return m_storage == nullptr ? nullptr : m_storage->Block + m_offset;
}

const std::uint8_t* PacketBuffer::Data() const noexcept
{
    return m_storage == nullptr ? nullptr : m_storage->Block + m_offset;
}

std::size_t PacketBuffer::Capacity() const noexcept
{
    if (m_storage == nullptr)
    {
        return 0;
    }
    return m_storage->Capacity - m_offset;
}

std::size_t PacketBuffer::Size() const noexcept
{
    return m_size;
}

void PacketBuffer::Resize(std::size_t size) noexcept
{
    m_size = std::min(size, Capacity());
}

bool PacketBuffer::Empty() const noexcept
{
    return m_size == 0;
}

bool PacketBuffer::Valid() const noexcept
{
    return m_storage != nullptr;
}

std::span<const std::uint8_t> PacketBuffer::Bytes() const noexcept
{
    return m_storage == nullptr ? std::span<const std::uint8_t>{}
                                : std::span<const std::uint8_t>(Data(), m_size);
}

std::span<std::uint8_t> PacketBuffer::MutableBytes() noexcept
{
    return m_storage == nullptr ? std::span<std::uint8_t>{}
                                : std::span<std::uint8_t>(Data(), m_size);
}

PacketBuffer PacketBuffer::View(std::size_t offset, std::size_t size) const
{
    if (m_storage == nullptr)
    {
        return {};
    }
    const std::size_t available = m_size > offset ? m_size - offset : 0;
    return PacketBuffer(m_storage, m_offset + offset, std::min(size, available));
}

PacketBuffer PacketBuffer::Head(std::size_t size) const
{
    return View(0, size);
}

PacketBuffer PacketBuffer::TakeHead(std::size_t size)
{
    PacketBuffer result = Head(size);
    m_storage.reset();
    m_offset = 0;
    m_size = 0;
    return result;
}

} // namespace tailgate::types::nettype
