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

} // namespace

struct PacketBuffer::Storage
{
    // Starts at one because the buffer that acquires the storage owns the first reference. A
    // 32-bit counter keeps the hot path free of libatomic's 64-bit lock emulation on 32-bit
    // targets; a packet never has 2^32 live views.
    std::atomic<std::uint32_t> References{1};
    std::uint8_t* Block = nullptr;
    std::size_t Capacity = 0;
};

namespace
{

std::mutex& PoolMutex() noexcept
{
    static std::mutex mutex;
    return mutex;
}

std::vector<PacketBuffer::Storage*>& PooledStorages() noexcept
{
    static std::vector<PacketBuffer::Storage*> storages;
    return storages;
}

} // namespace

PacketBuffer::PacketBuffer(std::initializer_list<std::uint8_t> bytes)
    : PacketBuffer(CopyFrom(std::span<const std::uint8_t>(bytes.begin(), bytes.size())))
{
}

PacketBuffer::PacketBuffer(std::vector<std::uint8_t> bytes)
    : PacketBuffer(CopyFrom(std::span<const std::uint8_t>(bytes)))
{
}

PacketBuffer::PacketBuffer(const PacketBuffer& other) noexcept
    : m_storage(other.m_storage), m_offset(other.m_offset), m_size(other.m_size)
{
    Retain(m_storage);
}

PacketBuffer::PacketBuffer(PacketBuffer&& other) noexcept
    : m_storage(std::exchange(other.m_storage, nullptr)),
      m_offset(std::exchange(other.m_offset, 0)),
      m_size(std::exchange(other.m_size, 0))
{
}

PacketBuffer& PacketBuffer::operator=(const PacketBuffer& other) noexcept
{
    if (this != &other)
    {
        Retain(other.m_storage);
        Release(m_storage);
        m_storage = other.m_storage;
        m_offset = other.m_offset;
        m_size = other.m_size;
    }
    return *this;
}

PacketBuffer& PacketBuffer::operator=(PacketBuffer&& other) noexcept
{
    if (this != &other)
    {
        Release(m_storage);
        m_storage = std::exchange(other.m_storage, nullptr);
        m_offset = std::exchange(other.m_offset, 0);
        m_size = std::exchange(other.m_size, 0);
    }
    return *this;
}

PacketBuffer::~PacketBuffer()
{
    Release(m_storage);
}

PacketBuffer::PacketBuffer(Storage* storage, std::size_t offset, std::size_t size) noexcept
    : m_storage(storage), m_offset(offset), m_size(size)
{
}

void PacketBuffer::Retain(Storage* storage) noexcept
{
    if (storage != nullptr)
    {
        storage->References.fetch_add(1, std::memory_order_relaxed);
    }
}

void PacketBuffer::Release(Storage* storage) noexcept
{
    if (storage == nullptr || storage->References.fetch_sub(1, std::memory_order_acq_rel) != 1)
    {
        return;
    }
    if (storage->Capacity == MaximumPooledCapacity)
    {
        std::lock_guard lock(PoolMutex());
        std::vector<Storage*>& pool = PooledStorages();
        if (pool.size() < MaximumPooledBlocks)
        {
            pool.push_back(storage);
            return;
        }
    }
    delete[] storage->Block;
    delete storage;
}

void PacketBuffer::Reset() noexcept
{
    Release(m_storage);
    m_storage = nullptr;
    m_offset = 0;
    m_size = 0;
}

PacketBuffer PacketBuffer::Reserve(std::size_t capacity)
{
    if (capacity > MaximumPooledCapacity)
    {
        // Buffers larger than a pool block bypass the pool so it only ever holds one block size.
        auto* oversized = new Storage();
        oversized->Block = new std::uint8_t[capacity];
        oversized->Capacity = capacity;
        return PacketBuffer(oversized, 0, 0);
    }
    {
        std::lock_guard lock(PoolMutex());
        std::vector<Storage*>& pool = PooledStorages();
        if (!pool.empty())
        {
            Storage* storage = pool.back();
            pool.pop_back();
            storage->References.store(1, std::memory_order_relaxed);
            return PacketBuffer(storage, 0, 0);
        }
    }
    auto* storage = new Storage();
    storage->Block = new std::uint8_t[MaximumPooledCapacity];
    storage->Capacity = MaximumPooledCapacity;
    return PacketBuffer(storage, 0, 0);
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
    PacketBuffer view(m_storage, m_offset + offset, std::min(size, available));
    Retain(view.m_storage);
    return view;
}

PacketBuffer PacketBuffer::Head(std::size_t size) const
{
    return View(0, size);
}

PacketBuffer PacketBuffer::TakeHead(std::size_t size)
{
    PacketBuffer result = View(0, size);
    Reset();
    return result;
}

} // namespace tailgate::types::nettype
