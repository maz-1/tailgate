#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <utility>
#include <vector>

namespace tailgate::types::nettype
{

// Reference-counted packet storage backed by a process-wide pool.
//
// A buffer is taken from the pool once and travels through receive, decryption and delivery as
// shared views, so the data plane does not allocate or copy per packet: the socket reads straight
// into pooled storage, GRO segments become views at different offsets, and ciphertext is decrypted
// in place. Storage returns to the pool when the last view goes away.
//
// The reference count is intrusive on purpose. A std::shared_ptr would allocate a control block on
// every send even when the data block itself came from the pool, which is exactly the per-packet
// allocation this class exists to remove.
class PacketBuffer final
{
public:
    // Largest block the pool keeps around; bigger requests are served from the heap and freed.
    static constexpr std::size_t MaximumPooledCapacity = 4096;

    using value_type = std::uint8_t;
    using iterator = const std::uint8_t*;
    using const_iterator = const std::uint8_t*;

    // Opaque shared storage; only defined by the implementation so the pool can hold it.
    struct Storage;

    PacketBuffer() noexcept = default;
    // Convenience for tests and local-service payloads. The data path uses Reserve/CopyFrom
    // explicitly so an accidental allocation is never hidden behind an implicit conversion.
    PacketBuffer(std::initializer_list<std::uint8_t> bytes);
    // Compatibility for callers that still own a vector. Hot paths use Reserve/CopyFrom
    // explicitly so this copy is never accidental.
    PacketBuffer(std::vector<std::uint8_t> bytes);

    PacketBuffer(const PacketBuffer& other) noexcept;
    PacketBuffer(PacketBuffer&& other) noexcept;
    PacketBuffer& operator=(const PacketBuffer& other) noexcept;
    PacketBuffer& operator=(PacketBuffer&& other) noexcept;
    ~PacketBuffer();

    // Acquires storage with at least `capacity` bytes and a zero-length view.
    [[nodiscard]] static PacketBuffer Reserve(std::size_t capacity);

    // Copies `bytes` into pooled storage, for callers that cannot hand over an existing buffer.
    [[nodiscard]] static PacketBuffer CopyFrom(std::span<const std::uint8_t> bytes);

    [[nodiscard]] std::uint8_t* Data() noexcept;
    [[nodiscard]] const std::uint8_t* Data() const noexcept;
    [[nodiscard]] std::size_t Capacity() const noexcept;
    [[nodiscard]] std::size_t Size() const noexcept;
    void Resize(std::size_t size) noexcept;
    [[nodiscard]] bool Empty() const noexcept;
    // True once storage is attached, even for a zero-length view (keepalive frames).
    [[nodiscard]] bool Valid() const noexcept;

    [[nodiscard]] std::span<const std::uint8_t> Bytes() const noexcept;
    [[nodiscard]] std::span<std::uint8_t> MutableBytes() noexcept;
    operator std::span<const std::uint8_t>() const noexcept
    {
        return Bytes();
    }

    // Span-like accessors keep existing byte-oriented call sites and tests readable.
    [[nodiscard]] const std::uint8_t* data() const noexcept
    {
        return Data();
    }
    [[nodiscard]] std::uint8_t* data() noexcept
    {
        return Data();
    }
    [[nodiscard]] std::size_t size() const noexcept
    {
        return Size();
    }
    [[nodiscard]] bool empty() const noexcept
    {
        return Empty();
    }
    [[nodiscard]] std::size_t capacity() const noexcept
    {
        return Capacity();
    }
    [[nodiscard]] const std::uint8_t& operator[](std::size_t index) const noexcept
    {
        return Data()[index];
    }
    [[nodiscard]] std::uint8_t& operator[](std::size_t index) noexcept
    {
        return Data()[index];
    }
    [[nodiscard]] const_iterator begin() const noexcept
    {
        return Data();
    }
    [[nodiscard]] const_iterator end() const noexcept
    {
        return Data() + Size();
    }
    [[nodiscard]] iterator begin() noexcept
    {
        return Data();
    }
    [[nodiscard]] iterator end() noexcept
    {
        return Data() + Size();
    }

    [[nodiscard]] friend bool operator==(const PacketBuffer& left, const PacketBuffer& right) noexcept
    {
        const auto a = left.Bytes();
        const auto b = right.Bytes();
        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
    }
    [[nodiscard]] friend bool operator==(const PacketBuffer& left,
                                        const std::vector<std::uint8_t>& right) noexcept
    {
        const auto a = left.Bytes();
        return a.size() == right.size() && std::equal(a.begin(), a.end(), right.begin());
    }
    [[nodiscard]] friend bool operator==(const std::vector<std::uint8_t>& left,
                                        const PacketBuffer& right) noexcept
    {
        return right == left;
    }

    // Shares the same storage with a narrower view (GRO segments, payloads inside a frame).
    [[nodiscard]] PacketBuffer View(std::size_t offset, std::size_t size) const;
    // Same storage, truncated to `size` bytes from the current start.
    [[nodiscard]] PacketBuffer Head(std::size_t size) const;
    // Transfers the current storage to a narrower view and detaches it from this buffer, so the
    // caller can immediately refill the original slot without mutating the returned packet.
    [[nodiscard]] PacketBuffer TakeHead(std::size_t size);

private:
    PacketBuffer(Storage* storage, std::size_t offset, std::size_t size) noexcept;
    static void Retain(Storage* storage) noexcept;
    static void Release(Storage* storage) noexcept;
    void Reset() noexcept;

    Storage* m_storage = nullptr;
    std::size_t m_offset = 0;
    std::size_t m_size = 0;
};

} // namespace tailgate::types::nettype
