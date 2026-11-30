#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <new>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/crypto/Crypto.h>
#include <tailgate/net/Ipv4Address.h>
#include <tailgate/net/packet/IpPrefix.h>
#include <tailgate/net/packet/Ipv4.h>
#include <tailgate/types/nettype/PacketBuffer.h>
#include <tailgate/wgengine/wireguard/Router.h>

namespace
{

using tailgate::wgengine::wireguard::WireGuardRouter;

std::atomic<bool> CountAllocations{false};
std::atomic<std::size_t> Allocations{0};

tailgate::types::netmap::PeerConfig Peer(const tailgate::crypto::Bytes32& privateKey,
                                         const std::string& address)
{
    const auto publicKey = tailgate::crypto::X25519PublicFromPrivate(privateKey);
    tailgate::types::netmap::PeerConfig result;
    result.Address(address);
    result.Addresses({address});
    result.Key("nodekey:" + tailgate::crypto::BytesToHex(publicKey.data(), publicKey.size()));
    result.AllowedPrefixes({tailgate::net::packet::Ipv4Prefix(
        tailgate::net::Ipv4Address::Parse(address).HostOrder(), 32)});
    return result;
}

std::vector<std::uint8_t> Packet(std::uint8_t tag)
{
    return tailgate::net::packet::Ipv4Packet::Build(
        tailgate::net::Ipv4Address::Parse("100.64.0.1").HostOrder(),
        tailgate::net::Ipv4Address::Parse("100.64.0.2").HostOrder(),
        1,
        {tag, tag, tag, tag});
}

// Completes a handshake between two routers.
bool Establish(WireGuardRouter& first, WireGuardRouter& second)
{
    const auto initiation = first.Send(Packet(0));
    if (initiation.empty())
    {
        return false;
    }
    const auto response = second.Receive(initiation.front().Payload);
    if (response.Outbound.empty())
    {
        return false;
    }
    const auto completion = first.Receive(response.Outbound.front().Payload);
    if (completion.Outbound.empty())
    {
        return false;
    }
    const auto confirmation = second.Receive(completion.Outbound.front().Payload);
    return confirmation.Accepted;
}

} // namespace

void* operator new(std::size_t size)
{
    if (CountAllocations.load(std::memory_order_relaxed))
    {
        Allocations.fetch_add(1, std::memory_order_relaxed);
    }
    void* const memory = std::malloc(size == 0 ? 1 : size);
    if (memory == nullptr)
    {
        throw std::bad_alloc();
    }
    return memory;
}

void* operator new[](std::size_t size)
{
    return ::operator new(size);
}

void* operator new(std::size_t size, const std::nothrow_t&) noexcept
{
    try
    {
        return ::operator new(size);
    }
    catch (...)
    {
        return nullptr;
    }
}

void* operator new[](std::size_t size, const std::nothrow_t& tag) noexcept
{
    return ::operator new(size, tag);
}

void operator delete(void* memory, const std::nothrow_t&) noexcept
{
    std::free(memory);
}

void operator delete[](void* memory, const std::nothrow_t&) noexcept
{
    std::free(memory);
}

void operator delete(void* memory) noexcept
{
    std::free(memory);
}

void operator delete[](void* memory) noexcept
{
    std::free(memory);
}

void operator delete(void* memory, std::size_t) noexcept
{
    std::free(memory);
}

void operator delete[](void* memory, std::size_t) noexcept
{
    std::free(memory);
}

TEST(Given_WireGuardTxPath, When_TransportFrameIsEncrypted_Then_ItComesFromPooledStorage)
{
    tailgate::crypto::Bytes32 firstPrivate{};
    firstPrivate[1] = 1;
    tailgate::crypto::Bytes32 secondPrivate{};
    secondPrivate[1] = 2;
    WireGuardRouter first(firstPrivate, {Peer(secondPrivate, "100.64.0.2")});
    WireGuardRouter second(secondPrivate, {Peer(firstPrivate, "100.64.0.1")});
    ASSERT_TRUE(Establish(first, second));

    const auto outbound = first.Send(Packet(7));

    ASSERT_EQ(outbound.size(), 1U);
    EXPECT_TRUE(outbound.front().Payload.Valid());
    EXPECT_GE(outbound.front().Payload.Capacity(),
              tailgate::types::nettype::PacketBuffer::MaximumPooledCapacity);
}

TEST(Given_WireGuardTxPath, When_FramesAreReleased_Then_TheNextSendReusesTheBlock)
{
    tailgate::crypto::Bytes32 firstPrivate{};
    firstPrivate[1] = 3;
    tailgate::crypto::Bytes32 secondPrivate{};
    secondPrivate[1] = 4;
    WireGuardRouter first(firstPrivate, {Peer(secondPrivate, "100.64.0.2")});
    WireGuardRouter second(secondPrivate, {Peer(firstPrivate, "100.64.0.1")});
    ASSERT_TRUE(Establish(first, second));

    const std::uint8_t* address = nullptr;
    {
        const auto outbound = first.Send(Packet(1));
        ASSERT_EQ(outbound.size(), 1U);
        address = outbound.front().Payload.Data();
    }
    const auto reused = first.Send(Packet(2));

    ASSERT_EQ(reused.size(), 1U);
    EXPECT_EQ(reused.front().Payload.Data(), address);
}

TEST(Given_WireGuardTxPath, When_SendingSteadyState_Then_NoHeapAllocationHappens)
{
#if !TAILGATE_EMBEDDED_FASTPATH
    GTEST_SKIP() << "the reference routing view rebuilds per packet; the fast path caches it";
#else
    tailgate::crypto::Bytes32 firstPrivate{};
    firstPrivate[1] = 5;
    tailgate::crypto::Bytes32 secondPrivate{};
    secondPrivate[1] = 6;
    WireGuardRouter first(firstPrivate, {Peer(secondPrivate, "100.64.0.2")});
    WireGuardRouter second(secondPrivate, {Peer(firstPrivate, "100.64.0.1")});
    ASSERT_TRUE(Establish(first, second));

    const std::vector<std::uint8_t> plaintext = Packet(9);
    std::vector<WireGuardRouter::TransportPacket> outbound;
    outbound.reserve(2);
    // Warm up the packet pool and the router scratch state.
    first.Send(plaintext, outbound);
    outbound.clear();

    Allocations.store(0);
    CountAllocations.store(true);
    for (int index = 0; index < 256; ++index)
    {
        first.Send(plaintext, outbound);
        outbound.clear();
    }
    CountAllocations.store(false);

    EXPECT_EQ(Allocations.load(), 0U);
#endif
}

TEST(Given_WireGuardTxPath,
     When_QueuedFramesAreFlushedOnABatchPool_Then_PeerReceivesEveryPacketInOrder)
{
    tailgate::crypto::Bytes32 firstPrivate{};
    firstPrivate[1] = 7;
    tailgate::crypto::Bytes32 secondPrivate{};
    secondPrivate[1] = 8;
    // Four workers exercise the parallel batch; a batch of one frame stays inline.
    WireGuardRouter first(
        firstPrivate, {Peer(secondPrivate, "100.64.0.2")}, {}, 4);
    WireGuardRouter second(secondPrivate, {Peer(firstPrivate, "100.64.0.1")});
    const auto firstPublic = tailgate::crypto::X25519PublicFromPrivate(firstPrivate);

    // The first send has no session yet, so it queues its packet and returns the initiation.
    const auto initiation = first.Send(Packet(1));
    ASSERT_EQ(initiation.size(), 1U);
    std::vector<std::vector<std::uint8_t>> queuedPlaintext{Packet(1)};
    for (std::uint8_t tag = 2; tag <= 4; ++tag)
    {
        queuedPlaintext.push_back(Packet(tag));
        (void)first.Send(queuedPlaintext.back());
    }
    const auto response = second.Receive(initiation.front().Payload);
    ASSERT_EQ(response.Outbound.size(), 1U);
    const auto completion = first.Receive(response.Outbound.front().Payload);
    // One confirmation plus the four queued frames, encrypted as a single parallel batch.
    ASSERT_EQ(completion.Outbound.size(), 5U);

    for (std::size_t index = 1; index < completion.Outbound.size(); ++index)
    {
        const auto received = second.Receive(firstPublic, completion.Outbound[index].Payload);
        ASSERT_TRUE(received.Accepted) << "index=" << index;
        EXPECT_EQ(received.Plaintext, queuedPlaintext[index - 1]) << "index=" << index;
    }
}

TEST(Given_WireGuardTxPath, When_PlaintextIsPadded_Then_TheInnerFrameKeepsItsLength)
{
    tailgate::crypto::Bytes32 firstPrivate{};
    firstPrivate[1] = 9;
    tailgate::crypto::Bytes32 secondPrivate{};
    secondPrivate[1] = 10;
    WireGuardRouter first(firstPrivate, {Peer(secondPrivate, "100.64.0.2")});
    WireGuardRouter second(secondPrivate, {Peer(firstPrivate, "100.64.0.1")});
    ASSERT_TRUE(Establish(first, second));

    // 4-byte payloads force a 16-byte padded ciphertext; the receiver must trim the padding and
    // the IP total length instead of returning the padded frame.
    const std::vector<std::uint8_t> plaintext = Packet(0x5a);
    const auto outbound = first.Send(plaintext);
    ASSERT_EQ(outbound.size(), 1U);

    const auto received = second.Receive(outbound.front().Payload);

    ASSERT_TRUE(received.Accepted);
    EXPECT_EQ(received.Plaintext.Size(), plaintext.size());
    EXPECT_EQ(received.Plaintext, plaintext);
}
