#include <array>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/net/PortMapper.h>

TEST(Given_PortMapper, When_BuildingAndParsingNatPmpPackets_Then_CodecRoundTrips)
{
    const auto pubReq = tailgate::net::BuildNatPmpPublicAddressRequest();
    EXPECT_EQ(pubReq, (std::vector<std::uint8_t>{0x00, 0x00}));

    const std::vector<std::uint8_t> pubResp{
        0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 203, 0, 113, 42};
    const auto extIp = tailgate::net::ParseNatPmpPublicAddressResponse(pubResp);
    ASSERT_TRUE(extIp.has_value());
    EXPECT_EQ(*extIp, tailgate::net::Ipv4Address::FromOctets(203, 0, 113, 42));

    std::vector<std::uint8_t> failedPubResp = pubResp;
    failedPubResp[3] = 0x01;
    EXPECT_FALSE(tailgate::net::ParseNatPmpPublicAddressResponse(failedPubResp).has_value());

    const auto mapReq = tailgate::net::BuildNatPmpMappingRequest(
        tailgate::net::PortMapProtocol::Udp, 41641, 41641, 3600);
    ASSERT_EQ(mapReq.size(), 12U);
    EXPECT_EQ(mapReq[1], 1U);

    const std::vector<std::uint8_t> mapResp{
        0x00, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xa2, 0xa9, 0xa2, 0xaa, 0x00, 0x00, 0x0e, 0x10};
    const auto mapping =
        tailgate::net::ParseNatPmpMappingResponse(mapResp, tailgate::net::PortMapProtocol::Udp);
    ASSERT_TRUE(mapping.has_value());
    EXPECT_EQ(mapping->InternalPort, 41641);
    EXPECT_EQ(mapping->ExternalPort, 41642);
    EXPECT_EQ(mapping->LifetimeSeconds, 3600U);
    EXPECT_FALSE(tailgate::net::ParseNatPmpMappingResponse(
                     mapResp, tailgate::net::PortMapProtocol::Tcp)
                     .has_value());
}

TEST(Given_PortMapper, When_BuildingAndParsingPcpMap_Then_NonceAndMappedAddressMatch)
{
    const std::array<std::uint8_t, 12> nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const auto internal = tailgate::net::IpAddress(
        tailgate::net::Ipv4Address::FromOctets(192, 168, 1, 50));
    const std::vector<std::uint8_t> req =
        tailgate::net::BuildPcpMapRequest(internal, nonce, 17, 41641, 50000, 7200);
    ASSERT_EQ(req.size(), 60U);
    EXPECT_EQ(req[0], 2U);
    EXPECT_EQ(req[1], 1U);

    std::vector<std::uint8_t> resp = req;
    resp[1] = 0x81;
    resp[3] = 0x00;
    // Set external IPv4-mapped IPv6 address (::ffff:198.51.100.77) in response [44..59]
    resp[54] = 0xFF;
    resp[55] = 0xFF;
    resp[56] = 198;
    resp[57] = 51;
    resp[58] = 100;
    resp[59] = 77;
    const auto parsed = tailgate::net::ParsePcpMapResponse(resp, nonce);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->InternalPort, 41641);
    EXPECT_EQ(parsed->ExternalPort, 50000);
    EXPECT_EQ(parsed->LifetimeSeconds, 7200U);
    EXPECT_EQ(parsed->ExternalAddress.ToString(), "198.51.100.77");

    auto badNonce = nonce;
    badNonce[0] = 99;
    EXPECT_FALSE(tailgate::net::ParsePcpMapResponse(resp, badNonce).has_value());
}

TEST(Given_PortMapper, When_BuildingAndParsingUpnpSsdpAndSoap_Then_HeadersAndTagsAreExtracted)
{
    const std::string ssdp = tailgate::net::BuildSsdpDiscoverRequest();
    EXPECT_NE(ssdp.find("239.255.255.250:1900"), std::string::npos);

    const auto location = tailgate::net::ParseSsdpLocation(
        "HTTP/1.1 200 OK\r\nCache-Control: max-age=120\r\nlocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n");
    ASSERT_TRUE(location.has_value());
    EXPECT_EQ(*location, "http://192.168.1.1:5000/rootDesc.xml");

    const std::string soap = tailgate::net::BuildUpnpAddPortMappingSoap(
        "192.168.1.50", 41641, 41641, "UDP", 3600, "urn:schemas-upnp-org:service:WANIPConnection:1");
    EXPECT_NE(soap.find("<NewExternalPort>41641</NewExternalPort>"), std::string::npos);

    const auto extIp = tailgate::net::ParseUpnpExternalIpSoap(
        "<s:Body><NewExternalIPAddress> 203.0.113.9 </NewExternalIPAddress></s:Body>");
    ASSERT_TRUE(extIp.has_value());
    EXPECT_EQ(*extIp, "203.0.113.9");
}
