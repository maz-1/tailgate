#include "CapabilityFilters.h"

#include <nlohmann/json.hpp>

namespace tailgate::control::client
{
namespace
{

std::vector<net::IpRange> Ranges(const nlohmann::json& list, bool sources)
{
    if (!list.is_array())
    {
        throw CapabilityFilterError();
    }
    std::vector<net::IpRange> result;
    for (const auto& entry : list)
    {
        const auto text = entry.get<std::string>();
        if (sources && text == "*")
        {
            result.push_back(*net::IpRange::TryParse("0.0.0.0/0"));
            result.push_back(*net::IpRange::TryParse("::/0"));
        }
        else if (sources && text.starts_with("cap:"))
        {
            // Upstream CapsWithValues matches SrcsContains, not SrcCaps; node
            // capability selectors do not independently confer application grants.
            continue;
        }
        else if (const auto range = net::IpRange::TryParse(text))
        {
            result.push_back(*range);
        }
        else
        {
            throw CapabilityFilterError();
        }
    }
    return result;
}

std::uint16_t PortNumber(const nlohmann::json& object, const char* key)
{
    if (!object.is_object() || !object.contains(key) || !object.at(key).is_number_integer())
    {
        throw CapabilityFilterError();
    }
    const auto value = object.at(key).get<std::int64_t>();
    if (value < 0 || value > 65535)
    {
        throw CapabilityFilterError();
    }
    return static_cast<std::uint16_t>(value);
}

std::vector<std::uint8_t> Protocols(const nlohmann::json& rule)
{
    if (!rule.contains("IPProto") || rule.at("IPProto").is_null())
    {
        return {};
    }
    const auto& protos = rule.at("IPProto");
    if (!protos.is_array())
    {
        throw CapabilityFilterError();
    }
    std::vector<std::uint8_t> result;
    result.reserve(protos.size());
    for (const auto& entry : protos)
    {
        if (!entry.is_number_integer())
        {
            throw CapabilityFilterError();
        }
        const auto value = entry.get<std::int64_t>();
        if (value < 0 || value > 255)
        {
            throw CapabilityFilterError();
        }
        result.push_back(static_cast<std::uint8_t>(value));
    }
    return result;
}

struct ParsedRuleChunk
{
    std::vector<types::netmap::CapabilityPresenceGrant> Capabilities;
    std::vector<types::netmap::PacketFilterRule> Packets;
};

ParsedRuleChunk Parse(const nlohmann::json& rules)
{
    if (!rules.is_array())
    {
        throw CapabilityFilterError();
    }
    ParsedRuleChunk result;
    for (const auto& rule : rules)
    {
        if (!rule.is_object())
        {
            throw CapabilityFilterError();
        }
        const auto grants = rule.find("CapGrant");
        const auto dstPorts = rule.find("DstPorts");
        const bool hasCapGrant =
            grants != rule.end() && !grants->is_null() && !grants->empty();
        const bool hasDstPorts =
            dstPorts != rule.end() && !dstPorts->is_null() && !dstPorts->empty();

        if (!hasCapGrant && !hasDstPorts)
        {
            continue;
        }
        if (hasCapGrant &&
            (!grants->is_array() || (rule.contains("SrcBits") && !rule.at("SrcBits").empty()) ||
             hasDstPorts))
        {
            throw CapabilityFilterError();
        }
        const auto sources = Ranges(rule.at("SrcIPs"), true);
        if (hasCapGrant)
        {
            for (const auto& source : *grants)
            {
                types::netmap::CapabilityPresenceGrant grant;
                grant.Sources = sources;
                grant.Destinations = Ranges(source.at("Dsts"), false);
                if (source.contains("Caps") && !source.at("Caps").is_null())
                {
                    grant.Names = source.at("Caps").get<std::vector<std::string>>();
                }
                if (source.contains("CapMap") && !source.at("CapMap").is_null())
                {
                    if (!source.at("CapMap").is_object())
                    {
                        throw CapabilityFilterError();
                    }
                    for (const auto& [name, values] : source.at("CapMap").items())
                    {
                        (void)values;
                        grant.Names.push_back(name);
                    }
                }
                result.Capabilities.push_back(std::move(grant));
            }
        }
        if (hasDstPorts)
        {
            if (!dstPorts->is_array())
            {
                throw CapabilityFilterError();
            }
            types::netmap::PacketFilterRule packetRule;
            packetRule.Sources = sources;
            packetRule.IpProtocols = Protocols(rule);
            for (const auto& entry : *dstPorts)
            {
                if (!entry.is_object() || !entry.contains("IP") || !entry.at("IP").is_string())
                {
                    throw CapabilityFilterError();
                }
                types::netmap::PortRange portRange{};
                if (entry.contains("Ports") && !entry.at("Ports").is_null())
                {
                    portRange.First = PortNumber(entry.at("Ports"), "First");
                    portRange.Last = PortNumber(entry.at("Ports"), "Last");
                    if (portRange.Last < portRange.First)
                    {
                        throw CapabilityFilterError();
                    }
                }
                const auto dstRanges =
                    Ranges(nlohmann::json::array({entry.at("IP").get<std::string>()}), true);
                for (const auto& range : dstRanges)
                {
                    packetRule.Destinations.push_back(
                        types::netmap::NetPortRange{.Addresses = range, .Ports = portRange});
                }
            }
            result.Packets.push_back(std::move(packetRule));
        }
    }
    return result;
}

} // namespace

const char* CapabilityFilterError::what() const noexcept
{
    return "invalid capability filter";
}

bool ApplyCapabilityFilterUpdate(types::netmap::NetworkConfig& configuration,
                                 const nlohmann::json& map)
{
    auto capFilters = configuration.CapabilityFilters();
    auto packetFilters = configuration.PacketFilters();
    bool changed = false;
    if (map.contains("PacketFilter") && !map.at("PacketFilter").is_null())
    {
        auto parsed = Parse(map.at("PacketFilter"));
        capFilters["base"] = std::move(parsed.Capabilities);
        packetFilters["base"] = std::move(parsed.Packets);
        changed = true;
    }
    if (map.contains("PacketFilters") && !map.at("PacketFilters").is_null())
    {
        const auto& updates = map.at("PacketFilters");
        if (!updates.is_object())
        {
            throw CapabilityFilterError();
        }
        if (updates.contains("*") && updates.at("*").is_null())
        {
            capFilters.clear();
            packetFilters.clear();
        }
        for (const auto& [name, rules] : updates.items())
        {
            if (name == "*")
            {
                continue;
            }
            if (rules.is_null())
            {
                capFilters.erase(name);
                packetFilters.erase(name);
            }
            else
            {
                auto parsed = Parse(rules);
                capFilters[name] = std::move(parsed.Capabilities);
                packetFilters[name] = std::move(parsed.Packets);
            }
        }
        changed = true;
    }
    if (changed)
    {
        configuration.CapabilityFilters(std::move(capFilters));
        configuration.PacketFilters(std::move(packetFilters));
        configuration.HasPacketFilter(true);
    }
    return changed;
}

} // namespace tailgate::control::client
