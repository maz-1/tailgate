#pragma once

#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tailgate::linux_frontend
{

[[nodiscard]] std::string
BuildNftablesSnatScript(std::string_view tunInterface,
                        bool snatSubnetRoutes,
                        bool advertiseExitNode,
                        std::span<const std::string> advertisedSubnets = {});

[[nodiscard]] std::vector<std::vector<std::string>>
BuildIptablesSnatCommands(std::string_view tunInterface,
                          bool snatSubnetRoutes,
                          bool advertiseExitNode,
                          std::span<const std::string> advertisedSubnets = {});

[[nodiscard]] std::vector<std::string>
ExtractAdvertisedSubnets(std::span<const std::string> routableIps);

class GatewayForwarding final
{
public:
    ~GatewayForwarding();

    void Apply(const std::string& tunInterface,
               bool advertiseRoutes,
               bool advertiseExitNode,
               bool snatSubnetRoutes,
               std::span<const std::string> advertisedSubnets = {});
    void Cleanup() noexcept;

private:
    bool m_active = false;
    bool m_usedNft = false;
    bool m_snatSubnetRoutes = false;
    bool m_advertiseExitNode = false;
    std::string m_tunInterface;
    std::vector<std::string> m_advertisedSubnets;
};

} // namespace tailgate::linux_frontend
