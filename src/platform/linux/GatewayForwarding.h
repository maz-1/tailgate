#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace tailgate::linux_frontend
{

[[nodiscard]] std::string BuildNftablesSnatScript(std::string_view tunInterface,
                                                  std::string_view underlayInterface,
                                                  bool snatSubnetRoutes,
                                                  bool advertiseExitNode);

[[nodiscard]] std::vector<std::vector<std::string>>
BuildIptablesSnatCommands(std::string_view tunInterface,
                          std::string_view underlayInterface,
                          bool snatSubnetRoutes,
                          bool advertiseExitNode);

class GatewayForwarding final
{
public:
    ~GatewayForwarding();

    void Apply(const std::string& tunInterface,
               const std::string& underlayInterface,
               bool advertiseRoutes,
               bool advertiseExitNode,
               bool snatSubnetRoutes);
    void Cleanup() noexcept;

private:
    bool m_active = false;
    bool m_usedNft = false;
    std::string m_tunInterface;
    std::string m_underlayInterface;
};

} // namespace tailgate::linux_frontend
