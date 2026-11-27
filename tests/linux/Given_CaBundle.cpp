#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "impl/CaBundle.h"
#if TAILGATE_EMBED_CA_BUNDLE
#include "impl/EmbeddedCaBundle.h"
#endif

#include "LinuxTestEnvironment.h"

namespace
{

class ScopedEnvVar final
{
public:
    ScopedEnvVar(std::string name, std::optional<std::string> value) : m_name(std::move(name))
    {
        if (const char* current = std::getenv(m_name.c_str()))
        {
            m_previous = current;
        }
        if (value.has_value())
        {
            setenv(m_name.c_str(), value->c_str(), 1);
        }
        else
        {
            unsetenv(m_name.c_str());
        }
    }

    ~ScopedEnvVar()
    {
        if (m_previous.has_value())
        {
            setenv(m_name.c_str(), m_previous->c_str(), 1);
        }
        else
        {
            unsetenv(m_name.c_str());
        }
    }

private:
    std::string m_name;
    std::optional<std::string> m_previous;
};

class ScopedCaReset final
{
public:
    ~ScopedCaReset()
    {
        tailgate::linux_frontend::impl::SetCaBundlePath({});
    }
};

} // namespace

TEST(Given_CaBundle, When_ConfiguredOrEnvOverrideSet_Then_LoadsCustomPemFile)
{
    tailgate::test::LinuxTestHome home("linux-ca-bundle");
    ScopedCaReset reset;
    const auto pemPath = home.Path() / "custom-ca.pem";
    const std::string fakePem =
        "-----BEGIN CERTIFICATE-----\nFAKECERTDATA\n-----END CERTIFICATE-----\n";
    {
        std::ofstream out(pemPath, std::ios::binary);
        out << fakePem;
    }

    tailgate::linux_frontend::impl::SetCaBundlePath(pemPath.string());
    EXPECT_EQ(tailgate::linux_frontend::impl::ConfiguredCaBundlePath(), pemPath.string());

    const auto loadedFromConfig = tailgate::linux_frontend::impl::LoadCaBundle();
    const std::string asText(loadedFromConfig.begin(), loadedFromConfig.end());
    EXPECT_EQ(asText, fakePem);

    tailgate::linux_frontend::impl::SetCaBundlePath({});
    ScopedEnvVar envGuard("TAILGATE_CA_BUNDLE", pemPath.string());
    const auto loadedFromEnv = tailgate::linux_frontend::impl::LoadCaBundle();
    EXPECT_EQ(std::string(loadedFromEnv.begin(), loadedFromEnv.end()), fakePem);
}

TEST(Given_CaBundle, When_ExplicitOverrideDoesNotExist_Then_ThrowsFilesystemError)
{
    tailgate::test::LinuxTestHome home("linux-ca-missing");
    ScopedCaReset reset;
    const auto missingPath = (home.Path() / "does-not-exist.pem").string();

    EXPECT_THROW(
        static_cast<void>(tailgate::linux_frontend::impl::LoadCaBundle(missingPath)),
        std::filesystem::filesystem_error);
}

#if TAILGATE_EMBED_CA_BUNDLE
TEST(Given_CaBundle, When_EmbeddedFallbackEnabled_Then_ContainsPemCertificates)
{
    const std::string embedded(tailgate::linux_frontend::impl::EmbeddedCaBundlePem);
    EXPECT_NE(embedded.find("-----BEGIN CERTIFICATE-----"), std::string::npos);
    EXPECT_NE(embedded.find("-----END CERTIFICATE-----"), std::string::npos);
}
#endif
