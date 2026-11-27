#include "CaBundle.h"

#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <system_error>

#include <tailgate/base/Logging.h>

#if TAILGATE_EMBED_CA_BUNDLE
#if defined(TAILGATE_CUSTOM_CA_BUNDLE_HEADER)
#include TAILGATE_CUSTOM_CA_BUNDLE_HEADER
#else
#include "EmbeddedCaBundle.h"
#endif
#endif

namespace tailgate::linux_frontend::impl
{
namespace
{

std::mutex& CaPathMutex()
{
    static std::mutex mutex;
    return mutex;
}

std::string& CaPathStorage()
{
    static std::string path;
    return path;
}

std::vector<std::uint8_t> ReadBundleFile(const std::filesystem::path& path)
{
    std::error_code statusError;
    if (!std::filesystem::is_regular_file(path, statusError))
    {
        throw std::filesystem::filesystem_error(
            "CA bundle file not found", path, std::make_error_code(std::errc::no_such_file_or_directory));
    }
    std::ifstream stream(path, std::ios::binary);
    if (!stream)
    {
        throw std::filesystem::filesystem_error(
            "failed to open CA bundle", path, std::make_error_code(std::errc::io_error));
    }
    return {
        std::istreambuf_iterator<char>(stream),
        std::istreambuf_iterator<char>(),
    };
}

} // namespace

void SetCaBundlePath(std::string path)
{
    std::lock_guard lock(CaPathMutex());
    CaPathStorage() = std::move(path);
}

std::string ConfiguredCaBundlePath()
{
    std::lock_guard lock(CaPathMutex());
    return CaPathStorage();
}

std::vector<std::uint8_t> LoadCaBundle(std::optional<std::string_view> explicitPath)
{
    if (explicitPath && !explicitPath->empty())
    {
        return ReadBundleFile(*explicitPath);
    }
    if (const std::string configured = ConfiguredCaBundlePath(); !configured.empty())
    {
        return ReadBundleFile(configured);
    }
    for (const char* envName : {"TAILGATE_CA_BUNDLE", "SSL_CERT_FILE"})
    {
        if (const char* envValue = std::getenv(envName); envValue != nullptr && envValue[0] != '\0')
        {
            return ReadBundleFile(envValue);
        }
    }

    static constexpr std::array<const char*, 5> Candidates = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/ssl/cert.pem",
    };
    for (const char* candidate : Candidates)
    {
        std::error_code ignored;
        if (std::filesystem::is_regular_file(candidate, ignored))
        {
            return ReadBundleFile(candidate);
        }
    }

#if TAILGATE_EMBED_CA_BUNDLE
    static std::once_flag loggedFallback;
    std::call_once(loggedFallback,
                   []()
                   {
                       tailgate::base::Log(tailgate::base::LogLevel::Info,
                                           "tls",
                                           "system CA bundle not found; using embedded root CA fallback");
                   });
    const std::string_view pem(EmbeddedCaBundlePem);
    return {pem.begin(), pem.end()};
#else
    throw CaBundleNotFound();
#endif
}

} // namespace tailgate::linux_frontend::impl
