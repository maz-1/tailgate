cmake_minimum_required(VERSION 3.28)
project(tailgate VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
# Unnecessary and breaks builds on Windows hosts.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

option(TAILGATE_BUILD_TESTS "Build Tailgate tests" ON)
option(TAILGATE_LOG_TRACE "Enable trace logging" ON)
option(TAILGATE_LOG_DEBUG "Enable debug logging" ON)
if(LINUX)
    set(TAILGATE_BUILD_LINUX_DEFAULT ON)
else()
    set(TAILGATE_BUILD_LINUX_DEFAULT OFF)
endif()
option(TAILGATE_BUILD_LINUX
       "Build the Tailgate Linux frontend"
       ${TAILGATE_BUILD_LINUX_DEFAULT})

option(TAILGATE_EMBEDDED_MINIMAL
       "Enable minimal embedded Linux defaults (prunes optional subsystems and lowers RAM usage)"
       OFF)
if(TAILGATE_EMBEDDED_MINIMAL)
    set(TAILGATE_OPTIONAL_FEATURE_DEFAULT OFF)
    set(TAILGATE_DEFAULT_UDP_BUFFER_KB_VALUE 256)
    set(TAILGATE_MAX_PENDING_DNS_VALUE 256)
    set(TAILGATE_MAX_PENDING_PEER_BYTES_VALUE 524288)
    set(TAILGATE_PACKET_POOL_SLOTS_VALUE 64)
else()
    set(TAILGATE_OPTIONAL_FEATURE_DEFAULT ON)
    set(TAILGATE_DEFAULT_UDP_BUFFER_KB_VALUE 4096)
    set(TAILGATE_MAX_PENDING_DNS_VALUE 4096)
    set(TAILGATE_MAX_PENDING_PEER_BYTES_VALUE 4194304)
    set(TAILGATE_PACKET_POOL_SLOTS_VALUE 256)
endif()

option(TAILGATE_ENABLE_QR "Enable QR code generation via Zint" ${TAILGATE_OPTIONAL_FEATURE_DEFAULT})
option(TAILGATE_EMBEDDED_FASTPATH
       "Take throughput fast paths on single-core embedded targets (four-block ChaCha20-Poly1305, \
fewer per-packet copies and allocations). Enabled per target, not globally."
       OFF)
option(TAILGATE_RVV_ROLLBACK
       "Build the RVV ChaCha20 and Poly1305 kernels for RVV 0.7.1 cores (T-Head C906) through \
https://github.com/RISCVtestbed/rvv-rollback. Needs -DTAILGATE_RVV_ROLLBACK_EMIT_CXX, \
-DTAILGATE_RVV_ROLLBACK_SCRIPT and -DTAILGATE_RVV_ROLLBACK_AS."
       OFF)
set(TAILGATE_DATAPATH_WORKERS
    "0"
    CACHE STRING
    "Worker threads that run data-plane AEAD batches (0 keeps everything inline on the event loop)")
option(TAILGATE_AEAD_POLY1305_32
       "Use the 32-bit limb Poly1305 backend even where __int128 is available (portable builds \
and host-side verification of the 32-bit target paths)"
       OFF)

option(TAILGATE_ENABLE_TAILDRIVE
       "Enable Taildrive WebDAV client and lwIP netstack"
       ${TAILGATE_OPTIONAL_FEATURE_DEFAULT})
option(TAILGATE_ENABLE_USERSPACE_NET
       "Enable userspace networking (SOCKS5 and HTTP outbound proxy without CONFIG_TUN)"
       ${TAILGATE_OPTIONAL_FEATURE_DEFAULT})
option(TAILGATE_ENABLE_SSH "Enable Tailscale SSH server" ${TAILGATE_OPTIONAL_FEATURE_DEFAULT})
option(TAILGATE_ENABLE_SERVE
       "Enable lightweight tailnet-only HTTP/HTTPS serve reverse proxy"
       ${TAILGATE_OPTIONAL_FEATURE_DEFAULT})
option(TAILGATE_ENABLE_FUNNEL "Enable Funnel ingress and ACME" ${TAILGATE_OPTIONAL_FEATURE_DEFAULT})
option(TAILGATE_ENABLE_HOSTED "Enable Tailgate hosted relay mode" ${TAILGATE_OPTIONAL_FEATURE_DEFAULT})
if(TAILGATE_ENABLE_TAILDRIVE OR TAILGATE_ENABLE_USERSPACE_NET)
    set(TAILGATE_HAS_NETSTACK ON)
else()
    set(TAILGATE_HAS_NETSTACK OFF)
endif()
option(TAILGATE_ENABLE_ZSTD "Enable zstd decompression for control network maps" ON)
option(TAILGATE_STATIC_LINKING "Link executables statically on Clang/GNU" ON)
option(TAILGATE_OPTIMIZE_SIZE
       "Optimize binary size (-Os, -ffunction-sections, -fdata-sections, --gc-sections)"
       ${TAILGATE_EMBEDDED_MINIMAL})
option(TAILGATE_EMBED_CA_BUNDLE
       "Embed fallback root CA certificates when no system CA bundle is found"
       ON)
set(TAILGATE_CA_BUNDLE_FILE "" CACHE FILEPATH "Optional custom PEM bundle file to embed at build time")
set(TAILGATE_DEFAULT_UDP_BUFFER_KB
    "${TAILGATE_DEFAULT_UDP_BUFFER_KB_VALUE}"
    CACHE STRING
    "Default UDP socket receive/send buffer size in KiB")
set(TAILGATE_MAX_PENDING_DNS
    "${TAILGATE_MAX_PENDING_DNS_VALUE}"
    CACHE STRING
    "Maximum pending forwarded DNS queries")
set(TAILGATE_MAX_PENDING_PEER_BYTES
    "${TAILGATE_MAX_PENDING_PEER_BYTES_VALUE}"
    CACHE STRING
    "Maximum queued plaintext bytes per WireGuard peer before session establishment")
set(TAILGATE_PACKET_POOL_SLOTS
    "${TAILGATE_PACKET_POOL_SLOTS_VALUE}"
    CACHE STRING
    "Number of pre-allocated TUN packet pool slots")

function(_tailgate_bool_macro option_name)
    if(${option_name})
        add_compile_definitions(${option_name}=1)
    else()
        add_compile_definitions(${option_name}=0)
    endif()
endfunction()

_tailgate_bool_macro(TAILGATE_LOG_TRACE)
_tailgate_bool_macro(TAILGATE_LOG_DEBUG)
_tailgate_bool_macro(TAILGATE_ENABLE_QR)
_tailgate_bool_macro(TAILGATE_ENABLE_TAILDRIVE)
_tailgate_bool_macro(TAILGATE_ENABLE_USERSPACE_NET)
_tailgate_bool_macro(TAILGATE_ENABLE_SSH)
_tailgate_bool_macro(TAILGATE_ENABLE_SERVE)
_tailgate_bool_macro(TAILGATE_ENABLE_FUNNEL)
_tailgate_bool_macro(TAILGATE_ENABLE_HOSTED)
_tailgate_bool_macro(TAILGATE_HAS_NETSTACK)
_tailgate_bool_macro(TAILGATE_ENABLE_ZSTD)
_tailgate_bool_macro(TAILGATE_EMBEDDED_FASTPATH)
_tailgate_bool_macro(TAILGATE_AEAD_POLY1305_32)
_tailgate_bool_macro(TAILGATE_EMBED_CA_BUNDLE)
add_compile_definitions(
    TAILGATE_PROJECT_VERSION="${PROJECT_VERSION}"
    TAILGATE_DEFAULT_UDP_BUFFER_KB=${TAILGATE_DEFAULT_UDP_BUFFER_KB}
    TAILGATE_MAX_PENDING_DNS=${TAILGATE_MAX_PENDING_DNS}
    TAILGATE_MAX_PENDING_PEER_BYTES=${TAILGATE_MAX_PENDING_PEER_BYTES}
    TAILGATE_PACKET_POOL_SLOTS=${TAILGATE_PACKET_POOL_SLOTS}
    TAILGATE_DATAPATH_WORKERS=${TAILGATE_DATAPATH_WORKERS}
)

include(cmake/Architecture.cmake)
include(cmake/Sanitizers.cmake)
include(cmake/RvvRollback.cmake)
include(cmake/Targets.cmake)
include(cmake/Tests.cmake)
include(cmake/ThirdParty.cmake)

add_subdirectory(src)
if(TAILGATE_BUILD_TESTS)
    add_subdirectory(tests)
endif()
