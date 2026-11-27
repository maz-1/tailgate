# Tailgate Embedded Linux Upgrade Plan & Roadmap

## 1. Scope & Motivation

This document defines the capability gaps, dependency strategy, and phased implementation roadmap for evolving **Tailgate** into a production-grade **Linux and Embedded Linux** Tailscale client (targeting OpenWrt routers, Buildroot/Yocto images, and ARM/ARM64/MIPS/RISC-V industrial gateways and IoT edge devices).

### Why Tailgate for Embedded Linux

- **Footprint & Determinism:** A statically linked C++ binary without a garbage-collected runtime avoids the 20–40 MB binary size and GC memory overhead of the official Go `tailscale`/`tailscaled` client.
- **Event-Driven Core:** Tailgate's `epoll`-based Linux loop and modular `tailgate_core` libraries provide a strong foundation for resource-constrained hardware.

### Explicit Non-Goals

- Desktop and mobile platform frontends (the legacy UWP frontend and packaging toolchain have been removed; Windows desktop, macOS, iOS, and Android/Wear OS are out of scope).
- Desktop-centric ecosystem features: graphical UIs, Taildrop (`tailscale file`), Taildrive server (`tailscale drive share`), and Tailnet Lock (TKA) unless later added as an optional enterprise extension.

---

## Status & Progress

- **Completed (`Pre-Phase 1 Cleanup`):** Removed UWP components (`src/platform/uwp/`, `tests/uwp/`, `cmake/AppX.cmake`, `cmake/UWPHostSDK.cmake`, `cmake/PDB.cmake`, `Pixelmatch`, and UWP CI workflows/scripts) to streamline the codebase for Linux and Embedded Linux builds.
- **Completed (`Phase 1 — Workstream 1.1` / All 6 Section 3.1 Blockers Resolved):**
  - Eliminated host `127.0.0.1:53` contention via in-TUN `100.100.100.100:53` interception ([NodeRuntime.cpp](../src/core/ipn/ipnlocal/NodeRuntime.cpp), [NodeHost.cpp](../src/platform/linux/NodeHost.cpp)) and tolerant handling of missing/read-only `/etc/resolv.conf`.
  - Split persistent vs. volatile storage (`--statedir`, `--rundir`, `--socket`, `--state=mem:`) with `fsync` + atomic `rename` writes and status/config deduplication ([State.cpp](../src/platform/linux/State.cpp), [StatusWriter.cpp](../src/platform/linux/StatusWriter.cpp)).
  - Added foreground daemon supervision (`tailgate daemon`, `up --foreground`), Unix domain socket HTTP `LocalApiServer` (`/localapi/v0/{status,health,down,reload}`), `NOTIFY_SOCKET` readiness signaling ([Lifecycle.cpp](../src/platform/linux/Lifecycle.cpp)), and init templates under [contrib/init/](../contrib/init/).
  - Added CA trust store overrides (`--ca-bundle`, `TAILGATE_CA_BUNDLE`, `SSL_CERT_FILE`) and compile-time embedded root CA fallback (`TAILGATE_EMBED_CA_BUNDLE`, `TAILGATE_CA_BUNDLE_FILE` in [CaBundle.cpp](../src/platform/linux/impl/CaBundle.cpp), [EmbeddedCaBundle.h](../src/platform/linux/impl/EmbeddedCaBundle.h)).
  - Preserved C++20 language/library features while hardening GCC 13 + `libstdc++` + static `musl` compatibility: removed `_LIBCPP_ENABLE_EXPERIMENTAL` / `<syncstream>`, removed static glibc NSS calls (`getaddrinfo`, `getpwuid`), added `386`/`arm`/`mipsle`/`mips64le` arch mapping ([HostInfoProvider.cpp](../src/platform/linux/impl/HostInfoProvider.cpp)), and added [cmake/toolchains/embedded-linux.cmake](../cmake/toolchains/embedded-linux.cmake).
  - Decoupled `Boost::algorithm` ([Strings.h](../include/tailgate/base/Strings.h)) and `tailgate_core_net` from `lwIP` (`<arpa/inet.h>` `inet_pton`/`inet_ntop` in [IpAddress.cpp](../src/core/net/IpAddress.cpp)), and added CMake pruning/memory switches (`TAILGATE_EMBEDDED_MINIMAL`, `TAILGATE_ENABLE_{QR,TAILDRIVE,FUNNEL,HOSTED}`, `TAILGATE_OPTIMIZE_SIZE`, `TAILGATE_STATIC_LINKING`, `TAILGATE_DEFAULT_UDP_BUFFER_KB`, `TAILGATE_MAX_PENDING_DNS`, `TAILGATE_MAX_PENDING_PEER_BYTES`, `--udp-buffer-kb`).
  - **Verified GCC 13.3.0 Release Measurements (`x86_64` Linux, `-DTAILGATE_STATIC_LINKING=OFF` — Workstream 1.1 baseline):**
    - Full build: **1122/1122** `ctest` passing (`12.77 s`); `tailgate` binary is **7.2 MB** unstripped / **6.2 MB** stripped (`text=6,373,967 B`, `data=66,376 B`, `bss=9,274,832 B`).
    - Minimal build (`-DTAILGATE_EMBEDDED_MINIMAL=ON`): **566/566** `ctest` passing (`8.48 s`), excluding `Boost`, `Expat`, and `Zint`; `tailgate` binary is **2.9 MB** unstripped / **2.2 MB** stripped (`text=2,162,738 B`, `data=38,960 B`, `bss=13,264 B`). *(Static `musl` builds via `embedded-linux.cmake` will include static libc/`libstdc++`.)*
- **Completed (`Phase 1 — Workstream 1.2 & Workstream 1.3` / Inbound ACL Filter, Control Interop & Diagnostics):**
  - Added full `DstPorts`/`IPProto`/wildcard `PacketFilter` parsing in [CapabilityFilters.cpp](../src/core/control/client/CapabilityFilters.cpp) ([PacketFilter.h](../include/tailgate/types/netmap/PacketFilter.h)) and implemented a stateful L3/L4 inbound ACL engine with outbound conntrack and `--shields-up` enforcement in [PacketFilter.cpp](../src/core/ipn/ipnlocal/PacketFilter.cpp) & [NodeRuntime.cpp](../src/core/ipn/ipnlocal/NodeRuntime.cpp).
  - Integrated `facebook/zstd` (`1.5.7` `libzstd_static`, gated by `TAILGATE_ENABLE_ZSTD=ON`) for netmap decompression ([MapStreamResponse.cpp](../src/core/control/client/MapStreamResponse.cpp)), enabled TLS 1.3 by default ([TcpSocket.h](../include/tailgate/types/nettype/TcpSocket.h), [SessionImpl.cpp](../src/core/control/client/impl/SessionImpl.cpp)), added `--login-server` URL normalization & `/key?v=141` Noise public key fetch ([ControlServerUrl.cpp](../src/core/control/base/ControlServerUrl.cpp), [ControlClient.cpp](../src/core/control/client/ControlClient.cpp)), and wired `--advertise-tags`.
  - Enriched `Status`/`PeerStatus`, LocalAPI `GET /localapi/v0/whois?addr=...` ([LocalApiServer.cpp](../src/platform/linux/LocalApiServer.cpp)), and CLI subcommands `ip`, `whois`, and `netcheck` ([Arguments.cpp](../src/cli/Arguments.cpp), [Application.cpp](../src/cli/Application.cpp), [Netcheck.cpp](../src/platform/linux/Netcheck.cpp)).
  - **Verified GCC 13.3.0 Release Measurements (`x86_64` Linux, `-DTAILGATE_STATIC_LINKING=OFF` — Complete Phase 1):**
    - Full build: **1146/1146** `ctest` passing (`13.30 s`); `tailgate` binary is **7.6M** unstripped / **6.6M** stripped (`text=6,770,425 B`, `data=66,616 B`, `bss=9,274,960 B`).
    - Minimal build (`-DTAILGATE_EMBEDDED_MINIMAL=ON`, with `Zstd 1.5.7`): **590/590** `ctest` passing (`7.44 s`), excluding `Boost`, `Expat`, and `Zint`; `tailgate` binary is **3.2M** unstripped / **2.4M** stripped (`text=2,424,928 B`, `data=39,112 B`, `bss=13,392 B`). *(Adds ~0.2M stripped over the 2.2M pre-zstd baseline.)*

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Pre-Phase 1 Cleanup** | Remove UWP frontend, tests, packaging, and CI | **Completed** |
| **Phase 1** | Embedded-ready minimal production client | **Completed** *(Workstreams 1.1, 1.2 & 1.3 Completed)* |
| **Phase 2** | Embedded router & edge gateway capabilities | **Not Started** |
| **Phase 3** | Optional edge operations extensions | **Not Started (Optional)** |

---

## 2. Current Linux Baseline

Based on the current repository implementation, the Linux client already provides:

- **Control Plane:** Noise + HTTP/2 streaming netmap synchronization with incremental updates and automatic reconnection ([SessionImpl.cpp](../src/core/control/client/impl/SessionImpl.cpp), [ConnectionImpl.cpp](../src/core/control/client/impl/ConnectionImpl.cpp), [MapStreamResponse.cpp](../src/core/control/client/MapStreamResponse.cpp)), auth-key registration, interactive login URLs, QR code rendering, `QueryFeature`, and `SetDnsTxt` for ACME DNS-01.
- **Data Plane:** Userspace WireGuard via `wireguard-lwip` + `libsodium` ([Tunnel.cpp](../src/core/wgengine/wireguard/Tunnel.cpp), [Router.cpp](../src/core/wgengine/wireguard/Router.cpp)), DERP relay transport, Disco peer discovery & direct hole-punching, single-server IPv4 STUN probing ([SessionDiscovery.cpp](../src/core/wgengine/impl/SessionDiscovery.cpp)), ICMP/TSMP `ping`, and consuming remote IPv4 Exit Nodes ([Config.cpp](../src/core/wgengine/router/Config.cpp)).
- **DNS:** Built-in `100.100.100.100` MagicDNS (`A`/`AAAA`) and basic IPv4 UDP Split DNS forwarding ([TailnetDns.cpp](../src/core/net/dns/TailnetDns.cpp), [DnsForwarder.cpp](../src/core/ipn/ipnlocal/DnsForwarder.cpp)).
- **Services & CLI:** TLS-terminated TCP Funnel (`443`, `8443`, `10000`) with ACME support ([FunnelConfig.cpp](../src/core/serve/FunnelConfig.cpp), [PeerApiServer.cpp](../src/platform/linux/PeerApiServer.cpp)), Taildrive client (`100.100.100.100:8080` WebDAV, [FileSystemForLocalImpl.cpp](../src/core/drive/driveimpl/FileSystemForLocalImpl.cpp)), `hosted`/`expose` relay mode, and 11 CLI subcommands (`up`, `down`, `logout`, `status`, `ping`, `set`, `funnel`, `expose`, `ip`, `whois`, `netcheck` in [Arguments.cpp](../src/cli/Arguments.cpp)).

---

## 3. Capability Gaps (Codebase Audit)

### 3.1 Embedded Linux Blockers

These gaps directly prevent reliable deployment on real embedded devices and must be addressed first:

1. **Local DNS Port Conflict & `/etc/resolv.conf` Overwrite — *Resolved (Workstream 1.1)***
   - Removed `OpenLocalDnsSocket()` (`127.0.0.1:53` bind); non-Tailnet DNS queries targeting `100.100.100.100:53` are now intercepted inside the TUN path via `NodeRuntime::HandleHostPacket` (`HostDnsQuery`) and forwarded by `NodeHost`, preventing collisions with `dnsmasq`, `unbound`, or `systemd-resolved`.
   - `RestoreResolverConfiguration()` now skips writes when `/etc/resolv.conf` is unchanged or read-only. Native `dnsmasq`/`systemd-resolved` integration hooks remain scoped in Phase 3.

2. **Flash Wear, Read-Only Rootfs & Power-Loss Safety — *Resolved (Workstream 1.1)***
   - Separated persistent `--statedir` from volatile `--rundir` and `--socket`, added stateless `--state=mem:`, implemented `fsync` + atomic `rename` writes (`WriteFileAtomic`) with read-before-write deduplication, and deduplicated unchanged `DaemonStatus` writes in [StatusWriter.cpp](../src/platform/linux/StatusWriter.cpp). Ephemeral `PingIpc` sockets use `RuntimeDirectory()`.

3. **Daemon Architecture & Init System Integration — *Resolved (Workstream 1.1)***
   - Added `tailgate daemon`, `up --foreground`, Unix domain socket `LocalApiServer` ([LocalApiServer.cpp](../src/platform/linux/LocalApiServer.cpp), supporting `/localapi/v0/{status,health,down,reload}`), `NOTIFY_SOCKET` notifications ([Lifecycle.cpp](../src/platform/linux/Lifecycle.cpp)), and service templates in [contrib/init/](../contrib/init/) (`systemd`, OpenWrt `procd`, BusyBox/Buildroot `S99tailgate`).

4. **CA Trust Store Resilience — *Resolved (Workstream 1.1)***
   - Added `--ca-bundle`, `TAILGATE_CA_BUNDLE`, and `SSL_CERT_FILE` overrides plus an optional compile-time embedded root CA bundle (`TAILGATE_EMBED_CA_BUNDLE` default `ON`, overridable via `TAILGATE_CA_BUNDLE_FILE` in [CaBundle.cpp](../src/platform/linux/impl/CaBundle.cpp) and [EmbeddedCaBundle.h](../src/platform/linux/impl/EmbeddedCaBundle.h)).

5. **Cross-Compilation Toolchain & Static Libc Pitfalls — *Resolved (Workstream 1.1)***
   - Preserved C++20 features (`std::format`, `std::jthread`, `<ranges>`, `<span>`, `<=>`) under GCC 13.3.0 + `libstdc++`; dropped `_LIBCPP_ENABLE_EXPERIMENTAL` and `<syncstream>`.
   - Replaced static glibc NSS calls (`getaddrinfo`, `getpwuid`), gated `-static` behind `TAILGATE_STATIC_LINKING`, expanded arch mappings (`386`, `arm`, `mipsle`, `mips64le`), and added [cmake/toolchains/embedded-linux.cmake](../cmake/toolchains/embedded-linux.cmake).

6. **Unprunable Dependency Bloat & Desktop Buffer Defaults — *Resolved (Workstream 1.1)***
   - Decoupled `tailgate_core_net` from `lwIP` via `<arpa/inet.h>` `inet_pton`/`inet_ntop` and replaced `Boost::algorithm` with [Strings.h](../include/tailgate/base/Strings.h).
   - Added CMake pruning switches (`TAILGATE_EMBEDDED_MINIMAL`, `TAILGATE_ENABLE_{QR,TAILDRIVE,FUNNEL,HOSTED}`, `TAILGATE_OPTIMIZE_SIZE`) and configurable UDP/DNS/peer queue defaults (`--udp-buffer-kb`, `TAILGATE_DEFAULT_UDP_BUFFER_KB=256`, `TAILGATE_MAX_PENDING_DNS=256`, `TAILGATE_MAX_PENDING_PEER_BYTES=524288` under minimal builds). Fixed packet-buffer pooling in `TunDevice` remains in Workstream 2.3.

### 3.2 Functional & Security Gaps vs. Official Tailscale Linux Client

| Priority | Gap Area | Current Codebase State | Required Target Capability |
| :--- | :--- | :--- | :--- |
| **P0** | **Inbound ACL Packet Filter & `--shields-up` — *Resolved (Workstream 1.2)*** | **Implemented:** [CapabilityFilters.cpp](../src/core/control/client/CapabilityFilters.cpp) parses full `PacketFilter` rules (`DstPorts`, `IPProto`, wildcards, chunks); [PacketFilter.cpp](../src/core/ipn/ipnlocal/PacketFilter.cpp) & [NodeRuntime.cpp](../src/core/ipn/ipnlocal/NodeRuntime.cpp) enforce stateful L3/L4 ACL filtering and `--shields-up` on inbound traffic. | Full `PacketFilter` parsing (`SrcIPs`, `DstPorts`, protocols) + stateful/stateless L3/L4 filter enforcement and `--shields-up`. |
| **P0** | **Self-Hosted Control (`--login-server`) & `zstd` Netmap — *Resolved (Workstream 1.3)*** | **Implemented:** `--login-server` (`/key?v=141` fetch, custom Noise authority/key & auth URL validation), `facebook/zstd` (`1.5.7`) netmap decompression, TLS 1.3 enabled by default, `--advertise-tags`, LocalAPI `/whois`, and `ip`/`whois`/`netcheck` commands. | `--login-server` (Headscale compatibility), `zstd` netmap compression, TLS 1.3 enabled, `--advertise-tags`, and `netcheck`/`ip`/`whois` CLI commands. |
| **P1** | **Netlink Policy Routing, Subnet Router & Exit Node Server** | [Network.cpp](../src/platform/linux/Network.cpp#L154-L176) mutates the main routing table via `ioctl(SIOCADDRT)`; [Config.cpp](../src/core/wgengine/router/Config.cpp) and [Router.cpp](../src/core/wgengine/wireguard/Router.cpp#L135-L138) lack IPv6 subnet/default routes and exit-node advertising. | `rtnetlink` policy routing (`table 52` + `ip rule`), `--advertise-routes`, `--advertise-exit-node`, `--accept-routes`, `--snat-subnet-routes`, `--exit-node-allow-lan-access`, `nftables`/`iptables` SNAT, and IPv6 routing. |
| **P1** | **Cellular & Complex NAT Traversal** | [NetworkMonitor.cpp](../src/platform/linux/NetworkMonitor.cpp#L93-L97) skips non-IPv4 interfaces (breaking IPv6-only/NAT64 cellular modems); [SessionDiscovery.cpp](../src/core/wgengine/impl/SessionDiscovery.cpp) runs single-endpoint IPv4 STUN only. | Multi-STUN Netcheck, DERP latency probing, IPv6 underlay & IPv6 STUN, UPnP/NAT-PMP/PCP port mapping, symmetric NAT birthday probing, and HTTP proxy traversal. |
| **P1** | **Data-Plane Throughput & Hardening** | Single-packet `recvfrom`/`sendto` and `read`/`write`, per-packet heap allocation, no WireGuard under-load cookie replies. | Packet buffer pooling, `recvmmsg`/`sendmmsg` + UDP GSO/GRO, WireGuard cookie responses, ARMv8/NEON crypto verification, and optional Linux 5.6+ kernel WireGuard backend evaluation. |
| **P2** | **Optional Edge Ops** | No userspace proxy without `CONFIG_TUN`, no SSH, no local HTTP `serve`, UDP-only DNS upstream. | Optional SOCKS5/HTTP userspace networking, Tailscale SSH, lightweight HTTP `serve` for device admin UIs, and DoH upstream DNS. |

---

## 4. Third-Party Dependency Strategy

Because Linux release binaries are statically linked (`-static` in [Targets.cmake](../cmake/Targets.cmake#L35-L38)), any added library **must** use a permissive license (MIT, BSD, Apache-2.0) compatible with static distribution. Static linking of LGPL/GPL libraries (`libnl`, `libdbus`, `libssh`) is explicitly avoided.

### 4.1 Dependencies to Add

| Capability | Recommended Library | License | Notes |
| :--- | :--- | :--- | :--- |
| **Netmap `zstd` Compression** | **`facebook/zstd` (`1.5.7` `libzstd_static`)** | BSD-3-Clause | **Integrated (`TAILGATE_ENABLE_ZSTD=ON`):** Pure C, ~200 KB stripped binary impact (~150–300 KB static footprint); essential for large tailnets and low-RAM devices. |
| **Netlink Routing/NAT, ACL Filter, Netcheck, UPnP/PMP/PCP, TUN-DNS, LocalAPI, SOCKS5** | **None (Zero new dependencies)** | — | Implemented directly over Linux `NETLINK_ROUTE`/`NETLINK_NETFILTER` sockets and existing `libsodium`, `MbedTLS`, `llhttp`, `nlohmann_json`, and `lwIP`. |
| **DoH / Full HTTP/2 `serve` (Phase 3 optional)** | **`nghttp2`** (static) | MIT | Only compiled when DoH or HTTP/2 `serve` features are enabled. |
| **Tailscale SSH (Phase 3 optional)** | **Minimal SSHv2 server over `libsodium` + `MbedTLS`** | In-tree | Avoids static LGPL-2.1 `libssh`; Tailscale SSH delegates auth to Tailnet identity/ACLs rather than PAM/passwords. |

### 4.2 Existing Dependencies to Prune & Decouple

| Existing Dependency | Current Coupling | Optimization Plan |
| :--- | :--- | :--- |
| **`lwIP`** | `tailgate_core_net` decoupled via POSIX `inet_pton`/`inet_ntop` ([IpAddress.cpp](../src/core/net/IpAddress.cpp)); `tailgate_wireguard_crypto` (`wireguard-lwip`) still links `tailgate_core_wgengine_netstack_lwip`. | `netstack` is disabled cleanly when `TAILGATE_ENABLE_TAILDRIVE=OFF`; removing the remaining `wireguard-lwip` header coupling can further drop `lwIP` in minimal builds. |
| **`Expat` & `Boost::url`** | Used only by Taildrive WebDAV (`compositedav`, `dirfs`) and `hosted`. | **Done:** Guarded behind `TAILGATE_ENABLE_TAILDRIVE=OFF` and `TAILGATE_ENABLE_HOSTED=OFF`. |
| **`Zint`** | Used only by `tailgate_core_qr` for terminal QR rendering. | **Done:** Guarded behind `TAILGATE_ENABLE_QR=OFF` (embedded devices use auth keys or URL logs). |
| **`Boost::algorithm`** | Replaced across Core and Linux (`to_lower`, `split`, `trim`, `join`, `hex`). | **Done:** Replaced with C++20 helpers in [Strings.h](../include/tailgate/base/Strings.h); **Boost is completely eliminated** when `TAILGATE_EMBEDDED_MINIMAL=ON`. |
| **`c-ares`** | Linux-only async DNS resolver. | **Retained** (MIT): avoids glibc static NSS failures and `/etc/resolv.conf` resolution loops. |

With `-DTAILGATE_EMBEDDED_MINIMAL=ON -DTAILGATE_STATIC_LINKING=OFF` on GCC 13.3.0 (`x86_64`, `-Os -ffunction-sections -fdata-sections -Wl,--gc-sections`) including `zstd 1.5.7`, the stripped `tailgate` binary is **2.4M** (`3.2M` unstripped). Static `musl` cross-builds (`cmake/toolchains/embedded-linux.cmake`) will add static libc/`libstdc++`.

---

## 5. Phased Implementation Roadmap & Effort Estimates

> **Estimation Baseline:** 1 senior C++20 & Linux networking engineer, covering design, implementation, unit/integration tests, and interoperability validation against official Tailscale and Headscale.

### Phase 1: Embedded-Ready Minimal Production Client (8–12 Engineer-Weeks / 2–3 Months)

**Goal:** Deliver a small, secure, flash-safe, musl-compatible Linux client ready for headless edge devices.

1. **Workstream 1.1 — Build Pruning, GCC/musl Cross-Compilation & Embedded Hardening — *Completed***
   - Added CMake feature flags (`TAILGATE_EMBEDDED_MINIMAL`, `TAILGATE_ENABLE_{QR,TAILDRIVE,FUNNEL,HOSTED}`, `TAILGATE_OPTIMIZE_SIZE`, `TAILGATE_STATIC_LINKING`).
   - Decoupled `lwIP` from `tailgate_core_net` and replaced `Boost::algorithm` helpers with `tailgate::base::Strings`.
   - Verified GCC 13.3.0 + `libstdc++` compilation with C++20 preserved (removed `_LIBCPP_ENABLE_EXPERIMENTAL`/`<syncstream>` and static glibc NSS `getaddrinfo`/`getpwuid` calls) and added [embedded-linux.cmake](../cmake/toolchains/embedded-linux.cmake).
   - Split `--statedir`, `--rundir`, and `--socket` and added `--state=mem:` with `fsync` + atomic `rename` writes and status deduplication.
   - Moved `100.100.100.100:53` DNS interception into the TUN data path (`HostDnsQuery`), added `--ca-bundle`/`TAILGATE_CA_BUNDLE`/`SSL_CERT_FILE`, and embedded a compile-time root CA fallback.
   - Added `tailgate daemon`, `up --foreground`, Unix domain socket `LocalApiServer`, `NOTIFY_SOCKET` support, and init templates in [contrib/init/](../contrib/init/).
2. **Workstream 1.2 — Inbound ACL Packet Filter & `--shields-up` — *Completed***
   - Parsed full `PacketFilter` rules (`DstPorts`, `IPProto`, wildcards, incremental `PacketFilters` chunks) in [CapabilityFilters.cpp](../src/core/control/client/CapabilityFilters.cpp) and implemented stateful L3/L4 packet filtering + outbound conntrack + `--shields-up` on ingress in [PacketFilter.cpp](../src/core/ipn/ipnlocal/PacketFilter.cpp) & [NodeRuntime.cpp](../src/core/ipn/ipnlocal/NodeRuntime.cpp).
3. **Workstream 1.3 — Control Plane Interop & Diagnostics — *Completed***
   - Implemented `--login-server` ([ControlServerUrl.cpp](../src/core/control/base/ControlServerUrl.cpp), `/key?v=141` fetch in [SessionImpl.cpp](../src/core/control/client/impl/SessionImpl.cpp)), `zstd` netmap decompression ([MapStreamResponse.cpp](../src/core/control/client/MapStreamResponse.cpp)), TLS 1.3 enabled by default, `--advertise-tags`, LocalAPI `/localapi/v0/whois`, and diagnostic commands (`netcheck`, `ip`, `whois`).

### Phase 2: Embedded Router & Edge Gateway Capabilities (10–15 Engineer-Weeks / 2.5–3.5 Months)

**Goal:** Support OpenWrt/Yocto routers, subnet gateways, cellular uplinks, and sustained throughput.

1. **Workstream 2.1 — Netlink Policy Routing & Gateway Forwarding (4–6 weeks)**
   - Replace `ioctl(SIOCADDRT)` with `rtnetlink` policy routing (`table 52` + `ip rule`).
   - Implement `--advertise-routes`, `--advertise-exit-node`, `--accept-routes`, `--snat-subnet-routes`, `--exit-node-allow-lan-access`, `nftables`/`iptables` SNAT rules, and IPv6 subnet/default routing.
2. **Workstream 2.2 — Cellular & Complex NAT Traversal (3.5–5 weeks)**
   - Enable IPv6 interfaces in `NetworkMonitor` and add IPv6 STUN/direct transport.
   - Add concurrent multi-STUN Netcheck, DERP latency probing & region selection, UPnP/NAT-PMP/PCP port mapping, symmetric NAT birthday probing, and HTTP proxy traversal.
3. **Workstream 2.3 — Data-Plane Throughput & Low-Memory Optimization (3–4 weeks)**
   - Introduce fixed packet buffer pools in `TunDevice` and WireGuard paths; make UDP socket buffer sizes configurable.
   - Add `recvmmsg`/`sendmmsg` batching and UDP GSO/GRO support, WireGuard under-load cookie replies, and verify ARMv8/NEON `libsodium` acceleration.

### Phase 3: Optional Edge Operations Extensions (Modular, 8–16 Engineer-Weeks Total)

Each capability can be prioritized independently based on product needs:

- **Userspace Networking without `CONFIG_TUN` (2–3 weeks):** SOCKS5 / HTTP outbound proxy and TCP port forwarding over existing `lwIP` netstack for locked-down kernels/containers.
- **Tailscale SSH (5–8 weeks):** Zero-public-port SSHv2 server with Tailnet ACL/identity authorization and PTY session handling.
- **Lightweight `serve`, DoH & System DNS Bridges (3–5 weeks):** Reverse-proxy local device Web UIs over HTTPS, DoH upstream DNS (`nghttp2`), and native `dnsmasq`/`systemd-resolved` split-DNS configuration hooks.

---

## 6. Summary & Verification Criteria

### Milestone Summary

| Milestone | Scope | Effort | Added Dependencies | Pruned Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 1** | Safe, pruned, musl-ready edge client | **8–12 weeks** | `zstd` | `lwIP`, `Expat`, `Zint`, `Boost` |
| **Phase 1 + 2** | Full embedded router & gateway client | **18–27 weeks** | `zstd` | `lwIP`, `Expat`, `Zint`, `Boost` |
| **Phase 1 + 2 + 3** | Full client + SSH / Userspace Net / Serve | **28–40 weeks** | `zstd`, optional `nghttp2` | `Expat`, `Zint`, `Boost` (`lwIP` kept only if userspace net/Taildrive enabled) |

### Verification Criteria

- **Cross-Compilation CI Matrix:** Green builds and unit tests across `x86_64-linux-musl`, `aarch64-linux-musl`, `armv7-linux-musleabihf`, and `mipsel-linux-musl` using GCC 12/13 (`libstdc++`).
- **Resource Budgets:** Minimal Phase 1 stripped static binary ≤ 4 MB; idle RSS ≤ 15 MB on typical tailnets.
- **Interoperability Suites:** Automated integration tests against both official Tailscale control/DERP and Headscale (ACL enforcement, subnet routing, exit node forwarding, IPv6 cellular underlay, and `dnsmasq` coexistence).
- **Embedded Reliability Checks:** Flash-write frequency assertions (zero periodic writes to `--statedir` during steady-state traffic) and power-loss recovery tests on `identity.json`.
