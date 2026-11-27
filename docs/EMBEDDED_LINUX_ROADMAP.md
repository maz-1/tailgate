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

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Pre-Phase 1 Cleanup** | Remove UWP frontend, tests, packaging, and CI | **Completed** |
| **Phase 1** | Embedded-ready minimal production client | **Not Started** |
| **Phase 2** | Embedded router & edge gateway capabilities | **Not Started** |
| **Phase 3** | Optional edge operations extensions | **Not Started (Optional)** |

---

## 2. Current Linux Baseline

Based on the current repository implementation, the Linux client already provides:

- **Control Plane:** Noise + HTTP/2 streaming netmap synchronization with incremental updates and automatic reconnection ([SessionImpl.cpp](../src/core/control/client/impl/SessionImpl.cpp), [ConnectionImpl.cpp](../src/core/control/client/impl/ConnectionImpl.cpp), [MapStreamResponse.cpp](../src/core/control/client/MapStreamResponse.cpp)), auth-key registration, interactive login URLs, QR code rendering, `QueryFeature`, and `SetDnsTxt` for ACME DNS-01.
- **Data Plane:** Userspace WireGuard via `wireguard-lwip` + `libsodium` ([Tunnel.cpp](../src/core/wgengine/wireguard/Tunnel.cpp), [Router.cpp](../src/core/wgengine/wireguard/Router.cpp)), DERP relay transport, Disco peer discovery & direct hole-punching, single-server IPv4 STUN probing ([SessionDiscovery.cpp](../src/core/wgengine/impl/SessionDiscovery.cpp)), ICMP/TSMP `ping`, and consuming remote IPv4 Exit Nodes ([Config.cpp](../src/core/wgengine/router/Config.cpp)).
- **DNS:** Built-in `100.100.100.100` MagicDNS (`A`/`AAAA`) and basic IPv4 UDP Split DNS forwarding ([TailnetDns.cpp](../src/core/net/dns/TailnetDns.cpp), [DnsForwarder.cpp](../src/core/ipn/ipnlocal/DnsForwarder.cpp)).
- **Services & CLI:** TLS-terminated TCP Funnel (`443`, `8443`, `10000`) with ACME support ([FunnelConfig.cpp](../src/core/serve/FunnelConfig.cpp), [PeerApiServer.cpp](../src/platform/linux/PeerApiServer.cpp)), Taildrive client (`100.100.100.100:8080` WebDAV, [FileSystemForLocalImpl.cpp](../src/core/drive/driveimpl/FileSystemForLocalImpl.cpp)), `hosted`/`expose` relay mode, and 8 CLI subcommands (`up`, `down`, `logout`, `status`, `ping`, `set`, `funnel`, `expose` in [Arguments.cpp](../src/cli/Arguments.cpp)).

---

## 3. Capability Gaps (Codebase Audit)

### 3.1 Embedded Linux Blockers

These gaps directly prevent reliable deployment on real embedded devices and must be addressed first:

1. **Local DNS Port Conflict & `/etc/resolv.conf` Overwrite**
   - `OpenLocalDnsSocket()` in [Network.cpp](../src/platform/linux/Network.cpp#L335-L356) binds `127.0.0.1:53`, which collides immediately with `dnsmasq`, `unbound`, or `systemd-resolved` on routers and gateways.
   - `WriteResolver()` in [Network.cpp](../src/platform/linux/Network.cpp#L223-L238) and [ResolverConfig.cpp](../src/core/net/dns/ResolverConfig.cpp) directly truncate and rewrite `/etc/resolv.conf`, which DHCP clients (`udhcpc`) and network managers routinely overwrite.
   - **Target State:** Intercept `100.100.100.100:53` directly inside the TUN packet path (avoiding host port 53 contention), add `--accept-dns=false`, and integrate cleanly with `dnsmasq` and `systemd-resolved`.

2. **Flash Wear, Read-Only Rootfs & Power-Loss Safety**
   - [State.cpp](../src/platform/linux/State.cpp#L28-L129) hardcodes `$HOME/.tailgate` and stores long-lived node keys (`identity.json`) alongside high-frequency runtime status (`state.json`, persisted asynchronously by [StatusWriter.cpp](../src/platform/linux/StatusWriter.cpp)) without `fsync` + atomic `rename`.
   - Embedded boards often lack `$HOME`, mount `/` as read-only SquashFS, and use SPI NOR/NAND flash susceptible to wear and corruption on sudden power loss.
   - **Target State:** Separate `--statedir` (persistent flash for identity/keys), `--rundir`/`--socket` (`tmpfs` under `/run` or `/tmp` for ephemeral status and IPC), `--state=mem:` stateless mode, and `fsync`-backed atomic file writes.

3. **Daemon Architecture & Init System Integration**
   - Control relies on signal handlers and file polling rather than a dedicated foreground daemon (`tailscaled`-equivalent) exposing a Unix domain socket LocalAPI.
   - **Target State:** Foreground daemon mode with clean `procd` (OpenWrt), BusyBox `init`, `runit`, and `systemd` supervision, structured stderr/syslog logging, and a Unix socket LocalAPI.

4. **CA Trust Store Resilience**
   - `SystemCaBundle()` in [TcpSocketFactory.cpp](../src/platform/linux/impl/TcpSocketFactory.cpp#L43-L75) checks 5 hardcoded filesystem paths and throws `CaBundleNotFound` if none exist. Minimal Buildroot/Yocto rootfs images frequently omit `ca-certificates`.
   - **Target State:** Respect `SSL_CERT_FILE` / `--ca-bundle` and provide an optional compile-time embedded root CA bundle (e.g., ISRG / Tailscale roots).

5. **Cross-Compilation Toolchain & Static Libc Pitfalls**
   - CI currently targets Clang/LLVM 22 + `libc++` (including `_LIBCPP_ENABLE_EXPERIMENTAL` for `<syncstream>` in [Frontend.cpp](../src/platform/linux/Frontend.cpp#L1-L25) and C++20 `<format>`/`std::jthread`), whereas embedded SDKs predominantly ship GCC 9–13 + `libstdc++` + `musl`/`uClibc-ng`.
   - [Targets.cmake](../cmake/Targets.cmake#L35-L38) forces `-static`, while [Network.cpp](../src/platform/linux/Network.cpp#L424) calls `getaddrinfo()` and [State.cpp](../src/platform/linux/State.cpp#L123) calls `getpwuid()`—which trigger static glibc NSS lookup issues.
   - **Target State:** Treat `musl` as a first-class target, drop experimental `libc++` dependencies, ensure GCC 12/13 `libstdc++` compatibility (including 32-bit ARM/MIPS atomics and endianness), and route DNS resolution consistently through `c-ares`.

6. **Unprunable Dependency Bloat & Desktop Buffer Defaults**
   - [src/core/net/CMakeLists.txt](../src/core/net/CMakeLists.txt#L9) links `tailgate_core_wgengine_netstack_lwip` into `tailgate_core_net` solely because [IpAddress.cpp](../src/core/net/IpAddress.cpp#L7-L36) calls `ip6addr_aton`, pulling `lwIP` into nearly every module.
   - `Zint`, `Expat`, `Boost::url`, `hosted`, and `serve/acme` cannot currently be disabled at configure time.
   - [Network.cpp](../src/platform/linux/Network.cpp#L255-L262) hardcodes 4 MB `SO_RCVBUF` and 4 MB `SO_SNDBUF` UDP socket buffers, and [TunDevice.cpp](../src/platform/linux/impl/TunDevice.cpp#L96) allocates a new `std::vector` per packet on the TUN read path.
   - **Target State:** Make optional subsystems compile-time toggleable, decouple `lwIP` from `tailgate_core_net`, make socket buffers configurable, and pool packet buffers on the hot path.

### 3.2 Functional & Security Gaps vs. Official Tailscale Linux Client

| Priority | Gap Area | Current Codebase State | Required Target Capability |
| :--- | :--- | :--- | :--- |
| **P0** | **Inbound ACL Packet Filter & `--shields-up`** | [CapabilityFilters.cpp](../src/core/control/client/CapabilityFilters.cpp#L50-L88) only parses `CapGrant` and drops L3/L4 `PacketFilter` rules; [PacketDispatch.cpp](../src/core/ipn/ipnlocal/PacketDispatch.cpp) and [Router.cpp](../src/core/wgengine/wireguard/Router.cpp) perform no inbound ACL filtering. | Full `PacketFilter` parsing (`SrcIPs`, `DstPorts`, protocols) + stateful/stateless L3/L4 filter enforcement and `--shields-up`. |
| **P0** | **Self-Hosted Control (`--login-server`) & `zstd` Netmap** | [SessionImpl.cpp](../src/core/control/client/impl/SessionImpl.cpp#L35-L47) uses default control host and forces `AllowTls13 = false`; [ControlRequests.cpp](../src/core/control/client/ControlRequests.cpp#L354-L360) hardcodes `tailscale.com`; [MapStreamResponse.cpp](../src/core/control/client/MapStreamResponse.cpp) only handles uncompressed JSON. | `--login-server` (Headscale compatibility), `zstd` netmap compression, TLS 1.3 enabled, `--advertise-tags`, and `netcheck`/`ip`/`whois` CLI commands. |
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
| **Netmap `zstd` Compression** | **`facebook/zstd`** (`libzstd_static`) | BSD-3-Clause | Pure C, ~150–300 KB static footprint, essential for large tailnets and low-RAM devices. |
| **Netlink Routing/NAT, ACL Filter, Netcheck, UPnP/PMP/PCP, TUN-DNS, LocalAPI, SOCKS5** | **None (Zero new dependencies)** | — | Implemented directly over Linux `NETLINK_ROUTE`/`NETLINK_NETFILTER` sockets and existing `libsodium`, `MbedTLS`, `llhttp`, `nlohmann_json`, and `lwIP`. |
| **DoH / Full HTTP/2 `serve` (Phase 3 optional)** | **`nghttp2`** (static) | MIT | Only compiled when DoH or HTTP/2 `serve` features are enabled. |
| **Tailscale SSH (Phase 3 optional)** | **Minimal SSHv2 server over `libsodium` + `MbedTLS`** | In-tree | Avoids static LGPL-2.1 `libssh`; Tailscale SSH delegates auth to Tailnet identity/ACLs rather than PAM/passwords. |

### 4.2 Existing Dependencies to Prune & Decouple

| Existing Dependency | Current Coupling | Optimization Plan |
| :--- | :--- | :--- |
| **`lwIP`** | Forced into `tailgate_core_net` ([IpAddress.cpp](../src/core/net/IpAddress.cpp#L7-L36)) and `tailgate_wireguard_crypto` ([ThirdParty.cmake](../cmake/ThirdParty.cmake#L239-L243)). | Replace `ip6addr_aton` with POSIX `inet_pton` and remove unused lwIP header coupling in `wireguard-lwip`; build `lwIP` only when `TAILGATE_ENABLE_TAILDRIVE` or `TAILGATE_ENABLE_USERSPACE_NET` is `ON`. |
| **`Expat` & `Boost::url`** | Used only by Taildrive WebDAV (`compositedav`, `dirfs`) and `hosted`. | Guard behind `TAILGATE_ENABLE_TAILDRIVE=OFF` and `TAILGATE_ENABLE_HOSTED=OFF`. |
| **`Zint`** | Used only by `tailgate_core_qr` for terminal QR rendering. | Guard behind `TAILGATE_ENABLE_QR=OFF` (headless embedded devices typically use auth keys or URL logs). |
| **`Boost::algorithm`** | Used for minor helpers (`to_lower`, `split`, `hex`). | Replace with small C++20 standard library helpers to **eliminate Boost entirely** from minimal embedded builds. |
| **`c-ares`** | Linux-only async DNS resolver. | **Retain** (MIT): avoids glibc static NSS failures and `/etc/resolv.conf` resolution loops. |

With CMake feature pruning plus `-Os -flto -ffunction-sections -fdata-sections -Wl,--gc-sections` and stripping, the minimal embedded static binary target is **2–4 MB**.

---

## 5. Phased Implementation Roadmap & Effort Estimates

> **Estimation Baseline:** 1 senior C++20 & Linux networking engineer, covering design, implementation, unit/integration tests, and interoperability validation against official Tailscale and Headscale.

### Phase 1: Embedded-Ready Minimal Production Client (8–12 Engineer-Weeks / 2–3 Months)

**Goal:** Deliver a small, secure, flash-safe, musl-compatible Linux client ready for headless edge devices.

1. **Workstream 1.1 — Build Pruning, GCC/musl Cross-Compilation & Embedded Hardening (4–5 weeks)**
   - Add CMake feature flags (`TAILGATE_ENABLE_QR`, `TAILGATE_ENABLE_TAILDRIVE`, `TAILGATE_ENABLE_HOSTED`, `TAILGATE_ENABLE_FUNNEL`, `TAILGATE_ENABLE_USERSPACE_NET`).
   - Decouple `lwIP` from `tailgate_core_net` and replace `Boost::algorithm` helpers.
   - Fix GCC 12/13 + `libstdc++` + `musl` compatibility (remove `_LIBCPP_ENABLE_EXPERIMENTAL` / `<syncstream>`, route host lookups through `c-ares`, handle `HOME` absence cleanly).
   - Split `--statedir` vs. `--rundir`/`--socket` and add `--state=mem:` with `fsync` + atomic `rename`.
   - Move DNS interception into the TUN data path (`100.100.100.100:53`), add `--accept-dns=false`, support `SSL_CERT_FILE` and optional embedded root CAs.
   - Add foreground daemon mode + Unix domain socket LocalAPI.
2. **Workstream 1.2 — Inbound ACL Packet Filter & `--shields-up` (2.5–3.5 weeks)**
   - Parse full `PacketFilter` rules in `CapabilityFilters` and implement stateful L3/L4 packet filtering on ingress before TUN/local-service delivery.
3. **Workstream 1.3 — Control Plane Interop & Diagnostics (1.5–2.5 weeks)**
   - Implement `--login-server` (Headscale support), `zstd` netmap decompression, TLS 1.3 support, `--advertise-tags`, and diagnostic commands (`netcheck`, `ip`, `whois`).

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
