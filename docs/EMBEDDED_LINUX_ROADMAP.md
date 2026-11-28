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
- **Completed (`Phase 2 — Workstreams 2.1, 2.2 & 2.3` / Embedded Router, NAT Traversal & Data-Plane Optimization):**
  - Replaced legacy `ioctl(SIOCADDRT)` routing with direct `AF_NETLINK`/`NETLINK_ROUTE` policy routing ([NetlinkRouter.cpp](../src/platform/linux/NetlinkRouter.cpp): `table 52`, `suppress_prefixlength 0`, `SO_MARK=0x80000` fwmark bypass), added family-agnostic CIDR/IPv6 routing ([IpPrefix.cpp](../src/core/net/packet/IpPrefix.cpp), [NetworkMap.cpp](../src/core/types/netmap/NetworkMap.cpp), [Config.cpp](../src/core/wgengine/router/Config.cpp), [Router.cpp](../src/core/wgengine/wireguard/Router.cpp)), wired `--advertise-routes`, `--advertise-exit-node`, `--accept-routes`, `--snat-subnet-routes`, and `--exit-node-allow-lan-access`, and added `nftables`/`iptables` forwarding & SNAT ([GatewayForwarding.cpp](../src/platform/linux/GatewayForwarding.cpp)).
  - Added cellular IPv6 underlay detection ([NetworkMonitor.cpp](../src/platform/linux/NetworkMonitor.cpp)), RFC 5389 IPv6 STUN `XOR-MAPPED-ADDRESS` parsing ([Stun.cpp](../src/core/net/stun/Stun.cpp)), concurrent multi-STUN + TCP DERP latency Netcheck ([Netcheck.cpp](../src/platform/linux/Netcheck.cpp)), NAT-PMP / PCP / UPnP gateway probing ([PortMapper.cpp](../src/core/net/PortMapper.cpp), [PortMapClient.cpp](../src/platform/linux/PortMapClient.cpp)), bounded symmetric NAT birthday probing ([BirthdayProber.cpp](../src/core/wgengine/magicsock/BirthdayProber.cpp)), and `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` `CONNECT` tunneling ([HttpProxy.cpp](../src/platform/linux/impl/HttpProxy.cpp), [TcpStream.cpp](../src/platform/linux/impl/TcpStream.cpp)).
  - Added fixed-slot TUN packet pooling ([PacketPool.h](../include/tailgate/base/PacketPool.h), `TAILGATE_PACKET_POOL_SLOTS` = `64` minimal / `256` default), `recvmmsg`/`sendmmsg` batching + `UDP_GRO` / `ProbeUdpGsoSupport` ([UdpSocketFactory.cpp](../src/platform/linux/impl/UdpSocketFactory.cpp), [ConnectionImpl.cpp](../src/core/wgengine/magicsock/impl/ConnectionImpl.cpp)), WireGuard under-load `MESSAGE_COOKIE_REPLY` + reusable encryption scratch buffer ([Tunnel.cpp](../src/core/wgengine/wireguard/Tunnel.cpp)), and ARMv8 Crypto/ARMv7 NEON CMake toolchain flags ([embedded-linux.cmake](../cmake/toolchains/embedded-linux.cmake)).
  - **Verified GCC 13.3.0 Release Measurements (`x86_64` Linux, `-DTAILGATE_STATIC_LINKING=OFF` — Complete Phase 2):**
    - Full build: **1171/1171** `ctest` passing (`9.92 s`); `tailgate` binary is **7.8M** unstripped / **6.7M** stripped (`text=6,936,646 B`, `data=66,744 B`, `bss=9,275,120 B`).
    - Minimal build (`-DTAILGATE_EMBEDDED_MINIMAL=ON`, with `Zstd 1.5.7`): **615/615** `ctest` passing (`7.61 s`), excluding `Boost`, `Expat`, and `Zint`; `tailgate` binary is **3.3M** unstripped / **2.5M** stripped (`text=2,490,181 B`, `data=39,304 B`, `bss=13,552 B`). *(Zero new third-party dependencies added in Phase 2; +0.1M stripped delta over Phase 1.)*
- **Completed (`Phase 3 — Workstreams 3.1, 3.2 & 3.3` / Userspace Networking, Tailscale SSH, Serve, DoH & System DNS Bridges):**
  - Added optional modular CMake toggles (`TAILGATE_ENABLE_USERSPACE_NET`, `TAILGATE_ENABLE_SSH`, `TAILGATE_ENABLE_SERVE`, all defaulting to `OFF` under `TAILGATE_EMBEDDED_MINIMAL=ON`, with `TAILGATE_HAS_NETSTACK` decoupling `lwIP` netstack from `TAILGATE_ENABLE_TAILDRIVE`), keeping `TAILGATE_EMBEDDED_MINIMAL=ON` lean at **2.5M** stripped.
  - **Workstream 3.1 (Userspace Networking without `/dev/net/tun`):** Implemented `--tun=userspace-networking`, `--socks5-server`, and `--outbound-http-proxy-listen` ([Arguments.cpp](../src/cli/Arguments.cpp), [Frontend.cpp](../src/platform/linux/Frontend.cpp), [NodeHost.cpp](../src/platform/linux/NodeHost.cpp)), TUN bypass ([TunDevice.cpp](../src/platform/linux/impl/TunDevice.cpp)), `LocalServices::DialTcp` ([LocalServicesImpl.cpp](../src/core/ipn/ipnlocal/impl/LocalServicesImpl.cpp)), RFC 1928 SOCKS5 & HTTP CONNECT/forward proxy codecs ([Socks5.cpp](../src/core/net/proxy/Socks5.cpp), [HttpOutboundProxy.cpp](../src/core/net/proxy/HttpOutboundProxy.cpp)), and multi-listener proxy server ([UserspaceProxyServer.cpp](../src/platform/linux/UserspaceProxyServer.cpp)).
  - **Workstream 3.2 (Tailscale SSH):** Added `SSHPolicy` netmap parsing & identity/role ACL evaluation ([SshPolicy.cpp](../src/core/types/netmap/SshPolicy.cpp), [NetworkMapParser.cpp](../src/core/control/client/NetworkMapParser.cpp)), `HostInfo::SetSshHostKeys` (`"SSH_HostKeys"` in [ControlRequests.cpp](../src/core/control/client/ControlRequests.cpp)), in-tree SSHv2 crypto & byte-stream state machine over `libsodium` (`ssh-ed25519`, `curve25519-sha256`, `chacha20-poly1305@openssh.com` in [SshCrypto.cpp](../src/core/ssh/SshCrypto.cpp), [SshSession.cpp](../src/core/ssh/SshSession.cpp)), `--ssh` CLI/settings wiring, and Linux `/dev/ptmx` PTY server ([SshServer.cpp](../src/platform/linux/SshServer.cpp)).
  - **Workstream 3.3 (`serve`, DoH & System DNS Bridges):** Added `tailgate serve` subcommand and identity-header-injecting HTTP reverse proxy ([ServeConfig.cpp](../src/core/serve/ServeConfig.cpp), [ServeServer.cpp](../src/platform/linux/ServeServer.cpp)), RFC 8484 DNS-over-HTTPS upstream resolution over TLS 1.3 (`MbedTLS`) with non-blocking `DohDispatcher` integration ([Doh.cpp](../src/core/net/dns/Doh.cpp), [DohClient.cpp](../src/platform/linux/DohClient.cpp), [DnsForwarder.cpp](../src/core/ipn/ipnlocal/DnsForwarder.cpp)), native `dnsmasq` & `systemd-resolved` split-DNS hooks ([SystemDnsBridge.cpp](../src/platform/linux/SystemDnsBridge.cpp)), and strict nanosecond monotonic TAI64N timestamps in [WireguardPlatform.cpp](../src/core/wgengine/wireguard/WireguardPlatform.cpp).
  - **Verified GCC 13.3.0 Release Measurements (`x86_64` Linux, `-DTAILGATE_STATIC_LINKING=OFF` — Complete Phase 3):**
    - Full build: **1190/1190** `ctest` passing (`10.14 s`); `tailgate` binary is **8.1M** unstripped / **7.0M** stripped (`text=7,244,629 B`, `data=67,616 B`, `bss=9,275,152 B`).
    - Minimal build (`-DTAILGATE_EMBEDDED_MINIMAL=ON`, with `Zstd 1.5.7`): **626/626** `ctest` passing (`7.55 s`), excluding `Boost`, `Expat`, and `Zint`; `tailgate` binary is **3.3M** unstripped / **2.5M** stripped (`text=2,538,727 B`, `data=39,552 B`, `bss=13,616 B`). *(Zero new third-party dependencies added in Phase 3; stripped minimal binary remains **2.5M**.)*
- **Completed (`Phase 4 — Workstreams 4.1, 4.2 & 4.3` / Field Hardening, Self-Healing State & Verification Gates):**
  - **Workstream 4.1 (Service-Manager Supervision):** [Lifecycle.cpp](../src/platform/linux/Lifecycle.cpp) now implements `sd_watchdog_enabled` semantics for `WATCHDOG_USEC`/`WATCHDOG_PID`, emits `WATCHDOG=1` heartbeats from a helper thread that only beats after the event loop advances (a stalled data plane stops heartbeats and is restarted), and publishes single-line `STATUS=` updates when the backend state changes ([NodeHost.cpp](../src/platform/linux/NodeHost.cpp)). The systemd unit enables `WatchdogSec=30s` and `TimeoutStopSec=20s` ([tailgate.service](../contrib/init/tailgate.service)).
  - **Workstream 4.2 (Self-Healing State & Flash Hygiene):** Corrupt `identity.json`, `settings.json`, `acme.json`, and `relay-session.json` are quarantined as `<name>.corrupt.<epoch>` (newest three retained) and regenerated instead of aborting startup; `RemoveStaleTemporaryFiles()` reaps `.tmp.<pid>.<seq>` leftovers from crashed writers; durable/volatile write counters are exposed by `GET /localapi/v0/health` (`durableWrites`, `volatileWrites`) ([State.cpp](../src/platform/linux/State.cpp), [LocalApiServer.cpp](../src/platform/linux/LocalApiServer.cpp)).
  - **Workstream 4.3 (Verification Gates):** Added a musl cross-compilation CI matrix (`x86_64`, `aarch64`, `armv7hf`, `mipsel`) that runs the unit tests under `qemu-user`, a stripped-binary budget gate (4 MiB) via [scripts/check-size-budget.sh](../scripts/check-size-budget.sh), and reliability tests covering corrupt-state quarantine, dead-writer cleanup, power-loss leftovers, and zero durable writes during steady state ([Given_State.cpp](../tests/linux/Given_State.cpp), [Given_Lifecycle.cpp](../tests/linux/Given_Lifecycle.cpp)). Building the matrix exposed and fixed two cross-compilation defects: `try_compile` sub-projects re-read the toolchain without the top-level cache, so every object silently reverted to the aarch64 default and received `-march=armv8-a+crypto`; and lwIP's unused host example app failed generation inside musl sysroots ([embedded-linux.cmake](../cmake/toolchains/embedded-linux.cmake), [ThirdParty.cmake](../cmake/ThirdParty.cmake)). [embedded-linux.cmake](../cmake/toolchains/embedded-linux.cmake) now preserves command-line values, propagates the architecture inputs to `try_compile`, and accepts `TAILGATE_CROSS_COMPILER_PREFIX` for Bootlin toolchains whose compiler prefix differs from the triple. Native musl builds also require GCC 13+ (musl.cc's GCC 11.2.1 lacks `<format>`), so CI uses Bootlin `stable-2024.05-1` (GCC 13.3.0). The emulated jobs require the `qemu-*-static` binary names shipped by `qemu-user-static`, and 32-bit targets (`mipsel`) link `libatomic` last for the 64-bit `std::atomic` users ([Targets.cmake](../cmake/Targets.cmake)).
  - **Verified GCC 13.3.0 Release Measurements (`x86_64` Linux, `-DTAILGATE_STATIC_LINKING=OFF` — Complete Phase 4):**
    - Minimal build (`-DTAILGATE_EMBEDDED_MINIMAL=ON`, with `Zstd 1.5.7`): **638/638** `ctest` passing (`10.05 s`); `tailgate` binary is **3.3M** unstripped / **2.5M** stripped (`text=2,551,894 B`, `data=39,672 B`, `bss=13,616 B`). *(+12 tests and ~13 KB stripped over Phase 3.)*
    - Static musl cross-build (`x86_64-linux-musl`, Bootlin GCC 13.3.0, `-DTAILGATE_STATIC_LINKING=ON`): **638/638** `ctest` passing (`9.98 s`, executed natively); stripped static binary is **3.1 MiB** (`text=3,177,878 B`, `data=58,272 B`, `bss=30,672 B`), within the 4 MiB gate.
- **Completed (`Phase 5 — Workstreams 5.1 & 5.2` / Headscale Interoperability, Release Pipeline):**
  - **Workstream 5.1 (Headscale Interop Harness):** Added [run-headscale.sh](../scripts/interop/run-headscale.sh) plus a config pinned to Headscale 0.22.3 ([headscale-config.yaml](../tests/interop/headscale-config.yaml)): it generates a throwaway CA, serves control and the embedded DERP relay over TLS, registers two `--tun=userspace-networking` clients, and asserts distinct tailnet addresses, peer visibility, and `tailgate ping` over both DERP and direct paths. [interop.yml](../.github/workflows/interop.yml) runs it on every push and pull request.
  - **Interop-driven fixes:** The first real Headscale run exposed netmap fields the server omits. [NetworkMapParser.cpp](../src/core/control/client/NetworkMapParser.cpp) now tolerates absent `Peers`, `DNSConfig`, and `DNSConfig.Routes`, accepts maps without an upstream resolver instead of rejecting them, and falls back to the lowest advertised DERP region for single-node tailnets. Regression tests cover each case ([Given_NetworkMapParser.cpp](../tests/core/control/client/Given_NetworkMapParser.cpp)).
  - **Workstream 5.2 (Release Pipeline):** Added [package-release.sh](../scripts/package-release.sh) and [release.yml](../.github/workflows/release.yml): `v*` tags build stripped static musl artifacts for `x86_64`/`aarch64`/`armv7hf`/`mipsel`, bundle `LICENSE.md`, `README.md`, and `contrib/init/`, publish `SHA256SUMS`, and attach everything to a GitHub release.
  - **Verified measurements:** Extended build (`FUNNEL`/`SERVE`/`SSH`/`USERSPACE_NET`): **758/758** `ctest` passing (`10.73 s`); minimal build: **641/641** (`9.79 s`); static `x86_64-linux-musl`: **641/641** (`8.66 s`), **3.1 MiB** stripped. Headscale 0.22.3 two-node interop passes locally (registration, netmap, DERP relay, direct path, and `ping`).
  - **Cross-compilation matrix re-verified after the CI fixes:** `x86_64-linux-musl` **641/641** (native), `aarch64-linux-musl` **641/641**, `arm-linux-musleabihf` **641/641**, `mipsel-linux-musl` **641/641** (all via `qemu-*-static`); stripped sizes **3.1 / 3.0 / 2.8 / 3.8 MiB**, all within the 4 MiB gate.
- **Completed (`Phase 6 — Workstreams 6.1 & 6.2` / Extended Headscale Interop: ACL & MagicDNS):**
  - **Workstream 6.1 (TUN-Mode Scenario Harness):** [run-headscale.sh](../scripts/interop/run-headscale.sh) now runs isolated scenarios against real TUN devices (`--cap-add=NET_ADMIN --device /dev/net/tun`) with per-user Headscale keys: `baseline` (bidirectional ICMP and `table 52` routing), `acl`, and `magicdns`. Scenarios query MagicDNS directly at `100.100.100.100`, so they never rewrite the container resolver, and a client image is built from [Dockerfile.client](../tests/interop/Dockerfile.client). [interop.yml](../.github/workflows/interop.yml) verifies TUN support and then runs `all`.
  - **Workstream 6.2 (Interop-Driven ACL & MagicDNS Fixes):** Real TUN traffic exposed two defects. Host queries had no route to `100.100.100.100`, so MagicDNS packets left through the default gateway; [Config.cpp](../src/core/wgengine/router/Config.cpp) now installs the service-IP `/32` route whenever MagicDNS is enabled. Resolvers also refused names outside the local MagicDNS domain, but Headscale derives `<host>.<user>.<base>` per owner, so peers of another user were forwarded upstream; [TailnetDns.cpp](../src/core/net/dns/TailnetDns.cpp) now answers exact node names regardless of domain. Regression tests cover both ([Given_RouterConfig.cpp](../tests/core/wgengine/router/Given_RouterConfig.cpp), [Given_TailnetDns.cpp](../tests/core/net/dns/Given_TailnetDns.cpp)).
  - **Verified measurements:** Extended build **761/761** `ctest` (`11.07 s`); minimal build **644/644** (`10.08 s`); static `x86_64-linux-musl` **644/644** (`9.94 s`, 3.1 MiB stripped); cross targets `aarch64-linux-musl`/`arm-linux-musleabihf`/`mipsel-linux-musl` **644/644** each (3.0 / 2.8 / 3.8 MiB stripped). Headscale scenarios pass locally: `baseline` (bidirectional ICMP), `acl` (`alice→bob` allowed, `bob→alice` dropped), and `magicdns` (`node2.bob.example.internal → 100.64.0.2`).
- **Completed (`Phase 7 — Workstreams 7.1 & 7.2` / Subnet Router Interop & Gateway SNAT Fix):**
  - **Workstream 7.1 (Subnet Router Scenario):** [run-headscale.sh](../scripts/interop/run-headscale.sh) gained a `subnet` scenario: the router runs with a second Docker interface on `192.168.50.0/24` and advertises the prefix, which Headscale auto-approves through [subnet-policy.hujson](../tests/interop/subnet-policy.hujson); a client with `--accept-routes` must install the route in `table 52` and reach `192.168.50.10` through the router. The router restores its WAN default route before the daemon starts so underlay selection matches a real gateway.
  - **Workstream 7.2 (Gateway SNAT Fix):** The scenario showed that SNAT was only applied toward the default-route underlay, so subnet traffic leaving the LAN interface was never masqueraded and replies were dropped. [GatewayForwarding.cpp](../src/platform/linux/GatewayForwarding.cpp) now masquerades every packet leaving the tunnel (`oifname != <tun>`, `! -o <tun>`) whenever subnet SNAT is enabled, and `Apply`/`Cleanup` no longer depend on the underlay interface ([Given_GatewayForwarding.cpp](../tests/linux/Given_GatewayForwarding.cpp) updated accordingly).
  - **Verified measurements:** Extended build **761/761**; minimal build **644/644**; static `x86_64-linux-musl` **644/644** (3.1 MiB stripped). Headscale scenarios pass locally in ~57 s: `baseline`, `acl`, `magicdns`, and `subnet` (`192.168.50.10` reachable through the router).
- **Implemented (`Phase 8 — Workstreams 8.1, 8.2 & 8.3` / Exit Node Forwarding, `dnsmasq` Coexistence & Interop Scenarios):**
  - **Workstream 8.1 (Exit Node Forwarding Hardening):** [GatewayForwarding.cpp](../src/platform/linux/GatewayForwarding.cpp) now masquerades outbound exit-node traffic even when `--snat-subnet-routes=false` (while emitting `return`/`RETURN` exemptions for explicitly advertised subnets), [DnsForwarder.cpp](../src/core/ipn/ipnlocal/DnsForwarder.cpp) keeps `127.0.0.0/8` loopback resolvers local instead of tunneling them to an active exit node, and [NodeHost.cpp](../src/platform/linux/NodeHost.cpp) routes loopback DNS forwards through an unbound `LoopbackDns` socket rather than the `SO_BINDTODEVICE`-bound underlay socket.
  - **Workstream 8.2 (`dnsmasq` Coexistence & Split-DNS Reload):** [SystemDnsBridge.cpp](../src/platform/linux/SystemDnsBridge.cpp) adds `BuildEffectiveSplitDnsDomains()` (combining `DnsDomains`, `MagicDnsDomain`, and split-DNS `DnsRoutes` suffixes), cleans up stale drop-ins when domains clear while retaining bridge ownership, and reloads active `dnsmasq` / `systemd-resolved` services only when drop-in contents change or are removed.
  - **Workstream 8.3 (Headscale `exitnode` & `dnsmasq` Scenarios):** [run-headscale.sh](../scripts/interop/run-headscale.sh), [Dockerfile.client](../tests/interop/Dockerfile.client), and [exitnode-policy.hujson](../tests/interop/exitnode-policy.hujson) add `exitnode` (`--advertise-exit-node --snat-subnet-routes=false` forwarding `192.168.60.10` via `table 52` `0.0.0.0/1` + `128.0.0.0/1`) and `dnsmasq` (preserving `nameserver 127.0.0.1` in `/etc/resolv.conf` and resolving peer MagicDNS via `127.0.0.1` -> `100.100.100.100`).
  - **Verification status:** Added unit coverage in [Given_DnsForwarder.cpp](../tests/core/ipn/ipnlocal/Given_DnsForwarder.cpp), [Given_GatewayForwarding.cpp](../tests/linux/Given_GatewayForwarding.cpp), and [Given_SystemDnsBridge.cpp](../tests/linux/Given_SystemDnsBridge.cpp); `bash -n` syntax check passed on `run-headscale.sh`; full C++/Docker CI execution pending on Linux runners.

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Pre-Phase 1 Cleanup** | Remove UWP frontend, tests, packaging, and CI | **Completed** |
| **Phase 1** | Embedded-ready minimal production client | **Completed** *(Workstreams 1.1, 1.2 & 1.3 Completed)* |
| **Phase 2** | Embedded router & edge gateway capabilities | **Completed** *(Workstreams 2.1, 2.2 & 2.3 Completed)* |
| **Phase 3** | Optional edge operations extensions | **Completed** *(Workstreams 3.1, 3.2 & 3.3 Completed)* |
| **Phase 4** | Field hardening, self-healing state & verification gates | **Completed** *(Workstreams 4.1, 4.2 & 4.3 Completed)* |
| **Phase 5** | Headscale interoperability & release pipeline | **Completed** *(Workstreams 5.1 & 5.2 Completed)* |
| **Phase 6** | Extended Headscale interop: ACL & MagicDNS | **Completed** *(Workstreams 6.1 & 6.2 Completed)* |
| **Phase 7** | Subnet router interop & gateway SNAT | **Completed** *(Workstreams 7.1 & 7.2 Completed)* |
| **Phase 8** | Exit node forwarding, `dnsmasq` coexistence & interop | **Implemented** *(CI verification pending)* |

---

## 2. Current Linux Baseline

Based on the current repository implementation (post-Phase 7), the Linux client provides:

- **Control Plane:** Noise + HTTP/2 streaming netmap synchronization with `zstd` decompression, incremental updates, and automatic reconnection ([SessionImpl.cpp](../src/core/control/client/impl/SessionImpl.cpp), [ConnectionImpl.cpp](../src/core/control/client/impl/ConnectionImpl.cpp), [MapStreamResponse.cpp](../src/core/control/client/MapStreamResponse.cpp)), `--login-server` support (Tailscale and Headscale via `/key?v=141`), auth-key registration, `--advertise-tags`, interactive login URLs, optional QR code rendering, `QueryFeature`, and `SetDnsTxt` for ACME DNS-01.
- **Data Plane, Routing & Security:** Userspace WireGuard via `wireguard-lwip` + `libsodium` ([Tunnel.cpp](../src/core/wgengine/wireguard/Tunnel.cpp), [Router.cpp](../src/core/wgengine/wireguard/Router.cpp)) with `PacketPool` pooling, `recvmmsg`/`sendmmsg`, `UDP_GRO`/GSO probing, and under-load cookie replies; DERP relay transport, Disco peer discovery & direct hole-punching, concurrent IPv4/IPv6 STUN + DERP Netcheck, NAT-PMP/PCP/UPnP port mapping, birthday NAT probing, HTTP proxy `CONNECT` tunneling, ICMP/TSMP `ping`, stateful L3/L4 inbound ACL `PacketFilter` + `--shields-up`, `rtnetlink` `table 52` policy routing, IPv4/IPv6 subnet routing & Exit Nodes (`nftables`/`iptables` SNAT), and optional `--tun=userspace-networking` (SOCKS5 / HTTP outbound proxy).
- **DNS:** In-TUN `100.100.100.100:53` MagicDNS (`A`/`AAAA`) & Split DNS forwarding ([TailnetDns.cpp](../src/core/net/dns/TailnetDns.cpp), [DnsForwarder.cpp](../src/core/ipn/ipnlocal/DnsForwarder.cpp)), RFC 8484 DoH over TLS 1.3, and native `dnsmasq` / `systemd-resolved` split-DNS bridges ([SystemDnsBridge.cpp](../src/platform/linux/SystemDnsBridge.cpp)).
- **Services, Supervision & CLI:** Foreground `daemon` / `up --foreground`, Unix domain socket `LocalApiServer` (`/localapi/v0/{status,whois,health,down,reload}`), systemd `NOTIFY_SOCKET` + `WATCHDOG=1` + `STATUS=`, flash-safe `--statedir`/`--rundir`/`--state=mem:` storage with corrupt-state quarantine, TLS-terminated TCP Funnel (`443`, `8443`, `10000`) with ACME ([FunnelConfig.cpp](../src/core/serve/FunnelConfig.cpp), [PeerApiServer.cpp](../src/platform/linux/PeerApiServer.cpp)), tailnet HTTP `serve` reverse proxy, Tailscale SSH (`--ssh` + `SSHPolicy`), Taildrive client (`100.100.100.100:8080` WebDAV, [FileSystemForLocalImpl.cpp](../src/core/drive/driveimpl/FileSystemForLocalImpl.cpp)), `hosted`/`expose` relay mode, and 13 CLI subcommands (`up`, `daemon`, `down`, `logout`, `status`, `ping`, `set`, `funnel`, `serve`, `expose`, `ip`, `whois`, `netcheck` in [Arguments.cpp](../src/cli/Arguments.cpp)).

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
   - Added CMake pruning switches (`TAILGATE_EMBEDDED_MINIMAL`, `TAILGATE_ENABLE_{QR,TAILDRIVE,FUNNEL,HOSTED}`, `TAILGATE_OPTIMIZE_SIZE`) and configurable UDP/DNS/peer queue defaults (`--udp-buffer-kb`, `TAILGATE_DEFAULT_UDP_BUFFER_KB=256`, `TAILGATE_MAX_PENDING_DNS=256`, `TAILGATE_MAX_PENDING_PEER_BYTES=524288` under minimal builds). Fixed packet-buffer pooling in `TunDevice` was completed in Workstream 2.3 (`TAILGATE_PACKET_POOL_SLOTS=64` minimal / `256` default).

### 3.2 Functional & Security Gaps vs. Official Tailscale Linux Client

| Priority | Gap Area | Current Codebase State | Required Target Capability |
| :--- | :--- | :--- | :--- |
| **P0** | **Inbound ACL Packet Filter & `--shields-up` — *Resolved (Workstream 1.2)*** | **Implemented:** [CapabilityFilters.cpp](../src/core/control/client/CapabilityFilters.cpp) parses full `PacketFilter` rules (`DstPorts`, `IPProto`, wildcards, chunks); [PacketFilter.cpp](../src/core/ipn/ipnlocal/PacketFilter.cpp) & [NodeRuntime.cpp](../src/core/ipn/ipnlocal/NodeRuntime.cpp) enforce stateful L3/L4 ACL filtering and `--shields-up` on inbound traffic. | Full `PacketFilter` parsing (`SrcIPs`, `DstPorts`, protocols) + stateful/stateless L3/L4 filter enforcement and `--shields-up`. |
| **P0** | **Self-Hosted Control (`--login-server`) & `zstd` Netmap — *Resolved (Workstream 1.3)*** | **Implemented:** `--login-server` (`/key?v=141` fetch, custom Noise authority/key & auth URL validation), `facebook/zstd` (`1.5.7`) netmap decompression, TLS 1.3 enabled by default, `--advertise-tags`, LocalAPI `/whois`, and `ip`/`whois`/`netcheck` commands. | `--login-server` (Headscale compatibility), `zstd` netmap compression, TLS 1.3 enabled, `--advertise-tags`, and `netcheck`/`ip`/`whois` CLI commands. |
| **P1** | **Netlink Policy Routing, Subnet Router & Exit Node Server — *Resolved (Workstream 2.1)*** | **Implemented:** [NetlinkRouter.cpp](../src/platform/linux/NetlinkRouter.cpp) manages `rtnetlink` `table 52` + policy rules (`5210`/`5230`/`5250`, `SO_MARK=0x80000`); [IpPrefix.cpp](../src/core/net/packet/IpPrefix.cpp), [Config.cpp](../src/core/wgengine/router/Config.cpp) & [Router.cpp](../src/core/wgengine/wireguard/Router.cpp) add IPv6 subnet/default routing; `--advertise-routes`, `--advertise-exit-node`, `--accept-routes`, `--snat-subnet-routes`, `--exit-node-allow-lan-access`, and [GatewayForwarding.cpp](../src/platform/linux/GatewayForwarding.cpp) (`nftables`/`iptables`) are wired end-to-end. | `rtnetlink` policy routing (`table 52` + `ip rule`), `--advertise-routes`, `--advertise-exit-node`, `--accept-routes`, `--snat-subnet-routes`, `--exit-node-allow-lan-access`, `nftables`/`iptables` SNAT, and IPv6 routing. |
| **P1** | **Cellular & Complex NAT Traversal — *Resolved (Workstream 2.2)*** | **Implemented:** [NetworkMonitor.cpp](../src/platform/linux/NetworkMonitor.cpp) parses `/proc/net/route` & `/proc/net/ipv6_route` and collects non-link-local IPv6 addresses; [Stun.cpp](../src/core/net/stun/Stun.cpp) & [Netcheck.cpp](../src/platform/linux/Netcheck.cpp) run concurrent non-blocking IPv4/IPv6 STUN + TCP DERP probing; [PortMapper.cpp](../src/core/net/PortMapper.cpp)/[PortMapClient.cpp](../src/platform/linux/PortMapClient.cpp), [BirthdayProber.cpp](../src/core/wgengine/magicsock/BirthdayProber.cpp), and [HttpProxy.cpp](../src/platform/linux/impl/HttpProxy.cpp) add NAT-PMP/PCP/UPnP, birthday probing, and HTTP CONNECT proxy support. | Multi-STUN Netcheck, DERP latency probing, IPv6 underlay & IPv6 STUN, UPnP/NAT-PMP/PCP port mapping, symmetric NAT birthday probing, and HTTP proxy traversal. |
| **P1** | **Data-Plane Throughput & Hardening — *Resolved (Workstream 2.3)*** | **Implemented:** [PacketPool.h](../include/tailgate/base/PacketPool.h) & [TunDevice.cpp](../src/platform/linux/impl/TunDevice.cpp) pool read buffers; [UdpSocketFactory.cpp](../src/platform/linux/impl/UdpSocketFactory.cpp) & [ConnectionImpl.cpp](../src/core/wgengine/magicsock/impl/ConnectionImpl.cpp) batch datagrams via `recvmmsg`/`sendmmsg` with `UDP_GRO`/`ProbeUdpGsoSupport`; [Tunnel.cpp](../src/core/wgengine/wireguard/Tunnel.cpp) reuses encryption scratch buffers and emits under-load cookie replies; [embedded-linux.cmake](../cmake/toolchains/embedded-linux.cmake) adds ARMv8 crypto/NEON flags. | Packet buffer pooling, `recvmmsg`/`sendmmsg` + UDP GSO/GRO, WireGuard cookie responses, ARMv8/NEON crypto verification, and optional Linux 5.6+ kernel WireGuard backend evaluation. |
| **P2** | **Optional Edge Ops — *Resolved (Workstreams 3.1–3.3)*** | **Implemented:** Userspace networking (`--tun=userspace-networking`, `--socks5-server`, `--outbound-http-proxy-listen`), Tailscale SSH (`--ssh`, `SSHPolicy`, `/dev/ptmx` PTY server over `libsodium`), lightweight `tailgate serve` reverse proxy, DoH upstream DNS over TLS 1.3 (`MbedTLS`), and `dnsmasq`/`systemd-resolved` split-DNS hooks. | Optional SOCKS5/HTTP userspace networking, Tailscale SSH, lightweight HTTP `serve` for device admin UIs, and DoH upstream DNS. |

---

## 4. Third-Party Dependency Strategy

Because Linux release binaries are statically linked (`-static` in [Targets.cmake](../cmake/Targets.cmake#L35-L38)), any added library **must** use a permissive license (MIT, BSD, Apache-2.0) compatible with static distribution. Static linking of LGPL/GPL libraries (`libnl`, `libdbus`, `libssh`) is explicitly avoided.

### 4.1 Dependencies to Add

| Capability | Recommended Library | License | Notes |
| :--- | :--- | :--- | :--- |
| **Netmap `zstd` Compression** | **`facebook/zstd` (`1.5.7` `libzstd_static`)** | BSD-3-Clause | **Integrated (`TAILGATE_ENABLE_ZSTD=ON`):** Pure C, ~200 KB stripped binary impact (~150–300 KB static footprint); essential for large tailnets and low-RAM devices. |
| **Netlink Routing/NAT, ACL Filter, Netcheck, UPnP/PMP/PCP, TUN-DNS, LocalAPI, SOCKS5** | **None (Zero new dependencies)** | — | Implemented directly over Linux `NETLINK_ROUTE`/`NETLINK_NETFILTER` sockets and existing `libsodium`, `MbedTLS`, `llhttp`, `nlohmann_json`, and `lwIP`. |
| **DoH Upstream DNS & HTTP `serve` (Phase 3)** | **None (In-tree RFC 8484 POST over TLS 1.3 `MbedTLS` + HTTP/1.1 `llhttp`)** | In-tree | Zero new dependencies; avoids `nghttp2` binary weight while supporting DoH upstream resolvers and tailnet `serve` reverse proxying (`TAILGATE_ENABLE_SERVE`). |
| **Tailscale SSH (Phase 3)** | **Minimal SSHv2 server over `libsodium`** | In-tree | Implemented (`TAILGATE_ENABLE_SSH`); avoids static LGPL-2.1 `libssh` and delegates auth to netmap `SSHPolicy` rather than PAM/passwords. |

### 4.2 Existing Dependencies to Prune & Decouple

| Existing Dependency | Current Coupling | Optimization Plan |
| :--- | :--- | :--- |
| **`lwIP`** | `tailgate_core_net` decoupled via POSIX `inet_pton`/`inet_ntop` ([IpAddress.cpp](../src/core/net/IpAddress.cpp)); `tailgate_wireguard_crypto` (`wireguard-lwip`) still links `tailgate_core_wgengine_netstack_lwip` (`lwipcore`). | `tailgate_core_wgengine_netstack` is disabled cleanly when `TAILGATE_HAS_NETSTACK=OFF` (`TAILGATE_ENABLE_TAILDRIVE=OFF` and `TAILGATE_ENABLE_USERSPACE_NET=OFF`); removing the remaining `wireguard-lwip` header/target coupling is still needed to drop `lwipcore` completely in minimal builds. |
| **`Expat` & `Boost::url`** | Used only by Taildrive WebDAV (`compositedav`, `dirfs`) and `hosted`. | **Done:** Guarded behind `TAILGATE_ENABLE_TAILDRIVE=OFF` and `TAILGATE_ENABLE_HOSTED=OFF`. |
| **`Zint`** | Used only by `tailgate_core_qr` for terminal QR rendering. | **Done:** Guarded behind `TAILGATE_ENABLE_QR=OFF` (embedded devices use auth keys or URL logs). |
| **`Boost::algorithm`** | Replaced across Core and Linux (`to_lower`, `split`, `trim`, `join`, `hex`). | **Done:** Replaced with C++20 helpers in [Strings.h](../include/tailgate/base/Strings.h); **Boost is completely eliminated** when `TAILGATE_EMBEDDED_MINIMAL=ON`. |
| **`c-ares`** | Linux-only async DNS resolver. | **Retained** (MIT): avoids glibc static NSS failures and `/etc/resolv.conf` resolution loops. |

With `-DTAILGATE_EMBEDDED_MINIMAL=ON -DTAILGATE_STATIC_LINKING=OFF` on GCC 13.3.0 (`x86_64`, `-Os -ffunction-sections -fdata-sections -Wl,--gc-sections`) including `zstd 1.5.7`, DoH, `SystemDnsBridge`, and all Phase 1–3 baseline features, the stripped `tailgate` binary remains **2.5M** (`3.3M` unstripped). Static `musl` cross-builds (`cmake/toolchains/embedded-linux.cmake`) will add static libc/`libstdc++`.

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

1. **Workstream 2.1 — Netlink Policy Routing & Gateway Forwarding — *Completed***
   - Replaced `ioctl(SIOCADDRT)` with `AF_NETLINK`/`NETLINK_ROUTE` policy routing ([NetlinkRouter.cpp](../src/platform/linux/NetlinkRouter.cpp): `table 52`, `suppress_prefixlength 0`, `SO_MARK=0x80000` fwmark bypass on underlay UDP/TCP sockets).
   - Implemented `--advertise-routes`, `--advertise-exit-node`, `--accept-routes`, `--snat-subnet-routes`, `--exit-node-allow-lan-access`, `nftables`/`iptables` forwarding & SNAT ([GatewayForwarding.cpp](../src/platform/linux/GatewayForwarding.cpp)), `HostInfo::SetRoutableIps`, and IPv6 subnet/default routing ([IpPrefix.cpp](../src/core/net/packet/IpPrefix.cpp), [Config.cpp](../src/core/wgengine/router/Config.cpp), [Router.cpp](../src/core/wgengine/wireguard/Router.cpp)).
2. **Workstream 2.2 — Cellular & Complex NAT Traversal — *Completed***
   - Enabled non-link-local IPv6 addresses and `/proc/net/ipv6_route` default-route ranking in [NetworkMonitor.cpp](../src/platform/linux/NetworkMonitor.cpp) plus RFC 5389 IPv6 `XOR-MAPPED-ADDRESS` decoding in [Stun.cpp](../src/core/net/stun/Stun.cpp).
   - Added concurrent `poll()` multi-STUN (IPv4 + IPv6) & TCP DERP latency Netcheck ([Netcheck.cpp](../src/platform/linux/Netcheck.cpp)), NAT-PMP / PCP / UPnP gateway port mapping ([PortMapper.cpp](../src/core/net/PortMapper.cpp), [PortMapClient.cpp](../src/platform/linux/PortMapClient.cpp)), bounded symmetric NAT birthday port probing ([BirthdayProber.cpp](../src/core/wgengine/magicsock/BirthdayProber.cpp)), and `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` `CONNECT` traversal ([HttpProxy.cpp](../src/platform/linux/impl/HttpProxy.cpp), [TcpStream.cpp](../src/platform/linux/impl/TcpStream.cpp)).
3. **Workstream 2.3 — Data-Plane Throughput & Low-Memory Optimization — *Completed***
   - Added fixed-capacity TUN packet pooling ([PacketPool.h](../include/tailgate/base/PacketPool.h), `TAILGATE_PACKET_POOL_SLOTS` = `64` minimal / `256` default) and reusable WireGuard transport encryption scratch buffers.
   - Added `recvmmsg`/`sendmmsg` UDP batching and `UDP_GRO` / `ProbeUdpGsoSupport` ([UdpSocketFactory.cpp](../src/platform/linux/impl/UdpSocketFactory.cpp), [ConnectionImpl.cpp](../src/core/wgengine/magicsock/impl/ConnectionImpl.cpp)), WireGuard under-load `MESSAGE_COOKIE_REPLY` challenge/response ([Tunnel.cpp](../src/core/wgengine/wireguard/Tunnel.cpp)), and optional ARMv8 Crypto (`TAILGATE_ARMV8_CRYPTO`) / ARMv7 NEON (`TAILGATE_ARMV7_NEON`) toolchain options ([embedded-linux.cmake](../cmake/toolchains/embedded-linux.cmake)).

### Phase 3: Optional Edge Operations Extensions (Modular, Completed)

All three modular workstreams were delivered with **zero new third-party dependencies**, gated behind CMake switches (`OFF` in `TAILGATE_EMBEDDED_MINIMAL=ON`):

1. **Workstream 3.1 — Userspace Networking without `CONFIG_TUN` (`TAILGATE_ENABLE_USERSPACE_NET`) — *Completed***
   - Added `--tun=userspace-networking`, `--socks5-server`, `--outbound-http-proxy-listen`, `TunDevice` TUN-open bypass, `LocalServices::DialTcp` netstack hook, RFC 1928 SOCKS5 & HTTP CONNECT/forward codecs ([Socks5.cpp](../src/core/net/proxy/Socks5.cpp), [HttpOutboundProxy.cpp](../src/core/net/proxy/HttpOutboundProxy.cpp)), and [UserspaceProxyServer.cpp](../src/platform/linux/UserspaceProxyServer.cpp).
2. **Workstream 3.2 — Tailscale SSH (`TAILGATE_ENABLE_SSH`) — *Completed***
   - Added netmap `SSHPolicy` parsing & ACL evaluation ([SshPolicy.cpp](../src/core/types/netmap/SshPolicy.cpp)), `HostInfo::SetSshHostKeys`, pure in-tree SSHv2 protocol & crypto over `libsodium` ([SshCrypto.cpp](../src/core/ssh/SshCrypto.cpp), [SshSession.cpp](../src/core/ssh/SshSession.cpp)), `--ssh` CLI/settings wiring, and Linux PTY/exec server ([SshServer.cpp](../src/platform/linux/SshServer.cpp)).
3. **Workstream 3.3 — Lightweight `serve`, DoH & System DNS Bridges (`TAILGATE_ENABLE_SERVE` + Core DNS) — *Completed***
   - Added `tailgate serve` HTTP reverse proxy with `Tailscale-User-{Login,Name}` & `X-Forwarded-*` header injection ([ServeConfig.cpp](../src/core/serve/ServeConfig.cpp), [ServeServer.cpp](../src/platform/linux/ServeServer.cpp)), RFC 8484 DoH upstream DNS over TLS 1.3 ([Doh.cpp](../src/core/net/dns/Doh.cpp), [DohClient.cpp](../src/platform/linux/DohClient.cpp), [DnsForwarder.cpp](../src/core/ipn/ipnlocal/DnsForwarder.cpp)), and `dnsmasq`/`systemd-resolved` split-DNS integration ([SystemDnsBridge.cpp](../src/platform/linux/SystemDnsBridge.cpp)).

### Phase 4: Field Hardening & Verification Gates (Completed)

**Goal:** Make field deployments observable and self-healing, and continuously verify the musl cross-compilation matrix and resource budgets.

1. **Workstream 4.1 — Service-Manager Watchdog & Status Reporting — *Completed***
   - Added `WATCHDOG_USEC`/`WATCHDOG_PID` parsing with `WATCHDOG=1` heartbeats issued only after event-loop progress, plus single-line `STATUS=` publishing ([Lifecycle.cpp](../src/platform/linux/Lifecycle.cpp), [NodeHost.cpp](../src/platform/linux/NodeHost.cpp)). The systemd unit ships `WatchdogSec=30s` and `TimeoutStopSec=20s` ([tailgate.service](../contrib/init/tailgate.service)).
2. **Workstream 4.2 — Self-Healing State & Flash Hygiene — *Completed***
   - Corrupt persistent JSON is quarantined (bounded to the newest three copies) and regenerated instead of blocking startup, crashed-writer `.tmp.<pid>.<seq>` files are reaped at daemon start, and `durableWrites`/`volatileWrites` counters are published through LocalAPI health ([State.cpp](../src/platform/linux/State.cpp), [LocalApiServer.cpp](../src/platform/linux/LocalApiServer.cpp)).
3. **Workstream 4.3 — Verification Gates — *Completed***
   - [embedded.yml](../.github/workflows/embedded.yml) cross-builds and tests `x86_64`/`aarch64`/`armv7hf`/`mipsel` musl targets (unit tests executed with `qemu-user`) and fails builds whose stripped binary exceeds 4 MiB ([scripts/check-size-budget.sh](../scripts/check-size-budget.sh)). Reliability tests cover quarantine recovery, stale-temp cleanup, power-loss leftovers, and zero durable flash writes in steady state. The toolchain now honors `TAILGATE_CROSS_TRIPLE`/`TAILGATE_CROSS_COMPILER_PREFIX`, propagates architecture variables into `try_compile`, and excludes lwIP's host example app from musl generation.

### Phase 5: Interoperability & Release Readiness (Completed)

**Goal:** Validate the client against a real self-hosted control plane and ship reproducible release artifacts.

1. **Workstream 5.1 — Headscale Interop Harness — *Completed***
   - [run-headscale.sh](../scripts/interop/run-headscale.sh) starts Headscale 0.22.3 with a runtime CA and TLS on the in-network alias `headscale`, creates a reusable preauth key, and runs two `--tun=userspace-networking` clients with `--ca-bundle`. It asserts `BackendState=Running`, distinct `100.64.0.0/10` addresses, mutual peer visibility, and `tailgate ping` success over DERP plus a direct path. The harness needs neither `/dev/net/tun` nor `CAP_NET_ADMIN`; [interop.yml](../.github/workflows/interop.yml) runs it in CI.
   - Interop testing drove tolerant netmap parsing in [NetworkMapParser.cpp](../src/core/control/client/NetworkMapParser.cpp) for omitted `Peers`/`DNSConfig`/`DNSConfig.Routes` fields, resolver-less maps, and single-node DERP region selection.
2. **Workstream 5.2 — Release Pipeline — *Completed***
   - [package-release.sh](../scripts/package-release.sh) assembles `tailgate-<version>-<triple>.tar.gz` containing the stripped static binary, `LICENSE.md`, `README.md`, and `contrib/init/`. [release.yml](../.github/workflows/release.yml) builds all four musl targets on `v*` tags, emits `SHA256SUMS`, and creates the GitHub release with generated notes.

### Phase 6: Extended Interoperability — ACL & MagicDNS (Completed)

**Goal:** Exercise the security and tailnet-DNS data paths against a real control plane rather than unit fakes.

1. **Workstream 6.1 — TUN-Mode Scenario Harness — *Completed***
   - [run-headscale.sh](../scripts/interop/run-headscale.sh) starts a fresh Headscale 0.22.3 per scenario with two users (`alice`, `bob`) and two TUN-mode nodes, then asserts real traffic: `baseline` (bidirectional ICMP plus `table 52` routing), `acl` (Headscale policy allows `alice→bob` and drops `bob→alice` at the destination), and `magicdns` (`100.100.100.100/32` route present and peer names resolved). Scenarios query MagicDNS directly, avoiding container resolver rewrites, and CI runs `all` after a TUN availability check.
2. **Workstream 6.2 — Interop-Driven Fixes — *Completed***
   - Added the `100.100.100.100/32` tunnel route whenever MagicDNS is enabled ([Config.cpp](../src/core/wgengine/router/Config.cpp)), and made the local resolver answer exact peer names even when they belong to another Headscale user's domain ([TailnetDns.cpp](../src/core/net/dns/TailnetDns.cpp)).

### Phase 7: Subnet Router Interop & Gateway SNAT (Completed)

**Goal:** Prove a Tailgate node can route a non-Tailscale LAN into the tailnet, and correct the gateway NAT rules accordingly.

1. **Workstream 7.1 — Subnet Router Scenario — *Completed***
   - The `subnet` scenario attaches the router to a second Docker network (`192.168.50.0/24`) with a LAN host at `192.168.50.10`, advertises the prefix, restores the WAN default route before startup, and relies on Headscale `autoApprovers` to enable the route. The client runs with `--accept-routes`; the scenario asserts the `table 52` route and a real ICMP round trip through the router.
2. **Workstream 7.2 — Gateway SNAT Fix — *Completed***
   - [GatewayForwarding.cpp](../src/platform/linux/GatewayForwarding.cpp) previously masqueraded only toward the underlay interface, so packets exiting the LAN interface kept their `100.64.0.0/10` source and replies were dropped. The nftables/iptables rules now masquerade everything leaving the tunnel, and the underlay parameter was removed from the forwarding API.

### Phase 8: Exit Node Forwarding, `dnsmasq` Coexistence & Interop (Implemented)

**Goal:** Ensure exit-node traffic masquerades properly even with `--snat-subnet-routes=false`, make `dnsmasq` split-DNS coexistence work against live daemons, and add automated Headscale scenarios for both.

1. **Workstream 8.1 — Exit Node Forwarding Hardening — *Implemented***
   - [GatewayForwarding.cpp](../src/platform/linux/GatewayForwarding.cpp) now keeps `masquerade`/`MASQUERADE` active whenever `--advertise-exit-node` is enabled, emitting `return`/`RETURN` rules for explicitly advertised subnets when `--snat-subnet-routes=false`.
   - [DnsForwarder.cpp](../src/core/ipn/ipnlocal/DnsForwarder.cpp) avoids tunneling `127.0.0.0/8` loopback resolvers through an active exit node, and [NodeHost.cpp](../src/platform/linux/NodeHost.cpp) dispatches loopback DNS forwards through an unbound `LoopbackDns` socket instead of the `SO_BINDTODEVICE` underlay socket.
2. **Workstream 8.2 — `dnsmasq` Coexistence & Split-DNS Reload — *Implemented***
   - [SystemDnsBridge.cpp](../src/platform/linux/SystemDnsBridge.cpp) adds `BuildEffectiveSplitDnsDomains()` (combining `DnsDomains`, `MagicDnsDomain`, and split-DNS `DnsRoutes` suffixes), cleans up stale drop-ins on empty domain sets without relinquishing resolver ownership, and reloads `dnsmasq` / `systemd-resolved` only on drop-in create/update/remove transitions.
3. **Workstream 8.3 — Extended Headscale Interop Scenarios — *Implemented***
   - Added `exitnode` and `dnsmasq` scenarios to [run-headscale.sh](../scripts/interop/run-headscale.sh), [Dockerfile.client](../tests/interop/Dockerfile.client), and [exitnode-policy.hujson](../tests/interop/exitnode-policy.hujson).

---

## 6. Summary & Verification Criteria

### Milestone Summary

| Milestone | Scope | Effort | Added Dependencies | Pruned Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 1** | Safe, pruned, musl-ready edge client | **Completed** | `zstd` | `lwIP`, `Expat`, `Zint`, `Boost` |
| **Phase 1 + 2** | Full embedded router & gateway client | **Completed** | `zstd` | `lwIP`, `Expat`, `Zint`, `Boost` |
| **Phase 1 + 2 + 3** | Full client + SSH / Userspace Net / Serve / DoH | **Completed** | `zstd` *(zero new deps in Phases 2–3)* | `Expat`, `Zint`, `Boost` (`netstack` kept only if userspace net/Taildrive enabled; `lwipcore` still linked by `wireguard-lwip`) |
| **Phase 1 + 2 + 3 + 4** | Production client + field hardening & verification gates | **Completed** | `zstd` *(zero new deps in Phases 2–4)* | `Expat`, `Zint`, `Boost` (`netstack` kept only if userspace net/Taildrive enabled; `lwipcore` still linked by `wireguard-lwip`) |
| **Phase 1 + 2 + 3 + 4 + 5** | Production client + interop validation & release artifacts | **Completed** | `zstd` *(zero new deps in Phases 2–5)* | `Expat`, `Zint`, `Boost` (`netstack` kept only if userspace net/Taildrive enabled; `lwipcore` still linked by `wireguard-lwip`) |
| **Phase 1 + 2 + 3 + 4 + 5 + 6** | Production client + ACL/MagicDNS interop | **Completed** | `zstd` *(zero new deps in Phases 2–6)* | `Expat`, `Zint`, `Boost` (`netstack` kept only if userspace net/Taildrive enabled; `lwipcore` still linked by `wireguard-lwip`) |
| **Phase 1 + 2 + 3 + 4 + 5 + 6 + 7** | Production client + subnet router interop | **Completed** | `zstd` *(zero new deps in Phases 2–7)* | `Expat`, `Zint`, `Boost` (`netstack` kept only if userspace net/Taildrive enabled; `lwipcore` still linked by `wireguard-lwip`) |
| **Phase 1–8** | Production client + exit-node & `dnsmasq` coexistence | **Implemented** | `zstd` *(zero new deps in Phases 2–8)* | `Expat`, `Zint`, `Boost` (`netstack` kept only if userspace net/Taildrive enabled; `lwipcore` still linked by `wireguard-lwip`) |

### Verification Criteria

- **Cross-Compilation CI Matrix:** Green builds and unit tests across `x86_64-linux-musl`, `aarch64-linux-musl`, `arm-linux-musleabihf`, and `mipsel-linux-musl` using GCC 12/13 (`libstdc++`). *Implemented in Phase 4 ([embedded.yml](../.github/workflows/embedded.yml), Bootlin GCC 13.3.0 musl toolchains, `qemu-user` test execution); `x86_64-linux-musl` verified locally with 638/638 tests and a 3.1 MiB stripped static binary.*
- **Resource Budgets:** Minimal Phase 1 stripped static binary ≤ 4 MB; idle RSS ≤ 15 MB on typical tailnets. *Binary budget enforced in CI by [scripts/check-size-budget.sh](../scripts/check-size-budget.sh); steady-state flash writes measured through the LocalAPI counters.*
- **Interoperability Suites:** Automated integration tests against both official Tailscale control/DERP and Headscale (ACL enforcement, subnet routing, exit node forwarding, IPv6 cellular underlay, and `dnsmasq` coexistence). *Implemented in Phases 5–8 for Headscale: control + embedded DERP with a two-node tailnet, ACL allow/deny enforcement, cross-user MagicDNS, subnet router with LAN-side SNAT, exit node forwarding, and `dnsmasq` coexistence ([interop.yml](../.github/workflows/interop.yml)). IPv6 underlay and official Tailscale control remain outstanding.*
- **Embedded Reliability Checks:** Flash-write frequency assertions (zero periodic writes to `--statedir` during steady-state traffic) and power-loss recovery tests on `identity.json`. *Implemented in Phase 4: `Given_State` tests plus `durableWrites`/`volatileWrites` LocalAPI health counters.*
