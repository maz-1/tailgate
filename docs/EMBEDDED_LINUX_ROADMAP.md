# Tailgate Embedded Linux Architecture & Current State

## 1. Scope & Non-Goals

**Tailgate** is a C++20 Linux and Embedded Linux Tailscale-compatible client targeting OpenWrt routers, Buildroot/Yocto images (including Sipeed NanoKVM `riscv64`), and x86_64/ARM/MIPS/RISC-V edge gateways without a Go runtime or garbage collector.

### Design Principles
- **Small Static Footprint:** Statically linked `musl` builds omit heavy desktop/enterprise components by default (`TAILGATE_EMBEDDED_MINIMAL=ON`, staying under the 4 MiB stripped size budget).
- **Event-Driven Dataplane:** Single `epoll`-driven Linux event loop ([NodeHost.cpp](../src/platform/linux/NodeHost.cpp)) and modular `tailgate_core` libraries.
- **Permissive Static Licensing:** Only MIT/BSD/Apache-2.0 compatible libraries are linked; LGPL/GPL static dependencies (`libnl`, `libdbus`, `libssh`) and glibc NSS calls (`getaddrinfo`, `getpwuid`) are avoided.

### Explicit Non-Goals
- Desktop and mobile GUI frontends (Windows, macOS, iOS, Android).
- Taildrop (`tailscale file`), Taildrive server (`tailscale drive share`), and Tailnet Lock (TKA).
- Kernel `wireguard.ko` backend (userspace WireGuard + `libsodium` is retained so DERP relay, Disco hole-punching, and `--tun=userspace-networking` share a single dataplane).

---

## 2. Implemented Client Capabilities

### Control Plane & Identity
- **Noise + HTTP/2 Netmap Sync:** Streaming updates with `zstd` (`1.5.7`) decompression, TLS 1.3 by default, automatic reconnect, `--login-server` support (Tailscale & Headscale via the versioned `/key` endpoint), auth-key login, `--advertise-tags`, interactive auth URLs, and optional QR code rendering ([SessionImpl.cpp](../src/core/control/client/impl/SessionImpl.cpp), [ConnectionImpl.cpp](../src/core/control/client/impl/ConnectionImpl.cpp), [MapStreamResponse.cpp](../src/core/control/client/MapStreamResponse.cpp)).
- **Multi-Profile Isolation:** Profile-scoped state directories (`profiles/<name>/` and `active-profile` in [State.cpp](../src/platform/linux/State.cpp)) with `tailgate switch [<profile> | --list] [--json]` live switching.

### Dataplane, Routing & NAT Traversal
- **Userspace WireGuard & Socket Batching:** In-tree WireGuard cryptography over `libsodium` ([Tunnel.cpp](../src/core/wgengine/wireguard/Tunnel.cpp)), fixed-slot `PacketPool` TUN buffering ([PacketPool.h](../include/tailgate/base/PacketPool.h)), under-load `MESSAGE_COOKIE_REPLY`, dual-stack `AF_INET6`/`AF_INET` UDP sockets (`IPV6_V6ONLY=0`), `recvmmsg`/`sendmmsg` batching, and `UDP_GRO`/`UDP_SEGMENT` GSO coalescing ([UdpSocketFactory.cpp](../src/platform/linux/impl/UdpSocketFactory.cpp)).
- **NAT Traversal:** Dual-stack IPv4/IPv6 Disco hole-punching, concurrent multi-STUN + TCP DERP latency Netcheck ([Netcheck.cpp](../src/platform/linux/Netcheck.cpp)), NAT-PMP/PCP/UPnP gateway port mapping ([PortMapClient.cpp](../src/platform/linux/PortMapClient.cpp)), bounded symmetric NAT birthday probing ([BirthdayProber.cpp](../src/core/wgengine/magicsock/BirthdayProber.cpp)), and HTTP `CONNECT` proxy tunneling (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`).
- **Policy Routing, Subnets & Exit Nodes:** Direct `AF_NETLINK`/`NETLINK_ROUTE` policy routing (`table 52`, `suppress_prefixlength 0`, `SO_MARK=0x80000` bypass in [NetlinkRouter.cpp](../src/platform/linux/NetlinkRouter.cpp)), IPv4/IPv6 subnet routing & exit-node support (`--advertise-routes`, `--advertise-exit-node`, `--accept-routes`, `--snat-subnet-routes`, `--exit-node-allow-lan-access`), and `nftables`/`iptables` forwarding & SNAT ([GatewayForwarding.cpp](../src/platform/linux/GatewayForwarding.cpp)).
- **Security & Ping:** Full `PacketFilter` parsing and stateful L3/L4 inbound ACL enforcement with outbound conntrack and `--shields-up` ([PacketFilter.cpp](../src/core/ipn/ipnlocal/PacketFilter.cpp)), plus IPv4/IPv6 Disco and TSMP `tailgate ping` (`TrackerImpl.cpp`, [Tsmp.cpp](../src/core/net/packet/Tsmp.cpp)).
- **Userspace Networking & Outbound Proxies (`TAILGATE_ENABLE_USERSPACE_NET`):** `--tun=userspace-networking`, `--socks5-server`, and `--outbound-http-proxy-listen` ([UserspaceProxyServer.cpp](../src/platform/linux/UserspaceProxyServer.cpp)), plus shared `PeerDialer` TCP dialing ([PeerDialer.cpp](../src/platform/linux/PeerDialer.cpp)) for `tailgate nc` and `tailgate ssh`.

### DNS & Split-DNS Integration
- **In-TUN MagicDNS:** `100.100.100.100:53` and `[fd7a:115c:a1e0::53]:53` TUN interception (`HostDnsQuery` in [NodeRuntime.cpp](../src/core/ipn/ipnlocal/NodeRuntime.cpp), [TailnetDns.cpp](../src/core/net/dns/TailnetDns.cpp)) avoiding host `:53` port conflicts.
- **Upstream & Bridges:** Dual-stack IPv4/IPv6 UDP forwarding with loopback exemption, RFC 8484 DoH over TLS 1.3 ([DohClient.cpp](../src/platform/linux/DohClient.cpp)), and native `dnsmasq` / `systemd-resolved` split-DNS configuration bridges ([SystemDnsBridge.cpp](../src/platform/linux/SystemDnsBridge.cpp)).

### Services, SSH, TLS Certificates & CLI
- **Serve, Funnel & TLS Certificates:** Tailnet HTTP/HTTPS `serve` reverse proxy with `PathPrefix` rewriting and trusted identity header injection ([ServeConfig.cpp](../src/core/serve/ServeConfig.cpp), [ServeServer.cpp](../src/platform/linux/ServeServer.cpp), [TlsServer.cpp](../src/core/serve/TlsServer.cpp)), TLS-terminated TCP Funnel (`443`/`8443`/`10000`) with ACME DNS-01 issuance & caching ([PeerApiServer.cpp](../src/platform/linux/PeerApiServer.cpp), [NodeBootstrap.cpp](../src/core/ipn/ipnlocal/NodeBootstrap.cpp)), `CertDomains` status exposure, and `tailgate cert` PEM export (`0644`/`0600`).
- **Tailscale SSH:** Pure in-tree SSHv2 server and client over `libsodium` (`curve25519-sha256`, `ssh-ed25519`, `chacha20-poly1305@openssh.com` in [SshSession.cpp](../src/core/ssh/SshSession.cpp)), `SSHPolicy` authorization ([SshPolicy.cpp](../src/core/types/netmap/SshPolicy.cpp)), `/dev/ptmx` server ([SshServer.cpp](../src/platform/linux/SshServer.cpp)), and `tailgate ssh [user@]<host> [command...]` client ([SshClient.cpp](../src/platform/linux/SshClient.cpp)).
- **Daemon Supervision, Flash Safety & Observability:** `--statedir`/`--rundir`/`--socket`/`--state=<file>`/`--state=mem:` storage split, `tailscaled` multi-call `argv[0]` dispatch (`--port`, `--version`, `--cleanup`, `--no-logs-no-support`), `fsync` + atomic `rename` with write deduplication and corrupt-state quarantine, `--ca-bundle` / embedded root CAs, systemd `NOTIFY_SOCKET` (`READY=1`/`RELOADING=1`/`WATCHDOG=1`/`STATUS=`), Unix socket LocalAPI (`/localapi/v0/{status,whois,health,metrics,down,reload}` in [LocalApiServer.cpp](../src/platform/linux/LocalApiServer.cpp)), init templates in [contrib/init/](../contrib/init/), and CLI subcommands (`up`, `login`, `daemon`, `cleanup`, `down`, `logout`, `switch`, `status`, `ping`, `nc`, `ssh`, `set`, `funnel`, `serve`, `cert`, `expose`, `ip`, `whois`, `netcheck`, `health`, `metrics`, `version`, `exit-node list`, `bugreport`) with Go `Timeout`/`Self.TailscaleIPs`/`CurrentTailnet.Name` JSON compatibility.

---

## 3. Build Configuration & Dependency Footprint

### CMake Feature & Resource Toggles
- **Minimal Profile (`TAILGATE_EMBEDDED_MINIMAL=ON`):** Enables `zstd` netmap compression, size optimization (`TAILGATE_OPTIMIZE_SIZE`), and embedded CA fallback (`TAILGATE_EMBED_CA_BUNDLE=ON`), while defaulting optional modules (`TAILGATE_ENABLE_{USERSPACE_NET,SSH,SERVE,FUNNEL,HOSTED,QR,TAILDRIVE}`) and `TAILGATE_HAS_NETSTACK` to `OFF` with conservative queue defaults (`--udp-buffer-kb`, `256` KiB UDP buffer, `256` pending DNS, `512` KiB pending peer bytes, `64` packet pool slots).
- **Full Profile (`TAILGATE_EMBEDDED_MINIMAL=OFF`):** Enables all optional modules including Taildrive client, terminal QR rendering, hosted relay, SSH, Serve/Funnel, and userspace networking.
- **Static Cross-Compilation:** [cmake/toolchains/embedded-linux.cmake](../cmake/toolchains/embedded-linux.cmake) with `-DTAILGATE_STATIC_LINKING=ON` supports Bootlin `musl` toolchains (`x86_64`, `aarch64`, `armv7hf`, `mipsel`, `riscv64-lp64d`) with optional `TAILGATE_ARMV8_CRYPTO` and `TAILGATE_ARMV7_NEON`.

### Dependency Pruning Summary

| Component / Dependency | Build Role & Status |
| :--- | :--- |
| **`libsodium`, `MbedTLS`, `llhttp`, `nlohmann_json`, `CLI11`, `c-ares`, `zstd`** | Core runtime dependencies retained in all Linux builds (permissively licensed). |
| **`lwIP` (`lwipcore`)** | Pruned in minimal builds (`TAILGATE_HAS_NETSTACK=OFF`) using type-only shims in [lwip_shim](../src/core/wgengine/wireguard/lwip_shim/lwip/arch.h); enabled only for `USERSPACE_NET` or `TAILDRIVE`. |
| **`Expat` & `Boost::url`** | Enabled only when `TAILGATE_ENABLE_TAILDRIVE=ON` or `TAILGATE_ENABLE_HOSTED=ON`. |
| **`Zint`** | Enabled only when `TAILGATE_ENABLE_QR=ON`. |
| **`Boost::algorithm`** | Removed completely in favor of [Strings.h](../include/tailgate/base/Strings.h). |

---

## 4. Automated Workflows & Verification Gates

- **Embedded CI & Size Gate ([.github/workflows/embedded.yml](../.github/workflows/embedded.yml)):** Cross-compiles and runs unit tests via `qemu-user` for `x86_64`, `aarch64`, `armv7hf`, `mipsel`, and `riscv64` `musl` targets, enforcing the ≤ 4 MiB stripped binary budget with [scripts/check-size-budget.sh](../scripts/check-size-budget.sh).
- **Headscale Interop Harness ([.github/workflows/interop.yml](../.github/workflows/interop.yml), [scripts/interop/run-headscale.sh](../scripts/interop/run-headscale.sh)):** Automated scenario suite (`userspace`, `baseline`, `acl`, `magicdns`, `subnet`, `exitnode`, `dnsmasq`, `ipv6`).
- **Release Packaging ([.github/workflows/release.yml](../.github/workflows/release.yml), [scripts/package-release.sh](../scripts/package-release.sh)):** Produces stripped static `musl` tarballs (`tailgate-<version>-<triple>.tar.gz`) with `LICENSE.md`, `README.md`, `contrib/init/`, and `SHA256SUMS`.
- **Remaining External Validation:** Live integration against official Tailscale SaaS control/DERP servers (non-mocked) and full multi-arch Docker/QEMU CI execution on external runners.
