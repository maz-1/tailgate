# Tailgate

[![Discord Invite][2]][1]

<img src="res/logo.svg" style="width: 128px">

A minimal [Tailscale](https://github.com/tailscale/tailscale) client in C++.

## Overview

Tailgate is a Tailscale client written in portable C++. It aims to support platforms where Go is not
available.

## Platform Support

Tailgate currently focuses on:
- Linux (including Embedded Linux targets; see [docs/EMBEDDED_LINUX_ROADMAP.md](docs/EMBEDDED_LINUX_ROADMAP.md)).

### Embedded Linux Build & Daemon Usage

`-DTAILGATE_EMBEDDED_MINIMAL=ON` drops lwIP (`Taildrive`, userspace networking), QR, SSH, Serve,
Funnel/ACME and hosted mode, builds with `-Os` and section GC, and lowers the queue/pool defaults.
Subsystems can be re-enabled individually with `-DTAILGATE_ENABLE_USERSPACE_NET=ON`,
`-DTAILGATE_ENABLE_SSH=ON`, `-DTAILGATE_ENABLE_SERVE=ON`, and so on.

```sh
cmake -S . -B build-minimal -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DTAILGATE_EMBEDDED_MINIMAL=ON \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/embedded-linux.cmake
cmake --build build-minimal
```

Key behaviour:
- **Supervision:** foreground `daemon`/`up` with a Unix-socket LocalAPI
  (`/localapi/v0/{status,health,metrics,whois,down,reload}`, also reachable via `tailgate health` and
  `tailgate metrics`), `$NOTIFY_SOCKET` readiness/reload, and `WATCHDOG_USEC` heartbeats from a
  loop-liveness guard; init templates for systemd, OpenWrt `procd` and BusyBox SysV live in
  [contrib/init/](contrib/init/).
- **Storage:** split `--statedir` (keys, settings, named profiles via `tailgate switch`), `--rundir` /
  `--socket` on tmpfs, and `--state=mem:`; corrupt state files are quarantined and regenerated.
- **DNS:** in-TUN `100.100.100.100:53` (v4 and v6) without binding the host port, RFC 8484 DoH, and
  `dnsmasq`/`systemd-resolved` split-DNS bridges ahead of `/etc/resolv.conf`.
- **Routing:** `rtnetlink` policy routing (`table 52`, `fwmark 0x80000`), subnet/exit-node routes, and
  `nftables`/`iptables` SNAT.
- **Tuning:** `--ca-bundle` with compiled-in CA fallback, `--udp-buffer-kb`, and
  `TAILGATE_PACKET_POOL_SLOTS` (`64` minimal / `256` default).
- **Optional subsystems:** userspace networking (`--tun=userspace-networking`, SOCKS5/HTTP proxies),
  SSH, and `serve` are built only when their `TAILGATE_ENABLE_*` flag is on.
- **Verification:** the `Embedded (musl)` matrix cross-builds, tests x86_64/aarch64/armv7hf/mipsel
  within a 4 MiB stripped budget ([scripts/check-size-budget.sh](scripts/check-size-budget.sh)), and
  [scripts/interop/run-headscale.sh](scripts/interop/run-headscale.sh) exercises
  baseline/ACL/MagicDNS/subnet/exit-node/dnsmasq/IPv6 against a real Headscale. Tagged `v*` releases
  publish stripped static musl tarballs for the same four targets.

### Fixes and Optimizations for T-Head C906

Architecture-specific acceleration is opt-in. Vector kernels are selected separately for RISC-V targets.

- **`TAILGATE_EMBEDDED_FASTPATH`** (on for `riscv64-linux-musl` in CI) uses four-block
  ChaCha20-Poly1305 with 64-bit-limb Poly1305, encrypts straight from the caller's buffer when the
  frame already fills its padding, and rebuilds the routing view per netmap update instead of per
  packet.
- **`TAILGATE_MIPS32R2`** enables the scalar ChaCha20 kernel and, on 32-bit little-endian
  MIPS targets, a compact Keccak permutation for SHA3, SHAKE and ML-KEM. Big-endian MIPS uses
  portable Keccak. Both use libsodium's reference ML-KEM transforms.
- **`TAILGATE_RVV_VERSION`** applies to RISC-V ChaCha20, Poly1305 and both ML-KEM transforms.
  `off` (the default) omits the vector kernels; `release` compiles them directly for RVV 1.0;
  `draft` translates their assembly for RVV 0.7.1 using the [vendored RVV-rollback](third_party/rvv-rollback/README.md)
  with Python 3.8+ (override only with a compatible `TAILGATE_RVV_ROLLBACK_SCRIPT`). The draft
  pipeline uses [cmake/LowerVsetivli.cmake](cmake/LowerVsetivli.cmake) and
  [cmake/rvv-rollback-postprocess.py](cmake/rvv-rollback-postprocess.py). The release mode requires
  an RVV-capable compiler and, unless RVV is part of the program's baseline, a Linux kernel with
  `riscv_hwprobe` to identify RVV 1.0 safely. The draft pipeline currently targets 64-bit RISC-V;
  on older kernels without `riscv_hwprobe`, it trusts the kernel's V hardware flag, so select
  `draft` only for compatible processors. Incompatible detected processors or vector lengths use
  scalar code. Both `draft` and `release` also enable two-way Keccak for eight of the nine
  SHAKE128 streams in ML-KEM-768 public matrix generation. The ninth stream, secret noise
  generation and standalone SHA3/SHAKE stay on libsodium.
- **`TAILGATE_RISCV_NO_FENCE_TSO`** rewrites `fence.tso` to `fence rw,rw` in linked ELF files after
  the build. The C906 implements the pre-1.0 vector draft and does not offer the RVTSO extension, so
  toolchains emitting `fence.tso` for `-march=rv64gc` would generate an illegal instruction; enable
  this only for pre-TSO cores.

```sh
cmake -S . -B build-c906 -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/embedded-linux.cmake \
  -DTAILGATE_CROSS_TRIPLE=riscv64-linux-musl -DTAILGATE_EMBEDDED_MINIMAL=ON \
  -DTAILGATE_EMBEDDED_FASTPATH=ON -DTAILGATE_RVV_VERSION=draft \
  -DTAILGATE_RVV_ROLLBACK_EMIT_CXX=<gcc 13+/clang 14+ emitting rv64gcv> \
  -DTAILGATE_RVV_ROLLBACK_AS=<assembler accepting -march=rv64gcv0p7> \
  -DTAILGATE_RISCV_NO_FENCE_TSO=ON
cmake --build build-c906
```

The `TAILGATE_RVV_ROLLBACK_AS` assembler needs T-Head Xuantie GCC 10.2 or a binutils from the
`rvv-0.7.1` branch, since upstream dropped the draft; the translated kernels require `VLEN=128`. On a NanoKVM C906 they
reaches 57.6 MB/s for ChaCha20 (vs 17.7) and 21.2 MB/s for ChaCha20-Poly1305 (vs 13.8), while
end-to-end throughput stays bound by the public path. Released `riscv64` artifacts use the default
`off` setting.

## Features

1. Authentication
- Using [auth keys](https://tailscale.com/docs/features/access-control/auth-keys) and `--advertise-tags`.
- Interactive login & optional QR codes.
- Self-hosted control servers via `--login-server` (Tailscale and Headscale).
2. Control & Routing
- Netmap (`zstd` compressed & incremental updates over TLS 1.3 + Noise)
- DNS (in-TUN `100.100.100.100:53` MagicDNS, split DNS, RFC 8484 DoH over TLS 1.3, and `dnsmasq`/`systemd-resolved` bridges)
- Subnet Routing & Exit Nodes (`--advertise-routes`, `--advertise-exit-node`, `--accept-routes`, `--snat-subnet-routes`, `--exit-node-allow-lan-access`, `rtnetlink` `table 52`, `nftables`/`iptables` SNAT)
- Stateful L3/L4 ACL packet filtering & `--shields-up`
- Tailscale SSH client & server (`tailgate ssh`, `--ssh` with `SSHPolicy` ACL authorization) and tailnet HTTP/HTTPS `serve` reverse proxy (`--http`, `--https`, `cert`)
- Presence
3. Data & NAT Traversal
- WireGuard direct (`recvmmsg`/`sendmmsg`, fixed `PacketPool`, under-load cookie replies, IPv6 underlay & STUN)
- Tailscale 1.106-compatible hybrid key exchange (X25519 + ephemeral ML-KEM-768) for peer tunnels.
  Selection is per peer: capability version 152 or later uses hybrid unless control disables it;
  older or unknown peers use classic WireGuard. A failed hybrid handshake does not downgrade.
  After sending traffic, use `tailgate status --verbose` (`hybrid-pq`) or `tailgate status --json`
  (`Protocol: wg-v1-ts-pqh-v1` for hybrid, `wg-v1` for classic). No protocol is reported until
  a sending keypair is usable. This protects recorded tunnel traffic, not the control channel,
  node authentication, or application certificates. See [interop tests](tests/interop/pq/README.md).
- Userspace networking (`--tun=userspace-networking`, SOCKS5 & HTTP outbound proxy listeners)
- DERP, concurrent Netcheck, NAT-PMP/PCP/UPnP port mapping, symmetric NAT birthday probing, and HTTP proxy `CONNECT`
- Ping
- Funnel, Serve & TLS Certificates (`serve`, `funnel`, `cert`)
- Taildrive
4. Diagnostics & Interface
- CLI resembling the official `tailscale` client (`up`, `daemon`, `down`, `logout`, `switch`, `status`, `ping`, `nc`, `ssh`, `set`, `funnel`, `serve`, `cert`, `expose`, `ip`, `whois`, `netcheck`, `health`, `metrics`, `version`, `exit-node list`, `bugreport`).

## Limitations

1. Security
- Tailgate does not support advanced security settings.
- Usage outside of trusted devices for personal Tailnets is not recommended.
2. Latency
- Random latency spikes sometimes occur.

## Components

1. `core`: Portable C++ core handling protocols and cryptography.
2. `cli`: Minimal command-line interface mimicking `tailscale`.
3. `linux`: Linux platform support.

## Disclaimer

This project is **not** associated with Tailscale Inc.

## Community

This repo is a part of [Project Reality][1].

Need help using this project? Join me on [Discord][1], and let's find a solution together.

[1]: https://reality.trungnt2910.com/discord/tailgate
[2]: https://img.shields.io/discord/1185622479436251227?logo=discord&logoColor=white&label=Discord&labelColor=%235865F2
