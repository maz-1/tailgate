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

Minimal embedded build (prunes QR rendering, Taildrive/netstack, Funnel/ACME, and Hosted mode; excludes `Boost`, `Expat`, and `Zint`):

```sh
cmake -S . -B build-minimal -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DTAILGATE_EMBEDDED_MINIMAL=ON \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/embedded-linux.cmake
cmake --build build-minimal
```

Key Linux daemon, storage, and resilience flags:
- **Daemon & Supervision:** `tailgate daemon` or `tailgate up --foreground` run in the foreground, expose a Unix domain socket LocalAPI (`/localapi/v0/{status,health,whois,down,reload}`), and report readiness via `$NOTIFY_SOCKET`. Init templates for `systemd`, OpenWrt `procd`, and BusyBox/Buildroot SysV init live in [contrib/init/](contrib/init/).
- **Flash-Safe Split Storage:** `--statedir=<dir>` (persistent keys/settings), `--rundir=<dir>` & `--socket=<path>` (`tmpfs` runtime status and LocalAPI IPC), and `--state=mem:` (ephemeral RAM-only state).
- **In-TUN DNS & Read-Only Rootfs:** `100.100.100.100:53` is handled directly inside the TUN packet path without binding host port 53.
- **CA & Buffer Tuning:** `--ca-bundle=<pem>` / `TAILGATE_CA_BUNDLE` / `SSL_CERT_FILE` with compile-time embedded CA fallback (`TAILGATE_EMBED_CA_BUNDLE=ON`, custom `TAILGATE_CA_BUNDLE_FILE`), and `--udp-buffer-kb=<kb>`.
- **Security, Control Interop & Diagnostics:** Stateful inbound ACL `PacketFilter` with `--shields-up`, `--login-server` (Headscale support via `/key?v=141`), `zstd` netmap decompression (`TAILGATE_ENABLE_ZSTD=ON`), TLS 1.3 by default, `--advertise-tags`, and `ip`, `whois`, and `netcheck` diagnostic commands.

## Features

1. Authentication
- Using [auth keys](https://tailscale.com/docs/features/access-control/auth-keys) and `--advertise-tags`.
- Interactive login & optional QR codes.
- Self-hosted control servers via `--login-server` (Tailscale and Headscale).
2. Control
- Netmap (`zstd` compressed & incremental updates over TLS 1.3 + Noise)
- DNS (in-TUN `100.100.100.100:53` MagicDNS & split DNS)
- Exit Nodes
  - Specifying an exit node is supported, advertising is not.
- Stateful L3/L4 ACL packet filtering & `--shields-up`
- Presence
3. Data
- WireGuard direct
- DERP
- Ping
- Funnel
- Taildrive
4. Diagnostics & Interface
- CLI resembling the official `tailscale` client (including `ip`, `whois`, `netcheck`, `status`, `ping`, `set`, `daemon`).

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
