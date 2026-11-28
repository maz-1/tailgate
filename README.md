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

Minimal embedded build (prunes `lwIP` completely in addition to QR rendering, Taildrive/netstack, Userspace Net, SSH, Serve, Funnel/ACME, and Hosted mode; excludes `lwipcore`, `Boost`, `Expat`, and `Zint`; enables `-Os`/section GC and reduced queue/pool defaults; optional features can be re-enabled selectively with `-DTAILGATE_ENABLE_USERSPACE_NET=ON`, `-DTAILGATE_ENABLE_SSH=ON`, `-DTAILGATE_ENABLE_SERVE=ON`):

```sh
cmake -S . -B build-minimal -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DTAILGATE_EMBEDDED_MINIMAL=ON \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/embedded-linux.cmake
cmake --build build-minimal
```

Key Linux daemon, storage, and resilience flags:
- **Daemon & Supervision:** `tailgate daemon` or `tailgate up --foreground` run in the foreground, expose a Unix domain socket LocalAPI (`/localapi/v0/{status,health,metrics,whois,down,reload}`, including Prometheus text exposition on `/localapi/v0/metrics` and peer/flash telemetry on `/localapi/v0/health`, consumable without external tools via `tailgate health [--json]` and `tailgate metrics`), and report readiness/reload via `$NOTIFY_SOCKET` (`READY=1`, `RELOADING=1`). systemd `WATCHDOG_USEC` heartbeats (issued from a loop-liveness guard, so a stalled data plane is restarted) and single-line `STATUS=` publishing are supported. Init templates for `systemd`, OpenWrt `procd`, and BusyBox/Buildroot SysV init live in [contrib/init/](contrib/init/).
- **Flash-Safe Split Storage & Profiles:** `--statedir=<dir>` (persistent keys/settings plus named profiles under `profiles/<name>/` via `tailgate switch [<profile> | --list]`), `--rundir=<dir>` & `--socket=<path>` (`tmpfs` runtime status and LocalAPI IPC), and `--state=mem:` (ephemeral RAM-only state).
- **In-TUN DNS, DoH & System DNS Bridges:** `100.100.100.100:53` and `[fd7a:115c:a1e0::53]:53` are handled directly inside the TUN packet path without binding host port 53; `https://` resolvers use RFC 8484 DoH over TLS 1.3; native split-DNS hooks integrate with `dnsmasq` (`/etc/dnsmasq.d`) and `systemd-resolved` (`/run/systemd/resolved.conf.d`) before falling back to `/etc/resolv.conf`.
- **CA & Buffer Tuning:** `--ca-bundle=<pem>` / `TAILGATE_CA_BUNDLE` / `SSL_CERT_FILE` with compile-time embedded CA fallback (`TAILGATE_EMBED_CA_BUNDLE=ON`, custom `TAILGATE_CA_BUNDLE_FILE`), `--udp-buffer-kb=<kb>`, and `TAILGATE_PACKET_POOL_SLOTS` (`64` minimal / `256` default).
- **Embedded Routing & Gateway:** Direct `rtnetlink` policy routing (`table 52`, `fwmark 0x80000`, `suppress_prefixlength 0`), IPv4 & IPv6 subnet/default routes, `--advertise-routes`, `--advertise-exit-node`, `--accept-routes`, `--snat-subnet-routes`, `--exit-node-allow-lan-access`, and `nftables`/`iptables` SNAT.
- **Userspace Networking, SSH & Serve (Modular Phase 3):** `--tun=userspace-networking`, `--socks5-server=<addr:port>`, `--outbound-http-proxy-listen=<addr:port>` (`TAILGATE_ENABLE_USERSPACE_NET`); `--ssh` with netmap `SSHPolicy` enforcement and `/dev/ptmx` PTY sessions (`TAILGATE_ENABLE_SSH`); and `tailgate serve [--bg] [--http=<port>] <target|off>` reverse proxy with target base-path rewriting (`TAILGATE_ENABLE_SERVE`).
- **Security, NAT Traversal, Control & Diagnostics:** Stateful inbound ACL `PacketFilter` with `--shields-up`, WireGuard under-load cookie replies, `recvmmsg`/`sendmmsg` batching with `UDP_GRO` cmsg splitting and `UDP_SEGMENT` GSO coalescing, concurrent multi-STUN (IPv4/IPv6) + DERP Netcheck, NAT-PMP/PCP/UPnP gateway probing, birthday NAT probing, `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` `CONNECT` tunneling, `--login-server` (Headscale via `/key?v=141`), `zstd` netmap decompression (`TAILGATE_ENABLE_ZSTD=ON`), TLS 1.3 by default, `--advertise-tags`, and `ip`, `whois`, `netcheck`, `exit-node list`, `version`, and `bugreport` diagnostic commands.
- **Self-Healing State & Verification Gates:** Corrupt `identity.json`/`settings.json`/`acme.json`/`relay-session.json` are quarantined (`*.corrupt.<epoch>`, newest three kept) and regenerated instead of blocking startup, crashed `.tmp.<pid>.<seq>` leftovers are reaped, and `GET /localapi/v0/health` reports `durableWrites`/`volatileWrites` for flash-wear checks. The `Embedded (musl)` CI matrix cross-builds and tests `x86_64`, `aarch64`, `armv7hf`, and `mipsel` targets and enforces a 4 MiB stripped-binary budget ([scripts/check-size-budget.sh](scripts/check-size-budget.sh)).
- **Interop & Release Artifacts:** [scripts/interop/run-headscale.sh](scripts/interop/run-headscale.sh) runs TUN-mode nodes against a TLS Headscale 0.22.3 control server with an embedded DERP relay and covers `baseline` (bidirectional ICMP), `acl` (policy allow/deny), `magicdns` (cross-user peer names at `100.100.100.100`), `subnet` (a router advertising a `192.168.50.0/24` LAN), `exitnode` (default-route exit node forwarding with `--snat-subnet-routes=false`), `dnsmasq` (split-DNS coexistence with a local `127.0.0.1:53` `dnsmasq` stub), and `ipv6` (IPv6-only underlay over `fd00:60::/64`) scenarios; CI runs them on every push and pull request. Tagged `v*` releases publish stripped static musl tarballs for `x86_64`/`aarch64`/`armv7hf`/`mipsel` with init templates and `SHA256SUMS`.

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
