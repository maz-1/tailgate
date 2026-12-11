# Headscale interoperability harness

`run-headscale.sh` stands up a private Headscale control server with an embedded DERP relay and
runs Tailgate nodes against it inside Docker. Scenarios are selected by the first argument
(default `baseline`, or `all`):

| Scenario | Verifies |
| :--- | :--- |
| `baseline` | Registration, netmap visibility, `100.64.0.0/10` routing, and bidirectional ICMP over the TUN |
| `acl` | Destination-side ACL enforcement from a Headscale policy (`alice -> bob` allowed, `bob -> alice` dropped) |
| `magicdns` | The `100.100.100.100` route and MagicDNS answers for peer names, including peers owned by another Headscale user |
| `subnet` | A router advertising `192.168.50.0/24` on a second Docker network; the client learns the route and reaches `192.168.50.10` through the router, exercising subnet SNAT on the LAN egress |
| `exitnode` | An exit node advertising default routes with `--snat-subnet-routes=false` on a second WAN network; the client selects it with `--exit-node=node2` and reaches `192.168.60.10` via `table 52` |
| `dnsmasq` | Coexistence with a local `dnsmasq` stub on `127.0.0.1:53`; `--accept-dns=true` writes `/etc/dnsmasq.d/99-tailgate.conf`, reloads `dnsmasq`, preserves `/etc/resolv.conf`, and resolves peer MagicDNS through `127.0.0.1` |
| `ipv6` | IPv6-only underlay (`fd00:60::/64`, IPv4 flushed on `eth0`), verifying IPv6 control, DERP/STUN, dual-stack UDP sockets, and bidirectional TUN ICMP (skipped in `all` if Docker lacks `--ipv6` bridge support) |

Each scenario gets a fresh control server (TLS from a throwaway CA), two users (`alice`, `bob`),
and two nodes in TUN mode. Nodes use `--accept-dns=false`; MagicDNS is queried directly so the
test never rewrites the container's `/etc/resolv.conf`. The `subnet` scenario also runs a LAN
host, a second Docker network for `192.168.50.0/24`, and auto-approves the prefix through
[`subnet-policy.hujson`](subnet-policy.hujson).

## Requirements

- `docker` able to run `--cap-add=NET_ADMIN --device /dev/net/tun`
- `openssl`
- a Linux `tailgate` binary (the default TUN build; userspace networking is not used)

## Usage

```sh
cmake -S . -B build-interop -G Ninja -DCMAKE_BUILD_TYPE=Release -DTAILGATE_EMBEDDED_MINIMAL=ON
cmake --build build-interop
TAILGATE_BINARY=build-interop/tailgate scripts/interop/run-headscale.sh all
```

Environment overrides: `HEADSCALE_IMAGE` (default `headscale/headscale:0.22.3`), `CLIENT_IMAGE`
(built from `Dockerfile.client` when unset), and `KEEP=1` to keep containers and the working
directory for debugging.

`headscale-config.yaml` is pinned to the Headscale 0.22.3 schema; update it together with
`HEADSCALE_IMAGE` when bumping the control server. `acl.hujson` is the policy used by the `acl`
scenario.

## Post-quantum interoperability (WSL2 / native Linux)

There are two independent checks. The [WireGuard peer test](pq/README.md) exercises both roles and
rekeying against the unmodified upstream Go device, without a coordination server. To check the
control-plane selection and user-visible status too, run the real daemons in a private user, PID,
mount and network namespace:

```sh
HEADSCALE_BINARY=/path/to/headscale-0.29.8 \
TAILGATE_BINARY=/path/to/build/tailgate \
TAILSCALE_MODERN_DIR=/path/to/tailscale_1.106.4_amd64 \
TAILSCALE_LEGACY_DIR=/path/to/tailscale_1.104.7_amd64 \
  bash scripts/interop/run-pq-headscale.sh
```

Use the full Linux build (userspace networking enabled). Both release directories must contain
`tailscaled` and `tailscale`. The script needs unprivileged user namespaces, `ip`, `openssl`, `jq`
and `unshare`; it uses no Docker, host TUN, real tailnet credentials or public relay. It creates
its own CA and private Headscale with embedded DERP. The new and old peers send traffic to the
same Tailgate daemon; the test checks the active protocols on Tailgate and on the modern official
client. Set `DERP_ONLY=1` on the same command to block the three direct UDP ports within the
namespace, keep STUN and TLS working, and also assert that the official peer has no direct endpoint
and is using the test relay. `DERP_ONLY=reject` runs the same checks with a Linux blackhole
policy route that rejects sends synchronously instead of silently dropping them. This separate
fixture does not change the old Headscale schema used by the other scenarios.
