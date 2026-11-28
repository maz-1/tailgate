# Headscale interoperability harness

`run-headscale.sh` stands up a private Headscale control server with an embedded DERP relay and
runs Tailgate nodes against it inside Docker. Scenarios are selected by the first argument
(default `baseline`, or `all`):

| Scenario | Verifies |
| :--- | :--- |
| `baseline` | Registration, netmap visibility, `100.64.0.0/10` routing, and bidirectional ICMP over the TUN |
| `acl` | Destination-side ACL enforcement from a Headscale policy (`alice -> bob` allowed, `bob -> alice` dropped) |
| `magicdns` | The `100.100.100.100` route and MagicDNS answers for peer names, including peers owned by another Headscale user |

Each scenario gets a fresh control server (TLS from a throwaway CA), two users (`alice`, `bob`),
and two nodes in TUN mode. Nodes use `--accept-dns=false`; MagicDNS is queried directly so the
test never rewrites the container's `/etc/resolv.conf`.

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
