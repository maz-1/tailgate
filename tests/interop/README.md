# Headscale interoperability harness

`run-headscale.sh` stands up a private Headscale control server with an embedded DERP relay,
registers two Tailgate nodes through it, and asserts that:

- both nodes reach `BackendState=Running` and receive distinct `100.64.0.0/10` addresses,
- each node sees the other in its netmap,
- `tailgate ping` succeeds between them (via DERP and/or a direct path).

The control server runs with TLS from a throwaway CA; clients trust it through `--ca-bundle`.
Nodes use `--tun=userspace-networking`, so the test needs neither `/dev/net/tun` nor
`CAP_NET_ADMIN`, and works in unprivileged CI containers.

## Requirements

- `docker` and `openssl`
- a Linux `tailgate` binary built with `-DTAILGATE_ENABLE_USERSPACE_NET=ON`

## Usage

```sh
cmake -S . -B build-interop -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DTAILGATE_EMBEDDED_MINIMAL=ON \
  -DTAILGATE_ENABLE_USERSPACE_NET=ON
cmake --build build-interop
TAILGATE_BINARY=build-interop/tailgate scripts/interop/run-headscale.sh
```

Environment overrides: `HEADSCALE_IMAGE` (default `headscale/headscale:0.22.3`),
`CLIENT_IMAGE` (default `ubuntu:24.04`), and `KEEP=1` to keep containers and the working
directory for debugging.

`headscale-config.yaml` is pinned to the Headscale 0.22.3 schema; update it together with
`HEADSCALE_IMAGE` when bumping the control server.
