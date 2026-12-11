# WireGuard hybrid handshake interoperability (Linux / WSL2)

This opt-in integration test runs **Tailgate's real C++ `WireGuardTunnel`** against the unmodified Tailscale `wireguard-go` module at commit [`a8c4fbf26d6c`](https://github.com/tailscale/wireguard-go/tree/a8c4fbf26d6c5a18b4275dac8e8a967af8a075d6), as used by Tailscale 1.106.3. It is a direct wire-protocol test, not a control-server or DERP deployment test.

For each of classic and hybrid mode, the Go peer initiates a handshake. On the **same peer objects**, Tailgate then initiates a rekey in the opposite direction. The test checks authenticated IPv4 plaintext in both directions **before and after rekey**, WireGuard receiver indices, handshake types and sizes, the actual session mode on the C++ side, and the Go device's protocol-specific completion counters. A third case discards the first hybrid initiation and checks the real Go timer retransmission and Tailgate's matching retry response. Two additional mismatched-mode cases require the C++ peer to reject the genuine upstream initiation without creating a session. No packet replay fixture, copied cryptography, or external VPN credentials are used.

The Go device runs its normal UDP implementation with a channel-backed in-memory TUN. Only loopback datagrams are exchanged; the C++ test helper uses stdin/stdout to process their exact bytes. There is no privileged TUN, interface configuration, Docker, or root requirement. Go is a **test-only** dependency; normal builds and unit tests remain offline with respect to this module.

From a native Linux build environment (or an Ubuntu WSL2 shell):

```sh
# Use an existing configured native build instead if available.
cmake -S . -B build-interop -G Ninja -DTAILGATE_BUILD_TESTS=ON
bash scripts/interop/run-pq.sh build-interop
```

Requires a native PQ-enabled Tailgate build and Go 1.26 or newer. On the first run `go test` fetches the pinned Go modules using your configured `GOPROXY`; `go.sum` verifies their contents. With the modules cached, `GOPROXY=off bash scripts/interop/run-pq.sh build-interop` runs the same cases without network downloads. A few seconds without output in `hybrid-retry` is intentional (the real timer must fire).
