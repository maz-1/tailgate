#!/usr/bin/env bash
# Run the optional wire-compatibility test against Tailscale's pinned Go device.
set -euo pipefail
if [[ $# != 1 ]]; then
    echo "usage: bash $0 <configured-native-linux-build-directory>" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
build=$(cd "$1" && pwd)
command -v go >/dev/null || { echo 'Go 1.26 or later required (test driver only).' >&2; exit 2; }
cmake --build "$build" --target tailgate_pq_interop_peer
export TAILGATE_PQ_PEER="$build/tailgate_pq_interop_peer"
cd "$root/tests/interop/pq"
GOWORK=off go test -mod=readonly -count=1 -timeout=90s -v ./oracle
