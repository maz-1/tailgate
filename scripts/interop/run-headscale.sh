#!/usr/bin/env bash
# Headscale interoperability test.
#
# Registers two Tailgate nodes against a self-hosted Headscale control server and verifies
# netmap parsing, embedded DERP relay connectivity, and peer ping.
#
# Requirements:
#   - docker + openssl
#   - a Linux Tailgate binary built with -DTAILGATE_ENABLE_USERSPACE_NET=ON so the clients
#     need neither /dev/net/tun nor CAP_NET_ADMIN
#
# Usage:
#   TAILGATE_BINARY=build/tailgate scripts/interop/run-headscale.sh
#
# Environment:
#   TAILGATE_BINARY   Linux tailgate binary (default: build/tailgate)
#   HEADSCALE_IMAGE   control server image (default: headscale/headscale:0.22.3)
#   CLIENT_IMAGE      client container image (default: ubuntu:24.04)
#   KEEP=1            keep containers and the working directory for debugging
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)
binary=${TAILGATE_BINARY:-$repo_root/build/tailgate}
headscale_image=${HEADSCALE_IMAGE:-headscale/headscale:0.22.3}
client_image=${CLIENT_IMAGE:-ubuntu:24.04}

suffix=$$
network="tailgate-interop-$suffix"
headscale_name="tailgate-headscale-$suffix"
node1_name="tailgate-node1-$suffix"
node2_name="tailgate-node2-$suffix"
workdir=$(mktemp -d)

log() { printf '%s\n' "==> $*"; }

cleanup() {
    local status=$?
    if [ "${KEEP:-0}" = "1" ]; then
        log "KEEP=1: leaving containers and $workdir in place"
        return "$status"
    fi
    docker rm -f "$node1_name" "$node2_name" "$headscale_name" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$workdir"
    return "$status"
}
trap cleanup EXIT

for tool in docker openssl; do
    command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 1; }
done
[ -f "$binary" ] || { echo "tailgate binary not found: $binary" >&2; exit 1; }
binary=$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")
# Docker Desktop needs Windows paths for bind mounts; container-internal paths must stay verbatim.
if command -v cygpath >/dev/null 2>&1; then
    workdir=$(cygpath -m "$workdir")
    binary=$(cygpath -m "$binary")
fi

log "workdir: $workdir"
log "tailgate: $binary"
log "headscale: $headscale_image"

# 1. Private CA and a server certificate for the in-network alias "headscale".
mkdir -p "$workdir/certs" "$workdir/data"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$workdir/ca.key" \
    -out "$workdir/certs/ca.crt" -days 2 -subj "/CN=tailgate-interop-ca" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$workdir/certs/tls.key" \
    -out "$workdir/tls.csr" -subj "/CN=headscale" >/dev/null 2>&1
printf 'subjectAltName=DNS:headscale\n' >"$workdir/ext.cnf"
openssl x509 -req -in "$workdir/tls.csr" -CA "$workdir/certs/ca.crt" -CAkey "$workdir/ca.key" \
    -CAcreateserial -out "$workdir/certs/tls.crt" -days 2 \
    -extfile "$workdir/ext.cnf" >/dev/null 2>&1
cp "$repo_root/tests/interop/headscale-config.yaml" "$workdir/config.yaml"

# 2. Control server.
docker network create "$network" >/dev/null
docker run -d --name "$headscale_name" --network "$network" --network-alias headscale \
    -v "$workdir:/etc/headscale:ro" -v "$workdir/data:/var/lib/headscale" \
    "$headscale_image" headscale serve >/dev/null

wait_for_headscale() {
    for _ in $(seq 1 60); do
        if docker exec "$headscale_name" headscale nodes list >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    docker logs "$headscale_name" >&2 || true
    return 1
}
wait_for_headscale || { echo "headscale did not become ready" >&2; exit 1; }

docker exec "$headscale_name" headscale users create tailnet >/dev/null
auth_key=$(docker exec "$headscale_name" headscale preauthkeys create --user tailnet \
    --reusable --expiration 1h | tr -d '\r\n')
log "preauth key: $auth_key"

# 3. Two clients in userspace-networking mode.
start_node() {
    local name=$1 hostname=$2
    docker run -d --name "$name" --network "$network" \
        -v "$binary:/usr/local/bin/tailgate:ro" \
        -v "$workdir:/etc/headscale:ro" \
        "$client_image" /usr/local/bin/tailgate \
        --ca-bundle=/etc/headscale/certs/ca.crt \
        --state=mem: \
        --tun=userspace-networking \
        up --login-server=https://headscale --auth-key="$auth_key" \
        --hostname="$hostname" --accept-dns=false --foreground >/dev/null
}
start_node "$node1_name" node1
start_node "$node2_name" node2

node_status() {
    docker exec "$1" /usr/local/bin/tailgate --state=mem: status --json
}

wait_for_running() {
    local name=$1
    for _ in $(seq 1 90); do
        if node_status "$name" 2>/dev/null | grep -q '"BackendState": "Running"'; then
            return 0
        fi
        sleep 1
    done
    docker logs "$name" >&2 || true
    return 1
}
wait_for_running "$node1_name" || { echo "node1 did not reach Running" >&2; exit 1; }
wait_for_running "$node2_name" || { echo "node2 did not reach Running" >&2; exit 1; }

node1_ip=$(docker exec "$node1_name" /usr/local/bin/tailgate --state=mem: ip -4 | tr -d '\r\n')
node2_ip=$(docker exec "$node2_name" /usr/local/bin/tailgate --state=mem: ip -4 | tr -d '\r\n')
log "node1 address: $node1_ip"
log "node2 address: $node2_ip"
[ -n "$node1_ip" ] && [ -n "$node2_ip" ] ||
    { echo "nodes did not receive tailnet addresses" >&2; exit 1; }
[ "$node1_ip" != "$node2_ip" ] ||
    { echo "nodes received the same address: $node1_ip" >&2; exit 1; }

# 4. Peer visibility, then reachability (DERP or direct).
for _ in $(seq 1 60); do
    if node_status "$node2_name" | grep -q '"HostName": "node1"'; then
        break
    fi
    sleep 1
done
node_status "$node2_name" | grep -q '"HostName": "node1"' ||
    { echo "node2 does not see node1 in its netmap" >&2; exit 1; }
log "node2 sees node1 in the netmap"

ping_output=""
for _ in $(seq 1 30); do
    if ping_output=$(docker exec "$node1_name" /usr/local/bin/tailgate --state=mem: \
            ping "$node2_ip" -c 3 --timeout 5 2>&1) &&
        printf '%s' "$ping_output" | grep -q 'pong from'; then
        break
    fi
    ping_output=""
    sleep 2
done
if [ -z "$ping_output" ]; then
    docker logs "$node1_name" >&2 || true
    docker logs "$node2_name" >&2 || true
    echo "ping from node1 to node2 ($node2_ip) failed" >&2
    exit 1
fi
printf '%s\n' "$ping_output"

log "Headscale interop checks passed"
