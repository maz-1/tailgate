#!/usr/bin/env bash
# Headscale interoperability scenarios for Tailgate.
#
# Scenarios (first argument, default "baseline"; "all" runs every scenario):
#   baseline  registration, netmap visibility, and bidirectional ICMP over the TUN
#   acl       destination-side ACL enforcement (alice -> bob allowed, bob -> alice denied)
#   magicdns  100.100.100.100 answers peer names from the netmap
#   subnet    a router advertises 192.168.50.0/24 and a client reaches a LAN host through it
#   exitnode  an exit node forwards traffic to 192.168.60.10 with --snat-subnet-routes=false
#   dnsmasq   local dnsmasq stub receives 99-tailgate.conf split-DNS without clobbering resolv.conf
#   ipv6      IPv6-only underlay connectivity (control, DERP/STUN, and TUN ICMP over fd00:60::/64)
#
# Requirements:
#   - docker with permission to run --cap-add=NET_ADMIN --device /dev/net/tun
#   - openssl
#   - a Linux Tailgate binary (TUN mode; the default build works)
#
# Usage:
#   TAILGATE_BINARY=build/tailgate scripts/interop/run-headscale.sh [all|baseline|acl|magicdns|subnet|exitnode|dnsmasq|ipv6]
#
# Environment:
#   TAILGATE_BINARY   Linux tailgate binary (default: build/tailgate)
#   HEADSCALE_IMAGE   control server image (default: headscale/headscale:0.22.3)
#   CLIENT_IMAGE      client image; built from tests/interop/Dockerfile.client when unset
#   LAN_IMAGE         subnet host image (default: alpine:3.20)
#   KEEP=1            keep containers and the working directory for debugging
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)
binary=${TAILGATE_BINARY:-$repo_root/build/tailgate}
headscale_image=${HEADSCALE_IMAGE:-headscale/headscale:0.22.3}
client_image=${CLIENT_IMAGE:-tailgate-interop-client:local}
lan_image=${LAN_IMAGE:-alpine:3.20}
scenario=${1:-baseline}

suffix=$$
workdir=$(mktemp -d)
containers=()
networks=()

log() { printf '%s\n' "==> $*" >&2; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

cleanup() {
    local status=$?
    if [ "${KEEP:-0}" = "1" ]; then
        log "KEEP=1: leaving containers and $workdir in place"
        return "$status"
    fi
    local name
    for name in "${containers[@]:-}"; do
        [ -n "$name" ] && docker rm -f "$name" >/dev/null 2>&1 || true
    done
    for name in "${networks[@]:-}"; do
        [ -n "$name" ] && docker network rm "$name" >/dev/null 2>&1 || true
    done
    rm -rf "$workdir"
    return "$status"
}
trap cleanup EXIT

for tool in docker openssl; do
    command -v "$tool" >/dev/null || fail "$tool is required"
done
[ -f "$binary" ] || fail "tailgate binary not found: $binary"
binary=$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")
docker_root=$repo_root
if command -v cygpath >/dev/null 2>&1; then
    workdir=$(cygpath -m "$workdir")
    binary=$(cygpath -m "$binary")
    docker_root=$(cygpath -m "$repo_root")
fi

if [ -z "${CLIENT_IMAGE:-}" ]; then
    log "building client image $client_image"
    docker build -q -t "$client_image" -f "$docker_root/tests/interop/Dockerfile.client" \
        "$docker_root/tests/interop" >/dev/null
fi

log "tailgate: $binary"
log "headscale: $headscale_image"

start_headscale() {
    local name=$1
    local dir="$workdir/$name"
    local network="tailgate-interop-$name-$suffix"
    local container="tailgate-hs-$name-$suffix"

    mkdir -p "$dir/certs" "$dir/data"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$dir/ca.key" \
        -out "$dir/certs/ca.crt" -days 2 -subj "/CN=tailgate-interop-ca" >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes -keyout "$dir/certs/tls.key" \
        -out "$dir/tls.csr" -subj "/CN=headscale" >/dev/null 2>&1
    printf 'subjectAltName=DNS:headscale\n' >"$dir/ext.cnf"
    openssl x509 -req -in "$dir/tls.csr" -CA "$dir/certs/ca.crt" -CAkey "$dir/ca.key" \
        -CAcreateserial -out "$dir/certs/tls.crt" -days 2 \
        -extfile "$dir/ext.cnf" >/dev/null 2>&1

    cp "$repo_root/tests/interop/headscale-config.yaml" "$dir/config.yaml"
    case "$name" in
    acl)
        cp "$repo_root/tests/interop/acl.hujson" "$dir/acl.hujson"
        sed -i 's|^acl_policy_path: ""|acl_policy_path: /etc/headscale/acl.hujson|' "$dir/config.yaml"
        ;;
    magicdns)
        sed -i 's/^  magic_dns: false/  magic_dns: true/; s/^  nameservers: \[\]/  nameservers: [1.1.1.1]/' \
            "$dir/config.yaml"
        ;;
    subnet)
        cp "$repo_root/tests/interop/subnet-policy.hujson" "$dir/subnet.hujson"
        sed -i 's|^acl_policy_path: ""|acl_policy_path: /etc/headscale/subnet.hujson|' \
            "$dir/config.yaml"
        ;;
    exitnode)
        cp "$repo_root/tests/interop/exitnode-policy.hujson" "$dir/exitnode.hujson"
        sed -i 's|^acl_policy_path: ""|acl_policy_path: /etc/headscale/exitnode.hujson|' \
            "$dir/config.yaml"
        ;;
    dnsmasq)
        sed -i 's/^  magic_dns: false/  magic_dns: true/; s/^  nameservers: \[\]/  nameservers: [1.1.1.1]/' \
            "$dir/config.yaml"
        ;;
    esac

    if [ "$name" = "ipv6" ]; then
        if ! docker network create --ipv6 --subnet 172.29.0.0/24 --subnet fd00:60::/64 "$network" >/dev/null 2>&1; then
            return 2
        fi
        printf 'subjectAltName=DNS:headscale,IP:fd00:60::10\n' >"$dir/ext.cnf"
        openssl x509 -req -in "$dir/tls.csr" -CA "$dir/certs/ca.crt" -CAkey "$dir/ca.key" \
            -CAcreateserial -out "$dir/certs/tls.crt" -days 2 \
            -extfile "$dir/ext.cnf" >/dev/null 2>&1
    else
        docker network create "$network" >/dev/null
    fi
    networks+=("$network")
    if [ "$name" = "ipv6" ]; then
        docker run -d --name "$container" --network "$network" --network-alias headscale \
            --ip6 fd00:60::10 \
            -v "$dir:/etc/headscale:ro" -v "$dir/data:/var/lib/headscale" \
            "$headscale_image" headscale serve >/dev/null
    else
        docker run -d --name "$container" --network "$network" --network-alias headscale \
            -v "$dir:/etc/headscale:ro" -v "$dir/data:/var/lib/headscale" \
            "$headscale_image" headscale serve >/dev/null
    fi
    containers+=("$container")

    for _ in $(seq 1 60); do
        if docker exec "$container" headscale nodes list >/dev/null 2>&1; then
            HEADSCALE=$container
            return 0
        fi
        sleep 1
    done
    docker logs "$container" >&2 || true
    fail "headscale ($name) did not become ready"
}

create_key() {
    local headscale=$1 user=$2
    docker exec "$headscale" headscale users create "$user" >/dev/null 2>&1 || true
    docker exec "$headscale" headscale preauthkeys create --user "$user" \
        --reusable --expiration 1h | tr -d '\r\n'
}

start_node() {
    local name=$1 network=$2 dir=$3 hostname=$4 key=$5
    shift 5
    docker run -d --name "$name" --network "$network" \
        --cap-add=NET_ADMIN --device /dev/net/tun \
        -v "$binary:/usr/local/bin/tailgate:ro" \
        -v "$dir:/etc/headscale:ro" \
        "$client_image" /usr/local/bin/tailgate \
        --ca-bundle=/etc/headscale/certs/ca.crt \
        --state=mem: \
        up --login-server=https://headscale --auth-key="$key" \
        --hostname="$hostname" --accept-dns=false "$@" --foreground >/dev/null
    containers+=("$name")
}

start_lan_host() {
    local name=$1 lan=$2 ip=${3:-192.168.50.10}
    docker run -d --name "$name" --network "$lan" --ip "$ip" \
        "$lan_image" sleep 3600 >/dev/null
    containers+=("$name")
}

start_gateway() {
    local name=$1 network=$2 lan=$3 dir=$4 hostname=$5 key=$6
    shift 6
    local wan_gateway extra_args="" arg
    wan_gateway=$(docker network inspect "$network" --format '{{(index .IPAM.Config 0).Gateway}}')
    for arg in "$@"; do
        extra_args+=" $(printf '%q' "$arg")"
    done
    # Connecting a second Docker network replaces the default route, so restore the WAN default
    # before the daemon selects its underlay interface.
    docker create --name "$name" --network "$network" \
        --cap-add=NET_ADMIN --device /dev/net/tun \
        -v "$binary:/usr/local/bin/tailgate:ro" \
        -v "$dir:/etc/headscale:ro" \
        "$client_image" sh -c \
        "ip route replace default via ${wan_gateway} dev eth0; exec /usr/local/bin/tailgate --ca-bundle=/etc/headscale/certs/ca.crt --state=mem: up --login-server=https://headscale --auth-key=${key} --hostname=${hostname} --accept-dns=false${extra_args} --foreground" \
        >/dev/null
    containers+=("$name")
    docker network connect "$lan" "$name" >/dev/null
    docker start "$name" >/dev/null
}

start_ipv6_node() {
    local name=$1 network=$2 dir=$3 hostname=$4 key=$5 ip6=$6
    docker run -d --name "$name" --network "$network" --ip6 "$ip6" \
        --cap-add=NET_ADMIN --device /dev/net/tun \
        -v "$binary:/usr/local/bin/tailgate:ro" \
        -v "$dir:/etc/headscale:ro" \
        "$client_image" sh -c \
        "ip -4 addr flush dev eth0 && ip -4 route flush dev eth0 || true; printf 'fd00:60::10 headscale\n' >> /etc/hosts; exec /usr/local/bin/tailgate --ca-bundle=/etc/headscale/certs/ca.crt --state=mem: up --login-server=https://headscale --auth-key=${key} --hostname=${hostname} --accept-dns=false --foreground" \
        >/dev/null
    containers+=("$name")
}

start_dnsmasq_node() {
    local name=$1 network=$2 dir=$3 hostname=$4 key=$5
    docker run -d --name "$name" --network "$network" \
        --cap-add=NET_ADMIN --device /dev/net/tun \
        -v "$binary:/usr/local/bin/tailgate:ro" \
        -v "$dir:/etc/headscale:ro" \
        "$client_image" sh -c \
        "printf 'listen-address=127.0.0.1\nbind-interfaces\nno-resolv\nserver=127.0.0.11\nconf-dir=/etc/dnsmasq.d,.conf\n' >/etc/dnsmasq.conf && /etc/init.d/dnsmasq start && printf 'nameserver 127.0.0.1\n' >/etc/resolv.conf && exec /usr/local/bin/tailgate --ca-bundle=/etc/headscale/certs/ca.crt --state=mem: up --login-server=https://headscale --auth-key=${key} --hostname=${hostname} --accept-dns=true --foreground" \
        >/dev/null
    containers+=("$name")
}

wait_for_route() {
    local node=$1 prefix=$2
    for _ in $(seq 1 120); do
        if docker exec "$node" ip route show table 52 | grep -q "$prefix"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

wait_for_ip() {
    local name=$1
    for _ in $(seq 1 90); do
        if docker exec "$name" /usr/local/bin/tailgate --state=mem: status --json 2>/dev/null |
            grep -q '"BackendState": "Running"'; then
            local address
            address=$(docker exec "$name" /usr/local/bin/tailgate --state=mem: ip -4 2>/dev/null |
                tr -d '\r\n')
            if [ -n "$address" ]; then
                printf '%s' "$address"
                return 0
            fi
        fi
        sleep 1
    done
    return 1
}

assert_ping_ok() {
    local from=$1 target=$2 label=$3
    for _ in $(seq 1 20); do
        if docker exec "$from" ping -c 3 -W 4 "$target" 2>&1 | grep -q ' 0% packet loss'; then
            log "$label: ping $from -> $target succeeded"
            return 0
        fi
        sleep 2
    done
    docker logs "$from" >&2 || true
    fail "$label: expected ping from $from to $target to succeed"
}

assert_ping_denied() {
    local from=$1 target=$2 label=$3
    local output
    output=$(docker exec "$from" ping -c 3 -W 4 "$target" 2>&1 || true)
    if printf '%s' "$output" | grep -q ' 100% packet loss'; then
        log "$label: ping $from -> $target denied as expected"
        return 0
    fi
    printf '%s\n' "$output" >&2
    fail "$label: expected ping from $from to $target to be dropped by the ACL"
}

node_dns_name() {
    docker exec "$1" /usr/local/bin/tailgate --state=mem: status --json 2>/dev/null |
        grep -m1 '"DnsName"' | sed 's/.*: "\(.*\)".*/\1/'
}

NODE1=""
NODE2=""
IP1=""
IP2=""
HEADSCALE=""

start_pair() {
    local name=$1 mode=${2:-plain}
    local dir network key1 key2
    HEADSCALE=""
    local hs_rc=0
    start_headscale "$name" || hs_rc=$?
    if [ "$hs_rc" -ne 0 ]; then
        return "$hs_rc"
    fi
    dir="$workdir/$name"
    network="tailgate-interop-$name-$suffix"
    key1=$(create_key "$HEADSCALE" alice)
    key2=$(create_key "$HEADSCALE" bob)
    NODE1="tailgate-node1-$name-$suffix"
    NODE2="tailgate-node2-$name-$suffix"
    if [ "$mode" = "subnet" ]; then
        local lan="tailgate-lan-$name-$suffix"
        docker network create --subnet 192.168.50.0/24 "$lan" >/dev/null
        networks+=("$lan")
        start_lan_host "tailgate-lanhost-$name-$suffix" "$lan" 192.168.50.10
        start_gateway "$NODE2" "$network" "$lan" "$dir" node2 "$key2" \
            --advertise-routes=192.168.50.0/24
        start_node "$NODE1" "$network" "$dir" node1 "$key1" --accept-routes
    elif [ "$mode" = "exitnode" ]; then
        local wan="tailgate-wan-$name-$suffix"
        docker network create --subnet 192.168.60.0/24 "$wan" >/dev/null
        networks+=("$wan")
        start_lan_host "tailgate-wanhost-$name-$suffix" "$wan" 192.168.60.10
        start_gateway "$NODE2" "$network" "$wan" "$dir" node2 "$key2" \
            --advertise-exit-node --snat-subnet-routes=false
        IP2=$(wait_for_ip "$NODE2") || {
            docker logs "$NODE2" >&2 || true
            fail "$name: node2 did not become ready"
        }
        start_node "$NODE1" "$network" "$dir" node1 "$key1" --exit-node=node2 --accept-routes=false
    elif [ "$mode" = "dnsmasq" ]; then
        start_dnsmasq_node "$NODE1" "$network" "$dir" node1 "$key1"
        start_node "$NODE2" "$network" "$dir" node2 "$key2"
    elif [ "$mode" = "ipv6" ]; then
        start_ipv6_node "$NODE1" "$network" "$dir" node1 "$key1" fd00:60::21
        start_ipv6_node "$NODE2" "$network" "$dir" node2 "$key2" fd00:60::22
    else
        start_node "$NODE1" "$network" "$dir" node1 "$key1"
        start_node "$NODE2" "$network" "$dir" node2 "$key2"
    fi
    IP1=$(wait_for_ip "$NODE1") || {
        docker logs "$NODE1" >&2 || true
        fail "$name: node1 did not become ready"
    }
    IP2=$(wait_for_ip "$NODE2") || {
        docker logs "$NODE2" >&2 || true
        fail "$name: node2 did not become ready"
    }
    log "$name: node1=$IP1 node2=$IP2"
}

run_baseline() {
    start_pair baseline

    docker exec "$NODE1" ip route show table 52 | grep -q '100.64.0.0/10' ||
        fail "baseline: 100.64.0.0/10 route is missing from table 52"
    docker exec "$NODE2" /usr/local/bin/tailgate --state=mem: status --json |
        grep -q '"HostName": "node1"' ||
        fail "baseline: node2 does not see node1 in its netmap"

    assert_ping_ok "$NODE1" "$IP2" baseline
    assert_ping_ok "$NODE2" "$IP1" baseline
}

run_acl() {
    start_pair acl

    # Headscale applies ACLs at the destination, so alice -> bob is allowed while the reverse
    # direction has no rule and must be dropped by node1's inbound packet filter.
    assert_ping_ok "$NODE1" "$IP2" acl
    assert_ping_denied "$NODE2" "$IP1" acl
}

run_magicdns() {
    start_pair magicdns

    docker exec "$NODE1" ip route show table 52 | grep -q '100.100.100.100' ||
        fail "magicdns: 100.100.100.100 route is missing from table 52"

    local dns_name answer=""
    dns_name=$(node_dns_name "$NODE2")
    [ -n "$dns_name" ] || fail "magicdns: node2 has no MagicDNS name"
    for _ in $(seq 1 20); do
        answer=$(docker exec "$NODE1" dig +short +time=3 +tries=1 @100.100.100.100 \
            "$dns_name" A 2>/dev/null | tr -d '\r' | head -n 1)
        [ "$answer" = "$IP2" ] && break
        sleep 2
    done
    [ "$answer" = "$IP2" ] ||
        fail "magicdns: expected $dns_name -> $IP2, got '$answer'"
    log "magicdns: $dns_name -> $answer"
}

run_subnet() {
    start_pair subnet subnet

    # Headscale's autoApprovers policy enables the advertised prefix, but its route table is
    # refreshed on the node update interval, so allow a generous propagation window.
    wait_for_route "$NODE1" '192.168.50.0/24' ||
        fail "subnet: 192.168.50.0/24 route is missing from the client's table 52"

    assert_ping_ok "$NODE1" "192.168.50.10" subnet
}

run_exitnode() {
    start_pair exitnode exitnode

    wait_for_route "$NODE1" '0.0.0.0/1' ||
        fail "exitnode: 0.0.0.0/1 route is missing from the client's table 52"
    wait_for_route "$NODE1" '128.0.0.0/1' ||
        fail "exitnode: 128.0.0.0/1 route is missing from the client's table 52"

    assert_ping_ok "$NODE1" "192.168.60.10" exitnode
}

run_dnsmasq() {
    start_pair dnsmasq dnsmasq

    docker exec "$NODE1" grep -q '^nameserver 127.0.0.1$' /etc/resolv.conf ||
        fail "dnsmasq: /etc/resolv.conf was overwritten"
    if docker exec "$NODE1" grep -q '100.100.100.100' /etc/resolv.conf; then
        fail "dnsmasq: /etc/resolv.conf unexpectedly contains 100.100.100.100"
    fi

    for _ in $(seq 1 30); do
        if docker exec "$NODE1" grep -q 'server=/example.internal/100.100.100.100' \
            /etc/dnsmasq.d/99-tailgate.conf 2>/dev/null; then
            break
        fi
        sleep 1
    done
    docker exec "$NODE1" grep -q 'server=/example.internal/100.100.100.100' \
        /etc/dnsmasq.d/99-tailgate.conf ||
        fail "dnsmasq: /etc/dnsmasq.d/99-tailgate.conf is missing split-DNS entry"

    local dns_name answer=""
    dns_name=$(node_dns_name "$NODE2")
    [ -n "$dns_name" ] || fail "dnsmasq: node2 has no MagicDNS name"
    for _ in $(seq 1 20); do
        answer=$(docker exec "$NODE1" dig +short +time=3 +tries=1 @127.0.0.1 \
            "$dns_name" A 2>/dev/null | tr -d '\r' | head -n 1)
        [ "$answer" = "$IP2" ] && break
        sleep 2
    done
    [ "$answer" = "$IP2" ] ||
        fail "dnsmasq: expected $dns_name via 127.0.0.1 -> $IP2, got '$answer'"
    log "dnsmasq: $dns_name via 127.0.0.1 -> $answer"
}

run_ipv6() {
    local optional=${1:-0}
    local rc=0
    start_pair ipv6 ipv6 || rc=$?
    if [ "$rc" -eq 2 ]; then
        if [ "$optional" = "1" ]; then
            log "ipv6: skipping (Docker daemon does not support --ipv6 bridge networks)"
            return 0
        fi
        fail "ipv6: Docker daemon does not support --ipv6 bridge networks"
    fi
    if [ "$rc" -ne 0 ]; then
        return "$rc"
    fi

    assert_ping_ok "$NODE1" "$IP2" ipv6
    assert_ping_ok "$NODE2" "$IP1" ipv6
}

case "$scenario" in
baseline) run_baseline ;;
acl) run_acl ;;
magicdns) run_magicdns ;;
subnet) run_subnet ;;
exitnode) run_exitnode ;;
dnsmasq) run_dnsmasq ;;
ipv6) run_ipv6 0 ;;
all)
    run_baseline
    run_acl
    run_magicdns
    run_subnet
    run_exitnode
    run_dnsmasq
    run_ipv6 1
    ;;
*) fail "unknown scenario: $scenario (expected baseline, acl, magicdns, subnet, exitnode, dnsmasq, ipv6, or all)" ;;
esac

log "Headscale interop checks passed: $scenario"
