#!/usr/bin/env bash
# Run the real daemons, isolated from the host network and any existing tailnet.
# Supply the unpacked official Linux releases (directories containing tailscale and tailscaled).
set -euo pipefail
: "${HEADSCALE_BINARY:?set to a Headscale 0.29.8+ binary}"
: "${TAILGATE_BINARY:?set to the Tailgate Linux binary}"
: "${TAILSCALE_MODERN_DIR:?set to a Tailscale 1.106.4 release directory}"
: "${TAILSCALE_LEGACY_DIR:?set to a Tailscale 1.104 release directory}"

# Start a new namespace on every run, not merely if euid != 0. Never create routes on the host.
if [[ ${1:-} != --inside ]]; then
    export HEADSCALE_BINARY=$(realpath "$HEADSCALE_BINARY") TAILGATE_BINARY=$(realpath "$TAILGATE_BINARY")
    export TAILSCALE_MODERN_DIR=$(realpath "$TAILSCALE_MODERN_DIR") TAILSCALE_LEGACY_DIR=$(realpath "$TAILSCALE_LEGACY_DIR")
    exec unshare --user --map-root-user --net --mount --pid --fork --mount-proc bash "$0" --inside
fi
[[ $$ == 1 && $(id -u) == 0 ]] || { echo 'must run in an isolated PID/user/network namespace' >&2; exit 1; }
umask 077
work=$(mktemp -d)
printf 'Headscale/Tailscale test namespace; private workdir: %s\n' "$work" >&2
pids=()
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ $rc != 0 ]]; then
        # Status only: do not print auth keys, private keys, or whole control maps.
        for name in modern legacy; do
            dir=$TAILSCALE_MODERN_DIR; [[ $name != legacy ]] || dir=$TAILSCALE_LEGACY_DIR
            if [[ -S $work/$name.sock ]]; then
                "$dir/tailscale" --socket="$work/$name.sock" status --json 2>/dev/null |
                    jq '[.Peer[]? | {HostName,Relay,CurAddr,Active,Protocol,RxBytes,TxBytes}]' >"$work/$name-summary.json" || :
            fi
        done
        if [[ -S $work/tg.sock ]]; then
            "$TAILGATE_BINARY" --socket="$work/tg.sock" --rundir="$work/tg-run" status --json 2>/dev/null |
                jq '[.Peer[]? | {HostName,Relay,CurAddr,Active,Protocol,RxBytes,TxBytes}]' >"$work/tg-summary.json" || :
        fi
    fi
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || :; done
    if [[ $rc == 0 ]]; then rm -r -- "$work"; else echo "Failed; private test logs: $work" >&2; fi
    exit "$rc"
}
trap cleanup EXIT
cd "$work"
export HOME="$work/home" XDG_RUNTIME_DIR="$work/run" XDG_CONFIG_HOME="$work/cfg" TS_NO_LOGS_NO_SUPPORT=true
mkdir -p "$HOME" "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME"
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
export NO_PROXY='*' no_proxy='*'
ip link set lo up
ip link add underlay type dummy
ip addr add 192.0.2.1/24 dev underlay
ip link set underlay up
ip route add default dev underlay
if [[ ${DERP_ONLY:-0} == 1 || ${DERP_ONLY:-0} == reject ]]; then
    # Even on a single machine the local table would normally deliver UDP to the peer.
    # Move that lookup behind a port-specific rule *inside this disposable namespace*;
    # leave STUN and the HTTPS control/DERP listener untouched. No iptables dependency.
    for family in -4 -6; do
        # Send the datagrams into a dummy interface, not an error-returning blackhole
        # route: this models a lossy WAN where sendto succeeds but no packet arrives.
        ip "$family" route add table 82 default dev underlay
        ip "$family" rule add priority 10 lookup local
        ip "$family" rule del priority 0 lookup local
        if [[ $DERP_ONLY == reject ]]; then
            ip "$family" rule add priority 5 blackhole ipproto udp dport 41900-41902
        else
            ip "$family" rule add priority 5 ipproto udp dport 41900-41902 lookup 82
        fi
    done
fi
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 1 -subj '/CN=PQ interop ephemeral CA' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj '/CN=localhost' >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:192.0.2.1\nextendedKeyUsage=serverAuth\n' >server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 1 -extfile server.ext >/dev/null 2>&1
export SSL_CERT_FILE="$work/ca.pem"
# Explicitly allow TSMP (IP protocol 99) on this isolated test tailnet. The default
# rule in some Headscale versions only grants TCP, UDP and ICMP, not TSMP probes.
printf '%s\n' '{"acls":[{"action":"accept","proto":"99","src":["*"],"dst":["*:*"]},{"action":"accept","src":["*"],"dst":["*:*"]}]}' >policy.hujson
cat >config.yaml <<EOF
server_url: https://192.0.2.1:443
listen_addr: 0.0.0.0:443
noise:
  private_key_path: $work/noise.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: true
    region_id: 999
    region_code: test
    region_name: Test
    stun_listen_addr: '0.0.0.0:3478'
    private_key_path: $work/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: 192.0.2.1
  urls: []
  paths: []
  auto_update_enabled: false
policy:
  mode: file
  path: $work/policy.hujson
database:
  type: sqlite
  sqlite:
    path: $work/db.sqlite
tls_cert_path: $work/server.pem
tls_key_path: $work/server.key
disable_check_updates: true
dns:
  magic_dns: true
  base_domain: pq.test
  override_local_dns: false
unix_socket: $work/hs.sock
EOF
hs() { "$HEADSCALE_BINARY" -c "$work/config.yaml" "$@"; }
wait_for() { local i; for ((i=0;i<90;i++)); do if "$@"; then return 0; fi; sleep 0.5; done; return 1; }
"$HEADSCALE_BINARY" -c "$work/config.yaml" serve >hs.log 2>&1 & pids+=("$!")
wait_for test -S hs.sock
hs users create interop >/dev/null
user_id=$(hs users list -o json | jq -er '.[0].id')
key=$(hs preauthkeys create --user "$user_id" --expiration 1h --reusable -o json | jq -er '.key')
tg=("$TAILGATE_BINARY" --socket="$work/tg.sock" --rundir="$work/tg-run" --statedir="$work/tg-state" --ca-bundle="$work/ca.pem")
"${tg[@]}" --verbose=2 --tun=userspace-networking --port=41900 up --foreground --hostname=tailgate --login-server=https://192.0.2.1 --auth-key="$key" --accept-dns=false >tg.log 2>&1 & pids+=("$!")
start_ts() {
    local dir=$1 name=$2 port=$3
    "$dir/tailscaled" --state="$work/$name.state" --statedir="$work/$name" --socket="$work/$name.sock" --tun=userspace-networking --port="$port" >"$name.log" 2>&1 & pids+=("$!")
    wait_for test -S "$name.sock"
    "$dir/tailscale" --socket="$work/$name.sock" up --timeout=40s --hostname="$name" --login-server=https://192.0.2.1 --accept-dns=false --auth-key="$key" >>"$name.log" 2>&1
}
start_ts "$TAILSCALE_MODERN_DIR" modern 41901
start_ts "$TAILSCALE_LEGACY_DIR" legacy 41902
ready_tg() { "${tg[@]}" status --json 2>/dev/null | jq -e '.BackendState == "Running" and (.TailscaleIPs | length > 0)' >/dev/null; }
wait_for ready_tg
tg_ip=$("${tg[@]}" ip -4 | tr -d '\r\n')
check() {
    local dir=$1 name=$2 protocol=$3
    local -a cli=("$dir/tailscale" --socket="$work/$name.sock")
    local peer_ip
    peer_ip=$("${cli[@]}" ip -4)
    "${cli[@]}" ping --tsmp -c 3 --timeout=8s "$tg_ip" >>"$name.log" 2>&1
    # The legacy client predates protocol status; assert the actual classic session at Tailgate.
    tg_session() { "${tg[@]}" status --json | jq -e --arg ip "$peer_ip" --arg p "$protocol" 'any(.Peer[]; .TailscaleIP == $ip and .Protocol == $p)' >/dev/null; }
    wait_for tg_session
    if [[ $name == modern ]]; then
        "${cli[@]}" status --json | jq -e --arg ip "$tg_ip" --arg p "$protocol" 'any(.Peer[]; (.TailscaleIPs | index($ip)) != null and .Protocol == $p)' >/dev/null
    fi
    official_path() {
        "${cli[@]}" status --json | jq -e --arg ip "$tg_ip" --arg relay "${DERP_ONLY:-0}" '
            any(.Peer[]; (.TailscaleIPs | index($ip)) != null and
                (if $relay == "0" then (.CurAddr // "") != ""
                 else (.CurAddr // "") == "" and .Relay == "test" end))' >/dev/null
    }
    wait_for official_path
    echo "$name <-> Tailgate: TSMP and $protocol confirmed (DERP_ONLY=${DERP_ONLY:-0})"
}
check "$TAILSCALE_MODERN_DIR" modern wg-v1-ts-pqh-v1
check "$TAILSCALE_LEGACY_DIR" legacy wg-v1
