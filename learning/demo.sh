#!/usr/bin/env bash
# WireGuard (wireguard-go) two-namespace demo.
#
#   ┌──────── netns wgdemo-a ────────┐        ┌──────── netns wgdemo-b ────────┐
#   │ wgdemo-a (TUN) 192.168.77.1/24 │        │ wgdemo-b (TUN) 192.168.77.2/24 │
#   │ veth-a 10.10.0.1/24 :51820/udp │<──────>│ veth-b 10.10.0.2/24 :51820/udp │
#   └────────────────────────────────┘        └────────────────────────────────┘
#
# ping 192.168.77.2 goes through the WireGuard tunnel; on veth-a you only see
# encrypted UDP 10.10.0.1:51820 <-> 10.10.0.2:51820.
#
# Usage:
#   sudo ./learning/demo.sh <path-to-wireguard-go> [label]
# Example (before/after comparison):
#   sudo ./learning/demo.sh /tmp/wg-stock/wireguard-go stock
#   sudo ./learning/demo.sh ./wireguard-go learning
#
# Needs: root, iproute2 (ip), wireguard-tools (wg), python3; tcpdump optional.
set -euo pipefail

BIN=$(readlink -f "${1:?usage: sudo $0 <path-to-wireguard-go> [label]}")
LABEL=${2:-$(basename "$BIN")}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
NSA=wgdemo-a NSB=wgdemo-b
IFA=wgdemo-a IFB=wgdemo-b
PORT=51820
OUT=${OUT:-/tmp/wgdemo-$LABEL}

say() { printf '\n\033[1;32m==> %s\033[0m\n' "$*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run with sudo"
[[ -x $BIN ]] || die "$BIN is not an executable"
for c in ip wg python3; do command -v "$c" >/dev/null || die "missing command: $c"; done

PIDS=()
cleanup() {
	set +e
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
	sleep 0.5
	ip netns del "$NSA" 2>/dev/null
	ip netns del "$NSB" 2>/dev/null
	rm -f "/var/run/wireguard/$IFA.sock" "/var/run/wireguard/$IFB.sock"
}
trap cleanup EXIT
cleanup
set -e

rm -rf "$OUT"; mkdir -p "$OUT"; chmod 700 "$OUT"

say "1. create two network namespaces linked by a veth pair"
ip netns add "$NSA"
ip netns add "$NSB"
ip link add veth-a netns "$NSA" type veth peer name veth-b netns "$NSB"
ip -n "$NSA" addr add 10.10.0.1/24 dev veth-a
ip -n "$NSB" addr add 10.10.0.2/24 dev veth-b
for ns in "$NSA" "$NSB"; do ip -n "$ns" link set lo up; done
ip -n "$NSA" link set veth-a up
ip -n "$NSB" link set veth-b up

say "2. start $BIN in each namespace (LOG_LEVEL=verbose, foreground)"
ip netns exec "$NSA" env LOG_LEVEL=verbose "$BIN" -f "$IFA" >"$OUT/a.log" 2>&1 &
PIDS+=($!)
ip netns exec "$NSB" env LOG_LEVEL=verbose "$BIN" -f "$IFB" >"$OUT/b.log" 2>&1 &
PIDS+=($!)
for i in $(seq 50); do
	[[ -S /var/run/wireguard/$IFA.sock && -S /var/run/wireguard/$IFB.sock ]] && break
	sleep 0.1
done
[[ -S /var/run/wireguard/$IFA.sock ]] || { cat "$OUT/a.log"; die "wireguard-go did not start"; }

say "3. generate keys and configure peers with wg"
umask 077
wg genkey | tee "$OUT/a.key" | wg pubkey >"$OUT/a.pub"
wg genkey | tee "$OUT/b.key" | wg pubkey >"$OUT/b.pub"
ip netns exec "$NSA" wg set "$IFA" listen-port $PORT private-key "$OUT/a.key" \
	peer "$(cat "$OUT/b.pub")" allowed-ips 192.168.77.2/32 endpoint 10.10.0.2:$PORT
ip netns exec "$NSB" wg set "$IFB" listen-port $PORT private-key "$OUT/b.key" \
	peer "$(cat "$OUT/a.pub")" allowed-ips 192.168.77.1/32 endpoint 10.10.0.1:$PORT
ip -n "$NSA" addr add 192.168.77.1/24 dev "$IFA"
ip -n "$NSB" addr add 192.168.77.2/24 dev "$IFB"
ip -n "$NSA" link set "$IFA" up
ip -n "$NSB" link set "$IFB" up

if command -v tcpdump >/dev/null; then
	say "4a. capture UDP on veth-a (outside the tunnel) -> $OUT/veth-a.txt"
	ip netns exec "$NSA" tcpdump -l -n -i veth-a -c 8 -X udp port $PORT >"$OUT/veth-a.txt" 2>&1 &
	PIDS+=($!)
	sleep 1
else
	echo "(tcpdump not installed: skipping capture)"
fi

say "4. ping through the tunnel: $NSA 192.168.77.1 -> 192.168.77.2"
ip netns exec "$NSA" ping -c 3 -W 2 192.168.77.2
sleep 1

say "5. wg show (standard tool output)"
ip netns exec "$NSA" wg show "$IFA"

say "6. raw UAPI get (learning/uapi_get.py) - look for handshake_count"
python3 "$HERE/uapi_get.py" "$IFA"

say "7. handshake-related log lines from $OUT/a.log and b.log"
grep -h -E 'handshake|\[learning\]' "$OUT/a.log" "$OUT/b.log" || true

if [[ -s $OUT/veth-a.txt ]]; then
	say "8. what an observer on the wire sees (first lines of $OUT/veth-a.txt)"
	head -n 20 "$OUT/veth-a.txt"
fi

say "done ($LABEL). Logs kept in $OUT; namespaces are removed on exit."
