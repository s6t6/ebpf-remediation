#!/usr/bin/env bash
#
# test-syn-flood.sh — simulate a SYN flood attack from the test netns.
#
# Sends a high rate of TCP SYN packets (no completion handshake) to
# trigger the daemon's SYN flood detector. The XDP pipeline's
# xdp_synflood stage tracks half-open connections via conntrack and
# flags the source when max_half_open is exceeded.
#
# Prerequisites:
#   - sentinel-test netns created by netns-e2e-setup.sh
#   - ebpfd running on veth-host with syn_flood.yaml rule loaded
#   - hping3 installed (apt install hping3)
#
# Usage:
#   sudo deploy/scripts/test-syn-flood.sh
#
# Verification:
#   Watch the web dashboard at http://127.0.0.1:8080/ for events,
#   or check the daemon logs:
#     journalctl -u sentinel -f --no-hostname  # systemd
#     sudo ./ebpfd --v=2                       # foreground

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# ---- configuration (overridable) ----
NETNS="${NETNS:-sentinel-test}"
TARGET="${TARGET:-10.99.0.1}"
PORT="${PORT:-8000}"
DURATION="${DURATION:-8}"
RULE="${RULE:-deploy/rules/network/syn_flood.yaml}"

# ---- checks ----
if [[ $EUID -ne 0 ]]; then
    echo "must run as root (ip netns exec needs it)" >&2
    exit 1
fi

if ! ip netns list | grep -q "$NETNS"; then
    echo "netns '$NETNS' not found — run deploy/scripts/netns-e2e-setup.sh first" >&2
    exit 1
fi

if ! command -v hping3 >/dev/null 2>&1; then
    echo "hping3 not found — install with: apt install hping3" >&2
    exit 1
fi

# ---- banner ----
echo "============================================"
echo "  TEST: SYN Flood Attack"
echo "  netns:    $NETNS"
echo "  target:   $TARGET:$PORT"
echo "  duration: ${DURATION}s"
echo "  rule:     $RULE"
echo "============================================"
echo ""
echo "Flooding $TARGET:$PORT with TCP SYN packets..."
echo ""

# ---- attack ----
ip netns exec "$NETNS" bash -c "
    hping3 -S -p $PORT --flood $TARGET 2>&1 &
    HPING_PID=\$!
    sleep $DURATION
    kill \$HPING_PID 2>/dev/null
    wait \$HPING_PID 2>/dev/null
" || true

echo ""
echo "Attack complete."
echo ""
echo "Verify detection:"
echo "  1. Open http://127.0.0.1:8080/ in a browser"
echo "  2. Check 'Network Events' for SYN flood alerts"
echo "  3. Check daemon logs:"
echo "       sudo bpftool prog list | grep sentinel"
echo "       sudo bpftool map dump pinned /sys/fs/bpf/sentinel/net_synflood_state"
