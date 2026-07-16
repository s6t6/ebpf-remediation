#!/usr/bin/env bash
#
# test-rate-limit.sh — exceed the per-source packet rate limit.
#
# Sends a high-rate flood of TCP SYN packets from a single source IP
# (the netns veth, 10.99.0.2) to trigger the XDP rate limiter. The
# xdp_rate_limiter stage uses an LPM_TRIE keyed by the rule prefix to
# track packets-per-second per source. When the rate + burst exceed
# the threshold, excess packets are dropped at XDP, before the kernel
# stack even sees them.
#
# Prerequisites:
#   - sentinel-test netns created by netns-e2e-setup.sh
#   - ebpfd running on veth-host with rate_limit.yaml rule loaded
#   - hping3 installed (apt install hping3)
#
# Usage:
#   sudo deploy/scripts/test-rate-limit.sh
#
# Verification:
#   Watch the web dashboard at http://127.0.0.1:8080/ for events,
#   or check bpftool for dropped packet counters:
#     sudo bpftool prog list | grep -A5 sentinel
#     sudo bpftool map dump pinned /sys/fs/bpf/sentinel/xdp_rate_state

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# ---- configuration (overridable) ----
NETNS="${NETNS:-sentinel-test}"
TARGET="${TARGET:-10.99.0.1}"
PORT="${PORT:-8000}"
DURATION="${DURATION:-6}"
RULE="${RULE:-deploy/rules/network/rate_limit.yaml}"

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
echo "  TEST: Rate Limit (single source)"
echo "  netns:    $NETNS"
echo "  target:   $TARGET:$PORT"
echo "  duration: ${DURATION}s"
echo "  rule:     $RULE ($(grep packets_per_second "$REPO_ROOT/$RULE" | head -1 | tr -d ' '))"
echo "============================================"
echo ""
echo "Flooding $TARGET:$PORT to exceed per-source rate limit..."
echo ""
echo "While this runs, check the drop counter in another terminal:"
echo "  watch -n1 'sudo bpftool prog list | grep -A5 xdp_rate_limiter'"
echo ""

# ---- attack ----
ip netns exec "$NETNS" bash -c "
    hping3 -A -p $PORT --flood $TARGET 2>&1 &
    HPING_PID=\$!
    sleep $DURATION
    kill \$HPING_PID 2>/dev/null
    wait \$HPING_PID 2>/dev/null
" || true

echo ""
echo "Attack complete."
echo ""
echo "Verify rate-limiting:"
echo "  1. Check the rate limiter program stats (run_cnt vs dropped):"
echo "       sudo bpftool prog list | grep -A5 xdp_rate_limiter"
echo "  2. Check the rate state map:"
echo "       sudo bpftool map dump pinned /sys/fs/bpf/sentinel/xdp_rate_state"
echo "  3. Open the web dashboard at http://127.0.0.1:8080/"
