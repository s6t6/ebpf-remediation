#!/usr/bin/env bash
#
# test-multi-ip.sh — simulate multiple attackers from the same /24
#                    block sending constant requests.
#
# Spawns several hping3 processes in parallel, each with a distinct
# spoofed source IP within 10.99.0.0/24.  No single source exceeds
# the per-IP rate limit, but the AGGREGATE traffic from the /24
# block triggers the prefix-level rate limiter.  This demonstrates
# that the daemon catches distributed attacks that individual-IP
# rate limits would miss.
#
# Prerequisites:
#   - sentinel-test netns created by netns-e2e-setup.sh
#   - ebpfd running on veth-host with multi_ip.yaml rule loaded
#   - hping3 installed (apt install hping3)
#
# Usage:
#   sudo deploy/scripts/test-multi-ip.sh
#
# Verification:
#   Watch the web dashboard at http://127.0.0.1:8080/ for events,
#   or check bpftool for dropped packet counters:
#     sudo bpftool prog list | grep -A5 xdp_rate_limiter

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# ---- configuration (overridable) ----
NETNS="${NETNS:-sentinel-test}"
TARGET="${TARGET:-10.99.0.1}"
PORT="${PORT:-8000}"
DURATION="${DURATION:-6}"
RULE="${RULE:-deploy/rules/network/multi_ip.yaml}"
NUM_ATTACKERS="${NUM_ATTACKERS:-8}"
SPOOF_BASE="${SPOOF_BASE:-10.99.0.10}"  # .10, .11, .12, ...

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

# ---- compute spoof range ----
BASE_OCTET=$(echo "$SPOOF_BASE" | awk -F. '{print $4}')
BASE_PREFIX=$(echo "$SPOOF_BASE" | awk -F. '{print $1"."$2"."$3}')
SPOOF_END="${BASE_PREFIX}.$((BASE_OCTET + NUM_ATTACKERS - 1))"

# ---- banner ----
echo "============================================"
echo "  TEST: Multi-IP /24 Aggregate Rate Limit"
echo "  netns:       $NETNS"
echo "  target:      $TARGET:$PORT"
echo "  attackers:   $NUM_ATTACKERS"
echo "  spoof range: $SPOOF_BASE - $SPOOF_END"
echo "  duration:    ${DURATION}s"
echo "  rule:        $RULE ($(grep packets_per_second "$REPO_ROOT/$RULE" | head -1 | tr -d ' '))"
echo "============================================"
echo ""
echo "Launching $NUM_ATTACKERS spoofed attackers from 10.99.0.0/24..."
echo ""

# ---- attack ----
# Spawn all attackers inside a single netns session. Each hping3 runs
# in the background with a different spoofed source IP.
ip netns exec "$NETNS" bash -c "
    for i in \$(seq 0 $((NUM_ATTACKERS - 1))); do
        SPOOF_IP=${BASE_PREFIX}.\$((BASE_OCTET + i))
        echo '  Spawning attacker '\$SPOOF_IP' -> $TARGET:$PORT'
        hping3 -S -p $PORT --flood -a \$SPOOF_IP $TARGET 2>/dev/null &
    done
    sleep $DURATION
    pkill -f 'hping3.*$TARGET' 2>/dev/null || true
    wait
" || true

echo ""
echo "Attack complete ($DURATION seconds elapsed)."
echo ""
echo "Verify detection:"
echo "  1. Check the rate limiter program stats:"
echo "       sudo bpftool prog list | grep -A5 xdp_rate_limiter"
echo "  2. Check the rate state map (should show /24 prefix entry):"
echo "       sudo bpftool map dump pinned /sys/fs/bpf/sentinel/xdp_rate_state"
echo "  3. Open the web dashboard at http://127.0.0.1:8080/"
echo ""
echo "Key demo takeaway:"
echo "  The /24 aggregate rule limited traffic from ALL $NUM_ATTACKERS spoofed"
echo "  IPs combined — even though no single IP would exceed a /32 limit."
