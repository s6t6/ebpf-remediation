#!/usr/bin/env bash
#
# test-port-scan.sh — simulate a TCP port scan from the test netns.
#
# Probes a range of TCP ports sequentially using hping3 SYN probes
# (stealth scan style). The XDP pipeline's xdp_portscan stage
# tracks distinct destination ports per source IP and flags the
# source when max_distinct_ports is exceeded within the behavior
# window.
#
# Prerequisites:
#   - sentinel-test netns created by netns-e2e-setup.sh
#   - ebpfd running on veth-host with port_scan.yaml rule loaded
#   - hping3 installed (apt install hping3)
#
# Usage:
#   sudo deploy/scripts/test-port-scan.sh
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
START_PORT="${START_PORT:-1}"
END_PORT="${END_PORT:-200}"
RULE="${RULE:-deploy/rules/network/port_scan.yaml}"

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
echo "  TEST: Port Scan Attack"
echo "  netns:    $NETNS"
echo "  target:   $TARGET"
echo "  ports:    $START_PORT-$END_PORT"
echo "  rule:     $RULE"
echo "============================================"
echo ""
echo "Scanning $TARGET ports $START_PORT-$END_PORT with TCP SYN probes..."
echo ""

# ---- attack ----
# hping3 --scan sends SYN to each port in the range and waits for
# response.  --spoof uses the netns veth IP as source (default).
ip netns exec "$NETNS" bash -c "
    hping3 -S -p ++$START_PORT -c $((END_PORT - START_PORT + 1)) $TARGET 2>&1
" || true

echo ""
echo "Scan complete."
echo ""
echo "Verify detection:"
echo "  1. Open http://127.0.0.1:8080/ in a browser"
echo "  2. Check 'Network Events' for port scan alerts"
echo "  3. Check daemon logs:"
echo "       sudo bpftool prog list | grep sentinel"
echo "       sudo bpftool map dump pinned /sys/fs/bpf/sentinel/net_scan_state"
