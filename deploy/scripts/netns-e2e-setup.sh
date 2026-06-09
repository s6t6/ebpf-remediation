#!/usr/bin/env bash
# netns-e2e-setup.sh — create an isolated network namespace + veth pair
# for end-to-end testing the daemon without touching host networking.
#
# Topology:
#
#     host (default netns)                      sentinel-test (netns)
#     ┌────────────────────┐                    ┌────────────────────┐
#     │  veth-host         │ <───── veth ─────> │  veth-test         │
#     │  10.99.0.1/24      │                    │  10.99.0.2/24      │
#     │                    │                    │                    │
#     │  ebpfd attaches    │                    │  curl runs here    │
#     │  XDP to veth-host  │                    │                    │
#     └────────────────────┘                    └────────────────────┘
#
# Attacker (curl) runs inside the netns and targets the host's veth IP.
# The daemon's XDP program sits on veth-host's RX path and sees every
# packet entering the host from the netns. Drops at XDP_DROP affect ONLY
# this veth pair — lo, eth0, docker0 are untouched.
#
# Run:
#   sudo deploy/scripts/netns-e2e-setup.sh
#
# Teardown:
#   sudo deploy/scripts/netns-e2e-teardown.sh

set -euo pipefail

NETNS=sentinel-test
HOST_VETH=veth-host
NS_VETH=veth-test
HOST_IP=10.99.0.1/24
NS_IP=10.99.0.2/24

if [[ $EUID -ne 0 ]]; then
    echo "must run as root (network namespace + veth need it)" >&2
    exit 1
fi

# Idempotent: if anything from a previous run is lying around, clear it.
ip netns delete "$NETNS" 2>/dev/null || true
ip link delete "$HOST_VETH" 2>/dev/null || true

ip netns add "$NETNS"
ip link add "$HOST_VETH" type veth peer name "$NS_VETH"
ip link set "$NS_VETH" netns "$NETNS"

ip link set "$HOST_VETH" up
ip netns exec "$NETNS" ip link set "$NS_VETH" up
ip netns exec "$NETNS" ip link set lo up

ip addr add "$HOST_IP" dev "$HOST_VETH"
ip netns exec "$NETNS" ip addr add "$NS_IP" dev "$NS_VETH"

echo "=== netns ready ==="
echo "  netns:     $NETNS"
echo "  host veth: $HOST_VETH ($HOST_IP)"
echo "  ns veth:   $NS_VETH ($NS_IP)  (inside netns)"
echo
echo "Reach the host from inside the netns:"
echo "  sudo ip netns exec $NETNS curl http://10.99.0.1:8000/"
echo
echo "Attach the daemon to the host-side veth:"
echo "  sudo ./ebpfd --interface $HOST_VETH ..."
echo
echo "Teardown:"
echo "  sudo deploy/scripts/netns-e2e-teardown.sh"
