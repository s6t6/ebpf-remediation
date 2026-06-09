#!/usr/bin/env bash
# netns-e2e-teardown.sh — remove the e2e test netns and veth pair.
# Idempotent: safe to run multiple times.

set -euo pipefail

NETNS=sentinel-test
HOST_VETH=veth-host

if [[ $EUID -ne 0 ]]; then
    echo "must run as root" >&2
    exit 1
fi

# Deleting the netns destroys the netns-side veth, which auto-removes
# the host-side end of the pair. The explicit link delete catches the
# case where the veth pair was created but the netns assignment failed.
ip netns delete "$NETNS" 2>/dev/null && echo "deleted netns $NETNS" || true
ip link delete "$HOST_VETH" 2>/dev/null && echo "deleted link $HOST_VETH" || true

echo "teardown complete"
