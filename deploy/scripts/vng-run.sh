#!/usr/bin/env bash
#
# vng-run.sh — boot the sentinel daemon inside an isolated virtme-ng kernel.
#
# Use this when you want to:
#   - Test against a kernel different from your host (BPF LSM, newer
#     helpers, regression-test old kernels).
#   - Run the daemon without affecting host network/filesystem state.
#   - Reproduce kernel-version-specific bugs.
#
# Containers (Docker) cannot do this — they share the host kernel.
#
# Usage:
#   deploy/scripts/vng-run.sh                            # uses host's kernel
#   KERNEL=/path/to/vmlinuz deploy/scripts/vng-run.sh    # custom kernel
#   RULES=/etc/sentinel/rules deploy/scripts/vng-run.sh  # custom rule dir
#
# Requires:
#   - virtme-ng (apt install virtme-ng OR pip install virtme-ng)
#   - ebpfd binary built (run: make build)
#   - BPF object files generated (run: make generate)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

BINARY="${BINARY:-./ebpfd}"
RULES="${RULES:-./deploy/rules}"
CONFIG="${CONFIG:-}"
IFACE="${IFACE:-lo}"
KERNEL="${KERNEL:-}"

if ! command -v vng >/dev/null 2>&1 && ! command -v virtme-run >/dev/null 2>&1; then
    echo "ERROR: virtme-ng not installed."
    echo "       Install with: apt install virtme-ng    OR    pip install virtme-ng"
    exit 1
fi

if [[ ! -x "$BINARY" ]]; then
    echo "ERROR: binary $BINARY not found or not executable."
    echo "       Run: make build"
    exit 1
fi

if ! ls pkg/ebpf/*_bpfel.o >/dev/null 2>&1; then
    echo "ERROR: BPF objects not built."
    echo "       Run: make generate"
    exit 1
fi

# Build the daemon command line.
CMD="$BINARY --rules $RULES --interface $IFACE"
if [[ -n "$CONFIG" ]]; then
    CMD="$BINARY --config $CONFIG"
fi

echo "=== virtme-ng boot ==="
echo "Kernel:    ${KERNEL:-(host kernel)}"
echo "Binary:    $BINARY"
echo "Rules:     $RULES"
echo "Interface: $IFACE"
echo "Command:   $CMD"
echo

VNG_BIN="vng"
if ! command -v vng >/dev/null 2>&1; then
    VNG_BIN="virtme-run"
fi

VNG_ARGS=(--user root --rwdir "$REPO_ROOT")
if [[ -n "$KERNEL" ]]; then
    VNG_ARGS+=(--kimg "$KERNEL")
fi

exec "$VNG_BIN" "${VNG_ARGS[@]}" -- bash -c "$CMD"
