# syntax=docker/dockerfile:1.7
#
# This image is for packaging + distribution (Kubernetes DaemonSets,
# one-command install). It is NOT a security/kernel isolation boundary:
# the container shares the host kernel, so eBPF programs loaded inside
# run against the host. To test against a different kernel, use the
# virtme-ng helper at deploy/scripts/vng-run.sh.
#
# Runtime requirements when running this image:
#   --privileged   OR --cap-add=BPF,NET_ADMIN,SYS_ADMIN,PERFMON
#   --network=host                          (XDP/TC attach to host NICs)
#   -v /sys/fs/bpf:/sys/fs/bpf:rw           (pin path survives restart)
#   -v /sys/kernel/btf:/sys/kernel/btf:ro   (CO-RE)
#   -v /etc/sentinel:/etc/sentinel:ro       (config + rules)
#
# Kubernetes equivalent: securityContext.privileged: true + hostNetwork: true
# + hostPID: true, plus the same volume mounts.

# ---- Builder ---------------------------------------------------------------
FROM golang:1.24-bookworm AS builder

# clang + libbpf headers to compile the BPF programs via `go generate`.
RUN apt-get update && apt-get install -y --no-install-recommends \
        clang \
        llvm \
        libbpf-dev \
        libelf-dev \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Cache dependencies before copying the rest of the tree.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Compile the eBPF programs (bpf2go) and the Go daemon.
RUN go generate ./pkg/ebpf/... \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ebpfd ./cmd/manager

# ---- Runtime ---------------------------------------------------------------
FROM debian:bookworm-slim

# libelf is required at runtime by cilium/ebpf when loading collections.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libelf1 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/sentinel
COPY --from=builder /out/ebpfd /usr/local/bin/ebpfd
COPY --from=builder /src/pkg/ebpf/*_bpfel.o /opt/sentinel/bpf/
COPY deploy/config.example.yaml /etc/sentinel/config.yaml
COPY deploy/rules /etc/sentinel/rules

EXPOSE 9090 50051

ENTRYPOINT ["/usr/local/bin/ebpfd"]
CMD ["--config", "/etc/sentinel/config.yaml"]
