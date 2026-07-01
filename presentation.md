# Sentinel eBPF Security Daemon — Summary

## 1. What It Is

A **runtime security agent** that enforces custom security rules by compiling
them into eBPF programs and attaching them to kernel hooks — all without
loading kernel modules or restarting services.

```
YAML Rule → Parse → Compile → IR → MapInjector → Kernel (HASH_OF_MAPS)
                                                └── Atomic pin swap
```

---

## 2. Architecture (High-Level)

```
┌─────────────────────────────────────────────────┐
│                    YAML Rules                    │
└──────────────┬──────────────────────────────────┘
               │  WatchDir (fsnotify)
               ▼
┌──────────────────────────────┐
│      YAMLParser + Engine     │  Validate, route, compile
└──────────┬───────────────────┘
           │ IR (intermediate representation)
           ▼
┌──────────────────────────────┐
│   Map Injector (HASH_OF_MAPS)│  Atomic pin → swap
└──────────┬───────────────────┘
           │
     ┌─────┴─────┐
     ▼           ▼
┌─────────┐ ┌─────────┐
│  TC/XDP │ │ LSM (fs │
│ Network │ │ & proc) │
└─────────┘ └─────────┘
     │           │
     ▼           ▼
┌──────────────────────────────┐
│  Ring Buffer (3x RINGBUF)    │
└──────────┬───────────────────┘
           ▼
┌─────────────────┐  ┌───────────────────┐
│  Event Streamer  │  │   Reconciler      │  Reconciler: ticker + fsnotify → drift correction
│  (RingBuf→Decode)│  │  (Drift Detection)│  Remediator: event-driven → CB → actions
└────────┬────────┘  └───────────────────┘
         │ subscribes
         ▼
┌──────────────────────────────┐
│        Remediator            │  Circuit Breaker → block / kill / suspend
└──────────────────────────────┘
```

---

## 3. BPF Subsystems (3 Attack Surfaces)

| Subsystem | Hooks | BPF Program | Key Actions |
|-----------|-------|-------------|-------------|
| **Network** | XDP (ingress) + TC (egress) | `xdp_pipeline.c` (5-stage tail-call chain) + `tc_egress.c` | Drop, block port, rate-limit |
| **Filesystem** | LSM/file_open, inode_setattr | `lsm_fs.c` | Deny path, audit, kill, suspend |
| **Process** | LSM/bprm_check_security, capable, inode_setattr | `lsm_process.c` | Kill, ban binary, deny cap, audit |

---

## 4. XDP Pipeline — 5-Stage Tail-Call Chain

```
xdp_root → xdp_blocklist → xdp_portscan → xdp_synflood → xdp_rate_limiter
    0             1               3              4              2

Behavioral detectors (portscan, synflood) run BEFORE the generic rate limiter
so a scan/flood is recorded even when no pps limit is configured.
```

Each stage reads/writes to the shared **`xdp_packet_context`** struct on the
XDP scratchpad (`bpf_xdp_adjust_meta`), passing parsed packet data down the
chain without re-parsing.

```
struct xdp_packet_context {
    u16  info;          // flags (L3/L4 parsed, encapsulated, fragment)
    u8   l3_proto;      // 4=IPv4, 6=IPv6
    u8   l4_proto;      // TCP=6, UDP=17, ICMP=1
    u8   action;        // XDP_PASS, XDP_DROP, XDP_ABORTED
    u8   direction;     // 0=ingress, 1=egress
    u16  src_port;      // L4 source port
    u16  dst_port;      // L4 destination port
    u32  src_ip[4];     // IPv4 (1 elem) or IPv6 (4 elems)
    u32  dst_ip[4];
};
```

---

## 5. LSM Programs — Filesystem & Process

### `lsm_fs.c`
- Hooks: `file_open`, `inode_setattr`
- Resolves path → (dev, inode) at compile time; matches by inode
- Actions: `deny`, `audit`, `kill`, `suspend`

### `lsm_process.c`
- Hooks: `bprm_check_security`, `capable`, `inode_setattr`
- Resolves binary → (dev, inode); matches capability number
- Actions: `deny`, `allow`, `kill`, `audit`

Both use **HASH_OF_MAPS outer → PERCPU_HASH inner**: `fs_inode_policy`,
`proc_exec_policy`, `proc_setattr_policy`, `proc_caps_policy`.

---

## 6. Atomic Rule Injection (Map Injector)

The key innovation — no BPF program reload required:

```
1. Parse YAML → compile to IR (byte-level map entries)
2. Create new inner map (PERCPU_HASH) with IR data
3. Pin new map to unique BPF FS path
4. Update HASH_OF_MAPS outer map → atomically swap rule
5. Old pin is cleaned up; new rule is live immediately
```

This is handled by `pkg/ebpf/map_injector.go`:

```go
func (mi *MapInjector) Inject(inner ebpf.Map) error {
    // Pin inner map
    // Update outer map (HASH_OF_MAPS)
    // Old pin cleanup
}
```

---

## 7. Rule System

### Rule Types

| Type | Map | Fields |
|------|-----|--------|
| `network_ingress` | `net_ingress_v4/v6` | prefix, port, protocol, tcp_flags, action, rate_limit, port_scan, syn_flood |
| `network_egress` | `net_egress_v4/v6` | prefix, port, protocol, tcp_flags, action, rate_limit |
| `fs_block` / `fs_audit` | `fs_inode_policy` | path (→dev,inode), action |
| `process_exec` / `process_caps` / `process_setattr` | `proc_exec/caps/setattr_policy` | binary (→dev,inode), capability, action |

### YAML Example

```yaml
rules:
  - id: block-dns
    type: network_egress
    prefix: 0.0.0.0/0
    port: 53
    protocol: udp
    action: drop
```

---

## 8. Event Pipeline (Ring Buffer → Remediation)

```
BPF (ringbuf) → EventStreamer → Remediator → Map writes / signals
                                      │
                                      ▼
                                CircuitBreaker
                                (stops runaway loops)
```

Two independent control loops:

- **Reconciler** (ticker + fsnotify): Compares YAML rules vs kernel map state,
  corrects drift via `MapInjector.ApplyAtomic()`.
- **Remediator** (event-driven): Subscribes to ring buffer events, classifies
  them, checks circuit breaker, executes actions (blocklist IP, SIGKILL, etc.).

### Circuit Breaker States
```
Closed (normal) → Open (failing) → Half-Open (probing) → Closed
```

- **ProtectedSources**: CIDR prefixes the breaker will never act on.
- **Dedup**: Bounded LRU cache prevents repeated same-source actions.
- **Max 100 actions / 60s window** before cooldown.

---

## 9. Web Dashboard

Built embedded in the binary via `embed.FS`.

| Endpoint | Description |
|----------|-------------|
| `/` | Dashboard shell |
| `/fragments/status` | Health, CB state, per-subsystem status |
| `/fragments/drift` | Reconciler drift report |
| `/fragments/remediations` | Last 25 remediation results |
| `/fragments/blocklist` | Auto-blocked source IPs |
| `/fragments/rules` | Rule list from disk |
| `/events` | Live kernel events (SSE) |
| `/rules/form` | Structured rule editor |
| `/control/force-sync` | Trigger immediate reconcile |

Runs in **demo mode** (`cmd/webui-demo`) without kernel deps for development.

---

## 10. Build & Deploy

```
# Requirements
- Linux ≥ 5.10 (BPF, LSM, BPF FS)
- clang ≥ 14, LLVM
- Go ≥ 1.22
- Kernel config: CONFIG_BPF, CONFIG_BPF_EVENTS, CONFIG_LSM

# Build
make build               # bpfd binary (+ dashboard)
make bpf-all             # Compile BPF C → .o bytecode
make test                # unit + BPF tests

# Deploy (Docker)
make docker-build
docker run --privileged ghcr.io/s6t6/ebpfd

# Native
./ebpfd --config deploy/config.example.yaml
```

---

## 11. KPI Benchmarks (README Claims)

| Metric | Value |
|--------|-------|
| Rule evaluation | < 2 µs |
| Map injection | < 10 ms |
| Event throughput | > 100k/s |
| Mem per rule | ~ 64 bytes (PERCPU_HASH) |

---

## 12. Project Layout

```
├── bpf/                  # BPF C programs + headers
│   ├── xdp_pipeline.c    # XDP 5-stage tail-call chain
│   ├── tc_egress.c       # TC egress
│   ├── lsm_fs.c          # LSM filesystem
│   ├── lsm_process.c     # LSM process
│   └── headers/          # sentinel.h, parser.h, struct_assertions.h
├── cmd/
│   ├── manager/main.go   # Daemon entrypoint
│   ├── webui-demo/       # Dashboard (no kernel deps)
│   ├── kpi2bench/        # Ring buffer vs perf event latency
│   └── kpi5matrix/       # Rule expression matrix validator
├── pkg/
│   ├── compiler/         # Engine, YAML parser, compilers, pathwatcher
│   ├── rules/            # Domain types, schema, validators, errors
│   ├── ebpf/             # Program manager, map injector, events
│   ├── manager/          # Reconciler, remediator, observer, dedup cache
│   ├── daemon/           # Daemon orchestration, config, health
│   ├── features/         # Kernel feature detection (12 features)
│   ├── metrics/          # Prometheus collectors (14 metric types)
│   └── webui/            # Dashboard HTTP server + templates
├── rules/                # Example YAML rule files
├── deploy/               # Docker, config, k8s, systemd, scripts, bench
├── documentation.md      # Full reference
└── presentation.md       # This file
```

---

## 13. Key Design Decisions

1. **Tail calls over monolithic XDP** — keeps each stage under 512-byte
   stack limit and makes pipeline composable.

2. **HASH_OF_MAPS + atomic pin swap** — rule updates without detaching the
   BPF program; zero packet loss.

3. **CO-RE (Compile Once, Run Everywhere)** — BPF programs are portable
   across kernel versions via BTF relocations.

4. **Rule → IR → BPF** — intermediate representation decouples YAML schema
   from BPF layout; adding new rule types doesn't require BPF changes.

5. **Feature detection at startup** — gracefully degrades when kernel
   lacks XDP, TC, or LSM support; no hard failures.

6. **LSM failures are non-fatal** — many distros have CONFIG_BPF_LSM=y
   but lack the boot param; filesystem/process subsystems degrade
   gracefully rather than aborting the daemon.

7. **Bounded dedup cache** (16384 entries) — prevents OOM under
   volumetric spoofed-source attacks: without it, 100k pps × 10s would
   create 1M dedup entries.

8. **Three per-subsystem ring buffers** — a DDoS flood in the network
   subsystem cannot starve filesystem/process events.

---

## 14. Testing Strategy

| Layer | What |
|-------|------|
| Go unit (`go test -v -race ./...`) | Parser, engine, validators, schema invariants |
| Kernel integration (`sudo go test -tags=kernel_test -v ./pkg/ebpf/...`) | Real BPF loads, map injector, ring buffers |
| virtme-ng (`deploy/scripts/vng-run.sh`) | Full daemon inside isolated test kernel |
| Network namespace E2E (`deploy/scripts/netns-e2e-*.sh`) | XDP/TC via veth pair |
| Dashboard (`cmd/webui-demo`) | UI without kernel |
| KPI benchmarks (`cmd/kpi2bench`, `deploy/bench/kpi1_*.sh`) | Latency, throughput |

---

*Generated from source at `github.com/s6t6/ebpf-remediation`.*
