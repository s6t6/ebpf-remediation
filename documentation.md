# Sentinel — eBPF Kernel-Level Security & Remediation Daemon

## Overview

Sentinel is a runtime security daemon that enforces declarative security policies inside the Linux kernel using eBPF. It intercepts network packets, filesystem operations, and process executions at kernel level — before they reach userspace — and can block, audit, or automatically remediate threats with microsecond latency.

The full pipeline: **YAML rules → parse → validate → compile to IR → atomic inject into eBPF maps → kernel enforcement → event ring buffers → userspace auto-remediation**.

**Module**: `github.com/s6t6/ebpf-remediation`

---

## Table of Contents

1. [Architecture](#architecture)
2. [Subsystems](#subsystems)
3. [BPF Programs](#bpf-programs)
4. [Go Compiler & Engine](#go-compiler--engine)
5. [Rule System & Types](#rule-system--types)
6. [Map Injector (Atomic Policy Updates)](#map-injector-atomic-policy-updates)
7. [Program Manager (BPF Lifecycle)](#program-manager-bpf-lifecycle)
8. [Event Streamer (Ring Buffers)](#event-streamer-ring-buffers)
9. [Reconciler (Drift Detection)](#reconciler-drift-detection)
10. [Remediator & Circuit Breaker](#remediator--circuit-breaker)
11. [Web Dashboard](#web-dashboard)
12. [Metrics (Prometheus)](#metrics-prometheus)
13. [Deployment](#deployment)
14. [Testing](#testing)
15. [Performance Benchmarks (KPIs)](#performance-benchmarks-kpis)
16. [Directory Layout](#directory-layout)
17. [Configuration Reference](#configuration-reference)
18. [Rule File Reference](#rule-file-reference)

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Userspace (Go)                              │
│                                                                     │
│  ┌──────────┐  ┌────────────┐  ┌──────────┐  ┌──────────────────┐  │
│  │ YAML     │→ │  Engine    │→ │  Map     │→ │  Reconciler      │  │
│  │ Parser   │  │ (Compiler) │  │ Injector │  │  (Drift Detect)  │  │
│  └──────────┘  └────────────┘  └─────┬────┘  └──────────────────┘  │
│                                       │                             │
│  ┌──────────┐  ┌────────────┐  ┌─────┴────┐  ┌──────────────────┐  │
│  │ Web UI   │  │ Remediator │← │ Event    │← │ Program Manager  │  │
│  │ (htmx)   │  │+CB         │  │ Streamer │  │(Load/Attach/...) │  │
│  └──────────┘  └────────────┘  └──────────┘  └──────────────────┘  │
│                        │              │               │             │
├────────────────────────┼──────────────┼───────────────┼─────────────┤
│                        │              │               │             │
│  Kernel Space (eBPF)   ▼              ▼               ▼             │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │ XDP Pipeline (5-stage, NIC RX)   TC Egress (clsact)        │    │
│  │ LSM Filesystem (file_open, setattr)                        │    │
│  │ LSM Process (bprm_check, capable, setattr)                 │    │
│  └─────────────────────────────────────────────────────────────┘    │
│                          │                                          │
│  ┌──────────────────────────────────────────┐                      │
│  │ eBPF Maps (Policy, State, Ringbuffers)   │                      │
│  └──────────────────────────────────────────┘                      │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Subsystems

Sentinel is divided into three independent **subsystems**, each with its own eBPF programs, policy maps, and ring buffers. Subsystems are feature-detected at startup; unavailable ones are silently skipped.

| Subsystem | Identifier | Kernel Hook | Programs | Threat Coverage |
|-----------|-----------|-------------|----------|-----------------|
| Network | `network` | XDP + TC | `xdp_pipeline` (5-stage), `tc_egress` | DDoS, port scan, SYN flood, C2 beaconing, lateral movement |
| Filesystem | `filesystem` | LSM | `lsm_fs` (file_open, inode_setattr) | Ransomware, credential tampering, log tampering, rootkit staging, SUID planting |
| Process | `process` | LSM | `lsm_process` (bprm_check, capable, inode_setattr) | Container escape, binary execution control, capability restriction, privilege escalation |

---

## BPF Programs

### 1. `xdp_pipeline.c` — XDP Ingress (5-stage tail-call chain)

Attached to the NIC RX path via XDP. A 5-stage pipeline connected via `bpf_tail_call`. Stages are indexed in the `xdp_progs` PROG_ARRAY:

| Index | Program | Function |
|-------|---------|----------|
| 0 (entry) | `xdp_root` | Parse Ethernet/IP/L4 headers, extract 5-tuple, store XDP metadata, check runtime blocklist. Tail-calls to stage 1 on pass. |
| 1 | `xdp_blocklist` | Longest-prefix-match policy lookup across /32→/0. Dispatch drop/allow/audit. TCP flag matching. Tail-calls to stage 2/3/4 on audit. |
| 2 | `xdp_rate_limiter` | Per-source-prefix fixed-window packet rate limiter (LPM_TRIE keyed). |
| 3 | `xdp_portscan` | Per-source distinct-destination-port counter. Flags sources hitting N distinct ports in a window. |
| 4 | `xdp_synflood` | 4-tuple conntrack tracking half-open TCP handshakes. Correlated SYN-vs-ACK detection. |

**Key maps**: `net_ingress_v4` / `net_ingress_v6` (policy), `xdp_rate_state` (LPM_TRIE), `net_runtime_blocklist` (LRU), `net_behavior_config`, `net_scan_state`, `net_scan_seen`, `net_conntrack`, `net_synflood_state`, `sentinel_config`, `xdp_progs` (PROG_ARRAY), `rb_network`, `drops_network`.

Fail-open: if parsing fails or tail calls fail, packet passes.

### 2. `tc_egress.c` — TC Egress

Attached to the clsact qdisc egress side. Single-stage classifier for outbound traffic. Shares `rb_network`, `drops_network`, `net_runtime_blocklist` with XDP via pinning.

Looks up **destination** IP (not source). Supports same prefix-cascade policy lookup. No tail calls, no rate limiter (kernel's tc qdisc handles shaping).

**Key maps**: `net_egress_v4` / `net_egress_v6`, `rb_network`, `drops_network`, `net_runtime_blocklist`.

### 3. `lsm_fs.c` — LSM Filesystem Hooks

Two hooks:
- **`security_file_open`**: Intercepts every file open. Looks up (dev, inode) in `fs_inode_policy`.
- **`security_inode_setattr`**: Intercepts chmod/chown/utimes. SUID/SGID addition detection. Two-level lookup (exact inode → wildcard dev=0,inode=0).

Actions: deny, audit, kill (SIGKILL), suspend (SIGSTOP). Dry-run support.

**Key maps**: `fs_inode_policy`, `rb_filesystem`, `drops_filesystem`.

### 4. `lsm_process.c` — LSM Process Hooks

Three hooks:
- **`security_bprm_check`**: Intercepts execve(). Looks up (dev, inode) → `proc_exec_policy`.
- **`security_inode_setattr`**: Process-side setattr for SUID/SGID planting. Uses `proc_setattr_policy`. Two-level lookup (exact inode → wildcard).
- **`security_capable`**: Intercepts capability checks. Looks up capability number → `proc_caps_policy`.

**Key maps**: `proc_exec_policy`, `proc_setattr_policy`, `proc_caps_policy`, `rb_process`, `drops_process`.

**Note on kill/suspend actions**: These require the `bpf_send_signal` kernel feature. If unavailable, the filesystem and process subsystems degrade gracefully to deny/audit-only.

### Map Reference (Consolidated)

All maps are pinned under `/sys/fs/bpf/sentinel/` unless noted otherwise.

| Map Name | BPF Type | Key | Value | Subsystem | Role |
|----------|----------|-----|-------|-----------|------|
| `net_ingress_v4` | HASH_OF_MAPS → PERCPU_HASH | `net_key_v4` (8B) | `net_value` (12B) | network | Ingress policy (v4) |
| `net_ingress_v6` | HASH_OF_MAPS → PERCPU_HASH | `net_key_v6` (20B) | `net_value` (12B) | network | Ingress policy (v6) |
| `net_egress_v4` | HASH_OF_MAPS → PERCPU_HASH | `net_key_v4` (8B) | `net_value` (12B) | network | Egress policy (v4) |
| `net_egress_v6` | HASH_OF_MAPS → PERCPU_HASH | `net_key_v6` (20B) | `net_value` (12B) | network | Egress policy (v6) |
| `xdp_progs` | PROG_ARRAY | u32 index | u32 FD | network | XDP tail-call dispatch table |
| `xdp_rate_state` | LPM_TRIE | `struct bpf_lpm_trie_key` + prefix | per-prefix counter | network | Rate limiter state (additive) |
| `net_behavior_config` | HASH | u32 | config flags | network | Behavioral detection tuning |
| `net_runtime_blocklist` | LRU_HASH | IPv4 (4B) | action byte | network | Auto-blocked sources (remediator) |
| `net_scan_state` | PERCPU_HASH | source IP | scan state | network | Port-scan tracking |
| `net_scan_seen` | HASH | (src, dst, port) | timestamp | network | Port-scan dedup |
| `net_conntrack` | HASH | 4-tuple | conn state | network | SYN flood conntrack |
| `net_synflood_state` | PERCPU_HASH | source IP | synflood state | network | SYN flood tracking |
| `sentinel_config` | ARRAY | u32 index 0 | u64[2] (16B) | all | Rate window + behavior window |
| `rb_network` | RINGBUF | — | event record | network | Network event ring buffer |
| `rb_filesystem` | RINGBUF | — | event record | filesystem | FS event ring buffer |
| `rb_process` | RINGBUF | — | event record | process | Process event ring buffer |
| `drops_network` | PERCPU_ARRAY | u32 key | u64 count | network | Network drop counter |
| `drops_filesystem` | PERCPU_ARRAY | u32 key | u64 count | filesystem | FS drop counter |
| `drops_process` | PERCPU_ARRAY | u32 key | u64 count | process | Process drop counter |
| `fs_inode_policy` | HASH_OF_MAPS → PERCPU_HASH | dev(4)+pad(4)+inode(8) | action+flags | filesystem | FS inode policy |
| `proc_exec_policy` | HASH_OF_MAPS → PERCPU_HASH | dev(4)+pad(4)+inode(8) | action+flags | process | Exec policy |
| `proc_setattr_policy` | HASH_OF_MAPS → PERCPU_HASH | dev(4)+pad(4)+inode(8) | action+flags | process | Setattr (SUID) policy |
| `proc_caps_policy` | HASH_OF_MAPS → PERCPU_HASH | capability(2)+pad(2) | action+flags | process | Capability policy |

**Additive maps** (e.g. `xdp_rate_state`): the reconciler detects missing/stale entries but skips value comparison because the kernel mutates state in-place.

### 5. Shared Headers

- `bpf/headers/sentinel.h` — All struct definitions (`net_key_v4`, `net_value`, `fs_key`, `proc_value`, event types, macro helpers), map size limits, action codes. The single source of truth for the C↔Go byte-level contract.
- `bpf/headers/parser.h` — Shared L2/L3/L4 packet parsing helpers (parse_ethhdr, parse_iphdr, parse_ipv6hdr, chase_ipv6_exthdrs, parse_l4). Replaces duplicated code between xdp_pipeline.c and tc_egress.c.
- `bpf/headers/struct_assertions.h` — Compile-time `_Static_assert` for struct sizes and field offsets, cross-referenced against Go constants.
- `bpf/headers/vmlinux_subset.h` — Placeholder for future non-CO-RE kernel type stubs.

### CO-RE (Compile Once, Run Everywhere)

LSM programs define minimal type stubs with `__attribute__((preserve_access_index))` inline. clang/BPF uses BTF from `/sys/kernel/btf/vmlinux` at load time to relocate field offsets. The same `.o` works across kernel versions.

### Kernel Feature Detection

**`pkg/features/`**: Probes the running kernel at startup using:
- **Minimal BPF program loads** (`BPF_PROG_LOAD`) for XDP, TC, tracepoint, tracing, ringbuf
- **`/proc/config.gz`** (or fallback `/boot/config-$(uname -r)`) for `CONFIG_BPF_LSM=y`
- **`/proc/cmdline`** for `lsm=bpf` boot parameter (both required — many distros ship `CONFIG_BPF_LSM=y` without enabling it at boot)
- **`/sys/kernel/btf/vmlinux`** existence + BTF parser for CO-RE
- **`uname()`** for kernel version string

| Feature | Min Kernel | Probe Method |
|---------|-----------|-------------|
| `xdp` | 4.8 | Load minimal XDP_PASS program |
| `tc` | 4.1 | Load minimal TC_ACT_OK classifier |
| `bpf_lsm` | 5.7 | Config + boot param AND check |
| `ringbuf` | 5.8 | Create RINGBUF map |
| `btf` | 5.2 | Open + parse `/sys/kernel/btf/vmlinux` |
| `bpf_send_signal` | 5.3 | Load tracepoint calling helper #109 |
| `hash_of_maps` | 4.12 | Create HASH_OF_MAPS outer + inner |
| `tail_calls` | 4.2 | Create PROG_ARRAY map |
| `fentry` | 5.5 | Load Tracing program (requires BTF) |
| `co_re` | 5.2 | Same as BTF check |
| `prog_replace` | 5.3 | Kernel version ≥ 5.3 check |
| `bpf_link` | 5.7 | Create + attach tracepoint link |

**Subsystem requirements**: Each subsystem declares required and optional features:
- **Network**: requires XDP, TC, RingBuf, TailCalls, HashOfMaps, BTF; optional ProgReplace
- **Filesystem**: requires LSM, RingBuf, HashOfMaps, BTF; optional Fentry, SendSignal
- **Process**: requires LSM, HashOfMaps, BTF; optional SendSignal

Results are cached after first `Detect()` call via `sync.Once`. The `FeatureSet` provides `EnabledSubsystems()` to gate which BPF programs to load.

---

## Go Compiler & Engine

### Pipeline: YAML → Domain Types → IR → eBPF Maps

```
YAML files → YAMLParser.Parse() → []rules.Rule → Engine.Process() → []rules.IR → MapInjector.ApplyAtomic()
```

### `pkg/compiler/`

**Engine** (`engine.go`): Orchestrator implementing the `compiler.Engine` interface. `Process()` validates each rule, finds a matching `RuleCompiler` via `CanCompile()`, calls `Compile()`, and collects all IR entries with partial-success semantics.

**RuleCompiler interface** (`compiler.go`):
- `CanCompile(rule) bool`
- `Compile(ctx, rule) ([]IR, error)`

Three implementations:

| Compiler | Handles | Target Maps |
|----------|---------|-------------|
| `NetworkCompiler` | `network_ingress`, `network_egress` | `net_ingress_v4/v6`, `net_egress_v4/v6`, `xdp_rate_state`, `net_behavior_config` |
| `FSCompiler` | `fs_block`, `fs_audit` | `fs_inode_policy` |
| `ProcessCompiler` | `process_exec`, `process_setattr`, `process_caps` | `proc_exec_policy`, `proc_setattr_policy`, `proc_caps_policy` |

**Key byte-encoding details**:
- Network keys: `net_key_v4` (8 bytes: `addr(4) + prefix_len(1) + protocol(1) + port(2)`), `net_key_v6` (20 bytes).
- Network values: `net_value` (12 bytes: `action + flags + tcp_flags + tcp_flags_mask + pps_limit(4) + burst_size(4)`).
- FS/Proc keys: `(dev:4, pad:4, inode:8)` — 16 bytes. Device + inode disambiguation defeats tmpfs-inode-collision bypasses.
- Proc caps keys: `(capability:2, pad:2)` — 4 bytes.
- All values: `(action:1, flags:1, pad:2/6)` — flags carry `FLAG_REMEDIATION_ENABLED` and `FLAG_DRY_RUN`.

**InodeResolver**: `DefaultInodeResolver` uses `stat()` syscall at compile time to resolve path → (dev, inode). Re-encodes glibc `dev_t` → kernel `MKDEV` to match `super_block.s_dev`.

**YAMLParser** (`yamlparser.go`): Reads YAML files recursively from a directory. Supports `Watch()` via fsnotify with per-file debounce to coalesce rapid editor saves. Partial success: one malformed file doesn't prevent loading others.

**PathWatcher** (`pathwatcher.go`): Watches parent directories of compiled paths (binaries, files) for inode changes (e.g., `apt upgrade`). When a path is replaced, triggers a reconcile to re-resolve the inode. Uses fsnotify with refcounted directory watches.

**Additive maps**: `xdp_rate_state` — the reconciler manages key presence but skips value comparison because the kernel mutates state in-place.

---

## Rule System & Types

### `pkg/rules/`

**Rule interface**: `RuleID()`, `Type()`, `Validate()`, `Subsystem()`.

**Rule types**:

| Type Constant | String | Subsystem |
|--------------|--------|-----------|
| `TypeNetworkIngress` | `network_ingress` | network |
| `TypeNetworkEgress` | `network_egress` | network |
| `TypeFSBlock` | `fs_block` | filesystem |
| `TypeFSAudit` | `fs_audit` | filesystem |
| `TypeProcessExec` | `process_exec` | process |
| `TypeProcessSetattr` | `process_setattr` | process |
| `TypeProcessCaps` | `process_caps` | process |

**Actions**:

| Action | Constant | Safety Level | Network | Filesystem | Process |
|--------|----------|-------------|---------|------------|---------|
| `drop` | `ActionDrop` | Reversible | XDP_DROP | — | — |
| `deny` | `ActionDeny` | Reversible | — | -EPERM | -EPERM |
| `allow` | `ActionAllow` | Reversible | XDP_PASS | — | explicit allowlist |
| `audit` | `ActionAudit` | Reversible | log + pass | log + allow | log + allow |
| `kill` | `ActionKill` | Confirmable | — | SIGKILL | SIGKILL |
| `suspend` | `ActionSuspend` | Reversible | — | SIGSTOP | — |

**Schema** (`schema.go`): `validActionsByType` is the single source of truth. UI pickers consume `ValidActions()` which can never drift from what `Validate()` accepts. `KnownCapabilities()` returns sorted capability names.

**Validation** (`schema_test.go`): Pins the invariant that `ValidActions(t)` matches `actionAllowed(t, a)` for every combination.

**IR** (Intermediate Representation): `{MapName, Key, Value, SourceRuleID}` — one per eBPF map entry.

**Error types**: `ParseError`, `ValidationError`, `CompileError`, `InjectionError`, `FeatureUnavailableError`, `RemediationError`.

---

## Map Injector (Atomic Policy Updates)

### `pkg/ebpf/injector.go`, `injector_impl.go`

The `MapInjector` is the only component that writes to eBPF maps. It implements **atomic policy updates** for maps backed by `HASH_OF_MAPS`:

1. Group all IR entries by target map name.
2. For each batch (map):
   a. Create a new inner HASH map with the same spec.
   b. Populate it with all entries from the batch.
   c. Atomically swap the inner map FD at key 0 of the outer `HASH_OF_MAPS`.
   d. Close the old inner map FD.
3. If any single swap fails, **roll back** all completed swaps (ensuring split-brain prevention).

For plain HASH/LRU maps (state maps), `ApplyIncremental` writes entries directly without atomicity guarantees.

**Methods**:
- `ApplyAtomic(irs)` — Full transactional policy update, all-or-nothing.
- `ApplyIncremental(irs)` — Individual writes for runtime state (blocklist additions).
- `Delete(map, keys)` — Idempotent key deletion.
- `Snapshot(map)` — Read current map contents for drift detection.
- `MapNames()` — Enumerate open maps.
- `GroupIRsByMap(irs)` — Sorts batches deterministically by map name.

---

## Program Manager (BPF Lifecycle)

### `pkg/ebpf/program.go`, `program_manager.go`

Manages the full lifecycle of eBPF programs:

**Operations**:
- `Load(info)` — Load from CO-RE `.o` into kernel, pin to bpffs.
- `Attach(name)` — Hook to XDP/TC/LSM target.
- `Detach(name)` — Remove hook, keep program loaded.
- `Replace(info)` — Atomic swap (XDP_FLAGS_REPLACE / tc filter replace). LSM detach+attach is NOT atomic (documented limitation).
- `Unload(name)` — Detach + unpin + close.
- `LoadAll/AttachAll/DetachAll` — Batch operations.
- `Reclaim()` — Crash recovery: scan bpffs for pinned survivors.

**Reclaim strategy**: Currently DESTRUCTIVE — survivors are unloaded then loaded fresh. The interface says "adopt," but the actual `main.go` implementation calls `Unload()` on every reclaimed program and re-loads from scratch.

**Tail call budget**: Tracks depth per pipeline (kernel max: 33). XDP uses 5, TC egress uses 1, LSM uses 1 per hook. Also tracks remaining budget via `TailCallBudget(pipeline) → (used, max, error)`.

**ProgramInfo**: `{Name, ObjectPath, Hook, AttachTo, PinnedPath, TailCallIndex, Subsystem}`.

**ProgramSet**: Groups programs sharing a `.o` file. Entry + TailCallTargets + SecondaryHooks. `Flatten()` returns all in order: Entry → SecondaryHooks → TailCallTargets (attach order matters).

**ProgramManagerConfig**: Bundles `{PinPrefix, ObjectDir, Interface, MaxTailCalls, EnabledSubsystems}`.

**Default programs by subsystem** (from `DefaultPrograms()`):

| Subsystem | Entry Program | Object | Tail-Call Targets | Secondary LSM Hooks |
|-----------|--------------|--------|-------------------|---------------------|
| Network | `xdp_root` | `xdp_bpfel.o` | `xdp_blocklist[1]`, `xdp_rate_limiter[2]`, `xdp_portscan[3]`, `xdp_synflood[4]` | — |
| Network (TC) | `tc_egress` | `tc_bpfel.o` | — | — |
| Filesystem | `sentinel_file_open` | `lsmfs_bpfel.o` | — | `sentinel_inode_setattr` |
| Process | `sentinel_bprm_check` | `lsmproc_bpfel.o` | — | `sentinel_capable`, `sentinel_proc_setattr` |

Tail-call dispatch table map: `xdp_progs` (PROG_ARRAY). Only XDP uses tail calls.

**Startup order** (from `cmd/manager/main.go`):
1. Feature detect → detect enabled subsystems.
2. Reclaim pinned programs → unload stale ones.
3. Load all programs fresh. **LSM load failures are logged and continued** (non-fatal); XDP/TC failures abort.
4. Populate tail-call PROG_ARRAY maps.
5. Attach entry programs + secondary LSM hooks. **LSM attach failures are logged and continued** (many distros have CONFIG_BPF_LSM=y but no `lsm=bpf` boot param).
6. Open ring buffer streamer and map injector (maps pinned by step 3).
7. Seed runtime config (detection windows) into `sentinel_config` map (non-fatal; falls back to 1s defaults).

---

## Event Streamer (Ring Buffers)

### `pkg/ebpf/events.go`, `events_impl.go`

Dedicated per-subsystem ring buffers prevent a flood in one subsystem from starving others:

| Subsystem | Ring Buffer | Size | Drop Counter Map |
|-----------|------------|------|-----------------|
| network | `rb_network` | 256 KB | `drops_network` |
| filesystem | `rb_filesystem` | 64 KB | `drops_filesystem` |
| process | `rb_process` | 64 KB | `drops_process` |

**Event format** (32-byte header + subsystem payload):
- `event_hdr`: `type(4) + pid(4) + timestamp(8) + comm(16)`.
- Network payload (56 bytes): src/dst IPv4/IPv6, ports, protocol, action, direction, PPS stats.
- Filesystem payload (24 bytes): inode, action, flags, hook, old/new mode.
- Process payload (16 bytes): inode, capability, action, flags, hook.

**Event types**: `0x01xx` (network): `PACKET_BLOCKED`, `RATE_LIMIT_HIT`, `PORT_SCAN_DETECTED`, `AUDIT_HIT`, `SYN_FLOOD`, `DRYRUN_DROP`. `0x02xx` (filesystem): `FILE_BLOCKED`, `FILE_AUDIT`, `SUID_ATTEMPT`, `RANSOMWARE_SIGNAL`. `0x03xx` (process): `EXEC_BLOCKED`, `CAPABILITY_DENY`, `SETUID_ATTEMPT`, `PROCESS_KILLED`, `PROCESS_STOPPED`.

**Userspace drop tracking**: When a subscriber channel is full, the fan-out drops events and increments an atomic counter with rate-limited WARN logging.

---

## Reconciler (Drift Detection)

The reconciler runs on a ticker (default 30s) and on `WatchEvent` from the YAML parser or `PathWatcher`:

1. Re-parse all YAML rule files.
2. Compile rules → IR.
3. Snapshot current eBPF map contents.
4. Compute drift: **Missing** (IR entries not in map), **Stale** (map entries not in IR), **Modified** (key present, value differs).
5. Apply corrections via `MapInjector.ApplyAtomic()`.
6. Update `PathWatcher` watch set from compiled paths.

**Additive maps** (e.g., `xdp_rate_state`): Missing/stale detection works normally; value comparison is skipped because the kernel mutates state in-place.

**Policy maps** (from `compiler.PolicyMapNames()`): `net_ingress_v4/v6`, `net_egress_v4/v6`, `fs_inode_policy`, `proc_exec/setattr/caps_policy`, `xdp_rate_state`, `net_behavior_config`. Runtime maps like `net_runtime_blocklist` are explicitly excluded.

---

## Remediator & Circuit Breaker

The remediator subscribes to event streams and executes automated actions. A circuit breaker prevents runaway remediation:

**Circuit breaker config**:
- `max_actions_per_window`: 100
- `window_duration`: 60s
- `cooldown_period`: 30s (after tripping)
- `deduplication_window`: 10s (must be ≤ window_duration)
- `dedup_cache_size`: 16384 (bounded LRU prevents OOM under spoofed-source attack)
- `dry_run_mode`: global override
- `confirmable_action_default`: true (SIGKILL requires operator confirm)
- `protected_sources`: list of CIDR prefixes NEVER remediated (e.g., server's own IP, management ranges)

**Deduplication** uses a bounded LRU cache (`dedupCache` in `pkg/manager/dedup_cache.go`). Keyed by `source::action`. Bounded at `MaxDedupEntries` (default 16384) — prevents OOM from volumetric spoofed-source attacks. Per-entry expiry with lazy GC.

**Safety levels**:
- `SafetyReversible` — auto-executed (drop, deny, allow, audit, suspend)
- `SafetyConfirmable` — requires opt-in or operator confirm (kill)
- `SafetyManual` — never automated

**Actions**: `ActionBlockSource` (add to `net_runtime_blocklist`), `ActionThrottleSource` (tighten rate limit), `ActionDenyOperation` (already denied, log it), `ActionSuspendProcess` (SIGSTOP), `ActionAlertOnly` (log only), `ActionKillProcess` (SIGKILL — requires confirmation), `ActionRestoreFile`, `ActionKillContainer`, `ActionIsolateHost` (manual).

**Remediation lifecycle**: Events are ephemeral — runtime remediations (blocklist entries, rate limit overrides) are lost on daemon restart. Persistent policy changes require YAML edits.

---

## Web Dashboard

### `pkg/webui/`

HTMX-based single-page dashboard (no JavaScript build step). Runs on loopback (`127.0.0.1:8080` by default, configurable via `webui_addr`). Can be disabled entirely with `webui_enabled: false`. Refreshes via HTMX fragments every 5 seconds.

The dashboard exposes FULL control (rule editing, dry-run toggle, unblock IPs, force-sync, confirm/reject actions). It is bound to loopback by default and ships with **no authentication**. Exposing it beyond loopback REQUIRES an authenticating reverse proxy.

**Routes**:
- `GET /` — Page shell.
- `GET /fragments/status` — Health, uptime, CB state, per-subsystem health.
- `GET /fragments/drift` — Last reconciler drift report.
- `GET /fragments/remediations` — Last 25 results.
- `GET /fragments/pending` — Pending confirmations.
- `GET /fragments/blocklist` — Auto-blocked IPs.
- `GET /fragments/rules` — Rule list from disk.
- `GET /events` — Server-Sent Events live feed (subscribes to all ring buffers).
- `GET /rules/form` — Structured rule editor form.
- `POST /rules/save` — Save rule (validate → temp → atomic rename → force-sync).
- `POST /rules/delete` — Delete rule (remove from file; delete file if empty).
- `POST /control/force-sync` — Immediate reconciliation.
- `POST /control/dry-run` — Toggle global dry-run.
- `POST /control/unblock` — Remove IP from blocklist.
- `POST /control/confirm` / `POST /control/reject` — Approve/deny pending kill.

**Rule editor**: Schema-driven structured form. `schema.go` derives field specs from `rules.KnownCapabilities()` and `rules.ValidActions()`. `validateAndWrite()` writes to a temp file, parses it via the compiler to catch errors, then atomically `os.Rename()` into place — an invalid edit never replaces a good file. Sibling rules in the same file are preserved via upsert-by-ID.

**Demo mode** (`cmd/webui-demo/main.go`): Serves the dashboard with synthetic data — no root, no eBPF, no kernel required. Seeds example rules (`block_8080.yaml`, `protect_etc.yaml`) to a temp directory. Run with `go run ./cmd/webui-demo`.

---

## Metrics (Prometheus)

### `pkg/metrics/metrics.go`

Exposes Prometheus collectors. Uses a push/poll hybrid:

- **Push** (Observer pattern): `OnEvent()` and `OnRemediation()` are called inline from the remediator's hot path for zero-loss event and remediation counters. The `manager.Observer` interface decouples observability from the manager package.

- **Poll** (ticker): Gauges for drift, circuit breaker, and drops are polled every 10s from read-only daemon interfaces.

**Observer interface** (`pkg/manager/observer.go`):
```go
type Observer interface {
    OnEvent(subsystem rules.Subsystem, evtType ebpf.EventType)
    OnRemediation(result RemediationResult)
}
```
`NoopObserver` discards all calls (default). `Metrics` implements this interface as its push-based update path.

**Collectors**:

| Metric | Type | Labels |
|--------|------|--------|
| `sentinel_reconciler_drift_count` | GaugeVec | `kind` (missing/stale/modified/healthy) |
| `sentinel_reconciler_last_sync_timestamp_seconds` | Gauge | — |
| `sentinel_reconciler_healthy` | Gauge | — |
| `sentinel_circuit_breaker_state` | Gauge | — (0=closed, 1=half-open, 2=open) |
| `sentinel_circuit_breaker_actions_in_window` | Gauge | — |
| `sentinel_circuit_breaker_actions_remaining` | Gauge | — |
| `sentinel_circuit_breaker_suppressed_total` | Gauge | — |
| `sentinel_circuit_breaker_pending_confirmations` | Gauge | — |
| `sentinel_remediations_executed_total` | CounterVec | `action` |
| `sentinel_remediations_suppressed_total` | CounterVec | `action`, `reason` |
| `sentinel_remediations_dryrun_total` | CounterVec | `action` |
| `sentinel_remediations_failed_total` | CounterVec | `action` |
| `sentinel_events_total` | CounterVec | `subsystem`, `type` |
| `sentinel_events_dropped` | GaugeVec | `subsystem` |

Also registers Go runtime and process collectors (`prometheus.NewGoCollector`, `prometheus.NewProcessCollector`).

Metrics endpoint is loopback-only by default (`127.0.0.1:9090`). Exposing it externally requires firewall/mesh protection.

Scrape config (`prometheus.yml`) scrapes `host.docker.internal:9090`. Grafana is included in `docker-compose.yml` for visualization.

---

## Deployment

### Docker

```
docker build -t sentinel:latest .
docker run --privileged --network=host \
  -v /sys/fs/bpf:/sys/fs/bpf:rw \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /etc/sentinel:/etc/sentinel:ro \
  sentinel:latest
```

### Docker Compose

```yaml
services:
  prometheus:  # port 9091 (mapped from 9090 to avoid collision)
  grafana:     # port 3000 (admin/admin)
```

### systemd

`sentinel.service` runs as root with `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_PERFMON`. Hardened with `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, etc.

### system requirements (kernel):
- `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y`
- For XDP: `CONFIG_NET_XDP=y`
- For TC: `CONFIG_NET_SCH_INGRESS=y`, `CONFIG_NET_CLS_ACT=y`
- For LSM: `CONFIG_BPF_LSM=y` + `lsm=bpf` in kernel boot params
- bpffs mounted at `/sys/fs/bpf`
- Kernel >= 5.7 (LSM), >= 5.3 (bpf_send_signal)

### virtme-ng (isolated test kernel)

```
deploy/scripts/vng-run.sh
```
Boots the daemon inside a virtme-ng VM for testing against different kernel versions without affecting the host.

### Network namespace E2E testing

```
sudo deploy/scripts/netns-e2e-setup.sh
sudo ./ebpfd --interface veth-host ...
# From another terminal:
sudo ip netns exec sentinel-test curl http://10.99.0.1:8000/
```

---

## Testing

### Unit tests (no kernel required)

```bash
go test -v -race ./...
```

### Kernel integration tests

```bash
sudo make generate
sudo go test -tags=kernel_test -v ./pkg/ebpf/...
```

Gated behind `//go:build kernel_test`. Requires root, bpffs, and compiled BPF objects.

**Test coverage**:
- `coverage_test.go` — DefaultPrograms, tailCallBudget, parseEvent, fanOut, Subscribe, MapInjector wrappers.
- `types_test.go` — GroupIRsByMap, EventType strings/subsystem, ProgramInfo validation, ProgramStatus.
- `kernel_test.go` — Real kernel loads, MapInjector round-trips, Reclaim, LoadXDP, RingBuf lifecycle, RegisterTailCall.
- `compiler/*_test.go` — Engine, YAML parser, process/network/filesystem compilers, pathwatcher.
- `rules/*_test.go` — Schema invariants, rule validation.

### KPI benchmarks

- **KPI-1** (kernel latency): `deploy/bench/kpi1_kernel_latency.sh` — measures ns/packet via `bpf_stats_enabled`. Parses `bpftool -j prog` for `run_cnt` and `run_time_ns`. Uses `hping3 --flood` to generate load.
- **KPI-2** (event delivery latency): `cmd/kpi2bench/main.go` — compares ring buffer vs perf event buffer latency using `BPF_PROG_TEST_RUN` + `CLOCK_MONOTONIC`. Target: ring buffer median ≥5% lower than perf buffer.
- **KPI-5** (rule expression matrix): `cmd/kpi5matrix/main.go` — demonstrates 9 distinct match conditions × 4 distinct actions compile correctly without a kernel.

---

## Performance Benchmarks (KPIs)

### KPI-1: Kernel intervention path latency (ns/packet)
Measures eBPF program runtime via kernel's built-in `bpf_stats_enabled`. The script compares full-pipeline audit path (5 stages) vs drop path (2 stages) by flipping the active rule and measuring the difference. This isolates per-stage cost without needing per-stage counters (tail-call stages don't accumulate independent counts).

### KPI-2: Userspace event delivery latency
Compares BPF ring buffer vs legacy perf event buffer. Same 8-byte payload emitted via `BPF_PROG_TEST_RUN`, measuring `(userspace CLOCK_MONOTONIC - kernel ktime_get_ns)`.

### KPI-5: Rule expression matrix
Validates that the compiler handles 9 distinct match conditions and 4 distinct actions, producing correct IR for each combination.

---

## Directory Layout

```
/
├── bpf/                          # BPF C programs
│   ├── xdp_pipeline.c            # XDP ingress (5-stage tail-call)
│   ├── tc_egress.c               # TC egress classifier
│   ├── lsm_fs.c                  # LSM filesystem hooks
│   ├── lsm_process.c             # LSM process hooks
│   └── headers/                  # Shared BPF headers
│       ├── sentinel.h            # Struct defs, actions, events, macros
│       ├── parser.h              # L2/L3/L4 packet parsers
│       ├── struct_assertions.h   # Compile-time C↔Go size checks
│       └── vmlinux_subset.h      # Future CO-RE type stubs
├── pkg/
│   ├── ebpf/                     # eBPF Go bindings + management
│   │   ├── program.go            # ProgramManager interface
│   │   ├── program_manager.go    # DefaultProgramManager (972 lines)
│   │   ├── programs.go           # DefaultPrograms, ProgramSet
│   │   ├── injector.go           # MapInjector interface
│   │   ├── injector_impl.go      # DefaultMapInjector (atomic swap)
│   │   ├── events.go             # EventStreamer interface
│   │   ├── events_impl.go        # ringBufStreamer
│   │   ├── types.go              # HookType, ProgramInfo, Event, MapBatch
│   │   ├── generate.go           # bpf2go directives
│   │   └── *.go                  # Generated bpfel bindings
│   ├── compiler/                 # Rule compilation pipeline
│   │   ├── compiler.go           # RuleCompiler + Engine interfaces
│   │   ├── engine.go             # DefaultEngine (validate→route→compile)
│   │   ├── parser.go             # RuleParser + WatchEvent types
│   │   ├── yamlparser.go         # YAMLParser (fsnotify, debounce)
│   │   ├── network.go            # NetworkCompiler
│   │   ├── filesystem.go         # FSCompiler + InodeResolver
│   │   ├── process.go            # ProcessCompiler
│   │   └── pathwatcher.go        # PathWatcher (inode-change detection)
│   ├── rules/                    # Domain rule types
│   │   ├── types.go              # Rule interface, IR, enums, RemediationConfig
│   │   ├── schema.go             # validActionsByType, KnownCapabilities
│   │   ├── network.go            # NetworkRule, TCP flags, protocol, validation
│   │   ├── filesystem.go         # FSRule
│   │   ├── process.go            # ProcessRule
│   │   └── errors.go             # Error types
│   ├── webui/                    # HTMX web dashboard
│   │   ├── server.go             # HTTP server + route registration
│   │   ├── handlers.go           # Dashboard handlers (status, drift, remediations)
│   │   ├── events.go             # SSE event fan-out
│   │   ├── rules.go              # Rule CRUD via validated temp → atomic rename
│   │   ├── schema.go             # Schema-driven form builder
│   │   └── webui_test.go         # Handler tests
│   ├── daemon/                   # Daemon orchestration
│   │   ├── daemon.go             # Init, Run, Health, subsystems
│   │   ├── config.go             # Config loading + validation
│   │   ├── health.go             # Health status aggregation
│   │   ├── daemon_test.go        # Daemon unit tests
│   │   └── coverage_test.go      # Coverage helpers
│   ├── manager/                  # Reconciler + Remediator
│   │   ├── reconciler.go         # Reconciler interface
│   │   ├── reconciler_impl.go    # Ticker + fsnotify drift detection
│   │   ├── remediation.go        # Remediator interface
│   │   ├── remediator_impl.go    # Event-driven auto-remediation + CB
│   │   ├── observer.go           # Observer interface (OnEvent, OnRemediation)
│   │   ├── dedup_cache.go        # Bounded LRU dedup (16384 entries)
│   │   ├── dedup_cache_test.go   # Dedup unit tests
│   │   ├── reconciler_test.go    # Reconciler tests
│   │   ├── remediation_test.go   # Remediator tests
│   │   ├── remediator_observer_test.go
│   │   └── coverage_test.go      # Coverage helpers
│   ├── features/                 # Kernel feature detection
│   │   └── detector_impl.go      # 12 features, probe methods, caching
│   └── metrics/                  # Prometheus collectors
│       ├── metrics.go            # 14 metric types, Observer impl
│       ├── metrics_test.go       # Metrics tests
│       └── coverage_test.go      # Coverage helpers
├── cmd/
│   ├── manager/main.go           # Main daemon binary entry point
│   ├── webui-demo/main.go        # Dashboard demo (no kernel needed)
│   ├── kpi2bench/main.go         # Ring buffer vs perf buffer latency benchmark
│   └── kpi5matrix/main.go        # Rule expression matrix validator
├── rules/                        # Example rule files
│   ├── block_inbound_8080.yaml   # Block TCP/8080 from 203.0.113.0/24
│   └── kill_curl.yaml            # Auto-kill /usr/bin/curl execution
├── deploy/
│   ├── config.example.yaml       # Daemon configuration
│   ├── rules/network/example.yaml # Example rate-limit rule
│   ├── scripts/
│   │   ├── netns-e2e-setup.sh    # Create test network namespace
│   │   ├── netns-e2e-teardown.sh # Teardown test netns
│   │   └── vng-run.sh            # Boot daemon in virtme-ng VM
│   ├── bench/kpi1_kernel_latency.sh # Kernel latency measurement
│   └── systemd/sentinel.service  # systemd unit file
├── Makefile                      # Build targets
├── Dockerfile                    # Docker build (multi-stage)
├── docker-compose.yml            # Prometheus + Grafana
└── prometheus.yml                # Prometheus scrape config
```

---

## Configuration Reference

### Daemon config (`deploy/config.example.yaml`)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `rule_directory` | string | — | Path to YAML rule files (subdirs: network/, filesystem/, process/) |
| `bpf_pin_path` | string | `/sys/fs/bpf/sentinel` | Root for pinned eBPF objects |
| `bpf_object_dir` | string | `/opt/sentinel/bpf` | Compiled CO-RE .o files directory |
| `interface` | string | — | Network interface for XDP/TC attachment |
| `metrics_addr` | string | `127.0.0.1:9090` | Prometheus /metrics endpoint |
| `webui_enabled` | bool | `true` | Enable/disable web dashboard entirely |
| `webui_addr` | string | `127.0.0.1:8080` | Dashboard listen address (loopback-only by default) |
| `grpc_addr` | string | `:50051` | gRPC API (reserved) |
| `grpc_tls_cert` | string | — | TLS cert path for gRPC mTLS |
| `grpc_tls_key` | string | — | TLS key path for gRPC mTLS |
| `grpc_tls_ca_cert` | string | — | CA cert for client mTLS verification |
| `log_level` | string | `info` | debug/info/warn/error |
| `shutdown_timeout` | duration | `10s` | Max wait for in-flight work on shutdown |
| `keep_pins_on_shutdown` | bool | `true` | Keep pinned programs for crash recovery |
| `rate_window` | duration | `1s` | Fixed window for XDP rate limiter (seeded into `sentinel_config`) |
| `behavior_window` | duration | `1s` | Window for port-scan/SYN-flood detectors (seeded into `sentinel_config`) |
| `reconciler.full_sync_interval` | duration | `30s` | Full reconcile tick interval |
| `reconciler.watch_debounce` | duration | `500ms` | File watch debounce |
| `reconciler.max_consecutive_errors` | int | `5` | Error threshold before unhealthy |
| `circuit_breaker.max_actions_per_window` | int | `100` | Actions before breaker trips |
| `circuit_breaker.window_duration` | duration | `60s` | Sliding window duration |
| `circuit_breaker.cooldown_period` | duration | `30s` | Cooldown after trip |
| `circuit_breaker.deduplication_window` | duration | `10s` | Dedup window for same source+action |
| `circuit_breaker.dry_run_mode` | bool | `false` | Global dry-run override |
| `circuit_breaker.confirmable_action_default` | bool | `true` | Require operator confirm for SIGKILL |
| `circuit_breaker.protected_sources` | string list | `[]` | CIDR prefixes never auto-remediated |
| `circuit_breaker.max_dedup_entries` | int | `16384` | Bounded LRU dedup cache capacity |

### Makefile targets

| Target | Description |
|--------|-------------|
| `all` | check-tools → generate → build |
| `check-tools` | Verify clang >= 12, go |
| `generate` | `go generate ./pkg/ebpf/...` (bpf2go) |
| `build` | Build `ebpfd` binary |
| `test` | `go test -v -race ./...` |
| `verify-bpf` | Structural checks on compiled .o files |
| `vng-test` | Boot virtme-ng VM and run daemon |
| `clean` | Remove binaries, generated files |
| `bpf-compile` | Single .c → .o (for debugging) |
| `dump-maps` | bpftool map dump pinned Sentinel maps |
| `dump-progs` | bpftool prog list filtered by sentinel |

---

## Rule File Reference

### Network rule (ingress)

```yaml
rules:
  - id: block-inbound-tcp-8080
    type: network_ingress      # network_ingress or network_egress
    prefix: "203.0.113.0/24"  # CIDR notation (v4 or v6)
    port: 8080                 # 0 = all ports
    protocol: tcp              # tcp, udp, icmp, or any
    tcp_flags: syn             # (optional) syn, synack, fin, rst, xmas, null, any
    action: drop               # drop, allow, or audit
    rate_limit:                # (optional)
      packets_per_second: 1000
      burst_size: 100
    port_scan:                 # (optional, ingress only)
      max_distinct_ports: 20
    syn_flood:                 # (optional, ingress only)
      max_half_open: 50
    remediation:               # (optional)
      enabled: true
      require_confirmation: false
      dry_run: false
```

### Filesystem rule

```yaml
rules:
  - id: protect-shadow
    type: fs_block             # fs_block or fs_audit
    path: "/etc/shadow"        # path resolved to inode at compile time
    # alternatively: inode: 123456 (with optional device: 8388640)
    action: deny               # deny, audit, kill, or suspend
    remediation:
      enabled: true
```

### Process rule

```yaml
# Execution control
rules:
  - id: auto-kill-curl
    type: process_exec         # process_exec, process_setattr, or process_caps
    binary: "/usr/bin/curl"    # resolved to (dev, inode) at compile time
    action: kill               # deny, allow, audit, kill
    remediation:
      enabled: true

# Capability restriction
rules:
  - id: block-sys-admin
    type: process_caps
    capability: cap_sys_admin  # cap_sys_admin, cap_net_admin, cap_sys_ptrace, etc.
    action: deny
    remediation:
      enabled: true

# SUID planting prevention
rules:
  - id: block-suid-planting
    type: process_setattr        # Blocks chmod +s on binaries
    binary: "/usr/bin/su"        # Resolved to (dev, inode) at compile time
    action: deny                 # deny or audit
```

### Important notes

- XDP attaches to a physical/virtual NIC RX path. Loopback traffic (127.0.0.0/8, ::1) travels over `lo` and never reaches NIC-attached XDP.
- Tail-call pipeline order: root(0) → blocklist(1) → portscan(3) → synflood(4) → rate_limiter(2). Index 2 (rate_limiter) executes last even though its index is lower than 3 and 4 — the BPF code implements this execution order intentionally so rate limiting is the final gate before passing.
- Behavioral detectors (port_scan, syn_flood) run AFTER the policy lookup. A blanket drop/allow rule with protocol=any, port=0 makes them unreachable — the compiler rejects this.
- `tcp_flags` requires protocol: tcp. Non-TCP packets have no flags.
- Path-based rules are resolved to (dev, inode) at compile time. If the file is replaced (apt upgrade), the PathWatcher triggers a re-resolve.
- Device number encoding: the compiler re-encodes glibc dev_t → kernel MKDEV format to match super_block.s_dev from CO-RE.
- **Kill/suspend actions require `bpf_send_signal` kernel feature**. If unavailable, the daemon degrades to deny/audit-only for that subsystem.
- **Reclaim strategy**: Currently the daemon unloads all pinned survivors from previous instances and loads fresh. It does NOT adopt running programs.
- **LSM failures are non-fatal**: If `CONFIG_BPF_LSM` is not y or `lsm=bpf` is missing from boot params, LSM program load/attach errors are logged and the filesystem/process subsystems gracefully degrade rather than aborting the daemon.
- **`sentinel_config` map** is seeded at startup with rate_window and behavior_window as two u64 values (16 bytes, host byte order). If seeding fails, the kernel defaults to 1s windows (non-fatal).
- **Semantic constraint**: `deduplication_window` must be ≤ `window_duration`. If longer, dedup would prevent actions from ever counting toward the rate limit, defeating the circuit breaker.
