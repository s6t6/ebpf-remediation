/* bpf/headers/sentinel.h */

#ifndef __SENTINEL_H__
#define __SENTINEL_H__

#include <linux/types.h>

/* ===================================================================
 * Action codes — network subsystem
 *
 * Written to struct net_value.action by the Go NetworkCompiler.
 * Read by xdp_pipeline.c and tc_egress.c to decide packet fate.
 *
 * Go cross-ref: pkg/compiler/network.go  ActionCode*
 * =================================================================== */

#define SENTINEL_NET_ACTION_DROP   1   /* XDP_DROP  / TC_ACT_SHOT       */
#define SENTINEL_NET_ACTION_ALLOW  2   /* XDP_PASS  / TC_ACT_OK         */
#define SENTINEL_NET_ACTION_AUDIT  3   /* XDP_PASS  + ringbuf event     */

/* ===================================================================
 * Action codes — filesystem subsystem
 *
 * Written to struct fs_value.action by the Go FSCompiler.
 * Read by lsm_fs.c hooks (file_open, inode_setattr).
 *
 * Go cross-ref: pkg/compiler/filesystem.go  FSActionCode*
 * =================================================================== */

#define SENTINEL_FS_ACTION_DENY    1   /* return -EPERM                 */
#define SENTINEL_FS_ACTION_AUDIT   2   /* log to ringbuf, return 0      */
#define SENTINEL_FS_ACTION_KILL    3   /* bpf_send_signal(SIGKILL)      */
#define SENTINEL_FS_ACTION_SUSPEND 4   /* bpf_send_signal(SIGSTOP)      */

/* ===================================================================
 * Action codes — process subsystem
 *
 * Written to struct proc_value.action by the Go ProcessCompiler.
 * Read by lsm_process.c hooks (bprm_check, capable).
 *
 * Go cross-ref: pkg/compiler/process.go  ProcActionCode*
 * =================================================================== */

#define SENTINEL_PROC_ACTION_DENY  1   /* return -EPERM                 */
#define SENTINEL_PROC_ACTION_ALLOW 2   /* explicit allowlist, return 0  */
#define SENTINEL_PROC_ACTION_AUDIT 3   /* log to ringbuf, return 0      */
#define SENTINEL_PROC_ACTION_KILL  4   /* bpf_send_signal(SIGKILL)      */

/* ===================================================================
 * Protocol codes — match IPPROTO_* values from the kernel.
 *
 * Stored in struct net_key_v4.protocol / net_key_v6.protocol.
 * Written by the Go NetworkCompiler, matched against parsed packet
 * protocol in xdp_pipeline.c and tc_egress.c.
 *
 * Go cross-ref: pkg/compiler/network.go  ProtoCode*
 * =================================================================== */

#define SENTINEL_PROTO_ANY   0    /* match all protocols              */
#define SENTINEL_PROTO_ICMP  1    /* IPPROTO_ICMP                     */
#define SENTINEL_PROTO_TCP   6    /* IPPROTO_TCP                      */
#define SENTINEL_PROTO_UDP   17   /* IPPROTO_UDP                      */

/* ===================================================================
 * Value flag bits — shared across filesystem and process subsystems.
 *
 * Stored in the .flags byte of fs_value and proc_value.
 * The Go compilers set these; the BPF programs read them to decide
 * whether to actually enforce or just log (dry-run).
 *
 * Go cross-ref:
 *   pkg/compiler/filesystem.go  FSFlag*
 *   pkg/compiler/process.go     ProcFlag*
 * =================================================================== */

#define SENTINEL_FLAG_REMEDIATION_ENABLED  (1 << 0)  /* bit 0 */
#define SENTINEL_FLAG_DRY_RUN              (1 << 1)  /* bit 1 */

/* ===================================================================
 * Signal numbers — used by bpf_send_signal() in LSM hooks.
 * Defined here to avoid pulling in <signal.h> in BPF context.
 * =================================================================== */

#define SENTINEL_SIGKILL  9
#define SENTINEL_SIGSTOP  19

/* Parts 1A-2 through 1A-4 follow below in subsequent sections. */
/* ===================================================================
 * Network map key — IPv4  (8 bytes)
 *
 * One entry per (prefix, protocol, port) tuple in the ingress or
 * egress policy map.
 *
 * Byte layout must EXACTLY match Go encoding in:
 *   pkg/compiler/network.go  encodeKeyV4()
 *
 * Go cross-ref: NetKeyV4Size = 8
 *
 * Byte map:
 *   [0:4]  addr        — IPv4 address, network byte order (big-endian)
 *   [4]    prefix_len  — CIDR prefix length (0–32)
 *   [5]    protocol    — SENTINEL_PROTO_* (0 = any)
 *   [6:8]  port        — destination port, network byte order (0 = any)
 *
 * Map type considerations:
 *   These keys are used in HASH maps (inner maps of HASH_OF_MAPS).
 *   The BPF program performs longest-prefix matching manually by
 *   trying lookups at decreasing prefix lengths (/32, /24, /16, /8, /0).
 *   This avoids the LPM_TRIE requirement of __u32 prefixlen at offset 0
 *   and allows protocol+port to be part of the key without interfering
 *   with prefix matching.
 * =================================================================== */

struct net_key_v4 {
    __be32 addr;           /* [0:4]  network byte order                */
    __u8   prefix_len;     /* [4]    CIDR prefix length, 0–32          */
    __u8   protocol;       /* [5]    SENTINEL_PROTO_*, 0 = any         */
    __be16 port;           /* [6:8]  network byte order, 0 = any port  */
};

_Static_assert(sizeof(struct net_key_v4) == 8,
    "net_key_v4 must be 8 bytes — Go NetKeyV4Size = 8");

/* ===================================================================
 * Network map key — IPv6  (20 bytes)
 *
 * Same semantics as net_key_v4 but with a 128-bit address.
 *
 * Go cross-ref: pkg/compiler/network.go  encodeKeyV6()
 *               NetKeyV6Size = 20
 *
 * Byte map:
 *   [0:16]   addr        — IPv6 address, network byte order
 *   [16]     prefix_len  — CIDR prefix length (0–128)
 *   [17]     protocol    — SENTINEL_PROTO_*
 *   [18:20]  port        — destination port, network byte order
 *
 * Note: IPv4-mapped IPv6 addresses (::ffff:x.x.x.x) are normalised
 * to pure IPv4 by the Go compiler. The BPF program never sees them
 * in the v6 map — they go to net_key_v4.
 * =================================================================== */

struct net_key_v6 {
    __u8   addr[16];       /* [0:16]   network byte order              */
    __u8   prefix_len;     /* [16]     CIDR prefix length, 0–128       */
    __u8   protocol;       /* [17]     SENTINEL_PROTO_*, 0 = any       */
    __be16 port;           /* [18:20]  network byte order, 0 = any     */
};

_Static_assert(sizeof(struct net_key_v6) == 20,
    "net_key_v6 must be 20 bytes — Go NetKeyV6Size = 20");

/* ===================================================================
 * Network map value  (12 bytes)
 *
 * Shared by all four network maps (ingress/egress × v4/v6).
 *
 * Go cross-ref: pkg/compiler/network.go  encodeValue()
 *               NetValueSize = 12
 *
 * Byte map:
 *   [0]     action     — SENTINEL_NET_ACTION_*
 *   [1]     flags      — SENTINEL_FLAG_* bitmask (dry-run, remediation)
 *   [2]     tcp_flags  — required TCP flag bits (matched under tcp_flags_mask)
 *   [3]     tcp_flags_mask — which TCP flag bits to test; 0 = no flag filter
 *   [4:8]   pps_limit  — packets-per-second threshold, host byte order
 *                         0 means no rate limiting
 *   [8:12]  burst_size — token bucket burst allowance, host byte order
 *                         only meaningful when pps_limit > 0
 *
 * Rate limiting behaviour (implemented in xdp_pipeline.c stage 2):
 *   The XDP rate limiter uses a per-source-IP fixed-window counter.
 *   When pps_limit > 0 and the counter exceeds pps_limit + burst_size
 *   within the current window, the packet is dropped regardless of
 *   the action field. When pps_limit == 0, rate limiting is skipped.
 *   SYN-flood detection is a separate, correlated detector
 *   (xdp_synflood), not a flag on this value.
 *
 * Dry-run (flags & SENTINEL_FLAG_DRY_RUN): a drop rule does NOT drop —
 * it passes the packet and emits EVENT_DRYRUN_DROP so an operator can
 * see exactly what the rule WOULD block before enforcing it. Mirrors the
 * filesystem/process dry-run semantics. The shared SENTINEL_FLAG_* bits
 * (below) are reused here.
 * =================================================================== */

/* TCP flag bits in byte 13 of the TCP header — used by the SYN-flood
 * detector to correlate connection attempts (SYN) with completions (ACK)
 * and aborts (RST). */
#define SENTINEL_TCP_SYN 0x02
#define SENTINEL_TCP_ACK 0x10
#define SENTINEL_TCP_RST 0x04

struct net_value {
    __u8  action;          /* [0]     SENTINEL_NET_ACTION_*            */
    __u8  flags;           /* [1]     SENTINEL_FLAG_* (dry-run, remed.) */
    __u8  tcp_flags;       /* [2]     required TCP flag bits           */
    __u8  tcp_flags_mask;  /* [3]     which flag bits to match; 0=off  */
    __u32 pps_limit;       /* [4:8]   host byte order, 0 = unlimited  */
    __u32 burst_size;      /* [8:12]  host byte order                  */
};

_Static_assert(sizeof(struct net_value) == 12,
    "net_value must be 12 bytes — Go NetValueSize = 12");

/* ===================================================================
 * Network rate-limiter state  (per-source-IP, LRU_HASH value)
 *
 * NOT written by the Go compiler — this is runtime state maintained
 * entirely by the BPF program. Defined here because the struct must
 * be consistent between xdp_pipeline.c (writes) and any future
 * userspace reader (e.g., diagnostics via bpftool).
 *
 * The key for this map is a plain __be32 (v4) or __u8[16] (v6)
 * source address — no prefix, no protocol, no port.
 * =================================================================== */

struct rate_state {
    __u64 window_start;    /* ktime_get_ns() at window open            */
    __u64 packet_count;    /* packets seen in current window           */
};

_Static_assert(sizeof(struct rate_state) == 16,
    "rate_state must be 16 bytes");
/* packet_count was __u32 prior to the F-006 fix. At 14.88M pps on
 * minimum-size 10GbE frames the counter would wrap every ~288s,
 * giving the attacker a ~1ms window of zero-count rate-limiter
 * bypass each cycle. __u64 takes 39 thousand years to wrap at the
 * same rate — outlives the heat death of any real attack. The
 * struct stays 16 bytes because we drop the explicit padding. */
/* ===================================================================
 * Filesystem map key  (8 bytes)
 *
 * One entry per monitored inode in the filesystem policy map.
 * The Go FSCompiler resolves file paths to inode numbers at compile
 * time via stat(), then writes the inode as the key.
 *
 * Go cross-ref: pkg/compiler/filesystem.go  encodeKey()
 *               FSKeySize = 8
 *
 * Byte map:
 *   [0:8]  inode  — inode number, host byte order
 *
 * Why inode and not path?
 *   1. Paths are variable-length; eBPF map keys must be fixed-size.
 *   2. Inodes are stable across renames within the same filesystem.
 *   3. Inode lookup is O(1) from struct file in the LSM hook,
 *      whereas path reconstruction requires bpf_d_path() (expensive,
 *      limited availability).
 *   4. Attackers cannot bypass by creating symlinks or hardlinks
 *      to a different path — the inode stays the same.
 *
 * Inode numbers are per-filesystem (unique only within a superblock).
 * Without dev disambiguation, an attacker could mount a tmpfs and
 * create files until they land on the inode of a protected file,
 * triggering false matches. We key on the (dev, inode) tuple to
 * guarantee global uniqueness.
 *
 * Layout matches `(__u32 dev, __u64 inode)` so the natural alignment
 * places inode at offset 8 (8-byte aligned).
 * =================================================================== */

struct fs_key {
    __u32 dev;             /* [0:4]   superblock device ID (s_dev)     */
    __u32 _pad;            /* [4:8]   alignment, must be 0             */
    __u64 inode;           /* [8:16]  inode number, host byte order      */
};

_Static_assert(sizeof(struct fs_key) == 16,
    "fs_key must be 16 bytes — Go FSKeySize = 16");

/* ===================================================================
 * Filesystem map value  (8 bytes)
 *
 * Go cross-ref: pkg/compiler/filesystem.go  encodeValue()
 *               FSValueSize = 8
 *
 * Byte map:
 *   [0]    action    — SENTINEL_FS_ACTION_*
 *   [1]    flags     — SENTINEL_FLAG_* bits
 *                       bit 0: remediation enabled
 *                       bit 1: dry_run (log only, never enforce)
 *   [2:4]  _pad      — alignment padding (zero)
 *   [4:8]  reserved  — future use (zero)
 *
 * Enforcement logic in lsm_fs.c:
 *   if (flags & SENTINEL_FLAG_DRY_RUN) {
 *       // Always emit event, always return 0 (allow)
 *   } else {
 *       switch (action) {
 *           case DENY:    return -EPERM;
 *           case AUDIT:   emit event, return 0;
 *           case KILL:    bpf_send_signal(SIGKILL), return -EPERM;
 *           case SUSPEND: bpf_send_signal(SIGSTOP), return -EPERM;
 *       }
 *   }
 * =================================================================== */

struct fs_value {
    __u8  action;          /* [0]    SENTINEL_FS_ACTION_*              */
    __u8  flags;           /* [1]    SENTINEL_FLAG_* bitmask           */
    __u16 _pad;            /* [2:4]  alignment, must be 0              */
    __u32 reserved;        /* [4:8]  future use, must be 0             */
};

_Static_assert(sizeof(struct fs_value) == 8,
    "fs_value must be 8 bytes — Go FSValueSize = 8");

/* ===================================================================
 * Process execution policy key  (8 bytes)
 *
 * Keyed by the inode of the binary being exec'd. The Go
 * ProcessCompiler resolves binary paths to inodes at compile time.
 *
 * Go cross-ref: pkg/compiler/process.go  compileExec()
 *               ProcExecKeySize = 8
 *
 * Byte map:
 *   [0:8]  inode  — binary inode, host byte order
 *
 * Used in: lsm/bprm_check_security hook
 * Lookup:  file->f_inode->i_ino from linux_binprm->file
 * =================================================================== */

struct proc_exec_key {
    __u32 dev;             /* [0:4]   superblock device ID             */
    __u32 _pad;            /* [4:8]   alignment, must be 0             */
    __u64 inode;           /* [8:16]  binary inode, host byte order      */
};

_Static_assert(sizeof(struct proc_exec_key) == 16,
    "proc_exec_key must be 16 bytes — Go ProcExecKeySize = 16");

/* ===================================================================
 * Process setattr policy key  (8 bytes)
 *
 * Keyed by the inode of the file whose attributes are being changed.
 * Primarily used to block chmod +s (SUID bit planting).
 *
 * Go cross-ref: pkg/compiler/process.go  compileSetattr()
 *               ProcSetattrKeySize = 8
 *
 * Byte map:
 *   [0:8]  inode  — target file inode, host byte order
 *                    0 = wildcard (block ALL setattr operations)
 *
 * Wildcard semantics:
 *   When the Go compiler emits inode=0, the BPF program treats it
 *   as a global policy: ANY inode_setattr call matches. This is
 *   used for blanket "no chmod +s allowed" rules.
 *
 *   Lookup order in lsm_process.c:
 *     1. Try exact inode match
 *     2. If no match, try inode=0 (wildcard)
 *     3. If no match, allow (default open)
 *
 * Used in: lsm/inode_setattr hook (process-side)
 * =================================================================== */

struct proc_setattr_key {
    __u32 dev;             /* [0:4]   superblock device ID             */
    __u32 _pad;            /* [4:8]   alignment, must be 0             */
    __u64 inode;           /* [8:16]  target inode, 0 = wildcard       */
};

_Static_assert(sizeof(struct proc_setattr_key) == 16,
    "proc_setattr_key must be 16 bytes — Go ProcSetattrKeySize = 16");

/* ===================================================================
 * Process capability policy key  (4 bytes)
 *
 * Keyed by the Linux capability number (CAP_* from capability.h).
 *
 * Go cross-ref: pkg/compiler/process.go  compileCaps()
 *               ProcCapsKeySize = 4
 *               capabilityCodeMap (maps string → uint16)
 *
 * Byte map:
 *   [0:2]  capability  — CAP_* number, host byte order
 *   [2:4]  _pad        — alignment padding (zero)
 *
 * Known capability mappings:
 *   "cap_sys_admin"    → 21  (CAP_SYS_ADMIN)
 *   "cap_net_admin"    → 12  (CAP_NET_ADMIN)
 *   "cap_sys_ptrace"   → 19  (CAP_SYS_PTRACE)
 *   "cap_setuid"       →  7  (CAP_SETUID)
 *   "cap_setgid"       →  6  (CAP_SETGID)
 *   "cap_dac_override" →  1  (CAP_DAC_OVERRIDE)
 *   "cap_fowner"       →  3  (CAP_FOWNER)
 *
 * Used in: lsm/capable hook
 * =================================================================== */

struct proc_caps_key {
    __u16 capability;      /* [0:2]  CAP_* number, host byte order       */
    __u16 _pad;            /* [2:4]  alignment, must be 0              */
};

_Static_assert(sizeof(struct proc_caps_key) == 4,
    "proc_caps_key must be 4 bytes — Go ProcCapsKeySize = 4");

/* ===================================================================
 * Process map value  (4 bytes)
 *
 * Shared by all three process policy maps (exec, setattr, caps).
 * Same flag layout as fs_value — the BPF enforcement logic is
 * identical (check dry_run first, then dispatch on action code).
 *
 * Go cross-ref: pkg/compiler/process.go  encodeValue()
 *               ProcValueSize = 4
 *
 * Byte map:
 *   [0]    action  — SENTINEL_PROC_ACTION_*
 *   [1]    flags   — SENTINEL_FLAG_* bitmask
 *                     bit 0: remediation enabled
 *                     bit 1: dry_run
 *   [2:4]  _pad    — alignment (zero)
 *
 * Enforcement logic in lsm_process.c:
 *   if (flags & SENTINEL_FLAG_DRY_RUN) {
 *       // emit event, return 0
 *   } else {
 *       switch (action) {
 *           case DENY:  return -EPERM;
 *           case ALLOW: return 0;   // explicit allowlist
 *           case AUDIT: emit event, return 0;
 *           case KILL:  bpf_send_signal(SIGKILL), return -EPERM;
 *       }
 *   }
 * =================================================================== */

struct proc_value {
    __u8  action;          /* [0]    SENTINEL_PROC_ACTION_*            */
    __u8  flags;           /* [1]    SENTINEL_FLAG_* bitmask           */
    __u16 _pad;            /* [2:4]  alignment, must be 0              */
};

_Static_assert(sizeof(struct proc_value) == 4,
    "proc_value must be 4 bytes — Go ProcValueSize = 4");
/* ===================================================================
 * Event type codes — discriminator in the first 4 bytes of every
 * ring buffer record.
 *
 * Numbering convention:
 *   0x01xx  — network subsystem
 *   0x02xx  — filesystem subsystem
 *   0x03xx  — process subsystem
 *
 * The high byte identifies the subsystem. Userspace uses this to
 * route events to the correct handler without parsing the payload.
 *
 * Go cross-ref: pkg/ebpf/types.go  EventType constants
 * =================================================================== */

/* Network events (0x01xx) */
#define EVENT_PACKET_BLOCKED      0x0100
#define EVENT_RATE_LIMIT_HIT      0x0101
#define EVENT_PORT_SCAN_DETECTED  0x0102
#define EVENT_L7_ANOMALY          0x0103
#define EVENT_CONNTRACK_NEW       0x0104
/* EVENT_AUDIT_HIT: rule with action=audit matched. The kernel passed the
 * packet — this event exists purely for observability. Userspace classifier
 * maps this to ActionAlertOnly (NOT ActionBlockSource); a previous bug
 * emitted EVENT_PACKET_BLOCKED for audit matches, which caused the daemon
 * to auto-block the source from a single packet match. */
#define EVENT_AUDIT_HIT           0x0105
/* EVENT_SYN_FLOOD: a source exceeded the half-open-connection threshold — it
 * sent more TCP SYNs that never completed the handshake (no matching ACK) than
 * the configured limit. Distinct from EVENT_RATE_LIMIT_HIT: this is correlated
 * (SYN vs ACK), so a legitimate burst of completed connections does NOT fire
 * it. Userspace classifier maps it to ActionBlockSource. */
#define EVENT_SYN_FLOOD           0x0106
/* EVENT_DRYRUN_DROP: a drop rule with SENTINEL_FLAG_DRY_RUN matched. The
 * packet was PASSED (not dropped); this event reports what would have been
 * blocked. Userspace classifier maps it to alert-only (never auto-block). */
#define EVENT_DRYRUN_DROP         0x0107

/* Filesystem events (0x02xx) */
#define EVENT_FILE_BLOCKED        0x0200
#define EVENT_FILE_AUDIT          0x0201
#define EVENT_SUID_ATTEMPT        0x0202
#define EVENT_RANSOMWARE_SIGNAL   0x0203

/* Process events (0x03xx) */
#define EVENT_EXEC_BLOCKED        0x0300
#define EVENT_CAPABILITY_DENY     0x0301
#define EVENT_SETUID_ATTEMPT      0x0302
#define EVENT_PROCESS_KILLED      0x0303
#define EVENT_PROCESS_STOPPED     0x0304

/* ===================================================================
 * TASK_COMM_LEN — maximum length of task_struct->comm.
 * Defined by the kernel as 16. We define our own to avoid
 * pulling in sched.h in BPF context.
 * =================================================================== */

#define SENTINEL_TASK_COMM_LEN  16

/* ===================================================================
 * Event header — common prefix for ALL ring buffer records.
 *
 * Every event begins with this header. Subsystem-specific payloads
 * follow immediately after. Userspace reads the header first to
 * determine the event type, then casts the remainder to the
 * appropriate subsystem struct.
 *
 * Go cross-ref: pkg/ebpf/types.go  Event struct
 *
 * Byte map:
 *   [0:4]   type       — EVENT_* code, host byte order
 *   [4:12]  timestamp  — ktime_get_ns(), host byte order
 *   [12:16] pid        — tgid (userspace PID), host byte order
 *   [16:32] comm       — task name, null-terminated
 *
 * Total: 32 bytes
 * =================================================================== */

struct event_hdr {
    __u32 type;                          /* [0:4]   EVENT_* code       */
    __u32 pid;                           /* [4:8]   tgid               */
    __u64 timestamp;                     /* [8:16]  ktime_get_ns()     */
    char  comm[SENTINEL_TASK_COMM_LEN];  /* [16:32] task name          */
};

_Static_assert(sizeof(struct event_hdr) == 32,
    "event_hdr must be 32 bytes");

/* ===================================================================
 * Network event payload  (follows event_hdr)
 *
 * Emitted by xdp_pipeline.c and tc_egress.c when a policy match
 * fires (drop, rate limit, audit).
 *
 * Go cross-ref: pkg/ebpf/types.go  Event.RawData
 *               (userspace decodes RawData starting at event_hdr)
 *
 * Byte map (relative to start of net_event, NOT including hdr):
 *   [0:4]   src_addr4   — source IPv4, network byte order (0 if v6)
 *   [4:20]  src_addr6   — source IPv6, network byte order (0 if v4)
 *   [20:24] dst_addr4   — dest IPv4, network byte order (0 if v6)
 *   [24:40] dst_addr6   — dest IPv6, network byte order (0 if v4)
 *   [40:42] src_port    — source port, network byte order
 *   [42:44] dst_port    — destination port, network byte order
 *   [44]    protocol    — IPPROTO_*
 *   [45]    action      — SENTINEL_NET_ACTION_* that was applied
 *   [46]    direction   — 0 = ingress, 1 = egress
 *   [47]    _pad        — alignment
 *   [48:52] pps_current — current packets/sec for this source (rate events)
 *   [52:56] pps_limit   — configured limit that was exceeded
 *
 * Total: 56 bytes
 * =================================================================== */

#define SENTINEL_DIR_INGRESS  0
#define SENTINEL_DIR_EGRESS   1

struct net_event {
    struct event_hdr hdr;                /* [0:32]   common header     */

    __be32 src_addr4;                    /* [32:36]  0 if IPv6         */
    __u8   src_addr6[16];               /* [36:52]  0 if IPv4         */
    __be32 dst_addr4;                    /* [52:56]  0 if IPv6         */
    __u8   dst_addr6[16];               /* [56:72]  0 if IPv4         */
    __be16 src_port;                     /* [72:74]                    */
    __be16 dst_port;                     /* [74:76]                    */
    __u8   protocol;                     /* [76]     IPPROTO_*         */
    __u8   action;                       /* [77]     action applied    */
    __u8   direction;                    /* [78]     0=in, 1=out       */
    __u8   _pad;                         /* [79]     alignment         */
    __u32  pps_current;                  /* [80:84]  rate limiter info */
    __u32  pps_limit;                    /* [84:88]  configured limit  */
};

_Static_assert(sizeof(struct net_event) == 88,
    "net_event must be 88 bytes (32 hdr + 56 payload)");

/* ===================================================================
 * Filesystem event payload  (follows event_hdr)
 *
 * Emitted by lsm_fs.c when a policy match fires on file_open
 * or inode_setattr.
 *
 * Byte map (relative to start of fs_event, NOT including hdr):
 *   [0:8]    inode      — file inode, host byte order
 *   [8]      action     — SENTINEL_FS_ACTION_* applied
 *   [9]      flags      — copy of policy flags for audit
 *   [10]     hook       — which LSM hook: 0=file_open, 1=inode_setattr
 *   [11]     _pad       — alignment
 *   [12:16]  old_mode   — previous file mode (setattr events)
 *   [16:20]  new_mode   — requested file mode (setattr events)
 *   [20:24]  _reserved  — future use
 *
 * Total: 24 bytes
 *
 * Note: We intentionally do NOT include the file path in the event.
 * bpf_d_path() is expensive and has availability constraints.
 * Userspace resolves inode → path via /proc or cached inode tables.
 * =================================================================== */

#define SENTINEL_HOOK_FILE_OPEN      0
#define SENTINEL_HOOK_INODE_SETATTR  1

struct fs_event {
    struct event_hdr hdr;                /* [0:32]   common header     */

    __u64 inode;                         /* [32:40]  host byte order     */
    __u8  action;                        /* [40]     action applied    */
    __u8  flags;                         /* [41]     policy flags      */
    __u8  hook;                          /* [42]     hook identifier   */
    __u8  _pad;                          /* [43]     alignment         */
    __u32 old_mode;                      /* [44:48]  previous mode     */
    __u32 new_mode;                      /* [48:52]  requested mode    */
    __u32 _reserved;                     /* [52:56]  future use        */
};

_Static_assert(sizeof(struct fs_event) == 56,
    "fs_event must be 56 bytes (32 hdr + 24 payload)");

/* ===================================================================
 * Process event payload  (follows event_hdr)
 *
 * Emitted by lsm_process.c on bprm_check, inode_setattr (process-
 * side), and capable hook matches.
 *
 * Byte map (relative to start of proc_event, NOT including hdr):
 *   [0:8]    inode       — binary or target file inode, host byte order
 *   [8:10]   capability  — CAP_* number (caps events), 0 otherwise
 *   [10]     action      — SENTINEL_PROC_ACTION_* applied
 *   [11]     flags       — copy of policy flags for audit
 *   [12]     hook        — which hook: 0=bprm_check, 1=setattr, 2=capable
 *   [13:16]  _pad        — alignment
 *
 * Total: 16 bytes
 * =================================================================== */

#define SENTINEL_HOOK_BPRM_CHECK  0
#define SENTINEL_HOOK_SETATTR     1
#define SENTINEL_HOOK_CAPABLE     2

struct proc_event {
    struct event_hdr hdr;                /* [0:32]   common header     */

    __u64 inode;                         /* [32:40]  host byte order     */
    __u16 capability;                    /* [40:42]  CAP_* or 0        */
    __u8  action;                        /* [42]     action applied    */
    __u8  flags;                         /* [43]     policy flags      */
    __u8  hook;                          /* [44]     hook identifier   */
    __u8  _pad[3];                       /* [45:48]  alignment         */
};

_Static_assert(sizeof(struct proc_event) == 48,
    "proc_event must be 48 bytes (32 hdr + 16 payload)");

/* ===================================================================
 * Ring buffer drop counter key — one entry per CPU in a PERCPU_ARRAY.
 *
 * Each subsystem has its own drop counter map. The key is always 0
 * (single element). The value is a __u64 incremented by the BPF
 * program when bpf_ringbuf_reserve() returns NULL.
 *
 * Go cross-ref: pkg/ebpf/events.go  EventStreamer.DroppedCount()
 *               (sums across all CPUs)
 * =================================================================== */

struct drop_counter {
    __u64 count;
};

/* ===================================================================
 * Ring buffer sizes — tunable per subsystem.
 *
 * Must be a power of 2. Chosen based on expected event rates:
 *   Network:    256 KB (high event rate under attack, tolerate drops)
 *   Filesystem: 64 KB  (low event rate, every event matters)
 *   Process:    64 KB  (low event rate, every event matters)
 * =================================================================== */

#define SENTINEL_RB_NETWORK_SIZE    (256 * 1024)
#define SENTINEL_RB_FILESYSTEM_SIZE (64 * 1024)
#define SENTINEL_RB_PROCESS_SIZE    (64 * 1024)

/* ===================================================================
 * emit_event — ring buffer submission helper.
 *
 * Populates the event_hdr fields (type, timestamp, pid, comm) and
 * submits the reservation to the ring buffer. If the ring buffer is
 * full, increments the subsystem's drop counter.
 *
 * Usage in BPF programs:
 *
 *   struct net_event *e;
 *   e = bpf_ringbuf_reserve(&rb_network, sizeof(*e), 0);
 *   if (!e) {
 *       INCREMENT_DROP(&drops_network);
 *       return XDP_PASS;
 *   }
 *   EMIT_HDR(&e->hdr, EVENT_PACKET_BLOCKED);
 *   // ... fill subsystem-specific fields ...
 *   bpf_ringbuf_submit(e, 0);
 *
 * The macros are split into EMIT_HDR (fill header) and
 * INCREMENT_DROP (bump drop counter) so the caller controls
 * the reserve/submit lifecycle.
 * =================================================================== */

/*
 * EMIT_HDR — fill the common event header fields.
 *
 * @hdr_ptr:    pointer to struct event_hdr
 * @event_type: EVENT_* constant
 *
 * Reads:
 *   - bpf_ktime_get_ns()          → timestamp
 *   - bpf_get_current_pid_tgid()  → pid (upper 32 bits = tgid)
 *   - bpf_get_current_comm()      → comm
 */
#define EMIT_HDR(hdr_ptr, event_type) do {                            \
    (hdr_ptr)->type      = (event_type);                              \
    (hdr_ptr)->timestamp = bpf_ktime_get_ns();                        \
    (hdr_ptr)->pid       = (__u32)(bpf_get_current_pid_tgid() >> 32); \
    bpf_get_current_comm(&(hdr_ptr)->comm, sizeof((hdr_ptr)->comm));  \
} while (0)

/*
 * EMIT_HDR_NETPKT — XDP/TC variant of EMIT_HDR.
 *
 * XDP runs in IRQ context and TC programs run in softirq with no
 * task_struct — bpf_get_current_pid_tgid() and bpf_get_current_comm()
 * are NOT available there (verifier rejects them with
 * "unknown func bpf_get_current_pid_tgid"). Network packet events
 * have no meaningful process context anyway, so pid stays 0 and comm
 * stays the zero-byte string.
 */
#define EMIT_HDR_NETPKT(hdr_ptr, event_type) do {                     \
    (hdr_ptr)->type      = (event_type);                              \
    (hdr_ptr)->timestamp = bpf_ktime_get_ns();                        \
    (hdr_ptr)->pid       = 0;                                         \
    __builtin_memset(&(hdr_ptr)->comm, 0, sizeof((hdr_ptr)->comm));   \
} while (0)

/*
 * INCREMENT_DROP — increment the per-CPU drop counter.
 *
 * @drops_map: pointer to the PERCPU_ARRAY map
 *
 * The map has a single element (key=0). Each CPU has its own copy.
 * Userspace sums across CPUs via DroppedCount().
 *
 * No atomic instruction is used here: PERCPU_ARRAY guarantees that
 * only the current CPU touches its own value, so concurrent updates
 * are impossible by construction. Using __sync_fetch_and_add on a
 * per-CPU slot is a fundamental misuse — it forces a cache-line lock
 * (LOCK prefix on x86_64) for a memory region that has no other
 * writers. Plain `++` is correct and faster.
 */
#define INCREMENT_DROP(drops_map) do {                                \
    __u32 _drop_key = 0;                                             \
    struct drop_counter *_dc;                                        \
    _dc = bpf_map_lookup_elem((drops_map), &_drop_key);             \
    if (_dc)                                                         \
        _dc->count++;                                                \
} while (0)

/* ===================================================================
 * Map size limits — maximum entries per policy map.
 *
 * These are defaults. The actual max_entries is set at map creation
 * time in the BPF program SEC(".maps") definition.
 *
 * Sizing rationale:
 *   Network (v4):  64K entries ≈ 512 KB (8B key + 12B value per entry)
 *   Network (v6):  16K entries ≈ 512 KB (20B key + 12B value)
 *   Filesystem:    16K entries ≈ 256 KB (8B key + 8B value)
 *   Proc exec:     16K entries ≈ 256 KB (8B key + 4B value)
 *   Proc setattr:  4K  entries ≈ 48 KB  (8B key + 4B value)
 *   Proc caps:     64  entries ≈ 512 B   (4B key + 4B value)
 *   Rate state:    64K entries (LRU, auto-evicts oldest)
 * =================================================================== */

#define SENTINEL_MAX_NET_V4_ENTRIES       65536
#define SENTINEL_MAX_NET_V6_ENTRIES       16384
#define SENTINEL_MAX_FS_ENTRIES           16384
#define SENTINEL_MAX_PROC_EXEC_ENTRIES    16384
#define SENTINEL_MAX_PROC_SETATTR_ENTRIES 4096
#define SENTINEL_MAX_PROC_CAPS_ENTRIES    64
#define SENTINEL_MAX_RATE_STATE_ENTRIES   65536
#define SENTINEL_MAX_RUNTIME_BLOCKLIST    16384

#endif /* __SENTINEL_H__ */