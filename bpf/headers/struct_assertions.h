/* bpf/headers/struct_assertions.h
 *
 * Compile-time verification that C struct sizes match Go constants.
 *
 * This file is included from sentinel.h (via the _Static_assert
 * statements inline with each struct), but can also be compiled
 * standalone as a verification step:
 *
 *   clang -target bpf -I. -c struct_assertions.h -o /dev/null
 *
 * If any assertion fails, the compilation fails with a clear error
 * message indicating which struct is the wrong size and what the
 * Go side expects.
 *
 * This is the single source of truth for the C↔Go byte-level
 * contract. Any change to a struct in sentinel.h or a *Size
 * constant in Go must be reflected here.
 */

#ifndef __STRUCT_ASSERTIONS_H__
#define __STRUCT_ASSERTIONS_H__

#include "sentinel.h"

/* =================================================================
 * Cross-reference table:
 *
 * C Struct              | Size | Go File                    | Go Constant
 * ----------------------|------|----------------------------|--------------------
 * net_key_v4            |  8   | pkg/compiler/network.go    | NetKeyV4Size
 * net_key_v6            | 20   | pkg/compiler/network.go    | NetKeyV6Size
 * net_value             | 12   | pkg/compiler/network.go    | NetValueSize
 * rate_state            | 16   | (internal, no Go constant) | —
 * fs_key                |  8   | pkg/compiler/filesystem.go | FSKeySize
 * fs_value              |  8   | pkg/compiler/filesystem.go | FSValueSize
 * proc_exec_key         |  8   | pkg/compiler/process.go    | ProcExecKeySize
 * proc_setattr_key      |  8   | pkg/compiler/process.go    | ProcSetattrKeySize
 * proc_caps_key         |  4   | pkg/compiler/process.go    | ProcCapsKeySize
 * proc_value            |  4   | pkg/compiler/process.go    | ProcValueSize
 * event_hdr             | 32   | (internal)                 | —
 * net_event             | 88   | (internal)                 | —
 * fs_event              | 56   | (internal)                 | —
 * proc_event            | 48   | (internal)                 | —
 * drop_counter          |  8   | (internal)                 | —
 * xdp_meta              | 24   | (internal)                 | —
 * ================================================================= */

/* Network */
_Static_assert(sizeof(struct net_key_v4) == 8,
    "MISMATCH: net_key_v4 size != Go NetKeyV4Size (8)");
_Static_assert(sizeof(struct net_key_v6) == 20,
    "MISMATCH: net_key_v6 size != Go NetKeyV6Size (20)");
_Static_assert(sizeof(struct net_value) == 12,
    "MISMATCH: net_value size != Go NetValueSize (12)");
_Static_assert(sizeof(struct rate_state) == 16,
    "MISMATCH: rate_state size != 16");

/* Filesystem */
_Static_assert(sizeof(struct fs_key) == 8,
    "MISMATCH: fs_key size != Go FSKeySize (8)");
_Static_assert(sizeof(struct fs_value) == 8,
    "MISMATCH: fs_value size != Go FSValueSize (8)");

/* Process */
_Static_assert(sizeof(struct proc_exec_key) == 8,
    "MISMATCH: proc_exec_key size != Go ProcExecKeySize (8)");
_Static_assert(sizeof(struct proc_setattr_key) == 8,
    "MISMATCH: proc_setattr_key size != Go ProcSetattrKeySize (8)");
_Static_assert(sizeof(struct proc_caps_key) == 4,
    "MISMATCH: proc_caps_key size != Go ProcCapsKeySize (4)");
_Static_assert(sizeof(struct proc_value) == 4,
    "MISMATCH: proc_value size != Go ProcValueSize (4)");

/* Events */
_Static_assert(sizeof(struct event_hdr) == 32,
    "MISMATCH: event_hdr size != 32");
_Static_assert(sizeof(struct net_event) == 88,
    "MISMATCH: net_event size != 88");
_Static_assert(sizeof(struct fs_event) == 56,
    "MISMATCH: fs_event size != 56");
_Static_assert(sizeof(struct proc_event) == 48,
    "MISMATCH: proc_event size != 48");

/* Internal */
_Static_assert(sizeof(struct drop_counter) == 8,
    "MISMATCH: drop_counter size != 8");

/* ================================================================= 
 * Field offset assertions — verify byte-level layout matches Go
 * encoding functions.
 *
 * Uses __builtin_offsetof which is available in clang's BPF target.
 * ================================================================= */

/* net_key_v4 byte offsets must match encodeKeyV4() */
_Static_assert(__builtin_offsetof(struct net_key_v4, addr) == 0,
    "net_key_v4.addr must be at offset 0");
_Static_assert(__builtin_offsetof(struct net_key_v4, prefix_len) == 4,
    "net_key_v4.prefix_len must be at offset 4");
_Static_assert(__builtin_offsetof(struct net_key_v4, protocol) == 5,
    "net_key_v4.protocol must be at offset 5");
_Static_assert(__builtin_offsetof(struct net_key_v4, port) == 6,
    "net_key_v4.port must be at offset 6");

/* net_key_v6 byte offsets must match encodeKeyV6() */
_Static_assert(__builtin_offsetof(struct net_key_v6, addr) == 0,
    "net_key_v6.addr must be at offset 0");
_Static_assert(__builtin_offsetof(struct net_key_v6, prefix_len) == 16,
    "net_key_v6.prefix_len must be at offset 16");
_Static_assert(__builtin_offsetof(struct net_key_v6, protocol) == 17,
    "net_key_v6.protocol must be at offset 17");
_Static_assert(__builtin_offsetof(struct net_key_v6, port) == 18,
    "net_key_v6.port must be at offset 18");

/* net_value byte offsets must match encodeValue() */
_Static_assert(__builtin_offsetof(struct net_value, action) == 0,
    "net_value.action must be at offset 0");
_Static_assert(__builtin_offsetof(struct net_value, flags) == 1,
    "net_value.flags must be at offset 1");
_Static_assert(__builtin_offsetof(struct net_value, pps_limit) == 4,
    "net_value.pps_limit must be at offset 4");
_Static_assert(__builtin_offsetof(struct net_value, burst_size) == 8,
    "net_value.burst_size must be at offset 8");

/* fs_value byte offsets must match encodeValue() in filesystem.go */
_Static_assert(__builtin_offsetof(struct fs_value, action) == 0,
    "fs_value.action must be at offset 0");
_Static_assert(__builtin_offsetof(struct fs_value, flags) == 1,
    "fs_value.flags must be at offset 1");

/* proc_caps_key byte offsets must match compileCaps() */
_Static_assert(__builtin_offsetof(struct proc_caps_key, capability) == 0,
    "proc_caps_key.capability must be at offset 0");

/* proc_value byte offsets must match encodeValue() in process.go */
_Static_assert(__builtin_offsetof(struct proc_value, action) == 0,
    "proc_value.action must be at offset 0");
_Static_assert(__builtin_offsetof(struct proc_value, flags) == 1,
    "proc_value.flags must be at offset 1");

#endif /* __STRUCT_ASSERTIONS_H__ */