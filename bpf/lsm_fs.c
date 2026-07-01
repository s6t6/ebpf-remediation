/* bpf/lsm_fs.c
 *
 * LSM filesystem hooks — file access control and integrity monitoring.
 *
 * Two hooks:
 *   1. security_file_open     — intercepts every file open
 *   2. security_inode_setattr — intercepts chmod/chown/utimes
 *
 * Policy is stored in a single HASH map (fs_inode_policy) keyed by
 * inode number. The Go FSCompiler resolves paths to inodes at
 * compile time and writes entries into this map.
 *
 * Enforcement model:
 *   - deny:    return -EPERM (block the operation)
 *   - audit:   emit event + return 0 (allow but log)
 *   - kill:    bpf_send_signal(SIGKILL) + return -EPERM
 *   - suspend: bpf_send_signal(SIGSTOP) + return -EPERM
 *
 * Dry-run mode:
 *   When FLAG_DRY_RUN is set in the policy value, the hook ALWAYS
 *   returns 0 (allow), but still emits the event to the ring buffer.
 *   This lets operators validate detection logic before enforcement.
 *
 * Threat coverage:
 *   - Ransomware:     mass write detection (monitored file opens)
 *   - Credential tampering: deny writes to /etc/passwd, /etc/shadow
 *   - Log tampering:  audit writes to /var/log/ tree
 *   - Rootkit staging: deny writes to /lib, /usr/lib, /etc/cron.d
 *   - SUID planting:  detect chmod +s via inode_setattr hook
 *
 * BPF LSM requirements:
 *   - CONFIG_BPF_LSM=y in kernel config
 *   - "bpf" in lsm= boot parameter (e.g., lsm=lockdown,capability,bpf)
 *   - Kernel >= 5.7
 */

#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/errno.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "headers/sentinel.h"

char __license[] SEC("license") = "Dual MIT/GPL";

/* ===================================================================
 * CO-RE type definitions.
 *
 * These are minimal type stubs that allow BPF CO-RE (Compile Once,
 * Run Everywhere) to relocate field accesses at load time based on
 * the running kernel's BTF. We don't include full vmlinux.h — only
 * the types we actually dereference.
 *
 * The BPF loader (cilium/ebpf) matches these struct names against
 * the kernel's BTF and adjusts field offsets automatically. This
 * means the same .o file works across kernel versions even if
 * struct layouts change.
 * =================================================================== */

struct super_block {
    unsigned int s_dev;          /* device ID — globally disambiguates inodes */
} __attribute__((preserve_access_index));

struct inode {
    unsigned long i_ino;
    unsigned short i_mode;       /* current file mode (used for SUID delta) */
    struct super_block *i_sb;    /* superblock owning this inode */
} __attribute__((preserve_access_index));

struct dentry {
    struct inode *d_inode;
    struct super_block *d_sb;    /* shortcut — same as d_inode->i_sb */
} __attribute__((preserve_access_index));

struct path {
    struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
    struct path f_path;
    struct inode *f_inode;
} __attribute__((preserve_access_index));

/*
 * struct iattr — passed to security_inode_setattr.
 * ia_valid flags indicate which attributes are being changed.
 * ia_mode is the new file mode (relevant for SUID detection).
 */
struct iattr {
    unsigned int ia_valid;
    unsigned short ia_mode;
} __attribute__((preserve_access_index));

/* ia_valid flags from include/linux/fs.h */
#define ATTR_MODE  (1 << 0)

/* SUID/SGID bits from include/linux/stat.h */
#define S_ISUID    0004000
#define S_ISGID    0002000

/* ===================================================================
 * Map: fs_inode_policy — filesystem policy map
 *
 * Key:   struct fs_key    (8 bytes — inode number)
 * Value: struct fs_value  (8 bytes — action + flags)
 *
 * Go cross-ref: pkg/compiler/filesystem.go  MapFSInodePolicy
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct fs_key);
    __type(value, struct fs_value);
    __uint(max_entries, SENTINEL_MAX_FS_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} fs_inode_policy SEC(".maps");

/* ===================================================================
 * Map: rb_filesystem — per-subsystem ring buffer
 *
 * Dedicated ring buffer for filesystem events. Separate from the
 * network ring buffer so a DDoS flooding network events cannot
 * starve filesystem integrity alerts.
 *
 * Go cross-ref: pkg/ebpf/events.go  EventStreamer.Subscribe()
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, SENTINEL_RB_FILESYSTEM_SIZE);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rb_filesystem SEC(".maps");

/* ===================================================================
 * Map: drops_filesystem — per-CPU drop counter
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct drop_counter);
    __uint(max_entries, 1);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} drops_filesystem SEC(".maps");

/* ===================================================================
 * emit_fs_event — write a filesystem event to the ring buffer.
 *
 * @ino:       inode number of the file
 * @action:    SENTINEL_FS_ACTION_* that was applied
 * @flags:     policy flags (for audit trail)
 * @hook:      SENTINEL_HOOK_FILE_OPEN or _INODE_SETATTR
 * @old_mode:  previous file mode (setattr only, 0 otherwise)
 * @new_mode:  requested file mode (setattr only, 0 otherwise)
 * @event_type: EVENT_* code
 * =================================================================== */

static __always_inline void
emit_fs_event(__u64 ino, __u8 action, __u8 flags, __u8 hook,
              __u32 old_mode, __u32 new_mode, __u32 event_type)
{
    struct fs_event *e;

    e = bpf_ringbuf_reserve(&rb_filesystem, sizeof(*e), 0);
    if (!e) {
        INCREMENT_DROP(&drops_filesystem);
        return;
    }

    EMIT_HDR(&e->hdr, event_type);

    e->inode     = ino;
    e->action    = action;
    e->flags     = flags;
    e->hook      = hook;
    e->_pad      = 0;
    e->old_mode  = old_mode;
    e->new_mode  = new_mode;
    e->_reserved = 0;

    bpf_ringbuf_submit(e, 0);
}

/* ===================================================================
 * enforce_fs_action — common enforcement logic for both hooks.
 *
 * Reads the policy value, checks dry-run mode, dispatches the
 * action, and emits an event.
 *
 * @val:        policy map value
 * @ino:        inode number (for event)
 * @hook:       hook identifier (for event)
 * @old_mode:   previous file mode (setattr events)
 * @new_mode:   new file mode (setattr events)
 * @event_type: primary event type code
 *
 * Returns:
 *   0       — allow the operation
 *   -EPERM  — deny the operation
 * =================================================================== */

static __always_inline int
enforce_fs_action(struct fs_value *val, __u64 ino, __u8 hook,
                  __u32 old_mode, __u32 new_mode, __u32 event_type)
{
    __u8 action = val->action;
    __u8 flags  = val->flags;

    /* ----- Dry-run mode: always allow, always log ------------------- */

    if (flags & SENTINEL_FLAG_DRY_RUN) {
        emit_fs_event(ino, action, flags, hook,
                      old_mode, new_mode, event_type);
        return 0;
    }

    /* ----- Normal enforcement --------------------------------------- */

    switch (action) {
    case SENTINEL_FS_ACTION_DENY:
        emit_fs_event(ino, action, flags, hook,
                      old_mode, new_mode, EVENT_FILE_BLOCKED);
        return -EPERM;

    case SENTINEL_FS_ACTION_AUDIT:
        emit_fs_event(ino, action, flags, hook,
                      old_mode, new_mode, EVENT_FILE_AUDIT);
        return 0;

    case SENTINEL_FS_ACTION_KILL:
        emit_fs_event(ino, action, flags, hook,
                      old_mode, new_mode, EVENT_FILE_BLOCKED);
        bpf_send_signal(SENTINEL_SIGKILL);
        return -EPERM;

    case SENTINEL_FS_ACTION_SUSPEND:
        emit_fs_event(ino, action, flags, hook,
                      old_mode, new_mode, EVENT_FILE_BLOCKED);
        bpf_send_signal(SENTINEL_SIGSTOP);
        return -EPERM;

    default:
        /* Unknown action — fail-open, don't block on internal errors */
        return 0;
    }
}

/* ===================================================================
 * Hook: security_file_open
 *
 * Called every time a process opens a file. This is the primary hook
 * for filesystem integrity enforcement.
 *
 * LSM hook signature (kernel side):
 *   int security_file_open(struct file *file)
 *
 * BPF LSM program signature:
 *   The first argument after the return type is the hook's first arg.
 *
 * Lookup:
 *   file → f_inode → i_ino  →  fs_inode_policy map lookup
 *
 * Performance note:
 *   This hook fires on EVERY file open, which is extremely frequent.
 *   The fast path (no policy match) is a single hash map lookup
 *   returning NULL — ~50ns. Only matched files incur event emission
 *   overhead. The map is sized for 16K entries, which keeps the hash
 *   table load factor low for fast lookups.
 * =================================================================== */

SEC("lsm/file_open")
int BPF_PROG(sentinel_file_open, struct file *file)
{
    struct fs_key key = {};
    struct fs_value *val;
    __u64 ino;
    __u32 dev;

    /* Extract inode + superblock device via CO-RE. Inode alone is not
     * unique (per-superblock); pairing with s_dev gives global uniqueness
     * and defeats the tmpfs-inode-collision bypass. */
    ino = BPF_CORE_READ(file, f_inode, i_ino);
    if (ino == 0)
        return 0;
    dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);

    /* Policy lookup */
    key.dev   = dev;
    key.inode = ino;
    val = bpf_map_lookup_elem(&fs_inode_policy, &key);
    if (!val)
        return 0;  /* No policy for this (dev, inode) — allow */

    return enforce_fs_action(val, ino, SENTINEL_HOOK_FILE_OPEN,
                             0, 0, EVENT_FILE_BLOCKED);
}

/* ===================================================================
 * Hook: security_inode_setattr
 *
 * Called when a process changes file attributes (chmod, chown, utimes).
 * Primary purpose: detect and block SUID/SGID bit planting.
 *
 * LSM hook signature (kernel side):
 *   int security_inode_setattr(struct dentry *dentry, struct iattr *attr)
 *
 * SUID detection logic:
 *   1. Check if ia_valid includes ATTR_MODE (mode is being changed)
 *   2. If yes, check if the new mode has S_ISUID or S_ISGID set
 *   3. If setting SUID/SGID, emit EVENT_SUID_ATTEMPT
 *   4. Look up inode in policy map for enforcement decision
 *
 * Two-level lookup:
 *   1. Try exact inode match (dev, ino) for specific file policy.
 *   2. If no match, try wildcard match (dev=0, ino=0) for global policy.
 *
 * The wildcard allows a single rule to block ALL chmod +s operations
 * system-wide without enumerating every binary.
 * =================================================================== */

struct mnt_idmap; /* opaque — kernel 6.3+ added this leading setattr arg */

SEC("lsm/inode_setattr")
int BPF_PROG(sentinel_inode_setattr, struct mnt_idmap *idmap,
             struct dentry *dentry, struct iattr *attr)
{
    struct fs_key key = {};
    struct fs_value *val;
    __u64 ino;
    __u32 dev;
    unsigned int ia_valid;
    unsigned short new_mode;
    unsigned short old_mode;
    __u32 old_mode_u32 = 0;
    __u32 new_mode_u32 = 0;
    int is_suid_change = 0;

    /* Extract (dev, inode) tuple from dentry */
    ino = BPF_CORE_READ(dentry, d_inode, i_ino);
    if (ino == 0)
        return 0;
    dev = BPF_CORE_READ(dentry, d_inode, i_sb, s_dev);

    /* Read the file's CURRENT mode so we can compare against the
     * requested mode. Without this comparison, any chmod on an
     * already-SUID binary (e.g. `chmod o-r /usr/bin/passwd`) would
     * fire EVENT_SUID_ATTEMPT — flooding the SOC with false positives.
     * We want to alert only when SUID/SGID is being newly ADDED. */
    old_mode = BPF_CORE_READ(dentry, d_inode, i_mode);
    old_mode_u32 = (__u32)old_mode;

    /* Check what attributes are being changed */
    ia_valid = BPF_CORE_READ(attr, ia_valid);
    new_mode = BPF_CORE_READ(attr, ia_mode);

    /* Detect SUID/SGID bit being ADDED (set in new, clear in old). */
    if (ia_valid & ATTR_MODE) {
        new_mode_u32 = (__u32)new_mode;

        unsigned short newly_set = new_mode & ~old_mode;
        if (newly_set & (S_ISUID | S_ISGID)) {
            is_suid_change = 1;
        }
    }

    /* ----- Level 1: exact (dev, inode) match ------------------------ */

    key.dev   = dev;
    key.inode = ino;
    val = bpf_map_lookup_elem(&fs_inode_policy, &key);

    if (val) {
        __u32 event_type = is_suid_change ?
            EVENT_SUID_ATTEMPT : EVENT_FILE_BLOCKED;

        return enforce_fs_action(val, ino, SENTINEL_HOOK_INODE_SETATTR,
                                 old_mode_u32, new_mode_u32, event_type);
    }

    /* ----- Level 2: wildcard (dev=0, inode=0) ----------------------- */

    key.dev   = 0;
    key.inode = 0;
    val = bpf_map_lookup_elem(&fs_inode_policy, &key);

    if (val) {
        __u32 event_type = is_suid_change ?
            EVENT_SUID_ATTEMPT : EVENT_FILE_BLOCKED;

        return enforce_fs_action(val, ino, SENTINEL_HOOK_INODE_SETATTR,
                                 old_mode_u32, new_mode_u32, event_type);
    }

    /* ----- SUID-specific alert (no policy, but SUID detected) ------- */

    /* Even without a matching policy rule, always emit an event when
     * SUID/SGID bits are being set. This provides forensic visibility
     * regardless of policy configuration. The operation is still
     * allowed (no policy = default-open), but the SOC sees it.
     *
     * This is an audit-only path — it never blocks. The event_type
     * is EVENT_SUID_ATTEMPT so userspace can differentiate from
     * policy-triggered events. */

    if (is_suid_change) {
        emit_fs_event(ino, SENTINEL_FS_ACTION_AUDIT, 0,
                      SENTINEL_HOOK_INODE_SETATTR,
                      old_mode_u32, new_mode_u32,
                      EVENT_SUID_ATTEMPT);
    }

    return 0;
}