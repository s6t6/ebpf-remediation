/* bpf/lsm_process.c
 *
 * LSM process hooks — execution control and privilege restriction.
 *
 * Three hooks:
 *   1. security_bprm_check    — intercepts execve() before execution
 *   2. security_inode_setattr — intercepts chmod on binaries (process-side)
 *   3. security_capable       — intercepts capability checks
 *
 * Each hook has its own policy map with different key types:
 *   proc_exec_policy    — keyed by binary inode (8 bytes)
 *   proc_setattr_policy — keyed by target file inode (8 bytes, 0=wildcard)
 *   proc_caps_policy    — keyed by capability number (4 bytes)
 *
 * Enforcement model (same as lsm_fs.c):
 *   - deny:  return -EPERM
 *   - allow: return 0 (explicit allowlist entry)
 *   - audit: emit event + return 0
 *   - kill:  bpf_send_signal(SIGKILL) + return -EPERM
 *
 * Dry-run mode:
 *   When FLAG_DRY_RUN is set, always return 0, always emit event.
 *
 * Threat coverage:
 *   - Container escape via namespace manipulation (capable hook)
 *   - Execution of dropped binaries (bprm_check + inode allowlist)
 *   - Privilege escalation via SUID abuse (setattr hook)
 *   - Reverse shell spawning (block unauthorized interpreters)
 *   - Unauthorized capability acquisition (capable hook)
 *
 * BPF LSM requirements:
 *   - CONFIG_BPF_LSM=y in kernel config
 *   - "bpf" in lsm= boot parameter
 *   - Kernel >= 5.7
 *   - bpf_send_signal requires kernel >= 5.3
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
 * Minimal stubs for BPF CO-RE field relocation. Only the types and
 * fields we actually dereference are declared.
 *
 * These are independent from lsm_fs.c's stubs — each BPF program
 * is compiled as a separate compilation unit.
 * =================================================================== */

struct super_block {
    unsigned int s_dev;          /* device ID — globally disambiguates inodes */
} __attribute__((preserve_access_index));

struct inode {
    unsigned long i_ino;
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
 * struct linux_binprm — passed to security_bprm_check.
 * Contains the binary being exec'd. We read the inode from
 * binprm->file->f_inode->i_ino.
 */
struct linux_binprm {
    struct file *file;
} __attribute__((preserve_access_index));

/*
 * struct iattr — for inode_setattr hook.
 * Same fields as lsm_fs.c.
 */
struct iattr {
    unsigned int ia_valid;
    unsigned short ia_mode;
} __attribute__((preserve_access_index));

/* ia_valid flags */
#define ATTR_MODE  (1 << 0)

/* SUID/SGID bits */
#define S_ISUID    0004000
#define S_ISGID    0002000

/* ===================================================================
 * Map: proc_exec_policy — execution control policy
 *
 * Key:   struct proc_exec_key  (8 bytes — binary inode)
 * Value: struct proc_value     (4 bytes — action + flags)
 *
 * Go cross-ref: pkg/compiler/process.go  MapProcExecPolicy
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct proc_exec_key);
    __type(value, struct proc_value);
    __uint(max_entries, SENTINEL_MAX_PROC_EXEC_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} proc_exec_policy SEC(".maps");

/* ===================================================================
 * Map: proc_setattr_policy — setattr control policy
 *
 * Key:   struct proc_setattr_key  (8 bytes — target inode, 0=wildcard)
 * Value: struct proc_value        (4 bytes)
 *
 * Go cross-ref: pkg/compiler/process.go  MapProcSetattrPolicy
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct proc_setattr_key);
    __type(value, struct proc_value);
    __uint(max_entries, SENTINEL_MAX_PROC_SETATTR_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} proc_setattr_policy SEC(".maps");

/* ===================================================================
 * Map: proc_caps_policy — capability restriction policy
 *
 * Key:   struct proc_caps_key  (4 bytes — CAP_* number)
 * Value: struct proc_value     (4 bytes)
 *
 * Go cross-ref: pkg/compiler/process.go  MapProcCapsPolicy
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct proc_caps_key);
    __type(value, struct proc_value);
    __uint(max_entries, SENTINEL_MAX_PROC_CAPS_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} proc_caps_policy SEC(".maps");

/* ===================================================================
 * Map: rb_process — per-subsystem ring buffer
 *
 * Dedicated ring buffer for process events.
 *
 * Go cross-ref: pkg/ebpf/events.go  EventStreamer.Subscribe()
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, SENTINEL_RB_PROCESS_SIZE);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rb_process SEC(".maps");

/* ===================================================================
 * Map: drops_process — per-CPU drop counter
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct drop_counter);
    __uint(max_entries, 1);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} drops_process SEC(".maps");

/* ===================================================================
 * emit_proc_event — write a process event to the ring buffer.
 *
 * @ino:         binary or target file inode (0 if not applicable)
 * @cap:         capability number (0 if not a caps event)
 * @action:      SENTINEL_PROC_ACTION_* that was applied
 * @flags:       policy flags (for audit trail)
 * @hook:        SENTINEL_HOOK_BPRM_CHECK / _SETATTR / _CAPABLE
 * @event_type:  EVENT_* code
 * =================================================================== */

static __always_inline void
emit_proc_event(__u64 ino, __u16 cap, __u8 action, __u8 flags,
                __u8 hook, __u32 event_type)
{
    struct proc_event *e;

    e = bpf_ringbuf_reserve(&rb_process, sizeof(*e), 0);
    if (!e) {
        INCREMENT_DROP(&drops_process);
        return;
    }

    EMIT_HDR(&e->hdr, event_type);

    e->inode      = ino;
    e->capability = cap;
    e->action     = action;
    e->flags      = flags;
    e->hook       = hook;
    __builtin_memset(e->_pad, 0, sizeof(e->_pad));

    bpf_ringbuf_submit(e, 0);
}

/* ===================================================================
 * enforce_proc_action — common enforcement logic for process hooks.
 *
 * Same pattern as enforce_fs_action in lsm_fs.c:
 *   1. Check dry-run → always allow, always log
 *   2. Dispatch on action code
 *
 * @val:        policy map value
 * @ino:        inode (for event)
 * @cap:        capability number (for event, 0 if N/A)
 * @hook:       hook identifier
 * @event_type: primary event type code
 *
 * Returns: 0 (allow) or -EPERM (deny)
 * =================================================================== */

static __always_inline int
enforce_proc_action(struct proc_value *val, __u64 ino, __u16 cap,
                    __u8 hook, __u32 event_type)
{
    __u8 action = val->action;
    __u8 flags  = val->flags;

    /* ----- Dry-run: always allow, always log ------------------------ */

    if (flags & SENTINEL_FLAG_DRY_RUN) {
        emit_proc_event(ino, cap, action, flags, hook, event_type);
        return 0;
    }

    /* ----- Normal enforcement --------------------------------------- */

    switch (action) {
    case SENTINEL_PROC_ACTION_DENY:
        emit_proc_event(ino, cap, action, flags, hook, event_type);
        return -EPERM;

    case SENTINEL_PROC_ACTION_ALLOW:
        /* Explicit allowlist entry — no event, just allow.
         * Used for known-good binaries or capabilities that
         * should bypass all further checks. */
        return 0;

    case SENTINEL_PROC_ACTION_AUDIT:
        emit_proc_event(ino, cap, action, flags, hook, event_type);
        return 0;

    case SENTINEL_PROC_ACTION_KILL:
        emit_proc_event(ino, cap, action, flags, hook,
                        EVENT_PROCESS_KILLED);
        bpf_send_signal(SENTINEL_SIGKILL);
        return -EPERM;

     default:
         /* Unknown action — fail-closed, block on internal errors */
         emit_proc_event(ino, cap, SENTINEL_PROC_ACTION_DENY, flags, hook, event_type);
         return -EPERM;
     }
}

/* ===================================================================
 * Hook 1: security_bprm_check — execution control
 *
 * Called during execve() after the binary has been opened but before
 * it begins executing. This is the interception point for blocking
 * unauthorized binaries.
 *
 * LSM hook signature (kernel side):
 *   int security_bprm_check(struct linux_binprm *bprm)
 *
 * Lookup:
 *   bprm → file → f_inode → i_ino  →  proc_exec_policy map
 *
 * Performance:
 *   Fires on every execve(), which is infrequent compared to
 *   file_open (typically hundreds/sec vs millions/sec). A single
 *   hash lookup per exec is negligible.
 * =================================================================== */

SEC("lsm/bprm_check_security")
int BPF_PROG(sentinel_bprm_check, struct linux_binprm *bprm)
{
    struct proc_exec_key key = {};
    struct proc_value *val;
    __u64 ino;
    __u32 dev;

    /* Extract (dev, inode) tuple via CO-RE.
     *
     * Inode alone is not globally unique — an attacker can mount a
     * tmpfs and craft a file with the same inode number as an
     * allowlisted binary, bypassing the exec policy. Pairing with
     * the superblock device makes the key unambiguous across mounts.
     */
    ino = BPF_CORE_READ(bprm, file, f_inode, i_ino);
    if (ino == 0)
        return 0;
    dev = BPF_CORE_READ(bprm, file, f_inode, i_sb, s_dev);

    key.dev   = dev;
    key.inode = ino;
    val = bpf_map_lookup_elem(&proc_exec_policy, &key);
    if (!val)
        return 0;  /* No policy for this (dev, inode) — allow */

    return enforce_proc_action(val, ino, 0,
                               SENTINEL_HOOK_BPRM_CHECK,
                               EVENT_EXEC_BLOCKED);
}

/* ===================================================================
 * Hook 2: security_inode_setattr — process-side setattr control
 *
 * Complements lsm_fs.c's inode_setattr hook with process-specific
 * policy. Both hooks fire for the same kernel event; the LSM
 * framework chains them and returns the most restrictive result.
 *
 * This hook uses proc_setattr_policy (separate from fs_inode_policy)
 * so that filesystem and process subsystems can be independently
 * enabled/disabled based on kernel feature availability.
 *
 * Two-level lookup (same as lsm_fs.c):
 *   1. Exact inode match
 *   2. Wildcard (inode=0) — global setattr policy
 *
 * LSM hook signature (kernel 6.3+):
 *   int security_inode_setattr(struct mnt_idmap *idmap,
 *                              struct dentry *dentry, struct iattr *attr)
 * The leading mnt_idmap arg was added in 6.3; omitting it shifts all
 * arguments and makes dentry/attr point at the wrong objects.
 * =================================================================== */

struct mnt_idmap; /* opaque — never dereferenced, only occupies arg slot */

SEC("lsm/inode_setattr")
int BPF_PROG(sentinel_proc_setattr, struct mnt_idmap *idmap,
             struct dentry *dentry, struct iattr *attr)
{
    struct proc_setattr_key key = {};
    struct proc_value *val;
    __u64 ino;
    __u32 dev;
    unsigned int ia_valid;
    unsigned short new_mode;
    __u32 event_type;

    /* Extract (dev, inode) tuple */
    ino = BPF_CORE_READ(dentry, d_inode, i_ino);
    if (ino == 0)
        return 0;
    dev = BPF_CORE_READ(dentry, d_inode, i_sb, s_dev);

    /* Check for SUID/SGID modification to select event type */
    ia_valid = BPF_CORE_READ(attr, ia_valid);
    new_mode = BPF_CORE_READ(attr, ia_mode);

    event_type = EVENT_EXEC_BLOCKED;  /* default event type */

    if ((ia_valid & ATTR_MODE) && (new_mode & (S_ISUID | S_ISGID))) {
        event_type = EVENT_SUID_ATTEMPT;
    }

    /* ----- Level 1: exact (dev, inode) match ------------------------ */

    key.dev   = dev;
    key.inode = ino;
    val = bpf_map_lookup_elem(&proc_setattr_policy, &key);
    if (val)
        return enforce_proc_action(val, ino, 0,
                                   SENTINEL_HOOK_SETATTR, event_type);

    /* ----- Level 2: wildcard (dev=0, inode=0) ----------------------- */

    key.dev   = 0;
    key.inode = 0;
    val = bpf_map_lookup_elem(&proc_setattr_policy, &key);
    if (val)
        return enforce_proc_action(val, ino, 0,
                                   SENTINEL_HOOK_SETATTR, event_type);

    return 0;
}

/* ===================================================================
 * Hook 3: security_capable — capability restriction
 *
 * Called whenever the kernel checks whether a process has a specific
 * capability. This is the primary hook for preventing container
 * escapes and privilege escalation.
 *
 * LSM hook signature (kernel >= 5.8):
 *   int security_capable(const struct cred *cred,
 *                        struct user_namespace *ns,
 *                        int cap, unsigned int opts)
 *
 * LSM hook signature (kernel < 5.8):
 *   int security_capable(const struct cred *cred,
 *                        struct user_namespace *ns,
 *                        int cap)
 *
 * CO-RE handles the signature difference: we only read the `cap`
 * parameter, which is present in both versions. The cred and ns
 * arguments are passed through by the BPF_PROG macro but we
 * don't dereference them.
 *
 * Key threat scenarios:
 *   - CAP_SYS_ADMIN (21): namespace creation, mount, bpf(), etc.
 *     Blocking this prevents most container escape techniques
 *     including CVE-2022-0492 (cgroup escape via user namespace).
 *   - CAP_NET_ADMIN (12): network namespace manipulation, iptables.
 *     Blocking prevents network-level container escape.
 *   - CAP_SYS_PTRACE (19): process injection via ptrace.
 *     Blocking prevents debugger-based privilege escalation.
 *   - CAP_SETUID (7) / CAP_SETGID (6): UID/GID manipulation.
 *     Blocking prevents unauthorized privilege changes.
 *
 * Performance:
 *   security_capable is called frequently (every permission check),
 *   but the map is tiny (max 64 entries for known capabilities).
 *   A hash lookup in a 64-entry map is essentially constant-time.
 *
 * False positive risk:
 *   Blocking CAP_SYS_ADMIN system-wide will break legitimate
 *   operations (mounting filesystems, creating namespaces, etc.).
 *   Rules should be scoped carefully. The audit action exists for
 *   initial deployment to understand the blast radius.
 * =================================================================== */

SEC("lsm/capable")
int BPF_PROG(sentinel_capable, const void *cred, const void *ns,
             int cap, unsigned int opts)
{
    struct proc_caps_key key = {};
    struct proc_value *val;

    /* Capability number range check.
     * Linux defines CAP_LAST_CAP ≈ 40 (varies by kernel version).
     * Clamp to prevent out-of-bounds values from reaching the map.
     * Our map only contains entries for capabilities we explicitly
     * handle (7 known capabilities), so an unknown cap will simply
     * miss the lookup and be allowed. */
    if (cap < 0 || cap > 63)
        return 0;

    key.capability = (__u16)cap;
    key._pad       = 0;

    val = bpf_map_lookup_elem(&proc_caps_policy, &key);
    if (!val)
        return 0;  /* No policy for this capability — allow */

    return enforce_proc_action(val, 0, (__u16)cap,
                               SENTINEL_HOOK_CAPABLE,
                               EVENT_CAPABILITY_DENY);
}