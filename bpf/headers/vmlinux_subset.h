/* bpf/headers/vmlinux_subset.h
 *
 * Minimal kernel type stubs for BPF programs that DON'T use CO-RE.
 *
 * The LSM programs (lsm_fs.c, lsm_process.c) use CO-RE with
 * __attribute__((preserve_access_index)) and define their own
 * type stubs inline. They do NOT include this file.
 *
 * The XDP and TC programs (xdp_pipeline.c, tc_egress.c) use
 * standard kernel headers (linux/ip.h, linux/tcp.h, etc.) for
 * packet parsing. They also do NOT need this file.
 *
 * This file exists as a fallback for future programs that need
 * kernel types not covered by standard headers, and for use with
 * bpftool-generated vmlinux.h if full CO-RE is needed across
 * all programs.
 *
 * To generate a full vmlinux.h from the running kernel:
 *   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
 *
 * For CI builds against a specific kernel version:
 *   Download from https://github.com/aquasecurity/btfhub-archive
 */

#ifndef __VMLINUX_SUBSET_H__
#define __VMLINUX_SUBSET_H__

/* This file intentionally left minimal.
 *
 * Each BPF program defines its own CO-RE stubs for exactly the
 * types it needs. This avoids:
 *   1. Pulling in a 5MB vmlinux.h that slows compilation
 *   2. Version conflicts when different programs need different
 *      struct layouts
 *   3. Maintenance burden of keeping a subset in sync with
 *      upstream kernel changes
 *
 * If a future program needs types beyond what standard kernel
 * headers provide, add them here with preserve_access_index.
 */

#endif /* __VMLINUX_SUBSET_H__ */