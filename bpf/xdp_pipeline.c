/* bpf/xdp_pipeline.c
 *
 * XDP ingress pipeline — three-stage tail-call chain:
 *
 *   Stage 0: xdp_root         — parse packet, extract 5-tuple, tail-call →
 *   Stage 1: xdp_blocklist    — LPM-style policy lookup, drop/allow/audit →
 *   Stage 2: xdp_rate_limiter — per-source-IP fixed-window rate check
 *
 * Tail call indices in xdp_progs PROG_ARRAY:
 *   0 = xdp_root        (also the XDP entry point attached to the NIC)
 *   1 = xdp_blocklist
 *   2 = xdp_rate_limiter
 *
 * Tail call budget: 3 of 33 kernel max.
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include <linux/in.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "headers/sentinel.h"

char __license[] SEC("license") = "Dual MIT/GPL";

/* ===================================================================
 * Tail call stage indices — must match between map init and callers.
 * =================================================================== */

#define STAGE_ROOT          0
#define STAGE_BLOCKLIST     1
#define STAGE_RATE_LIMITER  2
#define STAGE_COUNT         3

/* ===================================================================
 * Map: net_ingress_v4 — IPv4 ingress policy (inner map of HASH_OF_MAPS)
 *
 * Key:   struct net_key_v4   (8 bytes)
 * Value: struct net_value    (12 bytes)
 *
 * For the 1:1 compiler, this is a plain HASH map. The atomic-swap
 * injector creates new inner maps and swaps them into an outer
 * HASH_OF_MAPS. The BPF program always sees a simple HASH.
 *
 * Go cross-ref: pkg/compiler/network.go  MapNetIngressV4
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct net_key_v4);
    __type(value, struct net_value);
    __uint(max_entries, SENTINEL_MAX_NET_V4_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} net_ingress_v4 SEC(".maps");

/* ===================================================================
 * Map: net_ingress_v6 — IPv6 ingress policy
 *
 * Key:   struct net_key_v6   (20 bytes)
 * Value: struct net_value    (12 bytes)
 *
 * Go cross-ref: pkg/compiler/network.go  MapNetIngressV6
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct net_key_v6);
    __type(value, struct net_value);
    __uint(max_entries, SENTINEL_MAX_NET_V6_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} net_ingress_v6 SEC(".maps");

/* ===================================================================
 * Map: xdp_rate_state — per-PREFIX rate limiter state (IPv4)
 *
 * Type:  BPF_MAP_TYPE_LPM_TRIE
 * Key:   struct ipv4_lpm_key  (8 bytes — {prefixlen, addr})
 * Value: struct rate_state    (16 bytes — window + counter)
 *
 * Per-prefix state instead of per-source. The previous design used
 * LRU_HASH keyed by source IP, which was vulnerable to spoofed-source
 * floods: an attacker rotating through 65K random source IPs in the
 * rule's prefix would churn the LRU and either (a) evict legitimate
 * users' burst budget, or (b) evict the attacker's own entries —
 * resetting their packet count to 1 on every hit and neutralising the
 * rate limiter entirely.
 *
 * With LPM_TRIE keyed by the RULE prefix, all packets from any source
 * inside that prefix share one rate counter. An attacker spoofing 254
 * sources in a /24 exhausts the budget in N packets (just like one
 * source would) — they don't get unlimited budget by rotating IPs.
 *
 * Trade-off: legitimate users sharing the same prefix as an attacker
 * are throttled along with them. For DDoS-style protection on
 * internet-facing rules this is the right semantic; for granular
 * per-host policy, write narrower rules (/32 prefixes).
 *
 * Entries are populated by the userspace compiler (one per rule with
 * a rate_limit). The XDP program only reads — no eviction churn.
 *
 * BPF_F_NO_PREALLOC is required for LPM_TRIE maps.
 * =================================================================== */

struct ipv4_lpm_key {
    __u32 prefixlen;            /* 0..32 */
    __be32 addr;                /* network byte order */
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct ipv4_lpm_key);
    __type(value, struct rate_state);
    __uint(max_entries, SENTINEL_MAX_RATE_STATE_ENTRIES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_rate_state SEC(".maps");

/* ===================================================================
 * Map: rb_network — ring buffer for network events
 *
 * Shared between xdp_pipeline.c and tc_egress.c (pinned by name).
 * Userspace reads via EventStreamer.Subscribe(SubsystemNetwork).
 *
 * Go cross-ref: pkg/ebpf/events.go  EventStreamer
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, SENTINEL_RB_NETWORK_SIZE);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rb_network SEC(".maps");

/* ===================================================================
 * Map: drops_network — per-CPU drop counter
 *
 * Single-element PERCPU_ARRAY. Incremented when bpf_ringbuf_reserve
 * returns NULL. Userspace sums across CPUs.
 *
 * Go cross-ref: pkg/ebpf/events.go  EventStreamer.DroppedCount()
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct drop_counter);
    __uint(max_entries, 1);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} drops_network SEC(".maps");

/* ===================================================================
 * Map: net_runtime_blocklist — IPv4 sources blocked by auto-remediation
 *
 * Written exclusively by userspace (manager.Remediator). The kernel
 * only reads it. Distinct from net_ingress_v4 to keep ephemeral runtime
 * remediations separate from declarative YAML policy — the reconciler
 * manages net_ingress_v4, the remediator manages net_runtime_blocklist,
 * and they never collide.
 *
 * Key:   __be32   (source IPv4, network byte order)
 * Value: __u8     (marker — presence is the signal, value is unused)
 *
 * Map type is LRU_HASH so the kernel evicts the least-recently-used
 * entry when the table is full. A plain HASH would start returning
 * E2BIG on Put once SENTINEL_MAX_RUNTIME_BLOCKLIST entries were
 * reached, freezing the blocklist and letting new attackers slip
 * through. With LRU semantics, the most active blocks survive
 * (every kernel lookup counts as a use) and stale entries fall off
 * naturally.
 *
 * Go cross-ref: pkg/manager/remediator_impl.go  executeAction(ActionBlockSource)
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __be32);
    __type(value, __u8);
    __uint(max_entries, SENTINEL_MAX_RUNTIME_BLOCKLIST);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} net_runtime_blocklist SEC(".maps");

/* ===================================================================
 * Map: xdp_progs — tail call program array
 *
 * PROG_ARRAY used to chain the three XDP pipeline stages.
 * Populated at load time by the ProgramManager:
 *   index 0 → xdp_root
 *   index 1 → xdp_blocklist
 *   index 2 → xdp_rate_limiter
 *
 * Go cross-ref: pkg/ebpf/program.go  ProgramInfo.TailCallIndex
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, STAGE_COUNT);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_progs SEC(".maps");

/* ===================================================================
 * Metadata: passed between tail-call stages via XDP metadata area.
 *
 * XDP programs can use the region [xdp_md->data_meta, xdp_md->data)
 * to pass parsed state between tail-call stages, avoiding redundant
 * re-parsing. bpf_xdp_adjust_meta() reserves this space in stage 0.
 *
 * Layout:
 *   [0:4]   src_addr4    — source IPv4 (0 if v6)
 *   [4:20]  src_addr6    — source IPv6 (zeroed if v4)
 *   [20:22] dst_port     — destination port, host byte order
 *   [22]    protocol     — IPPROTO_*
 *   [23]    is_v6        — 0 = IPv4, 1 = IPv6
 *
 * Total: 24 bytes
 * =================================================================== */

struct xdp_meta {
    __be32 src_addr4;              /* [0:4]   0 if IPv6              */
    __u8   src_addr6[16];          /* [4:20]  zeroed if IPv4         */
    __be16 dst_port;               /* [20:22] network byte order     */
    __u8   protocol;               /* [22]    IPPROTO_*              */
    __u8   is_v6;                  /* [23]    0=v4, 1=v6             */
};

_Static_assert(sizeof(struct xdp_meta) == 24,
    "xdp_meta must be 24 bytes for metadata area");

#include "headers/parser.h"

#if 0
/* ===================================================================
 * Packet parsing helpers — MOVED to bpf/headers/parser.h.
 *
 * The original parser definitions lived here. They have been extracted
 * to a shared header so xdp_pipeline.c and tc_egress.c consume the same
 * implementation. The historical block is wrapped in #if 0 below to
 * preserve diff context for one cycle; it will be removed in a
 * follow-up. Do not modify — edit parser.h instead.
 * =================================================================== */

/* ===================================================================
 * Packet parsing helpers
 *
 * All parsers follow the same pattern:
 *   1. Check that (cursor + header_size) <= data_end
 *   2. If bounds check fails, return -1 (caller drops or passes)
 *   3. If bounds check passes, advance cursor past the header
 *   4. Return 0 and populate output parameters
 *
 * The BPF verifier requires explicit bounds checks before any
 * pointer dereference. Every access pattern here has been designed
 * to satisfy the verifier's static analysis.
 *
 * No loops, no variable-length parsing (IP options are skipped by
 * using ihl*4 with a bounded range). This keeps the verifier happy
 * and the instruction count predictable.
 * =================================================================== */

/* -------------------------------------------------------------------
 * parse_ethhdr — parse Ethernet header, return EtherType
 *
 * @data:     pointer to current parse position (updated on success)
 * @data_end: pointer to end of packet
 * @ethhdr:   output — pointer to the Ethernet header (set on success)
 *
 * Returns: EtherType in host byte order on success, -1 on failure.
 *
 * Handles:
 *   - ETH_P_IP   (0x0800) — IPv4
 *   - ETH_P_IPV6 (0x86DD) — IPv6
 *   - ETH_P_8021Q / ETH_P_8021AD — single VLAN tag (strips it,
 *     returns inner EtherType). Double-tagged packets are not
 *     supported — they'll fail the second parse.
 * ------------------------------------------------------------------- */

static __always_inline int
parse_ethhdr(void **data, void *data_end, struct ethhdr **eth_out)
{
    struct ethhdr *eth = *data;
    __u16 eth_type;

    if ((void *)(eth + 1) > data_end)
        return -1;

    eth_type = bpf_ntohs(eth->h_proto);
    *data = (void *)(eth + 1);
    *eth_out = eth;

    /* Handle single VLAN tag (802.1Q / 802.1AD) */
    if (eth_type == ETH_P_8021Q || eth_type == ETH_P_8021AD) {
        struct {
            __be16 tci;
            __be16 inner_proto;
        } *vlan = *data;

        if ((void *)(vlan + 1) > data_end)
            return -1;

        eth_type = bpf_ntohs(vlan->inner_proto);
        *data = (void *)(vlan + 1);
    }

    return eth_type;
}

/* -------------------------------------------------------------------
 * parse_iphdr — parse IPv4 header
 *
 * @data:     pointer to current parse position (updated on success)
 * @data_end: pointer to end of packet
 * @iph_out:  output — pointer to the IPv4 header
 *
 * Returns: 0 on success, -1 on failure.
 *
 * Handles variable-length IPv4 headers (IHL field). The cursor is
 * advanced by ihl*4 bytes, skipping any IP options. The verifier
 * requires us to bound-check ihl before using it as an offset.
 * ------------------------------------------------------------------- */

static __always_inline int
parse_iphdr(void **data, void *data_end, struct iphdr **iph_out)
{
    struct iphdr *iph = *data;
    __u32 hdr_len;

    /* Minimum IPv4 header: 20 bytes */
    if ((void *)(iph + 1) > data_end)
        return -1;

    /* IHL is the header length in 32-bit words. Valid range: 5–15.
     * Clamp to prevent the verifier from complaining about
     * unbounded pointer arithmetic. */
    hdr_len = iph->ihl;
    if (hdr_len < 5)
        return -1;
    if (hdr_len > 15)
        hdr_len = 15;

    hdr_len *= 4; /* Convert to bytes: 20–60 */

    if ((void *)iph + hdr_len > data_end)
        return -1;

    *iph_out = iph;
    *data = (void *)iph + hdr_len;

    return 0;
}

/* -------------------------------------------------------------------
 * iphdr_is_fragment — true if this IPv4 packet is a fragment.
 *
 * The frag_off field carries two flags (MF, DF) in the top 3 bits and
 * a 13-bit fragment offset in the low bits. A packet is a fragment if
 * EITHER:
 *   - MF (More Fragments) is set, OR
 *   - the fragment offset is non-zero (it's a trailing fragment)
 *
 * Why drop fragments: only the first fragment contains the L4 (TCP/UDP)
 * header, so trailing fragments have port=0 and bypass any port-specific
 * policy. The kernel's defragmentation happens later in the stack; an
 * XDP_DROP here doesn't affect ordinary clients (servers handle one full
 * SYN/ACK at the socket layer) but blocks the fragmentation evasion
 * bypass. The DF (Don't Fragment) bit alone is not a fragment indicator.
 * ------------------------------------------------------------------- */

#define IP_FRAG_MF_BIT     0x2000  /* More Fragments flag */
#define IP_FRAG_OFFSET_MASK 0x1FFF /* low 13 bits = fragment offset / 8 */

static __always_inline int
iphdr_is_fragment(struct iphdr *iph)
{
    __u16 frag_off = bpf_ntohs(iph->frag_off);
    return (frag_off & (IP_FRAG_MF_BIT | IP_FRAG_OFFSET_MASK)) != 0;
}

/* -------------------------------------------------------------------
 * parse_ipv6hdr — parse IPv6 header (fixed 40 bytes, no extensions)
 *
 * @data:      pointer to current parse position (updated on success)
 * @data_end:  pointer to end of packet
 * @ip6h_out:  output — pointer to the IPv6 header
 *
 * Returns: 0 on success, -1 on failure.
 *
 * Limitation: does NOT chase extension headers. If the Next Header
 * field is not TCP/UDP/ICMP, the L4 parse will see a protocol it
 * doesn't recognise and treat it as "any". This is acceptable
 * because:
 *   1. Extension headers are uncommon in real traffic
 *   2. The policy still matches on IP prefix even if L4 doesn't parse
 *   3. Chasing extension headers in BPF requires bounded loops
 *      (kernel 5.3+) and significantly increases verifier complexity
 * ------------------------------------------------------------------- */

static __always_inline int
parse_ipv6hdr(void **data, void *data_end, struct ipv6hdr **ip6h_out)
{
    struct ipv6hdr *ip6h = *data;

    if ((void *)(ip6h + 1) > data_end)
        return -1;

    *ip6h_out = ip6h;
    *data = (void *)(ip6h + 1);

    return 0;
}

/* -------------------------------------------------------------------
 * chase_ipv6_exthdrs — walk IPv6 extension headers to the L4 protocol.
 *
 * @cursor:   in/out — pointer that starts at the byte after the fixed
 *            IPv6 header; advanced past every ext header consumed
 * @data_end: end of packet bounds
 * @proto:    in/out — initially the IPv6 nexthdr field; updated to the
 *            final transport-layer protocol number
 *
 * Returns:
 *    0 on success (proto is now TCP/UDP/ICMPv6/SCTP/unknown-but-no-more-exts)
 *   -1 on bounds-check failure (packet too short)
 *   -2 on non-first IPv6 fragment (caller MUST XDP_DROP — no L4 header)
 *
 * Without this chaser an attacker prepends a Destination Options header
 * (proto 60) before TCP. parse_l4 then sees proto=60, returns port=0,
 * and every port-specific block rule is bypassed. The kernel handles
 * extension headers in the network stack for ordinary traffic — this
 * just makes the XDP/TC layer see what the kernel will see.
 *
 * Loop is bounded to 8 iterations to satisfy the verifier and to
 * limit work on adversarial packets (more headers than that is
 * almost certainly malicious).
 * ------------------------------------------------------------------- */

#ifndef IPPROTO_HOPOPTS
#define IPPROTO_HOPOPTS   0    /* IPv6 Hop-by-Hop options */
#endif
#ifndef IPPROTO_ROUTING
#define IPPROTO_ROUTING  43    /* IPv6 Routing header */
#endif
#ifndef IPPROTO_FRAGMENT
#define IPPROTO_FRAGMENT 44    /* IPv6 Fragment header */
#endif
#ifndef IPPROTO_DSTOPTS
#define IPPROTO_DSTOPTS  60    /* IPv6 Destination options */
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6   58
#endif
#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP    132
#endif

struct ipv6_ext_hdr {
    __u8  nexthdr;
    __u8  hdrextlen;  /* in 8-byte units, NOT including first 8 bytes */
};

struct ipv6_frag_hdr {
    __u8  nexthdr;
    __u8  reserved;
    __be16 frag_off;  /* high 13 bits = offset/8, low 3 = flags */
    __be32 id;
};

static __always_inline int
chase_ipv6_exthdrs(void **cursor, void *data_end, __u8 *proto)
{
    void *c = *cursor;
    __u8 nh = *proto;

    #pragma unroll
    for (int i = 0; i < 8; i++) {
        switch (nh) {
        case IPPROTO_TCP:
        case IPPROTO_UDP:
        case IPPROTO_ICMPV6:
        case IPPROTO_SCTP:
            *cursor = c;
            *proto = nh;
            return 0;

        case IPPROTO_HOPOPTS:
        case IPPROTO_ROUTING:
        case IPPROTO_DSTOPTS: {
            struct ipv6_ext_hdr *opt = c;
            if ((void *)(opt + 1) > data_end)
                return -1;
            __u32 ext_len = ((__u32)opt->hdrextlen + 1) * 8;
            if (ext_len > 256)
                ext_len = 256; /* verifier-friendly clamp */
            if (c + ext_len > data_end)
                return -1;
            nh = opt->nexthdr;
            c += ext_len;
            break;
        }

        case IPPROTO_FRAGMENT: {
            struct ipv6_frag_hdr *frag = c;
            if ((void *)(frag + 1) > data_end)
                return -1;
            /* Non-first fragment (offset != 0) has no L4 header.
             * Drop it to close the IPv4-style fragmentation bypass. */
            __u16 fo = bpf_ntohs(frag->frag_off);
            if ((fo >> 3) != 0)
                return -2;
            nh = frag->nexthdr;
            c = (void *)(frag + 1);
            break;
        }

        default:
            /* Unknown header — let parse_l4 see the value and treat
             * as "any". Don't bypass — the IP prefix policy still
             * applies even without ports. */
            *cursor = c;
            *proto = nh;
            return 0;
        }
    }
    /* More than 8 extension headers — very likely malicious. Pass
     * what we have; parse_l4 will most likely fail and the packet
     * is treated as protocol=any/port=0, which still hits prefix
     * policy if configured. */
    *cursor = c;
    *proto = nh;
    return 0;
}

/* -------------------------------------------------------------------
 * L4 parse result — extracted from TCP/UDP/ICMP headers.
 * ------------------------------------------------------------------- */

struct l4_info {
    __be16 src_port;   /* 0 for ICMP and unknown protocols */
    __be16 dst_port;   /* 0 for ICMP and unknown protocols */
    __u8   protocol;   /* IPPROTO_TCP, _UDP, _ICMP, or raw value */
};

/* -------------------------------------------------------------------
 * parse_l4 — parse transport-layer header for port extraction
 *
 * @data:     pointer to current parse position (NOT advanced — L4
 *            payload is not consumed, only ports are extracted)
 * @data_end: pointer to end of packet
 * @proto:    IP protocol number from the IP header
 * @info:     output — extracted L4 information
 *
 * Returns: 0 on success, -1 on failure.
 *
 * For TCP and UDP: extracts source and destination ports.
 * For ICMP: ports are set to 0 (ICMP doesn't have ports).
 * For unknown protocols: ports are 0, protocol is passed through.
 * ------------------------------------------------------------------- */

static __always_inline int
parse_l4(void *data, void *data_end, __u8 proto, struct l4_info *info)
{
    info->protocol = proto;
    info->src_port = 0;
    info->dst_port = 0;

    switch (proto) {
    case IPPROTO_TCP: {
        struct tcphdr *tcp = data;

        if ((void *)(tcp + 1) > data_end)
            return -1;

        info->src_port = tcp->source;
        info->dst_port = tcp->dest;
        break;
    }
    case IPPROTO_UDP: {
        struct udphdr *udp = data;

        if ((void *)(udp + 1) > data_end)
            return -1;

        info->src_port = udp->source;
        info->dst_port = udp->dest;
        break;
    }
    case IPPROTO_ICMP: {
        /* ICMP has no ports. Verify the header is present
         * so we know it's a valid ICMP packet, but don't
         * extract any fields beyond the protocol number. */
        struct icmphdr *icmp = data;

        if ((void *)(icmp + 1) > data_end)
            return -1;

        /* ports stay 0 */
        break;
    }
    default:
        /* Unknown L4 protocol — allow lookup by IP prefix only.
         * Ports stay 0, protocol is passed through for matching
         * against SENTINEL_PROTO_ANY rules. */
        break;
    }

    return 0;
}

#endif /* end of #if 0 historical block */

/* -------------------------------------------------------------------
 * write_meta — store parsed packet metadata for tail-call stages.
 *
 * Calls bpf_xdp_adjust_meta() to create a metadata area before
 * the packet data, then writes the parsed 5-tuple into it.
 *
 * @ctx:  XDP context
 * @meta: populated metadata to write
 *
 * Returns: 0 on success, -1 on failure.
 *
 * Failure causes:
 *   - Kernel doesn't support XDP metadata (pre-4.15)
 *   - Driver doesn't support bpf_xdp_adjust_meta
 *
 * On failure, the caller falls back to re-parsing in later stages.
 * ------------------------------------------------------------------- */

static __always_inline int
write_meta(struct xdp_md *ctx, struct xdp_meta *meta)
{
    int ret;

    ret = bpf_xdp_adjust_meta(ctx, -(int)sizeof(struct xdp_meta));
    if (ret < 0)
        return -1;

    /* After adjust_meta, data_meta points to the new space */
    void *data_meta = (void *)(long)ctx->data_meta;
    void *data      = (void *)(long)ctx->data;

    /* Verifier bounds check */
    if (data_meta + sizeof(struct xdp_meta) > data)
        return -1;

    /* Copy parsed metadata */
    __builtin_memcpy(data_meta, meta, sizeof(struct xdp_meta));

    return 0;
}

/* -------------------------------------------------------------------
 * read_meta — retrieve parsed metadata in tail-call stages.
 *
 * @ctx:  XDP context
 * @meta: output — populated from the metadata area
 *
 * Returns: 0 on success, -1 if metadata is not available.
 * ------------------------------------------------------------------- */

static __always_inline int
read_meta(struct xdp_md *ctx, struct xdp_meta *meta)
{
    void *data_meta = (void *)(long)ctx->data_meta;
    void *data      = (void *)(long)ctx->data;

    if (data_meta + sizeof(struct xdp_meta) > data)
        return -1;

    __builtin_memcpy(meta, data_meta, sizeof(struct xdp_meta));

    return 0;
}
/* ===================================================================
 * Stage 0: xdp_root — packet parser and tail-call dispatcher
 *
 * This is the XDP entry point attached to the NIC. It:
 *   1. Parses Ethernet → IP → L4 headers
 *   2. Extracts the 5-tuple (src IP, dst IP, src port, dst port, proto)
 *   3. Stores parsed metadata for downstream stages
 *   4. Tail-calls into Stage 1 (blocklist lookup)
 *
 * If parsing fails at any point, the packet is passed through.
 * Rationale: a malformed packet that can't be parsed can't match
 * any policy rule, and dropping unparseable traffic would create
 * false positives. The kernel's own network stack will handle or
 * discard malformed packets appropriately.
 *
 * If the tail call fails (prog array slot empty or kernel limit),
 * the packet is also passed. This fail-open design ensures that
 * a misconfigured pipeline never silently drops legitimate traffic.
 *
 * Tail call budget: stage 0 is the root, consumes slot 0 in
 * xdp_progs. It always tail-calls to slot 1 (blocklist).
 * =================================================================== */

SEC("xdp")
int xdp_root(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    void *cursor   = data;

    struct ethhdr  *eth;
    struct iphdr   *iph;
    struct ipv6hdr *ip6h;
    struct l4_info  l4 = {};
    struct xdp_meta meta = {};

    int eth_type;
    int ret;

    /* ----- Layer 2: Ethernet ---------------------------------------- */

    eth_type = parse_ethhdr(&cursor, data_end, &eth);
    if (eth_type < 0)
        return XDP_PASS;

    /* ----- Layer 3: IP ---------------------------------------------- */

    switch (eth_type) {
    case ETH_P_IP: {
        ret = parse_iphdr(&cursor, data_end, &iph);
        if (ret < 0)
            return XDP_PASS;

        /* Drop fragments — only the first fragment carries the L4
         * header. Without this check a trailing fragment with port=0
         * would bypass any port-specific block rule. */
        if (iphdr_is_fragment(iph))
            return XDP_DROP;

        /* Parse L4 before populating meta — we need protocol + ports */
        ret = parse_l4(cursor, data_end, iph->protocol, &l4);
        if (ret < 0) {
            /* L4 parse failure: still have IP info.
             * Populate meta with what we have — blocklist can still
             * match on IP prefix with protocol=any, port=0. */
            l4.protocol = iph->protocol;
            /* ports stay 0 */
        }

        /* Populate metadata for downstream stages */
        meta.src_addr4 = iph->saddr;       /* network byte order    */
        meta.dst_port  = l4.dst_port;       /* network byte order    */
        meta.protocol  = l4.protocol;
        meta.is_v6     = 0;
        /* meta.src_addr6 stays zeroed (it's IPv4) */

        /* Runtime blocklist (auto-remediation) — short-circuit before
         * any tail-call work. If the source IP is in the map, drop
         * immediately. The remediator populates this map from userspace
         * in response to rate-limit / port-scan events. */
        {
            __u8 *blocked = bpf_map_lookup_elem(&net_runtime_blocklist, &meta.src_addr4);
            if (blocked)
                return XDP_DROP;
        }

        break;
    }
    case ETH_P_IPV6: {
        ret = parse_ipv6hdr(&cursor, data_end, &ip6h);
        if (ret < 0)
            return XDP_PASS;

        /* Walk extension headers to the real L4 protocol. Without
         * this, an attacker prepends a Destination Options header
         * and the L4 parse sees proto=60 (unknown) → port=0 →
         * port-specific rules bypassed. */
        __u8 l4_proto = ip6h->nexthdr;
        int chase = chase_ipv6_exthdrs(&cursor, data_end, &l4_proto);
        if (chase == -2)
            return XDP_DROP; /* non-first IPv6 fragment, no L4 */
        if (chase < 0)
            return XDP_PASS; /* malformed ext headers */

        ret = parse_l4(cursor, data_end, l4_proto, &l4);
        if (ret < 0) {
            l4.protocol = l4_proto;
        }

        /* Populate metadata */
        meta.dst_port = l4.dst_port;
        meta.protocol = l4.protocol;
        meta.is_v6    = 1;
        /* meta.src_addr4 stays 0 (it's IPv6) */
        __builtin_memcpy(meta.src_addr6, &ip6h->saddr, 16);

        break;
    }
    default:
        /* Not IPv4 or IPv6 — ARP, LLDP, etc.
         * No policy applies. Pass through. */
        return XDP_PASS;
    }

    /* ----- Store metadata for tail-call stages ---------------------- */

    /* write_meta failure is non-fatal — downstream stages will
     * fall back to re-parsing the packet. This handles drivers
     * that don't support bpf_xdp_adjust_meta(). */
    write_meta(ctx, &meta);

    /* ----- Tail call to Stage 1: blocklist -------------------------- */

    bpf_tail_call(ctx, &xdp_progs, STAGE_BLOCKLIST);

    /* If tail call fails, pass the packet.
     *
     * Possible reasons:
     *   - STAGE_BLOCKLIST slot not populated (program not loaded yet)
     *   - Tail call depth exceeded (should never happen — we're at depth 0)
     *   - Kernel bug or resource exhaustion
     *
     * Fail-open: never drop traffic due to infrastructure failure. */
    return XDP_PASS;
}
/* ===================================================================
 * Stage 1: xdp_blocklist — policy lookup and action dispatch
 *
 * Receives control from Stage 0 via tail call. Reads parsed metadata
 * from the XDP metadata area (or re-parses if metadata is unavailable).
 *
 * Performs a longest-prefix-match style lookup against the ingress
 * policy map. Since we use HASH maps (not LPM_TRIE), LPM is
 * implemented manually by trying decreasing prefix lengths:
 *
 *   IPv4: /32, /24, /16, /8, /0   (5 lookups worst case)
 *   IPv6: /128, /64, /48, /32, /0 (5 lookups worst case)
 *
 * For each prefix length, three lookups are attempted:
 *   1. Exact match:   (prefix, protocol, port)
 *   2. Port wildcard: (prefix, protocol, 0)
 *   3. Full wildcard: (prefix, any, 0)
 *
 * Total worst case: 5 prefixes × 3 specificity levels = 15 lookups.
 * This is acceptable because hash lookups are O(1) and the entire
 * sequence completes in ~500ns on modern hardware.
 *
 * On match: dispatch based on action code (drop/allow/audit).
 * On no match: tail call to Stage 2 (rate limiter).
 * On tail call failure: XDP_PASS (fail-open).
 * =================================================================== */

/* -------------------------------------------------------------------
 * IPv4 prefix lengths to try, most-specific first.
 * /32 = exact host, /0 = default policy (match everything).
 * ------------------------------------------------------------------- */

static const __u8 v4_prefix_lengths[] = { 32, 24, 16, 8, 0 };
#define V4_PREFIX_COUNT 5

/* -------------------------------------------------------------------
 * IPv6 prefix lengths to try, most-specific first.
 * /128 = exact host, /0 = default policy.
 * Common boundaries: /128 (host), /64 (subnet), /48 (site),
 * /32 (ISP allocation), /0 (default).
 * ------------------------------------------------------------------- */

static const __u8 v6_prefix_lengths[] = { 128, 64, 48, 32, 0 };
#define V6_PREFIX_COUNT 5

/* -------------------------------------------------------------------
 * mask_v4 — apply a prefix length mask to an IPv4 address.
 *
 * @addr:       IPv4 address in network byte order
 * @prefix_len: number of significant bits (0–32)
 *
 * Returns: masked address in network byte order.
 *
 * Example: mask_v4(10.0.0.5, 8) → 10.0.0.0
 *
 * The mask is computed in host byte order, then the address is
 * converted to host, masked, and converted back to network.
 * ------------------------------------------------------------------- */

static __always_inline __be32
mask_v4(__be32 addr, __u8 prefix_len)
{
    __u32 host_addr;
    __u32 mask;

    if (prefix_len == 0)
        return 0;
    if (prefix_len >= 32)
        return addr;

    host_addr = bpf_ntohl(addr);
    mask = ~((__u32)0) << (32 - prefix_len);
    return bpf_htonl(host_addr & mask);
}

/* -------------------------------------------------------------------
 * mask_v6 — apply a prefix length mask to an IPv6 address.
 *
 * @addr:       pointer to 16-byte IPv6 address (network byte order)
 * @prefix_len: number of significant bits (0–128)
 * @out:        pointer to 16-byte output (masked address)
 *
 * Zeroes out bits beyond prefix_len. Works byte-by-byte to avoid
 * 64-bit unaligned issues on some architectures.
 * ------------------------------------------------------------------- */

static __always_inline void
mask_v6(const __u8 *addr, __u8 prefix_len, __u8 *out)
{
    __u8 full_bytes;
    __u8 remainder;
    int i;

    if (prefix_len >= 128) {
        __builtin_memcpy(out, addr, 16);
        return;
    }

    if (prefix_len == 0) {
        __builtin_memset(out, 0, 16);
        return;
    }

    full_bytes = prefix_len / 8;
    remainder  = prefix_len % 8;

    /* Copy fully-covered bytes */
    #pragma unroll
    for (i = 0; i < 16; i++) {
        if (i < full_bytes)
            out[i] = addr[i];
        else if (i == full_bytes && remainder > 0)
            out[i] = addr[i] & (0xFF << (8 - remainder));
        else
            out[i] = 0;
    }
}

/* -------------------------------------------------------------------
 * emit_net_event — write a network event to the ring buffer.
 *
 * @meta:   parsed packet metadata
 * @action: action code that was applied
 * @val:    matched policy value (for rate limit info), may be NULL
 * @event_type: EVENT_* code
 *
 * If the ring buffer is full, increments the drop counter and
 * returns silently. Ring buffer overflow is expected under DDoS
 * and must not affect packet processing latency.
 * ------------------------------------------------------------------- */

static __always_inline void
emit_net_event(struct xdp_meta *meta, __u8 action,
               struct net_value *val, __u32 event_type)
{
    struct net_event *e;

    e = bpf_ringbuf_reserve(&rb_network, sizeof(*e), 0);
    if (!e) {
        INCREMENT_DROP(&drops_network);
        return;
    }

    EMIT_HDR_NETPKT(&e->hdr, event_type);

    /* Source address */
    e->src_addr4 = meta->src_addr4;
    __builtin_memcpy(e->src_addr6, meta->src_addr6, 16);

    /* Destination address: not available in metadata (would need
     * re-parsing). Set to 0 — userspace can correlate via conntrack
     * if needed. Future optimisation: extend xdp_meta with dst. */
    e->dst_addr4 = 0;
    __builtin_memset(e->dst_addr6, 0, 16);

    e->src_port  = 0;  /* Not tracked in current metadata */
    e->dst_port  = meta->dst_port;
    e->protocol  = meta->protocol;
    e->action    = action;
    e->direction = SENTINEL_DIR_INGRESS;
    e->_pad      = 0;

    if (val) {
        e->pps_current = 0;   /* Filled by rate limiter stage */
        e->pps_limit   = val->pps_limit;
    } else {
        e->pps_current = 0;
        e->pps_limit   = 0;
    }

    bpf_ringbuf_submit(e, 0);
}

/* -------------------------------------------------------------------
 * lookup_v4 — longest-prefix-match lookup in the IPv4 policy map.
 *
 * Tries each prefix length from most-specific (/32) to least (/0).
 * For each prefix, tries three specificity levels:
 *   1. (masked_addr, prefix_len, protocol, port)   — exact
 *   2. (masked_addr, prefix_len, protocol, 0)      — any port
 *   3. (masked_addr, prefix_len, PROTO_ANY, 0)     — any proto+port
 *
 * Returns: pointer to matched net_value, or NULL.
 * ------------------------------------------------------------------- */

static __always_inline struct net_value *
lookup_v4(__be32 src_addr, __u8 protocol, __be16 dst_port)
{
    struct net_key_v4 key = {};
    struct net_value *val;

    #pragma unroll
    for (int i = 0; i < V4_PREFIX_COUNT; i++) {
        __u8 plen = v4_prefix_lengths[i];
        __be32 masked = mask_v4(src_addr, plen);

        key.addr       = masked;
        key.prefix_len = plen;

        /* Try 1: exact (protocol, port) */
        key.protocol = protocol;
        key.port     = dst_port;
        val = bpf_map_lookup_elem(&net_ingress_v4, &key);
        if (val)
            return val;

        /* Try 2: port wildcard */
        if (dst_port != 0) {
            key.port = 0;
            val = bpf_map_lookup_elem(&net_ingress_v4, &key);
            if (val)
                return val;
        }

        /* Try 3: full wildcard (any protocol, any port) */
        if (protocol != SENTINEL_PROTO_ANY) {
            key.protocol = SENTINEL_PROTO_ANY;
            key.port     = 0;
            val = bpf_map_lookup_elem(&net_ingress_v4, &key);
            if (val)
                return val;
        }
    }

    return NULL;
}

/* -------------------------------------------------------------------
 * lookup_v6 — longest-prefix-match lookup in the IPv6 policy map.
 *
 * Same logic as lookup_v4 but with 16-byte addresses and different
 * prefix length boundaries.
 * ------------------------------------------------------------------- */

static __always_inline struct net_value *
lookup_v6(const __u8 *src_addr, __u8 protocol, __be16 dst_port)
{
    struct net_key_v6 key = {};
    struct net_value *val;

    #pragma unroll
    for (int i = 0; i < V6_PREFIX_COUNT; i++) {
        __u8 plen = v6_prefix_lengths[i];
        mask_v6(src_addr, plen, key.addr);
        key.prefix_len = plen;

        /* Try 1: exact */
        key.protocol = protocol;
        key.port     = dst_port;
        val = bpf_map_lookup_elem(&net_ingress_v6, &key);
        if (val)
            return val;

        /* Try 2: port wildcard */
        if (dst_port != 0) {
            key.port = 0;
            val = bpf_map_lookup_elem(&net_ingress_v6, &key);
            if (val)
                return val;
        }

        /* Try 3: full wildcard */
        if (protocol != SENTINEL_PROTO_ANY) {
            key.protocol = SENTINEL_PROTO_ANY;
            key.port     = 0;
            val = bpf_map_lookup_elem(&net_ingress_v6, &key);
            if (val)
                return val;
        }
    }

    return NULL;
}

/* -------------------------------------------------------------------
 * re_parse_meta — fallback re-parse when metadata area is unavailable.
 *
 * Duplicates the parsing logic from xdp_root to populate an
 * xdp_meta struct. Used when write_meta() failed in stage 0
 * (driver doesn't support bpf_xdp_adjust_meta).
 * ------------------------------------------------------------------- */

static __always_inline int
re_parse_meta(struct xdp_md *ctx, struct xdp_meta *meta)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    void *cursor   = data;

    struct ethhdr  *eth;
    struct iphdr   *iph;
    struct ipv6hdr *ip6h;
    struct l4_info  l4 = {};
    int eth_type, ret;

    __builtin_memset(meta, 0, sizeof(*meta));

    eth_type = parse_ethhdr(&cursor, data_end, &eth);
    if (eth_type < 0)
        return -1;

    switch (eth_type) {
    case ETH_P_IP:
        ret = parse_iphdr(&cursor, data_end, &iph);
        if (ret < 0)
            return -1;

        parse_l4(cursor, data_end, iph->protocol, &l4);

        meta->src_addr4 = iph->saddr;
        meta->dst_port  = l4.dst_port;
        meta->protocol  = l4.protocol;
        meta->is_v6     = 0;
        break;

    case ETH_P_IPV6:
        ret = parse_ipv6hdr(&cursor, data_end, &ip6h);
        if (ret < 0)
            return -1;

        parse_l4(cursor, data_end, ip6h->nexthdr, &l4);

        meta->dst_port = l4.dst_port;
        meta->protocol = l4.protocol;
        meta->is_v6    = 1;
        __builtin_memcpy(meta->src_addr6, &ip6h->saddr, 16);
        break;

    default:
        return -1;
    }

    return 0;
}

/* ===================================================================
 * Stage 1 entry point: xdp_blocklist
 * =================================================================== */

SEC("xdp")
int xdp_blocklist(struct xdp_md *ctx)
{
    struct xdp_meta meta = {};
    struct net_value *val;

    /* ----- Retrieve parsed metadata --------------------------------- */

    if (read_meta(ctx, &meta) < 0) {
        /* Metadata area not available — re-parse the packet.
         * This happens when the NIC driver doesn't support
         * bpf_xdp_adjust_meta or when stage 0 failed to write. */
        if (re_parse_meta(ctx, &meta) < 0)
            return XDP_PASS;
    }

    /* ----- Policy lookup -------------------------------------------- */

    if (meta.is_v6) {
        val = lookup_v6(meta.src_addr6, meta.protocol, meta.dst_port);
    } else {
        val = lookup_v4(meta.src_addr4, meta.protocol, meta.dst_port);
    }

    if (!val) {
        /* No policy match — continue to rate limiter stage.
         * Default policy is PASS (fail-open). */
        goto tail_call_rate_limiter;
    }

    /* ----- Action dispatch ------------------------------------------ */

    switch (val->action) {
    case SENTINEL_NET_ACTION_DROP:
        emit_net_event(&meta, SENTINEL_NET_ACTION_DROP,
                       val, EVENT_PACKET_BLOCKED);
        return XDP_DROP;

    case SENTINEL_NET_ACTION_ALLOW:
        /* Explicit allow — skip rate limiter entirely.
         * Allowlist entries are used for trusted sources that
         * should never be rate-limited (monitoring probes, etc). */
        return XDP_PASS;

    case SENTINEL_NET_ACTION_AUDIT:
        /* Audit — log the match but pass the packet.
         * Used for monitoring without enforcement.
         *
         * MUST use EVENT_AUDIT_HIT (not EVENT_PACKET_BLOCKED): the
         * userspace classifier treats EVENT_PACKET_BLOCKED as a signal
         * to auto-block the source, which would defeat the audit-only
         * semantics promised by the rule's action: audit YAML setting. */
        emit_net_event(&meta, SENTINEL_NET_ACTION_AUDIT,
                       val, EVENT_AUDIT_HIT);
        /* Fall through to rate limiter — audited traffic is still
         * subject to rate limiting. This prevents an attacker from
         * flooding audit events to overwhelm the logging pipeline. */
        goto tail_call_rate_limiter;

    default:
        /* Unknown action code — should never happen if the Go
         * compiler is correct. Pass through and log. */
        goto tail_call_rate_limiter;
    }

tail_call_rate_limiter:
    bpf_tail_call(ctx, &xdp_progs, STAGE_RATE_LIMITER);

    /* Tail call failed — pass the packet (fail-open) */
    return XDP_PASS;
}
/* ===================================================================
 * Stage 2: xdp_rate_limiter — per-source-IP fixed-window rate check
 *
 * Receives control from Stage 1 via tail call. Implements a simple
 * fixed-window rate limiter keyed by source IPv4 address.
 *
 * Algorithm:
 *
 *   For each packet:
 *     1. Look up source IP in xdp_rate_state (LRU_HASH)
 *     2. If no entry exists → create one (window_start=now, count=1)
 *     3. If entry exists:
 *        a. Is current time within the same 1-second window?
 *           YES → increment count
 *           NO  → reset window (window_start=now, count=1)
 *        b. Does count exceed (pps_limit + burst_size)?
 *           YES → DROP + emit EVENT_RATE_LIMIT_HIT
 *           NO  → PASS
 *
 * The rate limit thresholds come from the policy map value. However,
 * the rate limiter fires AFTER the blocklist stage, so it only
 * applies to traffic that:
 *   - Had no policy match (default traffic), or
 *   - Matched an AUDIT rule (monitored but not blocked)
 *
 * DROP and ALLOW matches never reach here — they short-circuit
 * in Stage 1.
 *
 * pps_limit lookup strategy:
 *   The rate limiter needs to know the threshold for this source.
 *   It re-uses the policy map to find the most-specific matching
 *   rule's pps_limit. If no rule has a rate limit (pps_limit=0),
 *   the packet passes without rate checking.
 *
 * LRU eviction:
 *   The xdp_rate_state map is LRU_HASH with max_entries=64K.
 *   Under a DDoS with millions of unique source IPs, old entries
 *   are automatically evicted. This bounds memory usage and means
 *   an attacker cannot exhaust the map — they just evict their own
 *   older entries, resetting their rate counter (which is acceptable:
 *   the blocklist catches persistent offenders, the rate limiter
 *   handles burst patterns).
 *
 * IPv6 rate limiting:
 *   Currently only IPv4 is rate-limited. IPv6 would need a separate
 *   LRU_HASH keyed by __u8[16]. Deferred until IPv6 rate limiting
 *   is required — the architecture supports it, just needs the map
 *   and a parallel code path.
 *
 * Window duration:
 *   Fixed at 1 second (1,000,000,000 nanoseconds). This is hardcoded
 *   because the BPF program cannot read userspace configuration at
 *   runtime. If variable windows are needed in the future, the window
 *   duration could be stored in a single-entry ARRAY map.
 * =================================================================== */

#define RATE_WINDOW_NS  1000000000ULL  /* 1 second in nanoseconds */

/* -------------------------------------------------------------------
 * get_rate_limit — find the applicable pps_limit for a source.
 *
 * Re-uses the policy map lookup to find rate limit thresholds.
 * Returns the pps_limit and burst_size from the most-specific match,
 * or 0 if no rate limit applies.
 *
 * This is a simplified version of the blocklist lookup — we only
 * need the net_value, not the action (the action was already
 * handled in Stage 1).
 * ------------------------------------------------------------------- */

static __always_inline void
get_rate_limit_v4(__be32 src_addr, __u8 protocol, __be16 dst_port,
                  __u32 *pps_limit, __u32 *burst_size)
{
    struct net_key_v4 key = {};
    struct net_value *val;

    *pps_limit  = 0;
    *burst_size = 0;

    /* Try the same prefix/specificity cascade as the blocklist.
     * We stop at the first match that has a non-zero pps_limit. */

    #pragma unroll
    for (int i = 0; i < V4_PREFIX_COUNT; i++) {
        __u8 plen = v4_prefix_lengths[i];
        __be32 masked = mask_v4(src_addr, plen);

        key.addr       = masked;
        key.prefix_len = plen;

        /* Try exact match */
        key.protocol = protocol;
        key.port     = dst_port;
        val = bpf_map_lookup_elem(&net_ingress_v4, &key);
        if (val && val->pps_limit > 0) {
            *pps_limit  = val->pps_limit;
            *burst_size = val->burst_size;
            return;
        }

        /* Try port wildcard */
        if (dst_port != 0) {
            key.port = 0;
            val = bpf_map_lookup_elem(&net_ingress_v4, &key);
            if (val && val->pps_limit > 0) {
                *pps_limit  = val->pps_limit;
                *burst_size = val->burst_size;
                return;
            }
        }

        /* Try full wildcard */
        if (protocol != SENTINEL_PROTO_ANY) {
            key.protocol = SENTINEL_PROTO_ANY;
            key.port     = 0;
            val = bpf_map_lookup_elem(&net_ingress_v4, &key);
            if (val && val->pps_limit > 0) {
                *pps_limit  = val->pps_limit;
                *burst_size = val->burst_size;
                return;
            }
        }
    }
}

/* -------------------------------------------------------------------
 * emit_rate_event — write a rate limit event to the ring buffer.
 *
 * @meta:        parsed packet metadata
 * @pps_current: current packets-per-second for this source
 * @pps_limit:   configured threshold that was exceeded
 * ------------------------------------------------------------------- */

static __always_inline void
emit_rate_event(struct xdp_meta *meta, __u32 pps_current, __u32 pps_limit)
{
    struct net_event *e;

    e = bpf_ringbuf_reserve(&rb_network, sizeof(*e), 0);
    if (!e) {
        INCREMENT_DROP(&drops_network);
        return;
    }

    EMIT_HDR_NETPKT(&e->hdr, EVENT_RATE_LIMIT_HIT);

    e->src_addr4 = meta->src_addr4;
    __builtin_memcpy(e->src_addr6, meta->src_addr6, 16);
    e->dst_addr4 = 0;
    __builtin_memset(e->dst_addr6, 0, 16);
    e->src_port    = 0;
    e->dst_port    = meta->dst_port;
    e->protocol    = meta->protocol;
    e->action      = SENTINEL_NET_ACTION_DROP;
    e->direction   = SENTINEL_DIR_INGRESS;
    e->_pad        = 0;
    e->pps_current = pps_current;
    e->pps_limit   = pps_limit;

    bpf_ringbuf_submit(e, 0);
}

/* ===================================================================
 * Stage 2 entry point: xdp_rate_limiter
 * =================================================================== */

SEC("xdp")
int xdp_rate_limiter(struct xdp_md *ctx)
{
    struct xdp_meta meta = {};
    __u32 pps_limit  = 0;
    __u32 burst_size = 0;

    /* ----- Retrieve parsed metadata --------------------------------- */

    if (read_meta(ctx, &meta) < 0) {
        if (re_parse_meta(ctx, &meta) < 0)
            return XDP_PASS;
    }

    /* ----- IPv6: not rate-limited yet ------------------------------- */

    if (meta.is_v6)
        return XDP_PASS;

    /* ----- Find applicable rate limit ------------------------------- */

    get_rate_limit_v4(meta.src_addr4, meta.protocol,
                      meta.dst_port, &pps_limit, &burst_size);

    if (pps_limit == 0) {
        /* No rate limit configured for this traffic class.
         * Pass through — this is the common fast path. */
        return XDP_PASS;
    }

    /* ----- Rate check (per-prefix LPM lookup) ----------------------- */

    __u64 now = bpf_ktime_get_ns();
    __u32 effective_limit = pps_limit + burst_size;

    /* LPM_TRIE lookup: find the most-specific rate-limited prefix that
     * contains the source IP. Entries are populated by userspace, one
     * per rule with a rate_limit — the XDP program never creates them. */
    struct ipv4_lpm_key lpm_key = {
        .prefixlen = 32,
        .addr      = meta.src_addr4,
    };
    struct rate_state *state = bpf_map_lookup_elem(&xdp_rate_state, &lpm_key);
    if (!state) {
        /* No rate-limited prefix matches this source. Userspace must
         * populate xdp_rate_state in sync with rules; if it hasn't,
         * fail open (pass) rather than fail closed (drop). The drift
         * reconciler will catch the inconsistency on its next tick. */
        return XDP_PASS;
    }

    /* Entry found — check window. */
    __u64 elapsed = now - state->window_start;

    if (elapsed >= RATE_WINDOW_NS) {
        /* Window expired — reset for new window. The race between
         * CPUs resetting the same counter is bounded: each may set
         * packet_count=1, but the window_start they write is within
         * a few ns of each other, so subsequent increments converge
         * back to a single window. Slight inaccuracy at boundaries
         * is acceptable for a rate limiter. */
        state->window_start = now;
        state->packet_count = 1;
        return XDP_PASS;
    }

    /* Same window — increment. The atomic is necessary here because
     * the per-prefix state IS shared across CPUs (unlike the per-CPU
     * drop counters). packet_count is __u64 to eliminate the 2^32 wrap
     * that gave an attacker a ~1ms blind window every ~288s at 10GbE
     * line rate; the 64-bit atomic add is supported on every BPF
     * platform we target. */
    __u64 new_count = __sync_fetch_and_add(&state->packet_count, 1) + 1;

    if (new_count > effective_limit) {
        /* The event wire format keeps pps_current as __u32 for backward
         * compatibility. Truncation is safe within a single window
         * (RATE_WINDOW_NS ≤ 1s) — no realistic NIC delivers >2^32
         * packets per second. */
        emit_rate_event(&meta, (__u32)new_count, pps_limit);
        return XDP_DROP;
    }

    return XDP_PASS;
}