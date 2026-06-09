/* bpf/tc_egress.c
 *
 * TC egress classifier — outbound traffic filtering.
 *
 * Attached to the network interface's clsact qdisc (egress side).
 * Enforces egress policy: blocks or audits outbound connections to
 * forbidden destinations.
 *
 * Threat coverage:
 *   - Lateral movement: block outbound connections to internal subnets
 *     that shouldn't be reachable from this host
 *   - C2 beaconing: block outbound to known-bad CIDR ranges
 *   - Data exfiltration: audit/block outbound to suspicious destinations
 *
 * Key differences from XDP pipeline:
 *   - Program type: BPF_PROG_TYPE_SCHED_CLS (not XDP)
 *   - Context: __sk_buff (not xdp_md)
 *   - Return codes: TC_ACT_OK / TC_ACT_SHOT (not XDP_PASS / XDP_DROP)
 *   - Direction: looks at DESTINATION IP (not source)
 *   - No tail calls: single-stage program (egress is simpler)
 *   - No rate limiter: egress rate limiting is handled by the kernel's
 *     own traffic shaping (tc qdisc). We only do policy enforcement.
 *   - Shares ring buffer and drop counter with XDP (pinned by name)
 *
 * Tail call budget: 0 (no tail calls). TC egress uses 1 of the
 * tc_egress pipeline slots in the ProgramManager budget.
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "headers/sentinel.h"

char __license[] SEC("license") = "Dual MIT/GPL";

/* ===================================================================
 * Map: net_egress_v4 — IPv4 egress policy
 *
 * Key:   struct net_key_v4   (8 bytes)
 * Value: struct net_value    (12 bytes)
 *
 * Go cross-ref: pkg/compiler/network.go  MapNetEgressV4
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct net_key_v4);
    __type(value, struct net_value);
    __uint(max_entries, SENTINEL_MAX_NET_V4_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} net_egress_v4 SEC(".maps");

/* ===================================================================
 * Map: net_egress_v6 — IPv6 egress policy
 *
 * Key:   struct net_key_v6   (20 bytes)
 * Value: struct net_value    (12 bytes)
 *
 * Go cross-ref: pkg/compiler/network.go  MapNetEgressV6
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct net_key_v6);
    __type(value, struct net_value);
    __uint(max_entries, SENTINEL_MAX_NET_V6_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} net_egress_v6 SEC(".maps");

/* ===================================================================
 * Shared maps — pinned by name, same instances as xdp_pipeline.c.
 *
 * Ring buffer and drop counter are shared between all network BPF
 * programs. The kernel resolves them to the same FDs via pin path.
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, SENTINEL_RB_NETWORK_SIZE);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rb_network SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct drop_counter);
    __uint(max_entries, 1);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} drops_network SEC(".maps");

/* ===================================================================
 * Map: net_runtime_blocklist — SHARED with xdp_pipeline.c.
 *
 * Auto-remediation writes source IPs into this map. xdp_root reads
 * it on ingress to short-circuit packets FROM blocked sources;
 * tc_egress reads it on egress to short-circuit packets TO blocked
 * destinations. Pinned by name so xdp and tc reference the same
 * kernel object.
 *
 * Without this lookup in tc_egress, the daemon's auto-block is
 * asymmetric: a compromised host on this machine can still send data
 * to a known-bad C2 IP even though inbound packets from that IP are
 * dropped. Symmetric enforcement closes that data-exfiltration path.
 *
 * Map shape MUST match the declaration in xdp_pipeline.c.
 * =================================================================== */

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __be32);
    __type(value, __u8);
    __uint(max_entries, SENTINEL_MAX_RUNTIME_BLOCKLIST);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} net_runtime_blocklist SEC(".maps");

#include "headers/parser.h"

#if 0
/* ===================================================================
 * Packet parsing helpers — MOVED to bpf/headers/parser.h.
 *
 * The duplicate definitions that lived in this block are now shared
 * with xdp_pipeline.c via the header. The historical code is preserved
 * inside #if 0 for one cycle so diffs are easy to read; it will be
 * deleted in a follow-up. Do not modify here — edit parser.h instead.
 * =================================================================== */

/* ===================================================================
 * Packet parsing helpers for __sk_buff context.
 *
 * TC programs use __sk_buff, which provides direct packet access
 * the same way as xdp_md: data/data_end pointers with bounds checks.
 *
 * The parsing logic is identical to XDP — same structs, same bounds
 * checks. Only the context type and return codes differ.
 * =================================================================== */

/* -------------------------------------------------------------------
 * tc_parse_ethhdr — parse Ethernet header from __sk_buff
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

    /* Handle single VLAN tag */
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
 * tc_parse_iphdr — parse IPv4 header from __sk_buff
 * ------------------------------------------------------------------- */

static __always_inline int
parse_iphdr(void **data, void *data_end, struct iphdr **iph_out)
{
    struct iphdr *iph = *data;
    __u32 hdr_len;

    if ((void *)(iph + 1) > data_end)
        return -1;

    hdr_len = iph->ihl;
    if (hdr_len < 5)
        return -1;
    if (hdr_len > 15)
        hdr_len = 15;
    hdr_len *= 4;

    if ((void *)iph + hdr_len > data_end)
        return -1;

    *iph_out = iph;
    *data = (void *)iph + hdr_len;
    return 0;
}

/* -------------------------------------------------------------------
 * tc_iphdr_is_fragment — true if this IPv4 packet is a fragment.
 * Mirror of iphdr_is_fragment() in xdp_pipeline.c — see that comment
 * for the rationale. Duplicated until parsers are extracted to a
 * shared header (separate code-quality issue).
 * ------------------------------------------------------------------- */

#define TC_IP_FRAG_MF_BIT      0x2000
#define TC_IP_FRAG_OFFSET_MASK 0x1FFF

static __always_inline int
iphdr_is_fragment(struct iphdr *iph)
{
    __u16 frag_off = bpf_ntohs(iph->frag_off);
    return (frag_off & (TC_IP_FRAG_MF_BIT | TC_IP_FRAG_OFFSET_MASK)) != 0;
}

/* -------------------------------------------------------------------
 * tc_parse_ipv6hdr — parse IPv6 header (no extension chasing)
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
 * tc_chase_ipv6_exthdrs — walk IPv6 extension headers (mirror of
 * chase_ipv6_exthdrs in xdp_pipeline.c). See that file for the
 * full rationale and constants.
 * ------------------------------------------------------------------- */

#ifndef IPPROTO_HOPOPTS
#define IPPROTO_HOPOPTS   0
#endif
#ifndef IPPROTO_ROUTING
#define IPPROTO_ROUTING  43
#endif
#ifndef IPPROTO_FRAGMENT
#define IPPROTO_FRAGMENT 44
#endif
#ifndef IPPROTO_DSTOPTS
#define IPPROTO_DSTOPTS  60
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6   58
#endif
#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP    132
#endif

struct tc_ipv6_ext_hdr {
    __u8  nexthdr;
    __u8  hdrextlen;
};

struct tc_ipv6_frag_hdr {
    __u8  nexthdr;
    __u8  reserved;
    __be16 frag_off;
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
            struct tc_ipv6_ext_hdr *opt = c;
            if ((void *)(opt + 1) > data_end)
                return -1;
            __u32 ext_len = ((__u32)opt->hdrextlen + 1) * 8;
            if (ext_len > 256)
                ext_len = 256;
            if (c + ext_len > data_end)
                return -1;
            nh = opt->nexthdr;
            c += ext_len;
            break;
        }
        case IPPROTO_FRAGMENT: {
            struct tc_ipv6_frag_hdr *frag = c;
            if ((void *)(frag + 1) > data_end)
                return -1;
            __u16 fo = bpf_ntohs(frag->frag_off);
            if ((fo >> 3) != 0)
                return -2;
            nh = frag->nexthdr;
            c = (void *)(frag + 1);
            break;
        }
        default:
            *cursor = c;
            *proto = nh;
            return 0;
        }
    }
    *cursor = c;
    *proto = nh;
    return 0;
}

/* -------------------------------------------------------------------
 * tc_parse_l4 — extract transport-layer ports
 * ------------------------------------------------------------------- */

struct tc_l4_info {
    __be16 src_port;
    __be16 dst_port;
    __u8   protocol;
};

static __always_inline int
tc_parse_l4_DEAD(void *data, void *data_end, __u8 proto, struct tc_l4_info *info)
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
        struct icmphdr *icmp = data;
        if ((void *)(icmp + 1) > data_end)
            return -1;
        break;
    }
    default:
        break;
    }

    return 0;
}

#endif /* end of #if 0 historical parser block */

/* ===================================================================
 * Egress prefix lengths — same boundaries as XDP ingress.
 * =================================================================== */

static const __u8 egress_v4_prefix_lengths[] = { 32, 24, 16, 8, 0 };
#define EGRESS_V4_PREFIX_COUNT 5

static const __u8 egress_v6_prefix_lengths[] = { 128, 64, 48, 32, 0 };
#define EGRESS_V6_PREFIX_COUNT 5

/* ===================================================================
 * Masking helpers — identical to XDP, redefined here because BPF
 * programs are compiled independently (no shared .o linking).
 * =================================================================== */

static __always_inline __be32
tc_mask_v4(__be32 addr, __u8 prefix_len)
{
    __u32 host_addr, mask;

    if (prefix_len == 0)
        return 0;
    if (prefix_len >= 32)
        return addr;

    host_addr = bpf_ntohl(addr);
    mask = ~((__u32)0) << (32 - prefix_len);
    return bpf_htonl(host_addr & mask);
}

static __always_inline void
tc_mask_v6(const __u8 *addr, __u8 prefix_len, __u8 *out)
{
    __u8 full_bytes, remainder;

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

    #pragma unroll
    for (int i = 0; i < 16; i++) {
        if (i < full_bytes)
            out[i] = addr[i];
        else if (i == full_bytes && remainder > 0)
            out[i] = addr[i] & (0xFF << (8 - remainder));
        else
            out[i] = 0;
    }
}

/* ===================================================================
 * Egress policy lookup — destination IP instead of source IP.
 *
 * Same cascade strategy as XDP ingress:
 *   For each prefix length (most specific → least):
 *     1. (masked_dst, prefix, protocol, dst_port) — exact
 *     2. (masked_dst, prefix, protocol, 0)        — any port
 *     3. (masked_dst, prefix, PROTO_ANY, 0)       — any proto+port
 * =================================================================== */

static __always_inline struct net_value *
egress_lookup_v4(__be32 dst_addr, __u8 protocol, __be16 dst_port)
{
    struct net_key_v4 key = {};
    struct net_value *val;

    #pragma unroll
    for (int i = 0; i < EGRESS_V4_PREFIX_COUNT; i++) {
        __u8 plen = egress_v4_prefix_lengths[i];
        __be32 masked = tc_mask_v4(dst_addr, plen);

        key.addr       = masked;
        key.prefix_len = plen;

        /* Try 1: exact */
        key.protocol = protocol;
        key.port     = dst_port;
        val = bpf_map_lookup_elem(&net_egress_v4, &key);
        if (val)
            return val;

        /* Try 2: port wildcard */
        if (dst_port != 0) {
            key.port = 0;
            val = bpf_map_lookup_elem(&net_egress_v4, &key);
            if (val)
                return val;
        }

        /* Try 3: full wildcard */
        if (protocol != SENTINEL_PROTO_ANY) {
            key.protocol = SENTINEL_PROTO_ANY;
            key.port     = 0;
            val = bpf_map_lookup_elem(&net_egress_v4, &key);
            if (val)
                return val;
        }
    }

    return NULL;
}

static __always_inline struct net_value *
egress_lookup_v6(const __u8 *dst_addr, __u8 protocol, __be16 dst_port)
{
    struct net_key_v6 key = {};
    struct net_value *val;

    #pragma unroll
    for (int i = 0; i < EGRESS_V6_PREFIX_COUNT; i++) {
        __u8 plen = egress_v6_prefix_lengths[i];
        tc_mask_v6(dst_addr, plen, key.addr);
        key.prefix_len = plen;

        /* Try 1: exact */
        key.protocol = protocol;
        key.port     = dst_port;
        val = bpf_map_lookup_elem(&net_egress_v6, &key);
        if (val)
            return val;

        /* Try 2: port wildcard */
        if (dst_port != 0) {
            key.port = 0;
            val = bpf_map_lookup_elem(&net_egress_v6, &key);
            if (val)
                return val;
        }

        /* Try 3: full wildcard */
        if (protocol != SENTINEL_PROTO_ANY) {
            key.protocol = SENTINEL_PROTO_ANY;
            key.port     = 0;
            val = bpf_map_lookup_elem(&net_egress_v6, &key);
            if (val)
                return val;
        }
    }

    return NULL;
}

/* ===================================================================
 * Egress event emission
 *
 * Populates both source and destination addresses since TC has
 * access to the full packet (unlike XDP metadata which only
 * carried source).
 * =================================================================== */

static __always_inline void
emit_egress_event_v4(__be32 src_addr, __be32 dst_addr,
                     __be16 src_port, __be16 dst_port,
                     __u8 protocol, __u8 action, __u32 event_type)
{
    struct net_event *e;

    e = bpf_ringbuf_reserve(&rb_network, sizeof(*e), 0);
    if (!e) {
        INCREMENT_DROP(&drops_network);
        return;
    }

    EMIT_HDR_NETPKT(&e->hdr, event_type);

    e->src_addr4 = src_addr;
    __builtin_memset(e->src_addr6, 0, 16);
    e->dst_addr4 = dst_addr;
    __builtin_memset(e->dst_addr6, 0, 16);
    e->src_port  = src_port;
    e->dst_port  = dst_port;
    e->protocol  = protocol;
    e->action    = action;
    e->direction = SENTINEL_DIR_EGRESS;
    e->_pad      = 0;
    e->pps_current = 0;
    e->pps_limit   = 0;

    bpf_ringbuf_submit(e, 0);
}

static __always_inline void
emit_egress_event_v6(const __u8 *src_addr, const __u8 *dst_addr,
                     __be16 src_port, __be16 dst_port,
                     __u8 protocol, __u8 action, __u32 event_type)
{
    struct net_event *e;

    e = bpf_ringbuf_reserve(&rb_network, sizeof(*e), 0);
    if (!e) {
        INCREMENT_DROP(&drops_network);
        return;
    }

    EMIT_HDR_NETPKT(&e->hdr, event_type);

    e->src_addr4 = 0;
    __builtin_memcpy(e->src_addr6, src_addr, 16);
    e->dst_addr4 = 0;
    __builtin_memcpy(e->dst_addr6, dst_addr, 16);
    e->src_port  = src_port;
    e->dst_port  = dst_port;
    e->protocol  = protocol;
    e->action    = action;
    e->direction = SENTINEL_DIR_EGRESS;
    e->_pad      = 0;
    e->pps_current = 0;
    e->pps_limit   = 0;

    bpf_ringbuf_submit(e, 0);
}

/* ===================================================================
 * TC egress entry point
 *
 * Single-stage classifier. Parse → lookup destination → act.
 *
 * Return values:
 *   TC_ACT_OK   — pass the packet to the network stack (default)
 *   TC_ACT_SHOT — drop the packet silently
 *
 * Fail-open: any parsing or lookup failure results in TC_ACT_OK.
 * =================================================================== */

SEC("tc")
int tc_egress(struct __sk_buff *skb)
{
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    void *cursor   = data;

    struct ethhdr  *eth;
    struct iphdr   *iph;
    struct ipv6hdr *ip6h;
    struct l4_info l4 = {};
    struct net_value *val;

    int eth_type, ret;

    /* ----- Layer 2: Ethernet ---------------------------------------- */

    eth_type = parse_ethhdr(&cursor, data_end, &eth);
    if (eth_type < 0)
        return TC_ACT_OK;

    /* ----- Layer 3 + 4: IP + Transport ------------------------------ */

    switch (eth_type) {
    case ETH_P_IP: {
        ret = parse_iphdr(&cursor, data_end, &iph);
        if (ret < 0)
            return TC_ACT_OK;

        /* Drop fragments — trailing fragments have port=0 and bypass
         * any port-specific policy. See xdp_pipeline.c iphdr_is_fragment. */
        if (iphdr_is_fragment(iph))
            return TC_ACT_SHOT;

        /* Runtime blocklist — symmetric with xdp_root's check on src.
         * On egress we match the DESTINATION IP: traffic TO an
         * auto-blocked source IP gets dropped. Closes the
         * data-exfiltration path for any compromised local process
         * trying to reach a known-bad C2 that ingress already blocked. */
        {
            __u8 *blocked = bpf_map_lookup_elem(&net_runtime_blocklist, &iph->daddr);
            if (blocked)
                return TC_ACT_SHOT;
        }

        parse_l4(cursor, data_end, iph->protocol, &l4);

        /* Egress: look up DESTINATION address */
        val = egress_lookup_v4(iph->daddr, l4.protocol, l4.dst_port);
        if (!val)
            return TC_ACT_OK;

        /* Action dispatch */
        switch (val->action) {
        case SENTINEL_NET_ACTION_DROP:
            emit_egress_event_v4(
                iph->saddr, iph->daddr,
                l4.src_port, l4.dst_port,
                l4.protocol, SENTINEL_NET_ACTION_DROP,
                EVENT_PACKET_BLOCKED);
            return TC_ACT_SHOT;

        case SENTINEL_NET_ACTION_ALLOW:
            return TC_ACT_OK;

        case SENTINEL_NET_ACTION_AUDIT:
            /* See note in xdp_pipeline.c: audit-action matches MUST emit
             * EVENT_AUDIT_HIT, not EVENT_PACKET_BLOCKED. The latter would
             * cause the userspace remediator to auto-block the source. */
            emit_egress_event_v4(
                iph->saddr, iph->daddr,
                l4.src_port, l4.dst_port,
                l4.protocol, SENTINEL_NET_ACTION_AUDIT,
                EVENT_AUDIT_HIT);
            return TC_ACT_OK;

        default:
            return TC_ACT_OK;
        }
    }
    case ETH_P_IPV6: {
        ret = parse_ipv6hdr(&cursor, data_end, &ip6h);
        if (ret < 0)
            return TC_ACT_OK;

        /* Walk extension headers to find the true L4 protocol — same
         * Destination-Options bypass as in xdp_pipeline.c. */
        __u8 l4_proto = ip6h->nexthdr;
        int chase = chase_ipv6_exthdrs(&cursor, data_end, &l4_proto);
        if (chase == -2)
            return TC_ACT_SHOT; /* non-first IPv6 fragment */
        if (chase < 0)
            return TC_ACT_OK;

        parse_l4(cursor, data_end, l4_proto, &l4);

        /* Egress: look up DESTINATION address */
        val = egress_lookup_v6((__u8 *)&ip6h->daddr, l4.protocol, l4.dst_port);
        if (!val)
            return TC_ACT_OK;

        switch (val->action) {
        case SENTINEL_NET_ACTION_DROP:
            emit_egress_event_v6(
                (__u8 *)&ip6h->saddr, (__u8 *)&ip6h->daddr,
                l4.src_port, l4.dst_port,
                l4.protocol, SENTINEL_NET_ACTION_DROP,
                EVENT_PACKET_BLOCKED);
            return TC_ACT_SHOT;

        case SENTINEL_NET_ACTION_ALLOW:
            return TC_ACT_OK;

        case SENTINEL_NET_ACTION_AUDIT:
            /* See note in xdp_pipeline.c: audit-action matches MUST emit
             * EVENT_AUDIT_HIT, not EVENT_PACKET_BLOCKED. */
            emit_egress_event_v6(
                (__u8 *)&ip6h->saddr, (__u8 *)&ip6h->daddr,
                l4.src_port, l4.dst_port,
                l4.protocol, SENTINEL_NET_ACTION_AUDIT,
                EVENT_AUDIT_HIT);
            return TC_ACT_OK;

        default:
            return TC_ACT_OK;
        }
    }
    default:
        /* Not IP — pass through */
        return TC_ACT_OK;
    }
}