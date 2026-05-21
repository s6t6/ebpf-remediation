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
tc_parse_ethhdr(void **data, void *data_end, struct ethhdr **eth_out)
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
tc_parse_iphdr(void **data, void *data_end, struct iphdr **iph_out)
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
 * tc_parse_ipv6hdr — parse IPv6 header (no extension chasing)
 * ------------------------------------------------------------------- */

static __always_inline int
tc_parse_ipv6hdr(void **data, void *data_end, struct ipv6hdr **ip6h_out)
{
    struct ipv6hdr *ip6h = *data;

    if ((void *)(ip6h + 1) > data_end)
        return -1;

    *ip6h_out = ip6h;
    *data = (void *)(ip6h + 1);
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
tc_parse_l4(void *data, void *data_end, __u8 proto, struct tc_l4_info *info)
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

    EMIT_HDR(&e->hdr, event_type);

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

    EMIT_HDR(&e->hdr, event_type);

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
    struct tc_l4_info l4 = {};
    struct net_value *val;

    int eth_type, ret;

    /* ----- Layer 2: Ethernet ---------------------------------------- */

    eth_type = tc_parse_ethhdr(&cursor, data_end, &eth);
    if (eth_type < 0)
        return TC_ACT_OK;

    /* ----- Layer 3 + 4: IP + Transport ------------------------------ */

    switch (eth_type) {
    case ETH_P_IP: {
        ret = tc_parse_iphdr(&cursor, data_end, &iph);
        if (ret < 0)
            return TC_ACT_OK;

        tc_parse_l4(cursor, data_end, iph->protocol, &l4);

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
            emit_egress_event_v4(
                iph->saddr, iph->daddr,
                l4.src_port, l4.dst_port,
                l4.protocol, SENTINEL_NET_ACTION_AUDIT,
                EVENT_PACKET_BLOCKED);
            return TC_ACT_OK;

        default:
            return TC_ACT_OK;
        }
    }
    case ETH_P_IPV6: {
        ret = tc_parse_ipv6hdr(&cursor, data_end, &ip6h);
        if (ret < 0)
            return TC_ACT_OK;

        tc_parse_l4(cursor, data_end, ip6h->nexthdr, &l4);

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
            emit_egress_event_v6(
                (__u8 *)&ip6h->saddr, (__u8 *)&ip6h->daddr,
                l4.src_port, l4.dst_port,
                l4.protocol, SENTINEL_NET_ACTION_AUDIT,
                EVENT_PACKET_BLOCKED);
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