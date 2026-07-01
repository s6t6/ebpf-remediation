/* bpf/headers/parser.h
 *
 * Shared L2/L3/L4 packet-parsing helpers for both XDP and TC programs.
 *
 * XDP uses xdp_md and TC uses __sk_buff, but both provide direct packet
 * access via data/data_end pointers — so the parsing logic itself is
 * context-independent. This header replaces the previous duplication
 * between xdp_pipeline.c and tc_egress.c, where the same code lived in
 * both files with `parse_*` and `tc_parse_*` variants. Drift between
 * those copies was a real risk.
 *
 * All parser functions:
 *   - Take `void **data, void *data_end` for cursor-style advancement
 *   - Use __always_inline so the verifier sees a single function body
 *   - Use __attribute__((unused)) so each .c file only pays for the
 *     functions it actually invokes (linker drops the rest)
 *   - Bounds-check before every dereference (verifier requirement)
 *
 * Include from any BPF program that needs to parse Ethernet/IP/L4:
 *     #include <linux/bpf.h>
 *     #include <linux/if_ether.h>
 *     #include <linux/ip.h>
 *     #include <linux/ipv6.h>
 *     #include <linux/tcp.h>
 *     #include <linux/udp.h>
 *     #include <linux/icmp.h>
 *     #include <linux/in.h>
 *     #include <bpf/bpf_endian.h>
 *     #include "headers/parser.h"
 */

#ifndef __SENTINEL_PARSER_H__
#define __SENTINEL_PARSER_H__

/* IPv6 next-header protocol numbers (some not always in headers). */
#ifndef IPPROTO_HOPOPTS
#define IPPROTO_HOPOPTS    0
#endif
#ifndef IPPROTO_ROUTING
#define IPPROTO_ROUTING   43
#endif
#ifndef IPPROTO_FRAGMENT
#define IPPROTO_FRAGMENT  44
#endif
#ifndef IPPROTO_DSTOPTS
#define IPPROTO_DSTOPTS   60
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6    58
#endif
#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP     132
#endif

/* IPv4 frag_off flag bits in the field's host-byte-order representation. */
#define SENTINEL_IP_FRAG_MF_BIT      0x2000
#define SENTINEL_IP_FRAG_OFFSET_MASK 0x1FFF

/* -------------------------------------------------------------------
 * struct l4_info — output of parse_l4.
 *
 * src_port / dst_port are zero for ICMP, ICMPv6, and unknown protocols.
 * protocol is set to the IP-header proto value regardless of parse
 * success, so callers can still match policies on protocol-only rules.
 * ------------------------------------------------------------------- */

struct l4_info {
    __be16 src_port;
    __be16 dst_port;
    __u8   protocol;
    __u8   tcp_flags;  /* TCP flag byte (FIN..URG); 0 for non-TCP */
};

/* -------------------------------------------------------------------
 * parse_ethhdr — parse Ethernet header, return EtherType.
 *
 * Handles a single VLAN tag (802.1Q / 802.1AD), returning the inner
 * EtherType. Double-tagged (QinQ) packets fall through to the default
 * case in callers because the second tag is not stripped — known
 * limitation, not addressed here.
 *
 * Returns: EtherType in host byte order on success, -1 on failure.
 * ------------------------------------------------------------------- */

static __always_inline int __attribute__((unused))
parse_ethhdr(void **data, void *data_end, struct ethhdr **eth_out)
{
    struct ethhdr *eth = *data;
    __u16 eth_type;

    if ((void *)(eth + 1) > data_end)
        return -1;

    eth_type = bpf_ntohs(eth->h_proto);
    *data = (void *)(eth + 1);
    *eth_out = eth;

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
 * parse_iphdr — parse IPv4 header, advance cursor by ihl*4 bytes.
 *
 * Returns 0 on success, -1 on bounds-check failure. ihl is clamped to
 * the legal 5..15 range; out-of-range values are treated as malformed.
 * ------------------------------------------------------------------- */

static __always_inline int __attribute__((unused))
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
 * iphdr_is_fragment — true if this IPv4 packet is a fragment.
 *
 * Either the MF (More Fragments) bit is set, or the fragment offset is
 * non-zero. Trailing fragments lack the L4 header, so callers should
 * XDP_DROP / TC_ACT_SHOT them to close the port-policy fragmentation
 * bypass.
 * ------------------------------------------------------------------- */

static __always_inline int __attribute__((unused))
iphdr_is_fragment(struct iphdr *iph)
{
    __u16 frag_off = bpf_ntohs(iph->frag_off);
    return (frag_off & (SENTINEL_IP_FRAG_MF_BIT | SENTINEL_IP_FRAG_OFFSET_MASK)) != 0;
}

/* -------------------------------------------------------------------
 * parse_ipv6hdr — parse the fixed 40-byte IPv6 header.
 *
 * Does NOT chase extension headers; use chase_ipv6_exthdrs after
 * parse_ipv6hdr to resolve the true L4 protocol.
 * ------------------------------------------------------------------- */

static __always_inline int __attribute__((unused))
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
 * chase_ipv6_exthdrs — walk IPv6 extension headers to L4.
 *
 * Bounded 8-iteration loop (also satisfies the verifier). Returns:
 *    0 — *cursor advanced, *proto is the final L4 protocol number
 *   -1 — bounds check failed
 *   -2 — non-first fragment header (caller should drop)
 *
 * Closes the Destination-Options bypass that would otherwise make
 * parse_l4 return port=0 on any IPv6 packet carrying ext headers.
 * ------------------------------------------------------------------- */

struct sentinel_ipv6_ext_hdr {
    __u8 nexthdr;
    __u8 hdrextlen;
};

struct sentinel_ipv6_frag_hdr {
    __u8   nexthdr;
    __u8   reserved;
    __be16 frag_off;
    __be32 id;
};

static __always_inline int __attribute__((unused))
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
            struct sentinel_ipv6_ext_hdr *opt = c;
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
            struct sentinel_ipv6_frag_hdr *frag = c;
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
 * parse_l4 — extract TCP/UDP/ICMP/ICMPv6 protocol + ports.
 *
 * Returns 0 on success or non-error protocol-without-ports (ICMP,
 * unknown). Returns -1 on bounds-check failure for known L4 types.
 * info->protocol is always populated; ports are zero for ICMP and
 * unknown protocols.
 * ------------------------------------------------------------------- */

static __always_inline int __attribute__((unused))
parse_l4(void *data, void *data_end, __u8 proto, struct l4_info *info)
{
    info->protocol  = proto;
    info->src_port  = 0;
    info->dst_port  = 0;
    info->tcp_flags = 0;

    switch (proto) {
    case IPPROTO_TCP: {
        struct tcphdr *tcp = data;
        if ((void *)(tcp + 1) > data_end)
            return -1;
        info->src_port = tcp->source;
        info->dst_port = tcp->dest;
        /* Flags are byte 13 of the TCP header (the full 20-byte header
         * is bounds-checked above). Read the raw byte rather than
         * tcphdr bitfields to avoid depending on the bitfield layout
         * in the CO-RE vmlinux subset. */
        info->tcp_flags = ((__u8 *)tcp)[13];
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

#endif /* __SENTINEL_PARSER_H__ */
