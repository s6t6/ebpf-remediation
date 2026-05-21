#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_pass(struct xdp_md *ctx) {
    // A simple pass-through to prove it compiles
    return XDP_PASS;
}

char __license[] SEC("license") = "Dual MIT/GPL";
