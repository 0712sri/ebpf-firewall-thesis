// SPDX-License-Identifier: GPL-2.0
// src/nft_timer.bpf.c — per-packet time of iptables (config A) inside netfilter.
//
// bpf_stats times our eBPF programs (B0/B1/B2), but not iptables. This program does the same
// job for netfilter: it timestamps the entry and exit of nft_do_chain (the function that runs an
// iptables-nft chain) at the FORWARD hook and adds up the time and the number of calls.
// fw_stats.sh reads the totals before and after the traffic, like bpf_stats.
//
// Attach: fw_setup.sh <cfg> <N> trace (bpftool prog loadall ... autoattach); removed by "off".
// It only observes (fentry/fexit): it cannot change a packet or a verdict.
// The two probes add a small fixed cost per call (a few tens of ns): state it as a limitation.
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define NF_INET_FORWARD 2

/* only the fields we read; CO-RE finds them by name in the running kernel */
struct nf_hook_state { __u8 hook; } __attribute__((preserve_access_index));
struct nft_pktinfo { const struct nf_hook_state *state; } __attribute__((preserve_access_index));

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} nft_start SEC(".maps");

/* 0 = total ns in nft_do_chain at FORWARD, 1 = number of calls */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} nft_stats SEC(".maps");

static __always_inline int is_forward(struct nft_pktinfo *pkt)
{
    return BPF_CORE_READ(pkt, state, hook) == NF_INET_FORWARD;
}

SEC("fentry/nft_do_chain")
int BPF_PROG(nft_enter, struct nft_pktinfo *pkt)
{
    __u32 k = 0;
    __u64 *t = bpf_map_lookup_elem(&nft_start, &k);
    if (t && is_forward(pkt))
        *t = bpf_ktime_get_ns();
    return 0;
}

SEC("fexit/nft_do_chain")
int BPF_PROG(nft_exit, struct nft_pktinfo *pkt)
{
    __u32 k = 0, k_ns = 0, k_n = 1;
    __u64 *t = bpf_map_lookup_elem(&nft_start, &k);
    if (!t || !*t || !is_forward(pkt))
        return 0;
    __u64 dt = bpf_ktime_get_ns() - *t;
    *t = 0;
    __u64 *ns = bpf_map_lookup_elem(&nft_stats, &k_ns);
    __u64 *n = bpf_map_lookup_elem(&nft_stats, &k_n);
    if (ns && n) {
        *ns += dt;
        *n += 1;
    }
    return 0;
}

char _license[] SEC("license") = "GPL";
