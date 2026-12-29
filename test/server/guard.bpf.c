// SPDX-License-Identifier: GPL-2.0-only
// Rewind guard: sits in front of virtax's own program on a machine's network checkpoint.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

enum { ALL, DNS, BLOCKED, SLOTS };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, SLOTS); __type(key, __u32); __type(value, __u64); } counts SEC(".maps");
const volatile __u32 block_dns = 0;

static __always_inline void count(__u32 slot)
{
	__u64 *n = bpf_map_lookup_elem(&counts, &slot);
	if (n) __sync_fetch_and_add(n, 1);
}

SEC("tcx/ingress")
int guard(struct __sk_buff *skb)
{
	struct iphdr ip;
	__be16 ports[2];

	count(ALL);
	if (skb->protocol != bpf_htons(ETH_P_IP) || bpf_skb_load_bytes(skb, ETH_HLEN, &ip, sizeof(ip)))
		return TCX_NEXT;
	if ((ip.protocol != IPPROTO_UDP && ip.protocol != IPPROTO_TCP) || ip.ihl < 5)
		return TCX_NEXT;
	if (bpf_skb_load_bytes(skb, ETH_HLEN + ip.ihl * 4, ports, sizeof(ports)))
		return TCX_NEXT;
	if (ports[1] != bpf_htons(53))
		return TCX_NEXT;
	count(DNS);
	if (!block_dns)
		return TCX_NEXT;
	count(BLOCKED);
	return TCX_DROP;
}
char LICENSE[] SEC("license") = "GPL";
