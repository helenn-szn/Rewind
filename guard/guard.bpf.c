// SPDX-License-Identifier: GPL-2.0-only
// Rewind's guard. It sits on the host, in front of virtax's own program, where a machine's packets first
// arrive: nothing inside the machine can see it or turn it off. It lets out only what the machine needs to
// have an address (ARP, DHCP) and what goes to the peers it is given, the other computers of the same made-up company.
// It stops all else, and tells what was tried and which peers a connection was opened to.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "guard.h"

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, SLOTS); __type(key, __u32); __type(value, __u64); } counts SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 18); } tries SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, PEERS); __type(key, __u32); __type(value, __u8); } peers SEC(".maps");

static __always_inline void count(__u32 slot)
{
	__u64 *n = bpf_map_lookup_elem(&counts, &slot);
	if (n) __sync_fetch_and_add(n, 1);
}

static __always_inline int stop(void) { count(STOPPED); return TCX_DROP; }

SEC("tcx/ingress")
int guard(struct __sk_buff *skb)
{
	struct iphdr ip;
	__be16 ports[2] = {};
	__u32 at;
	int peer;

	count(SEEN);
	if (skb->protocol == bpf_htons(ETH_P_ARP))
		return TCX_NEXT;
	if (skb->protocol != bpf_htons(ETH_P_IP) || bpf_skb_load_bytes(skb, ETH_HLEN, &ip, sizeof(ip)) || ip.ihl < 5)
		return stop();
	at = ETH_HLEN + ip.ihl * 4;
	peer = bpf_map_lookup_elem(&peers, &ip.daddr) != NULL;
	if (ip.protocol == IPPROTO_TCP || ip.protocol == IPPROTO_UDP) {
		// A later fragment has no ports, and a first one could hide them: both are stopped, the first is told.
		if (bpf_skb_load_bytes(skb, at, ports, sizeof(ports)))
			return peer ? TCX_NEXT : stop();
		if (ip.protocol == IPPROTO_UDP && ports[0] == bpf_htons(68) && ports[1] == bpf_htons(67))
			return TCX_NEXT;
	}
	if (ip.protocol == IPPROTO_TCP) {
		__u8 flags;
		if (bpf_skb_load_bytes(skb, at + 13, &flags, 1) || (flags & 0x12) != 0x02)
			return peer ? TCX_NEXT : stop(); // only a connection's first packet is told
	}
	struct tried *t = bpf_ringbuf_reserve(&tries, sizeof(*t), 0);
	if (!t) { count(MISSED); return stop(); } // a connection that cannot be told of is not let through either
	t->from = ip.saddr; t->to = ip.daddr; t->from_port = bpf_ntohs(ports[0]); t->port = bpf_ntohs(ports[1]);
	t->protocol = ip.protocol; t->kind = peer ? PEER : STOP; t->length = 0;
	if (ip.protocol == IPPROTO_UDP && skb->len > at + 8) {
		__u32 n = skb->len - at - 8;
		if (n > PAYLOAD - 1) n = PAYLOAD - 1;
		n &= PAYLOAD - 1; // says the bound in a form the kernel's checker follows
		if (n && !bpf_skb_load_bytes(skb, at + 8, t->payload, n)) t->length = n;
	}
	bpf_ringbuf_submit(t, 0);
	return peer ? TCX_NEXT : stop();
}
char LICENSE[] SEC("license") = "GPL";
