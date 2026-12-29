// guard <interface>: stops and tells all a machine tries to send, one line of JSON each, until standard input closes.
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "guard.h"
#include "guard.skel.h"

// The name a DNS question asks for. The bytes are the attacker's: only letters, digits, - _ . are passed on.
static void asked(const struct tried *t, char *out, size_t room)
{
	size_t at = 12, n = 0;
	out[0] = 0;
	while (at < t->length && t->payload[at]) {
		size_t part = t->payload[at++];
		if (part > 63 || at + part > t->length || n + part + 2 > room) return;
		if (n) out[n++] = '.';
		for (size_t i = 0; i < part; i++) { unsigned char c = t->payload[at + i]; out[n++] = isalnum(c) || c == '-' || c == '_' ? c : '?'; }
		at += part; out[n] = 0;
	}
}
static int told(void *ctx, void *data, size_t size)
{
	const struct tried *t = data;
	char to[INET_ADDRSTRLEN], name[256] = "";
	(void)ctx; if (size < sizeof *t) return 0;
	inet_ntop(AF_INET, &t->to, to, sizeof to);
	const char *p = t->protocol == IPPROTO_TCP ? "tcp" : t->protocol == IPPROTO_UDP ? "udp" : t->protocol == IPPROTO_ICMP ? "icmp" : "other";
	if (t->protocol == IPPROTO_UDP && t->port == 53) asked(t, name, sizeof name);
	printf("{\"tried\":{\"protocol\":\"%s\",\"to\":\"%s\",\"port\":%u,\"name\":\"%s\"}}\n", p, to, t->port, name);
	return 0;
}
int main(int argc, char **argv)
{
	int ifindex = argc == 2 ? (int)if_nametoindex(argv[1]) : 0;
	if (!ifindex) { fprintf(stderr, "usage: guard <interface>\n"); return 2; }
	signal(SIGINT, SIG_IGN); // Ctrl+C is the trap's to answer: the guard goes when the trap lets go of it
	struct guard_bpf *s = guard_bpf__open_and_load();
	if (!s) { perror("load"); return 1; }
	LIBBPF_OPTS(bpf_tcx_opts, first, .flags = BPF_F_BEFORE);
	struct bpf_link *l = bpf_program__attach_tcx(s->progs.guard, ifindex, &first);
	struct ring_buffer *r = l ? ring_buffer__new(bpf_map__fd(s->maps.tries), told, NULL, NULL) : NULL;
	if (!r) { perror("attach"); return 1; }
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("{\"guarding\":true}\n");
	struct pollfd in[2] = {{ .fd = 0, .events = POLLIN }, { .fd = ring_buffer__epoll_fd(r), .events = POLLIN }};
	char b[64];
	for (;;) {
		if (poll(in, 2, -1) < 0 && errno != EINTR) break;
		if (in[1].revents) ring_buffer__consume(r);
		if (in[0].revents && read(0, b, sizeof b) <= 0) break;
	}
	__u64 v[SLOTS] = {0};
	for (__u32 k = 0; k < SLOTS; k++) bpf_map_lookup_elem(bpf_map__fd(s->maps.counts), &k, &v[k]);
	printf("{\"ended\":{\"seen\":%llu,\"stopped\":%llu,\"missed\":%llu}}\n", v[SEEN], v[STOPPED], v[MISSED]);
	ring_buffer__free(r); bpf_link__destroy(l); guard_bpf__destroy(s);
	return 0;
}
