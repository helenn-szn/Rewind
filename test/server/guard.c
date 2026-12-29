// guard <interface> <watch|block-dns>: runs until its standard input closes, then prints what it counted.
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <net/if.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "guard.skel.h"
int main(int argc, char **argv)
{
	if (argc != 3) { fprintf(stderr, "usage: guard <interface> <watch|block-dns>\n"); return 2; }
	int ifindex = if_nametoindex(argv[1]);
	if (!ifindex) { perror(argv[1]); return 1; }
	struct guard_bpf *s = guard_bpf__open();
	if (!s) { perror("open"); return 1; }
	s->rodata->block_dns = !strcmp(argv[2], "block-dns");
	if (guard_bpf__load(s)) { perror("load"); return 1; }
	LIBBPF_OPTS(bpf_tcx_opts, o, .flags = BPF_F_BEFORE);
	struct bpf_link *l = bpf_program__attach_tcx(s->progs.guard, ifindex, &o);
	if (!l) { perror("attach"); return 1; }
	__u32 ids[16] = {0};
	LIBBPF_OPTS(bpf_prog_query_opts, q, .prog_ids = ids, .prog_cnt = 16);
	int place = -1;
	struct bpf_prog_info info = {0}; __u32 len = sizeof info;
	bpf_prog_get_info_by_fd(bpf_program__fd(s->progs.guard), &info, &len);
	if (!bpf_prog_query_opts(ifindex, BPF_TCX_INGRESS, &q))
		for (unsigned i = 0; i < q.prog_cnt; i++) if (ids[i] == info.id) place = i + 1;
	printf("{\"attached\":true,\"place\":%d,\"of\":%u}\n", place, q.prog_cnt); fflush(stdout);
	char b[64]; while (read(0, b, sizeof b) > 0);
	__u64 v[3] = {0};
	for (__u32 k = 0; k < 3; k++) bpf_map_lookup_elem(bpf_map__fd(s->maps.counts), &k, &v[k]);
	printf("{\"all\":%llu,\"dns\":%llu,\"blocked\":%llu}\n", v[0], v[1], v[2]);
	bpf_link__destroy(l); guard_bpf__destroy(s); return 0;
}
