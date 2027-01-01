/* Reads the memory of a machine from this server, without the machine: virtax's monitor of it (virtax-vmm) has all of it
 * mapped, from the machine's address 0 on, and the kernel of this server lets root read there. Nothing in the machine is
 * asked, runs or can tell. It only reads. Usage: outside <its network card> <from> <size> [<from> <size> ...], in hex;
 * the bytes go to standard output, one stretch after the other. */
#define _GNU_SOURCE
#include "monitor.h"

int main(int n, char **a) {
  if (n < 4 || n % 2 || strlen(a[1]) < 3) { fprintf(stderr, "usage: outside <its network card> <from> <size> ...\n"); return 2; }
  int pid = open_monitor(a[1]); if (!pid) return 1;
  static char b[1 << 20];
  for (int i = 2; i + 1 < n; i += 2) {
    unsigned long long from = strtoull(a[i], NULL, 16), left = strtoull(a[i + 1], NULL, 16); if (left > 1ULL << 28) { fprintf(stderr, "too long\n"); return 2; }
    while (left) {
      int m = -1; for (int k = 0; k < count; k++) if (from >= maps[k].from && from < maps[k].from + maps[k].size) m = k;
      if (m < 0) { fprintf(stderr, "the machine has no memory at %llx\n", from); return 1; }
      unsigned long long rest = maps[m].from + maps[m].size - from, want = left < sizeof b ? left : sizeof b; if (want > rest) want = rest;
      struct iovec to = { b, want }, at = { (void *)(maps[m].at + (from - maps[m].from)), want }; ssize_t r = process_vm_readv(pid, &to, 1, &at, 1, 0);
      if (r <= 0) { fprintf(stderr, "the memory at %llx cannot be read: %s\n", from, strerror(errno)); return 1; }
      if (fwrite(b, 1, r, stdout) != (size_t)r) return 1; from += r; left -= r;
    }
  }
  return fflush(stdout) ? 1 : 0;
}
