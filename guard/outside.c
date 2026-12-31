/* Reads the memory of a machine from this server, without the machine: virtax's monitor of it (virtax-vmm) has all of it
 * mapped, from the machine's address 0 on, and the kernel of this server lets root read there. Nothing in the machine is
 * asked, runs or can tell. It only reads. Usage: outside <machine id> <from> <size> [<from> <size> ...], in hex;
 * the bytes go to standard output, one stretch after the other. */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

enum { MOST = 16 };
static struct { unsigned long long at, from, size; } maps[MOST];

static int monitor(const char *id) {
  DIR *d = opendir("/proc"); struct dirent *x; int found = 0; char others[800] = ""; size_t seen = 0;
  while (d && (x = readdir(d))) {
    char p[300], exe[512], b[8192]; if (!isdigit((unsigned char)*x->d_name)) continue;
    snprintf(p, sizeof p, "/proc/%s/exe", x->d_name); ssize_t n = readlink(p, exe, sizeof exe - 1); if (n <= 0) continue;
    exe[n] = 0; if (!strstr(exe, "/virtax-vmm")) continue;
    snprintf(p, sizeof p, "/proc/%s/cmdline", x->d_name); FILE *f = fopen(p, "r"); if (!f) continue;
    n = fread(b, 1, sizeof b - 1, f); fclose(f); for (ssize_t i = 0; i < n; i++) if (!b[i]) b[i] = ' '; b[n] = 0;
    if (seen < sizeof others) { int w = snprintf(others + seen, sizeof others - seen, "  %.200s\n", b); if (w > 0) seen += w; }
    if (strstr(b, id)) { if (found) { fprintf(stderr, "two monitors name %s\n", id); return 0; } found = atoi(x->d_name); }
  }
  if (d) closedir(d); if (!found) fprintf(stderr, "no monitor names the machine %s; there are:\n%s", id, others);
  return found;
}

int main(int n, char **a) {
  if (n < 4 || n % 2 || strlen(a[1]) < 8) { fprintf(stderr, "usage: outside <machine id> <from> <size> ...\n"); return 2; }
  int pid = monitor(a[1]), count = 0; if (!pid) return 1;
  char p[64], l[1024]; snprintf(p, sizeof p, "/proc/%d/maps", pid); FILE *f = fopen(p, "r"); if (!f) { perror(p); return 1; }
  while (fgets(l, sizeof l, f)) { unsigned long long s, e, o; if (strstr(l, "/dev/virtax-memory") && sscanf(l, "%llx-%llx %*s %llx", &s, &e, &o) == 3 && count < MOST) { maps[count].at = s; maps[count].from = o; maps[count++].size = e - s; } }
  fclose(f); if (!count) { fprintf(stderr, "the monitor of %s maps no memory of a machine\n", a[1]); return 1; }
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
