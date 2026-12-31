/* Reads the memory of a machine from this server, without the machine: virtax's monitor of it (virtax-vmm) has all of it
 * mapped, from the machine's address 0 on, and the kernel of this server lets root read there. Nothing in the machine is
 * asked, runs or can tell. It only reads. Usage: outside <its network card> <from> <size> [<from> <size> ...], in hex;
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

/* The monitor that has this network card open (`iff` in /proc/PID/fdinfo of its /dev/net/tun). A monitor's own name tells
 * nothing of its machine, and the card is of one machine only. */
static int monitor(const char *card) {
  DIR *d = opendir("/proc"); struct dirent *x, *y; int found = 0, seen = 0;
  while (d && (x = readdir(d))) {
    char p[600], exe[512], l[256], name[64]; if (!isdigit((unsigned char)*x->d_name)) continue;
    snprintf(p, sizeof p, "/proc/%.20s/exe", x->d_name); ssize_t n = readlink(p, exe, sizeof exe - 1); if (n <= 0) continue;
    exe[n] = 0; if (!strstr(exe, "/virtax-vmm")) continue;
    seen++; snprintf(p, sizeof p, "/proc/%.20s/fdinfo", x->d_name); DIR *f = opendir(p); int has = 0;
    while (f && (y = readdir(f))) {
      if (!isdigit((unsigned char)*y->d_name)) continue;
      snprintf(p, sizeof p, "/proc/%.20s/fdinfo/%.20s", x->d_name, y->d_name); FILE *o = fopen(p, "r");
      while (o && fgets(l, sizeof l, o)) if (sscanf(l, "iff: %63s", name) == 1 && !strcmp(name, card)) has = 1;
      if (o) fclose(o);
    }
    if (f) closedir(f);
    if (has && found) { fprintf(stderr, "two monitors have the card %s\n", card); return 0; }
    if (has) found = atoi(x->d_name);
  }
  if (d) closedir(d);
  if (!found) fprintf(stderr, "none of %d monitors has the network card %s\n", seen, card);
  return found;
}

int main(int n, char **a) {
  if (n < 4 || n % 2 || strlen(a[1]) < 3) { fprintf(stderr, "usage: outside <its network card> <from> <size> ...\n"); return 2; }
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
