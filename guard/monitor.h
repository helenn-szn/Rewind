/* Finds the monitor of a machine on this server, and where in it the machine's memory lies. */
#pragma once
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

enum { MOST = 16 };
static int count;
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

static int open_monitor(const char *card) {
  int pid = monitor(card); if (!pid) return 0;
  char p[64], l[1024]; snprintf(p, sizeof p, "/proc/%d/maps", pid); FILE *f = fopen(p, "r"); if (!f) { perror(p); return 0; }
  while (fgets(l, sizeof l, f)) { unsigned long long s, e, o; if (strstr(l, "/dev/virtax-memory") && sscanf(l, "%llx-%llx %*s %llx", &s, &e, &o) == 3 && count < MOST) { maps[count].at = s; maps[count].from = o; maps[count++].size = e - s; } }
  fclose(f); if (!count) { fprintf(stderr, "the monitor of %s maps no memory of a machine\n", card); return 0; }
  return pid;
}
