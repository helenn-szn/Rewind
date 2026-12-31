/* What runs on this computer, and what its programs hold in memory, asked of the kernel itself. It is static and looks
 * through a view of /proc of its own (fsopen), so that nothing an attacker changed (ps, ls, the C library, LD_PRELOAD,
 * something mounted over /proc) stands in between. An attacker who changed the kernel could still mislead it.
 * Reads one line, the word to look for in hex or nothing, so that the word itself lies in no other program's memory.
 * Writes JSON. All that comes from the attacker is in hex: Rewind decodes it outside. */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { CHUNK = 1 << 20, WORD = 256, SHOWN = 6, BEFORE = 96, AFTER = 288, HEAD = 1200, FILES = 20 };
static int proc = -1, own;
static unsigned char low[256];
static unsigned long long looked;

static void hex(const void *p, size_t n) { const unsigned char *b = p; putchar('"'); while (n--) printf("%02x", *b++); putchar('"'); }
static ssize_t whole(int dir, const char *path, char *to, size_t most) {
  int f = openat(dir, path, O_RDONLY | O_CLOEXEC); if (f < 0) return -1;
  size_t n = 0; ssize_t r; while (n < most && (r = read(f, to + n, most - n)) > 0) n += r;
  close(f); return n;
}
/* The time a process started, its parent and its state, or 0 if there is none. Its name may hold anything, so count from the last ')'. */
static unsigned long long began(int dir, const char *path, int *parent, char *state) {
  char b[2048], *p; ssize_t n = whole(dir, path, b, sizeof b - 1); if (n <= 0) return 0;
  b[n] = 0; if (!(p = strrchr(b, ')'))) return 0;
  unsigned long long t = 0; int up = 0; char s = 0;
  if (sscanf(p + 1, " %c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %*u %*u %*d %*d %*d %*d %*d %*d %llu", &s, &up, &t) != 3) return 0;
  if (parent) *parent = up; if (state) *state = s; return t ? t : 1;
}

struct word { unsigned char b[2 * WORD]; size_t n; };
static const unsigned char *find(const unsigned char *h, size_t n, const struct word *w) {
  if (n < w->n) return NULL;
  for (const unsigned char *end = h + n - w->n; h <= end; h++) if (low[*h] == w->b[0]) { size_t i = 1; while (i < w->n && low[h[i]] == w->b[i]) i++; if (i == w->n) return h; }
  return NULL;
}
static void search(int mem, unsigned long long from, unsigned long long to, const char *where, const struct word *words, int kinds, int *shown, int *total, uint64_t *had) {
  static unsigned char b[CHUNK + 2 * WORD]; size_t keep = 0;
  for (unsigned long long at = from; at < to; ) {
    size_t want = to - at < CHUNK ? to - at : CHUNK; ssize_t r = pread(mem, b + keep, want, at);
    if (r <= 0) { at = (at & ~4095ULL) + 4096; keep = 0; continue; } /* a page that cannot be read is stepped over */
    size_t have = keep + r; unsigned long long base = at - keep; looked += r;
    for (int k = 0; k < kinds; k++) for (const unsigned char *p = b, *f; (f = find(p, have - (p - b), &words[k])); p = f + 1) {
      if ((size_t)(f - b) + words[k].n <= keep) continue; /* told already, in the chunk before */
      ++*total; if (*shown >= SHOWN) continue;
      unsigned long long hit = base + (f - b), s = hit - from > BEFORE ? hit - BEFORE : from; unsigned char c[BEFORE + AFTER];
      size_t n = to - s < sizeof c ? to - s : sizeof c; ssize_t g = pread(mem, c, n, s); if (g <= 0) continue;
      uint64_t sum = 1469598103934665603ULL; for (size_t i = hit - s; i < (size_t)g && i < hit - s + words[k].n + 64; i++) sum = (sum ^ c[i]) * 1099511628211ULL;
      int again = 0; for (int i = 0; i < *shown; i++) again |= had[i] == sum;
      if (again) continue; /* the same words elsewhere in it: counted, not shown again */
      had[*shown] = sum; printf("%s{\"at\":\"%llx\",\"wide\":%s,\"before\":%llu,\"where\":", (*shown)++ ? "," : "", hit, k ? "true" : "false", hit - s); hex(where, strlen(where)); printf(",\"bytes\":"); hex(c, g); putchar('}');
    }
    keep = words[0].n * 2 < have ? words[0].n * 2 : have; memmove(b, b + have - keep, keep); at += r;
  }
}

/* Which file its program came from, if it is one that runs scripts: 1 a file that is no longer there, 2 no file at all, 0 neither. */
static int script(const char *pid, char *args, size_t n, char *path, size_t most) {
  static const char *runs[] = { "python", "perl", "ruby", "node", "php", "bash", "dash", "sh", "zsh", "ash", NULL };
  const char *a = args, *name = strrchr(a, '/'); name = name ? name + 1 : a; if (*name == '-') name++; int is = 0;
  for (int i = 0; runs[i]; i++) { size_t l = strlen(runs[i]); if (!strncmp(name, runs[i], l) && (!name[l] || isdigit((unsigned char)name[l]) || name[l] == '.')) is = 1; }
  if (!is) return 0;
  struct stat s; char p[4400];
  for (a += strlen(a) + 1; a < args + n; a += strlen(a) + 1) {
    if (!strcmp(a, "-") || !strcmp(a, "-s")) return 2;
    if (!strncmp(a, "-c", 2) || !strncmp(a, "-m", 2) || !strncmp(a, "-e", 2)) return 0; /* its program is in its own command line */
    if (*a == '-') continue;
    snprintf(path, most, "%s", a); snprintf(p, sizeof p, "%s/%s/%s", pid, *a == '/' ? "root" : "cwd", a);
    return fstatat(proc, p, &s, 0) && errno == ENOENT;
  }
  snprintf(p, sizeof p, "%s/fd/0", pid); return !fstatat(proc, p, &s, 0) && (S_ISFIFO(s.st_mode) || S_ISSOCK(s.st_mode) || S_ISREG(s.st_mode)) ? 2 : 0;
}

static int one(const char *pid, int first, const struct word *words, int kinds) {
  static char maps[1 << 22], args[1 << 14]; char p[512], exe[4200], file[4200] = "", state; int parent; struct stat s;
  snprintf(p, sizeof p, "%s/stat", pid); unsigned long long t = began(proc, p, &parent, &state); if (!t || state == 'Z') return 0;
  snprintf(p, sizeof p, "%s/exe", pid); ssize_t e = readlinkat(proc, p, exe, sizeof exe - 1); if (e <= 0) return 0; /* a part of the kernel */
  exe[e] = 0; int gone = !fstatat(proc, p, &s, 0) && s.st_nlink == 0; long long size = gone ? s.st_size : 0;
  snprintf(p, sizeof p, "%s/cmdline", pid); ssize_t n = whole(proc, p, args, sizeof args - 1); if (n < 0) n = 0; args[n] = 0;
  char seen[64]; snprintf(seen, sizeof seen, "/proc/%s/stat", pid); int hidden = began(AT_FDCWD, seen, NULL, NULL) != t;
  if (hidden) { snprintf(p, sizeof p, "%s/stat", pid); hidden = began(proc, p, NULL, NULL) == t; } /* it has not just ended */
  int from = n ? script(pid, args, n, file, sizeof file) : 0;
  printf("%s{\"pid\":%s,\"parent\":%d,\"began\":%llu,\"exe\":", first ? "" : ",", pid, parent, t); hex(exe, e); printf(",\"args\":"); hex(args, n);
  printf(",\"gone\":%s,\"size\":%lld,\"hidden\":%s,\"script\":%d,\"file\":", gone ? "true" : "false", size, hidden ? "true" : "false", from); hex(file, from == 1 ? strlen(file) : 0);

  /* Files it still holds open that were deleted: what was in them can still be read. */
  printf(",\"open\":["); snprintf(p, sizeof p, "%s/fd", pid); int d = openat(proc, p, O_RDONLY | O_DIRECTORY | O_CLOEXEC), f = 0; DIR *dir = d < 0 ? NULL : fdopendir(d); struct dirent *x;
  while (dir && f < FILES && (x = readdir(dir))) {
    if (!isdigit((unsigned char)*x->d_name) || fstatat(d, x->d_name, &s, 0) || !S_ISREG(s.st_mode) || s.st_nlink) continue;
    char l[4200], b[HEAD]; ssize_t m = readlinkat(d, x->d_name, l, sizeof l); int o = openat(d, x->d_name, O_RDONLY | O_NONBLOCK | O_CLOEXEC); ssize_t g = o < 0 ? 0 : pread(o, b, sizeof b, 0); if (o >= 0) close(o);
    printf("%s{\"size\":%lld,\"path\":", f++ ? "," : "", (long long)s.st_size); hex(l, m > 0 ? m : 0); printf(",\"text\":"); hex(b, g > 0 ? g : 0); putchar('}');
  }
  if (dir) closedir(dir); else if (d >= 0) close(d);

  /* Its memory. What only repeats a file that is on the disk, and cannot be written to, is not looked through. */
  printf("],\"holds\":["); snprintf(p, sizeof p, "%s/maps", pid); n = whole(proc, p, maps, sizeof maps - 1); if (n < 0) n = 0; maps[n] = 0;
  snprintf(p, sizeof p, "%s/mem", pid); int mem = openat(proc, p, O_RDONLY | O_CLOEXEC), shown = 0, total = 0, codes = 0; unsigned long long bytes = 0; uint64_t had[SHOWN];
  for (char *l = maps, *next; *l; l = next) {
    next = strchr(l, '\n'); if (next) *next++ = 0; else next = l + strlen(l);
    unsigned long long a, b, inode; char mode[8]; int at = 0; if (sscanf(l, "%llx-%llx %7s %*x %*s %llu %n", &a, &b, mode, &inode, &at) < 4) continue;
    const char *name = l + at; if (mode[2] == 'x' && !*name) { codes++; bytes += b - a; }
    if (!kinds || mem < 0 || mode[0] != 'r' || !strncmp(name, "[v", 2) || (inode && mode[1] != 'w' && !strstr(name, " (deleted)"))) continue;
    search(mem, a, b, name, words, kinds, &shown, &total, had);
  }
  if (mem >= 0) close(mem);
  printf("],\"found\":%d,\"read\":%s,\"code\":%d,\"codeBytes\":%llu}", total, mem < 0 ? "false" : "true", codes, bytes);
  return 1;
}

/* virtax's init keeps the programs of a machine in a pid and a mount namespace of their own, and its guest services
 * outside. Run as one of those, which is told by the word "in", go in first: process numbers, paths and what is mounted are then those the machine has,
 * while this program's file stays where nothing inside can reach it. The namespace is that of the first process that is
 * number 1 one level down: init made it before anything of the machine
 * ran. Run inside already, never go in: what is one level down there may be of the attacker's making. */
static void go_in(void) {
  DIR *d = opendir("/proc"); int world = 0;
  for (struct dirent *x; d && (x = readdir(d)); ) {
    char p[300], b[4096], *l; int out, in, more; if (!isdigit((unsigned char)*x->d_name)) continue;
    snprintf(p, sizeof p, "/proc/%s/status", x->d_name); ssize_t n = whole(AT_FDCWD, p, b, sizeof b - 1); if (n <= 0) continue;
    b[n] = 0; if (!(l = strstr(b, "\nNSpid:"))) continue;
    if (strchr(l + 1, '\n')) *strchr(l + 1, '\n') = 0;
    if (sscanf(l + 7, "%d %d %d", &out, &in, &more) == 2 && in == 1 && (!world || out < world)) world = out;
  }
  if (d) closedir(d);
  if (!world) return;
  char p[64]; snprintf(p, sizeof p, "/proc/%d/ns/pid", world); int pid = open(p, O_RDONLY | O_CLOEXEC); snprintf(p, sizeof p, "/proc/%d/ns/mnt", world); int mnt = open(p, O_RDONLY | O_CLOEXEC);
  if (pid < 0 || mnt < 0 || setns(pid, CLONE_NEWPID) || setns(mnt, CLONE_NEWNS)) { fprintf(stderr, "the machine's own namespaces cannot be entered: %s\n", strerror(errno)); exit(1); }
  close(pid); close(mnt); pid_t c = fork(); int how;
  if (c < 0) { fprintf(stderr, "%s\n", strerror(errno)); exit(1); }
  if (c) { while (waitpid(c, &how, 0) < 0 && errno == EINTR) ; exit(WIFEXITED(how) ? WEXITSTATUS(how) : 1); }
}

int main(int count, char **said) {
  if (count > 1 && !strcmp(said[1], "in")) go_in();
  static char line[2 * WORD + 2]; struct word words[2] = {{{0}, 0}, {{0}, 0}}; int kinds = 0, first = 1; own = getpid();
  for (int i = 0; i < 256; i++) low[i] = i < 128 ? tolower(i) : i;
  if (fgets(line, sizeof line, stdin)) {
    unsigned v; for (char *p = line; words[0].n < WORD && isxdigit((unsigned char)p[0]) && isxdigit((unsigned char)p[1]); p += 2) { sscanf(p, "%2x", &v); words[0].b[words[0].n++] = low[v]; }
    if (words[0].n) { kinds = 2; for (size_t i = 0; i < words[0].n; i++) { words[1].b[2 * i] = words[0].b[i]; words[1].b[2 * i + 1] = 0; if (words[0].b[i] > 127) kinds = 1; } words[1].n = 2 * words[0].n; }
  }
  int fs = syscall(SYS_fsopen, "proc", 1); if (fs >= 0 && !syscall(SYS_fsconfig, fs, 6, NULL, NULL, 0)) proc = syscall(SYS_fsmount, fs, 1, 0);
  int private = proc >= 0; if (!private) proc = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  int d = proc < 0 ? -1 : openat(proc, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC); DIR *dir = d < 0 ? NULL : fdopendir(d); if (!dir) { fprintf(stderr, "the list of programs cannot be read: %s\n", strerror(errno)); return 1; }
  printf("{\"private\":%s,\"programs\":[", private ? "true" : "false"); int n = 0;
  for (struct dirent *x; (x = readdir(dir)); ) if (isdigit((unsigned char)*x->d_name) && atoi(x->d_name) != own && one(x->d_name, first, words, kinds)) { first = 0; n++; }
  printf("],\"count\":%d,\"looked\":%llu}\n", n, looked); return ferror(stdout) || fflush(stdout) ? 1 : 0;
}
