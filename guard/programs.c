/* Which programs run in a machine, read from this server out of its bare memory. The machine is not asked, and no list
 * that its kernel keeps is followed: every place in memory that looks like a running program is found by its shape.
 *
 * virtax's guest kernel carries no description of its structures. So the shape is learned, from a copy of the first save,
 * in which no attacker has been and whose programs are known. What fits all of them there is where to look later.
 *
 *   programs CARD learn CODE TEXT INIT_TASK PAGE_OFFSET_BASE   what runs is told on standard input, a line for each:
 *                                                              its number, gone (0 or 1), its file and its words in hex
 *   programs CARD list SHAPE...                                what runs, as JSON
 *   programs CARD blind PID SHAPE...                           for our own proof: makes the kernel of a copy forget one
 *                                                              program, which runs on. It is the only thing here that writes
 * CARD is the machine's network card, or @FILE for memory that lies in a file. Numbers are in hex. */
#define _GNU_SOURCE
#include <ctype.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "monitor.h"

typedef uint64_t u64; typedef uint32_t u32;
enum { TASK = 12288, MM = 4096, MOST_TASKS = 1 << 16, MOST_TOLD = 512 };
static unsigned char *ram; static u64 size; static int vmm; /* all of the machine's memory, by its own addresses */
static struct { u64 code, text, base, comm, tasks, pid, leader, number, nr, mm, exe, dentry, name, args, top, levels; } s;
#define SHAPE (sizeof s / sizeof(u64))

static int in(u64 p, u64 n) { return p < size && n <= size - p; }
static u64 at(u64 p) { u64 v = 0; if (in(p, 8)) memcpy(&v, ram + p, 8); return v; }
static u32 half(u64 p) { u32 v = 0; if (in(p, 4)) memcpy(&v, ram + p, 4); return v; }
/* Where a kernel address lies in memory: in the kernel itself, or in its map of all memory. ~0 if neither. */
static u64 place(u64 v) {
  if (s.base && v >= s.base && v - s.base < size) return v - s.base;
  if (v >= s.text && v - s.text < (1ULL << 30) && in(s.code + (v - s.text), 8)) return s.code + (v - s.text);
  return ~0ULL;
}
static int direct(u64 v) { return s.base && !(v & 7) && v >= s.base && v - s.base < size && v - s.base; }
static int printable(u64 p, size_t most) { size_t i = 0; if (!in(p, most)) return 0; for (; i < most && ram[p + i]; i++) if (ram[p + i] < 32 || ram[p + i] > 126) return 0; return i && i < most; }

/* Words in a program's own memory, by way of its page tables. */
static u64 own(u64 top, u64 v) {
  u64 table = place(top); if (table == ~0ULL) return ~0ULL;
  for (int l = (int)s.levels - 1; l >= 0; l--) {
    u64 e = at(table + ((v >> (12 + 9 * l)) & 511) * 8); if (!(e & 1)) return ~0ULL;
    u64 to = e & 0x000ffffffffff000ULL; if (l && (e & 128)) { u64 span = (1ULL << (12 + 9 * l)) - 1; return (to & ~span) | (v & span); }
    table = to;
  }
  return table | (v & 4095);
}
static size_t pull(u64 top, u64 a, u64 b, unsigned char *to, size_t most) {
  size_t n = 0; while (a < b && n < most) { u64 p = own(top, a); size_t k = 4096 - (a & 4095); if (k > b - a) k = b - a; if (k > most - n) k = most - n; if (!in(p, k)) break; memcpy(to + n, ram + p, k); n += k; a += k; }
  return n;
}
static size_t words(u64 mm, unsigned char *to, size_t most) {
  u64 a = at(mm + s.args), b = at(mm + s.args + 8), top = at(mm + s.top); if (a >= b || b - a > (1 << 21) || b >= 1ULL << 56) return 0;
  /* As the kernel tells it: a program that wrote a longer name over its words, as sshd does, goes on past their end. */
  unsigned char last; if (pull(top, b - 1, b, &last, 1) == 1 && last) { size_t got = pull(top, a, a + most, to, most), l = strnlen((char *)to, got); return l + (l < got); } /* with the zero that ends it */
  return pull(top, a, b, to, most);
}
/* The file a program runs, by the names from it up to the root of what it lies on. */
static size_t file(u64 mm, char *to, size_t most, int *gone) {
  u64 f = place(at(mm + s.exe)); if (f == ~0ULL || !at(mm + s.exe)) return 0;
  u64 d = place(at(f + s.dentry)); char b[4096]; size_t end = sizeof b; if (d == ~0ULL) return 0;
  if (gone) *gone = !at(d + s.name - 24); /* no longer among the names of its directory */
  for (int i = 0; i < 64; i++) {
    u64 up = at(d + s.name - 16), n = place(at(d + s.name)); if (n == ~0ULL) return 0;
    size_t l = 0; while (l < 255 && in(n + l, 1) && ram[n + l]) l++;
    if (place(up) == d) { if (end == sizeof b && l && ram[n] != '/') { end -= l; memcpy(b + end, ram + n, l); } break; } /* the top: a memory file has only its name */
    if (!l || end < l + 1) return 0; end -= l; memcpy(b + end, ram + n, l); b[--end] = '/'; d = place(up); if (d == ~0ULL) return 0;
  }
  size_t l = sizeof b - end; if (l >= most) return 0; memcpy(to, b + end, l); to[l] = 0; return l;
}
static void hex(const void *p, size_t n) { const unsigned char *b = p; putchar('"'); while (n--) printf("%02x", *b++); putchar('"'); }

/* Its number in the machine. virtax's init keeps the machine's programs one level below its own. 0: one of init's own. */
static u32 number(u64 task) { u64 q = place(at(task + s.number)); return q != ~0ULL && half(q + 4) >= 1 && half(q + 4) < 32 ? half(q + s.nr + 16) : 0; }

/* A part of a running program: it has memory of its own, and points to the first part of its program, which points to
 * itself and has the number that this one gives for the whole. */
static int looks(u64 p) {
  u64 l = at(p + s.leader); if (!direct(l)) return 0;
  u64 lead = l - s.base; if (!in(lead, TASK / 2) || at(lead + s.leader) != l) return 0;
  u32 id = half(p + s.pid), all = half(p + s.pid + 4); if (!id || !all || id > 1u << 22 || half(lead + s.pid) != all || half(lead + s.pid + 4) != all) return 0;
  u64 m = at(p + s.mm); if (!direct(m) || !printable(p + s.comm, 16)) return 0;
  u64 q = at(p + s.number); return direct(q) && half(q - s.base + s.nr) == id;
}
static int list(void) {
  static struct { u32 all, parts; u64 task, lead; } found[MOST_TASKS]; int n = 0; unsigned char w[4096]; char f[4096];
  for (u64 p = 0; p + TASK / 2 <= size; p += 64) {
    if (!looks(p)) continue;
    u64 lead = at(p + s.leader) - s.base; int i = 0; while (i < n && found[i].lead != lead) i++;
    if (i < n) { found[i].parts++; if (p == lead) found[i].task = p; } else if (n < MOST_TASKS) { found[n].all = half(p + s.pid + 4); found[n].parts = 1; found[n].task = p; found[n++].lead = lead; }
  }
  printf("{\"programs\":["); for (int i = 0; i < n; i++) {
    u64 t = found[i].task, mm = place(at(t + s.mm)); int gone = 0; size_t a = words(mm, w, sizeof w), b = file(mm, f, sizeof f, &gone);
    printf("%s{\"pid\":%u,\"world\":%u,\"parts\":%u,\"name\":", i ? "," : "", number(found[i].lead), found[i].all, found[i].parts); hex(ram + t + s.comm, strnlen((char *)ram + t + s.comm, 16));
    printf(",\"gone\":%s,\"exe\":", gone ? "true" : "false"); hex(f, b); printf(",\"args\":"); hex(w, a); putchar('}');
  }
  printf("],\"looked\":%" PRIu64 "}\n", size); return n ? 0 : (fprintf(stderr, "no program was found in its memory\n"), 1);
}

/* ---- learning ---- */
static struct { u32 pid; int gone; char exe[4096]; unsigned char args[4096]; size_t n, e; u64 task; } told[MOST_TOLD]; static int tolds;
static u64 all[MOST_TASKS]; static int alls;
static int no(const char *what) { fprintf(stderr, "the shape of this kernel was not learned: %s\n", what); return 1; }
static size_t bytes(const char *h, unsigned char *to, size_t most) { size_t n = 0; unsigned v; while (n < most && isxdigit((unsigned char)h[0]) && isxdigit((unsigned char)h[1])) { sscanf(h, "%2x", &v); to[n++] = v; h += 2; } return n; }
static int walk(u64 init, u64 o) { /* every program from the first, if this is the list of all of them */
  u64 from = place(init) + o, here = at(from), before = init + o; int k2 = 0; alls = 0;
  while (here != init + o) {
    if (!direct(here) || alls == MOST_TASKS) return 0;
    u64 p = here - s.base; if (p < o || !in(p - o, TASK / 2) || at(p + 8) != before || !printable(p - o + s.comm, 16)) return 0;
    if (!strcmp((char *)ram + p - o + s.comm, "kthreadd")) k2 = alls + 1; all[alls++] = p - o; before = here; here = at(p);
  }
  return k2 == 2 && alls > 2 && at(from + 8) == before;
}
static int learn(u64 init, u64 base) {
  static char l[20000], a[9000], b[9000]; unsigned p; int g;
  while (fgets(l, sizeof l, stdin) && tolds < MOST_TOLD) { *b = 0; if (sscanf(l, "%u %d %8999s %8999s", &p, &g, a, b) < 3) continue; told[tolds].pid = p; told[tolds].gone = g; told[tolds].e = bytes(a, (unsigned char *)told[tolds].exe, 4095); told[tolds].n = bytes(b, told[tolds].args, 4096); tolds++; }
  if (!tolds) return no("nothing was told of what runs");
  u64 first = place(init); s.base = at(place(base)); if (first == ~0ULL || s.base < 0xff00000000000000ULL || s.base & 0xfff) return no("its map of memory");
  for (s.comm = 0; s.comm < TASK && memcmp(ram + first + s.comm, "swapper", 7); s.comm++) ; if (s.comm == TASK) return no("names");
  for (s.tasks = 0; s.tasks < TASK && !walk(init, s.tasks); s.tasks += 8) ; if (s.tasks == TASK) return no("the list of programs");
  for (s.pid = 0; s.pid < TASK; s.pid += 4) { int ok = half(first + s.pid) == 0 && half(all[0] + s.pid) == 1 && half(all[1] + s.pid) == 2; for (int i = 0; ok && i < alls; i++) ok = half(all[i] + s.pid) && half(all[i] + s.pid) == half(all[i] + s.pid + 4) && (!i || half(all[i] + s.pid) != half(all[i - 1] + s.pid)); if (ok) break; }
  if (s.pid == TASK) return no("numbers");
  for (s.leader = 0; s.leader < TASK; s.leader += 8) { int ok = at(first + s.leader) == init; for (int i = 0; ok && i < alls; i++) ok = at(all[i] + s.leader) == s.base + all[i]; if (ok) break; }
  if (s.leader == TASK) return no("the first part of a program");
  int ok = 0; for (s.number = 0; s.number < TASK && !ok; s.number += ok ? 0 : 8) for (s.nr = 8; s.nr < 256; s.nr += 4) {
    ok = 1; for (int i = 0; ok && i < alls; i++) { u64 q = at(all[i] + s.number); ok = direct(q) && half(q - s.base + s.nr) == half(all[i] + s.pid) && half(q - s.base + 4) < 32; } if (ok) break; }
  if (!ok) return no("numbers in the machine");
  int kept = 0; for (int k = 0; k < tolds; k++) { /* one that has ended since is left out */
    for (int i = 0; i < alls; i++) if (number(all[i]) == told[k].pid) told[k].task = all[i];
    if (told[k].task) { if (kept != k) told[kept] = told[k]; kept++; } }
  if (kept * 2 <= tolds) return no("most of the programs that were told are not in the list"); tolds = kept;
  /* Its memory, and in there the file it runs: the one way through that gives each of them its own file. */
  ok = 0; for (s.mm = 0; s.mm < TASK && !ok; s.mm += ok ? 0 : 8) {
    int fits = !at(all[1] + s.mm); for (int k = 0; fits && k < tolds; k++) { u64 m = at(told[k].task + s.mm); fits = direct(m) && at(told[k].task + s.mm + 8) == m; } if (!fits) continue;
    u64 m = at(told[0].task + s.mm) - s.base;
    for (s.exe = 0; s.exe < MM && !ok; s.exe += ok ? 0 : 8) { u64 f = at(m + s.exe); if (!direct(f)) continue;
      for (s.dentry = 0; s.dentry < 512 && !ok; s.dentry += ok ? 0 : 8) { u64 d = at(f - s.base + s.dentry); if (!direct(d)) continue;
        for (s.name = 24; s.name < 192; s.name += 8) { char got[4096]; ok = 1;
          for (int k = 0; ok && k < tolds; k++) { int gone = 0; size_t n = file(at(told[k].task + s.mm) - s.base, got, sizeof got, &gone), e = told[k].e; ok = n > 1 && n <= e && !memcmp(told[k].exe + e - n, got, n) && gone == told[k].gone; }
          if (ok) break; } } } }
  if (!ok) return no("the files they run");
  ok = 0; u64 m = at(told[0].task + s.mm) - s.base; unsigned char got[4096];
  for (s.levels = 4; s.levels <= 5 && !ok; s.levels += !ok) for (s.top = 0; s.top < MM && !ok; s.top += ok ? 0 : 8) { u64 t = at(m + s.top); if (!direct(t) || t & 4095) continue;
    for (s.args = 0; s.args < MM; s.args += 8) { ok = 1; for (int k = 0; ok && k < tolds; k++) { u64 mk = at(told[k].task + s.mm) - s.base; size_t want = told[k].n; ok = want && words(mk, got, sizeof got) == want && !memcmp(got, told[k].args, want); } if (ok) break; } }
  if (!ok) return no("their words");
  for (size_t i = 0; i < SHAPE; i++) printf("%s%" PRIx64, i ? " " : "", ((u64 *)&s)[i]); putchar('\n'); return 0;
}

static int load(const char *card) {
  if (*card == '@') {
    struct stat st; int f = open(card + 1, O_RDWR); if (f < 0 || fstat(f, &st)) { perror(card + 1); return 0; }
    size = st.st_size; ram = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0); return ram != MAP_FAILED;
  }
  if (!(vmm = open_monitor(card))) return 0;
  for (int i = 0; i < count; i++) if (maps[i].from + maps[i].size > size) size = maps[i].from + maps[i].size;
  ram = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0); if (ram == MAP_FAILED) { perror("memory"); return 0; }
  for (int i = 0; i < count; i++) for (u64 done = 0; done < maps[i].size; ) {
    u64 n = maps[i].size - done < 1 << 24 ? maps[i].size - done : 1 << 24; struct iovec to = { ram + maps[i].from + done, n }, from = { (void *)(maps[i].at + done), n };
    ssize_t r = process_vm_readv(vmm, &to, 1, &from, 1, 0); if (r <= 0) { fprintf(stderr, "its memory cannot be read: %s\n", strerror(errno)); return 0; } done += r;
  }
  return 1;
}
static int blind(u32 pid) {
  for (u64 p = 0; p + TASK / 2 <= size; p += 64) if (looks(p) && number(p) == pid) {
    u64 q = place(at(p + s.number)), zero = 0; int n = 0;
    for (u64 o = 8; o < s.nr; o += 8) { u64 v = at(q + o); if (v < s.base + p || v >= s.base + p + TASK / 2) continue; /* from its number to the program */
      n++; if (!vmm) { memcpy(ram + q + o, &zero, 8); continue; }
      for (int i = 0; i < count; i++) if (q + o >= maps[i].from && q + o < maps[i].from + maps[i].size) { struct iovec a = { &zero, 8 }, b = { (void *)(maps[i].at + (q + o - maps[i].from)), 8 }; if (process_vm_writev(vmm, &a, 1, &b, 1, 0) != 8) { perror("writing"); return 1; } } }
    printf("%d\n", n); return !n;
  }
  fprintf(stderr, "there is no such program\n"); return 1;
}
static int shape(int n, char **a) { if (n != (int)SHAPE) { fprintf(stderr, "a shape has %zu numbers\n", SHAPE); return 0; } for (int i = 0; i < n; i++) ((u64 *)&s)[i] = strtoull(a[i], NULL, 16); return 1; }

int main(int n, char **a) {
  if (n == 7 && !strcmp(a[2], "learn")) { s.code = strtoull(a[3], NULL, 16); s.text = strtoull(a[4], NULL, 16); return load(a[1]) ? learn(strtoull(a[5], NULL, 16), strtoull(a[6], NULL, 16)) : 1; }
  if (n > 3 && !strcmp(a[2], "list") && shape(n - 3, a + 3)) return load(a[1]) ? list() : 1;
  if (n > 4 && !strcmp(a[2], "blind") && shape(n - 4, a + 4)) return load(a[1]) ? blind(strtoul(a[3], NULL, 10)) : 1;
  fprintf(stderr, "usage: programs CARD learn CODE TEXT INIT_TASK PAGE_OFFSET_BASE | list SHAPE... | blind PID SHAPE...\n"); return 2;
}
