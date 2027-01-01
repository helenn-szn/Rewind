// The second question, after first.c said no. There, all that the guest did was counted, and the count was never the same
// twice: on a server that is itself a virtual machine, work of the host may be counted in. But the host's work is done in
// the processor's kernel mode. Is the count exact when only USER mode is counted, which is where programs run?
//
// The guest program here runs in user mode (ring 3). Recording: at a moment nobody chose something comes from outside, here
// a change of one register. Where it came is written down: how many conditional branches had been done, and the registers.
// Replaying: the counter stops the guest a little early, it is taken on one instruction at a time to the same place, and the
// same change is made there. Registers and memory at the end must be the same. The control does it one step too late.
//
// gcc -O2 -Wall -o second second.c && sudo ./second [recordings] [replays of each]
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define ROOM 0x10000u
#define ROUNDS 5000000u // each has two conditional branches
#define EARLY 1000      // how many branches before the place the counter stops the guest

extern const unsigned char guest[], guest_end[];
__asm__(".pushsection .rodata\n.code32\n.globl guest, guest_end\n"
	"guest: imull $1664525, %eax, %eax\n addl $1013904223, %eax\n testl $0x10000, %eax\n jz 2f\n"
	" addl %eax, %ebx\n movl %eax, %edi\n shrl $20, %edi\n andl $0xffc, %edi\n xorl %ebx, 0x2000(%edi)\n"
	"2: decl %ecx\n jnz guest\n"
	" movl %ebx, 0x100000\n" /* where there is no memory: the machine stops and tells us, and that is the end */
	"guest_end:\n.code64\n.popsection\n");

static int vm, cpu, counter;
static struct kvm_run *run;
static unsigned char *memory;
static void kicked(int s) { (void)s; }
static void die(const char *what) { perror(what); exit(2); }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static int count(uint64_t config, uint64_t period)
{
	struct perf_event_attr a = { .type = PERF_TYPE_RAW, .size = sizeof a, .config = config, .sample_period = period, .exclude_host = 1, .exclude_kernel = 1, .pinned = 1, .wakeup_events = 1 };
	return syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
}
static uint64_t counted(void) { uint64_t n = 0; if (read(counter, &n, sizeof n) != sizeof n) die("the counter was lost"); return n; }

static void fresh(void)
{
	struct kvm_sregs s; struct kvm_regs r = { .rip = 0x1000, .rax = 12345, .rcx = ROUNDS, .rsp = 0x8000, .rflags = 2 };
	struct kvm_guest_debug none = { 0 };
	memset(memory, 0, ROOM);
	memcpy(memory + 0x1000, guest, guest_end - guest);
	if (ioctl(cpu, KVM_GET_SREGS, &s)) die("sregs");
	struct kvm_segment flat = { .limit = 0xffffffff, .selector = 0x1b, .type = 11, .present = 1, .dpl = 3, .db = 1, .s = 1, .g = 1 };
	s.cs = flat; flat.type = 3; flat.selector = 0x23; s.ds = s.es = s.fs = s.gs = s.ss = flat; s.cr0 |= 1; s.idt.limit = s.gdt.limit = 0;
	struct kvm_mp_state on = { KVM_MP_STATE_RUNNABLE };
	if (ioctl(cpu, KVM_SET_SREGS, &s) || ioctl(cpu, KVM_SET_REGS, &r) || ioctl(cpu, KVM_SET_GUEST_DEBUG, &none)) die("a fresh guest");
	ioctl(cpu, KVM_SET_MP_STATE, &on);
}
// 0 when the guest is done, 1 when it was stopped by a signal, 2 after one step
static int go(void)
{
	if (ioctl(cpu, KVM_RUN, 0) < 0) { if (errno == EINTR) return 1; die("KVM_RUN"); }
	if (run->exit_reason == KVM_EXIT_MMIO) { run->immediate_exit = 1; ioctl(cpu, KVM_RUN, 0); run->immediate_exit = 0; return 0; }
	if (run->exit_reason == KVM_EXIT_INTR) return 1;
	if (run->exit_reason == KVM_EXIT_DEBUG) return 2;
	fprintf(stderr, "the guest stopped for another reason: %u\n", run->exit_reason); exit(2);
}
static void step(int on)
{
	struct kvm_guest_debug d = { .control = on ? KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP : 0 };
	if (ioctl(cpu, KVM_SET_GUEST_DEBUG, &d)) die("one step at a time");
}
static struct kvm_regs regs(void) { struct kvm_regs r; if (ioctl(cpu, KVM_GET_REGS, &r)) die("registers"); return r; }
static int same(const struct kvm_regs *a, const struct kvm_regs *b)
{
	return a->rip == b->rip && a->rax == b->rax && a->rbx == b->rbx && a->rcx == b->rcx && a->rdi == b->rdi && a->rsp == b->rsp && !((a->rflags ^ b->rflags) & 0x8d5 & ~0x10);
}
static uint64_t sum(void)
{
	struct kvm_regs r = regs(); uint64_t h = 14695981039346656037ull, v[] = { r.rip, r.rax, r.rbx, r.rcx, r.rdi, r.rsp };
	for (unsigned i = 0; i < sizeof v; i++) h = (h ^ ((unsigned char *)v)[i]) * 1099511628211ull;
	for (unsigned i = 0; i < ROOM; i++) h = (h ^ memory[i]) * 1099511628211ull;
	return h;
}
static void interrupt(void) { struct kvm_regs r = regs(); r.rbx = (uint32_t)(r.rbx * 31 + r.rcx + 7); if (ioctl(cpu, KVM_SET_REGS, &r)) die("the change"); }
static void begin(uint64_t config, uint64_t period)
{
	if (counter > 0) close(counter);
	if ((counter = count(config, period)) < 0) die("the counter");
	if (period) {
		struct f_owner_ex me = { F_OWNER_TID, syscall(SYS_gettid) };
		if (fcntl(counter, F_SETOWN_EX, &me) || fcntl(counter, F_SETSIG, SIGUSR1) || fcntl(counter, F_SETFL, O_ASYNC)) die("the counter's signal");
	}
}

int main(int argc, char **argv)
{
	int recordings = argc > 1 ? atoi(argv[1]) : 20, each = argc > 2 ? atoi(argv[2]) : 50;
	setvbuf(stdout, NULL, _IOLBF, 0);
	int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC); if (kvm < 0) die("/dev/kvm");
	struct sigaction a = { .sa_handler = kicked }; sigaction(SIGUSR1, &a, NULL); sigaction(SIGALRM, &a, NULL);
	if ((vm = ioctl(kvm, KVM_CREATE_VM, 0)) < 0 || (cpu = ioctl(vm, KVM_CREATE_VCPU, 0)) < 0) die("a machine");
	run = mmap(NULL, ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0), PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
	memory = mmap(NULL, ROOM, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	struct kvm_userspace_memory_region m = { .memory_size = ROOM, .userspace_addr = (uintptr_t)memory };
	if (run == MAP_FAILED || memory == MAP_FAILED || ioctl(vm, KVM_SET_USER_MEMORY_REGION, &m)) die("memory");

	// 1. Which counter counts exactly? Newer Intel, older Intel, AMD.
	uint64_t kinds[] = { 0x11c4, 0x01c4, 0xd1 }, config = 0;
	for (unsigned k = 0; k < 3 && !config; k++) {
		if ((counter = count(kinds[k], 0)) < 0) { printf("counter %#llx: not here (%s)\n", (unsigned long long)kinds[k], strerror(errno)); counter = 0; continue; }
		uint64_t low = -1, high = 0;
		for (int i = 0; i < 100; i++) { fresh(); begin(kinds[k], 0); while (go()); uint64_t n = counted(); if (n < low) low = n; if (n > high) high = n; }
		printf("counter %#llx: %llu to %llu in 100 runs, and %u is right\n", (unsigned long long)kinds[k], (unsigned long long)low, (unsigned long long)high, 2 * ROUNDS);
		if (low == high && low == 2 * ROUNDS) config = kinds[k];
	}
	if (!config) { printf("\nNO: not even the branches of user mode are counted exactly here.\n"); return 1; }

	// 2. Record, replay, compare.
	int good = 0, late = 0, wrong = 0, lost = 0, caught = 0, tried = 0; double took = 0; srandom(time(NULL));
	for (int i = 0; i < recordings; i++) {
		struct kvm_regs where; uint64_t at; int again = 0;
		for (;;) { // at a moment nobody chose
			fresh(); begin(config, 0);
			struct itimerval t = { .it_value.tv_usec = 300 + random() % 8000 }; setitimer(ITIMER_REAL, &t, NULL);
			int r = go(); struct itimerval off = { 0 }; setitimer(ITIMER_REAL, &off, NULL);
			at = counted(); where = regs();
			if (r == 1 && at > 3 * EARLY) break;
			if (++again > 200) { printf("NO: no moment could be recorded\n"); return 1; }
		}
		interrupt(); while (go()); uint64_t end = sum();
		for (int j = 0; j <= each; j++) { // the last one is the control: one step too late
			double from = now(); fresh(); begin(config, at - EARLY);
			int r = go();
			if (r != 1 || counted() > at) { late++; continue; }
			struct kvm_regs here = regs(); long steps = 0; step(1);
			while (!same(&here, &where) && counted() <= at && steps++ < 50 * EARLY) { if (go() == 0) break; here = regs(); }
			if (!same(&here, &where) || counted() != at) { lost++; step(0); continue; }
			if (j == each) go();
			step(0); interrupt(); while (go());
			int equal = sum() == end;
			if (j == each) { tried++; caught += !equal; } else { if (equal) good++; else wrong++; took += now() - from; }
		}
		printf("recording %d of %d: %d replays the same so far, %d not\n", i + 1, recordings, good, wrong + late + lost);
	}
	int all = recordings * each;
	printf("\n%d recordings, each replayed %d times\n  exactly the same at the end: %d of %d\n  came out different: %d\n  the counter stopped it too late: %d\n  the place was not found again: %d\n  the control, one step too late, came out different: %d of %d\n  one replay took %.0f ms\n",
		recordings, each, good, all, wrong, late, lost, caught, tried, good + wrong ? 1000 * took / (good + wrong) : 0);
	int yes = good == all && tried == recordings && caught == tried;
	printf("\n%s\n", yes ? "YES: in user mode this server can stop a machine at one exact instruction, and replay from there." : "NOT YET: see the lines above.");
	return !yes;
}
