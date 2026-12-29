/* Has the kernel write to the disk what it still holds in memory, and ends. It is static and asks the kernel itself, so
 * that nothing an attacker changed on their computer (sync, the C library, LD_PRELOAD) stands in between. x86-64. */
static long call(long n, long a) { long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a) : "rcx", "r11", "memory"); return r; }
void _start(void) { call(162, 0); call(231, 42); for (;;) ; }
