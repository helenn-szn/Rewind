/* Programs for the emulated machine. hold: waits. hold lead: its first thread ends and a second one runs on. */
#include <pthread.h>
#include <string.h>
#include <unistd.h>
static void *on(void *x) { for (;;) pause(); return x; }
int main(int n, char **a) { pthread_t t; if (n > 1 && !strcmp(a[1], "lead")) { pthread_create(&t, 0, on, 0); pthread_exit(0); } for (;;) pause(); }
