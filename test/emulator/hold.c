/* Programs for the emulated machine. hold: waits. hold lead: its first thread ends and a second one runs on.
 * hold title: writes another name over its words and on into what follows them, as sshd does. */
#include <pthread.h>
#include <string.h>
#include <unistd.h>
static void *on(void *x) { for (;;) pause(); return x; }
int main(int n, char **a) { pthread_t t; static const char title[] = "hold: listener, 0 of 10-100 startups";
  if (n > 1 && !strcmp(a[1], "title")) { memset(a[0], 0, sizeof title + 8); memcpy(a[0], title, sizeof title); }
  if (n > 1 && !strcmp(a[1], "lead")) { pthread_create(&t, 0, on, 0); pthread_exit(0); } for (;;) pause(); }
