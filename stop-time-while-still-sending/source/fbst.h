/* fbst.h: shared record layouts for the stop-time rerun (sender, receiver, checker). Little endian, no padding surprises: every field is fixed. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
typedef uint64_t u64; typedef uint32_t u32; typedef uint16_t u16; typedef uint8_t u8; typedef int32_t i32;

/* control page, one per run, shared by the runner and every sender of that run */
struct ctl { volatile u64 slow; volatile u64 ret_ns; volatile u64 quit; volatile u32 lock; volatile u32 lock_broken; volatile u64 pos; };

/* one try: written after the send call came back. res: bytes accepted, or minus the errno */
struct try_rec { u64 n, t0, t1, pos; i32 res; u32 who; };                                   /* 40 bytes */
/* one handed-off io_uring item */
struct item_rec { u64 n, t_handed, t_timer, t_done; i32 res_timer, res_send; u32 seen, who; };   /* 48 bytes */
/* one frame at the receiver's end of the wire; ts is the kernel's own arrival time */
struct cap_rec { u64 ts, n; u32 who, seq, ack, plen; u16 sport, dport; u8 proto, dir, flags, fam; u32 magic_ok; u32 pad; };  /* 48 bytes */
struct loghead { char magic[8]; volatile u64 count; u64 cap; u64 recsize; u64 pad[4]; };    /* 64 bytes, then the records */

#define PMAGIC 0x54534246u   /* "FBST" */
struct pay { u32 magic, who; u64 n, t0; };                                                 /* 24 bytes, first in every datagram and every TCP item */

static inline u64 now(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return (u64)t.tv_sec * 1000000000ull + t.tv_nsec; }
static inline u64 mono(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (u64)t.tv_sec * 1000000000ull + t.tv_nsec; }
static void die(const char *w) { printf("{\"error\":\"%s\",\"errno\":%d}\n", w, errno); fflush(stdout); exit(3); }
static struct loghead *mklog(const char *path, u64 cap, u64 rec, const char *magic) {
  int f = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644); if (f < 0) die(path);
  u64 len = sizeof(struct loghead) + cap * rec; if (ftruncate(f, len)) die("ftruncate");
  struct loghead *h = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0); if (h == MAP_FAILED) die("mmap log"); close(f);
  memcpy(h->magic, magic, 8); h->cap = cap; h->recsize = rec; h->count = 0; return h; }
static void pin(int cpu) { if (cpu < 0) return; cpu_set_t s; CPU_ZERO(&s); CPU_SET(cpu, &s); sched_setaffinity(0, sizeof s, &s); }
