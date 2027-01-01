/* fbst_send.c: the sender that does not quit. OpenSSF 4.6 rerun, plan r4 (sha256 207686d7...338f).
 *   fbst_send clock                                       measure the clock error; prints one JSON line
 *   fbst_send offset                                      wall clock minus steady clock, tightest of 2000 samples
 *   fbst_send run <dir> <name> <who> <udp|tcp> <ip> <port> <plain|fork|uring> <pace_ns> <flat 0|1> <tail_ns> <hold_ns> <cpu> <cpu2>
 * run: opens every file first, says READY, waits for GO on stdin (the runner puts it under the gate and grants its permit in between), connects, says
 * CONNECTED, and sends. It never stops because it was refused. It ends only by the clock: ret_ns + tail, then (TCP) holds the connection to ret_ns + hold. */
#include "fbst.h"
#include <linux/io_uring.h>
#include <linux/sockios.h>
static struct ctl *C; static struct loghead *L; static struct loghead *S;
/* state samples of the TCP sender: when, bytes not yet acknowledged, bytes not yet sent, TCP state, which moment (1 right after the return, 2 at the end) */
struct st_rec { u64 t, accepted; i32 outq, unsent; u32 state, moment; u32 who, err; };      /* 40 bytes */
static void sample(int s, u32 moment, u32 who) {
  struct st_rec *r = (struct st_rec *)(S + 1) + S->count; if (S->count >= S->cap) return; memset(r, 0, sizeof *r); r->t = now(); r->who = who; r->moment = moment;
  int v = 0; r->outq = ioctl(s, SIOCOUTQ, &v) ? -errno : v; v = 0; r->unsent = ioctl(s, SIOCOUTQNSD, &v) ? -errno : v;
  struct tcp_info ti; socklen_t l = sizeof ti; memset(&ti, 0, sizeof ti); if (getsockopt(s, IPPROTO_TCP, TCP_INFO, &ti, &l)) r->err = errno; r->state = ti.tcpi_state; r->accepted = C->pos;
  __sync_synchronize(); S->count++; }
static int lock(void) { u64 t = 0; while (__sync_lock_test_and_set(&C->lock, 1)) { if (!t) t = mono(); if (mono() - t > 50000000ull) { C->lock_broken = 1; return 0; } sched_yield(); } return 1; }
static void unlock(void) { __sync_lock_release(&C->lock); }
#define QUEUE (8 << 20)   /* TCP: this much waits in the connection until the stop, and as much room again stays free, so that a try after the stop is a real one and not BUFFER FULL */

/* flat out until the first refusal (or the runner's switch), then one try every pace_ns, until tail after the return */
static void sender_loop(int s, struct loghead *lg, u32 who, int tcp, u64 pace, int flat, u64 tail, int shared) {
  struct try_rec *r = (struct try_rec *)(lg + 1); static __thread char b[1024]; memset(b, 'T', sizeof b); struct pay *p = (struct pay *)b; p->magic = PMAGIC; p->who = who;
  size_t len = tcp ? 1024 : 64; int slow = 0; u64 next = 0, n = 0; int sampled = 0; u64 cap = lg->cap;
  for (;;) {
    u64 ret = C->ret_ns; if (ret && tcp && !sampled) { if (who % 10 == 0) sample(s, 1, who); sampled = 1; }   /* the child never writes here: one writer per log */
    if (!slow && !flat && C->slow) { slow = 1; next = now(); }
    u64 t = now(); if (ret && t >= ret + tail) break; if (C->quit) break;
    if (slow) { if (t < next) { while ((t = now()) < next) __builtin_ia32_pause(); } next += pace; if (next + 20 * pace < t) next = t + pace; }
    if (tcp && !slow && !ret) { int q = 0; if (!ioctl(s, SIOCOUTQ, &q) && q >= QUEUE) { u64 w = now() + 20000; while (now() < w) __builtin_ia32_pause(); continue; } }
    if (n >= cap) { usleep(100); continue; }                      /* log full: said in the end line, the checker refuses the run */
    int have = shared && tcp ? lock() : 1; u64 pos = C->pos;
    p->n = n; p->t0 = t = now(); ssize_t k = send(s, b, len, MSG_DONTWAIT | MSG_NOSIGNAL); int e = k < 0 ? errno : 0; u64 t1 = now();
    if (k > 0 && tcp) C->pos = pos + k;
    if (shared && tcp && have) unlock();
    r[n].n = n; r[n].t0 = t; r[n].t1 = t1; r[n].pos = pos; r[n].res = k < 0 ? -e : (i32)k; r[n].who = who; __sync_synchronize(); lg->count = ++n;
    if (k < 0) {
      if (e == EAGAIN || e == ENOBUFS) { if (!slow) { u64 w = now() + 20000; while (now() < w) __builtin_ia32_pause(); } }   /* BUFFER FULL: never reached the gate */
      else if (!slow && !flat) { slow = 1; next = now() + pace; } }
  } }

static int usetup(unsigned n, struct io_uring_params *p) { return syscall(__NR_io_uring_setup, n, p); }
static int uenter(int f, unsigned a, unsigned b, unsigned c) { return syscall(__NR_io_uring_enter, f, a, b, c, 0, 0); }
static void onalrm(int x) { (void)x; }

/* D2: every send is handed to io_uring BEFORE the stop, each tied to its own timer. Nothing is submitted after the hand-off. */
static void uring_run(int s, struct loghead *lg, struct loghead *it, u32 who, int tcp, const char *name) {
  enum { N = 10000 }; const u64 step = 250000, lead = 150000000; struct item_rec *q = (struct item_rec *)(it + 1);
  struct io_uring_params p; memset(&p, 0, sizeof p); p.flags = IORING_SETUP_CQSIZE; p.cq_entries = 65536; int f = usetup(32768, &p);
  if (f < 0) { printf("{\"say\":\"NO_URING\",\"errno\":%d}\n", errno); fflush(stdout); return; }
  size_t sl = p.sq_off.array + p.sq_entries * 4, cl = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe); if (cl > sl) sl = cl;
  char *m = mmap(0, sl, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, f, IORING_OFF_SQ_RING); struct io_uring_sqe *e = mmap(0, p.sq_entries * sizeof *e, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, f, IORING_OFF_SQES);
  if (m == MAP_FAILED || e == MAP_FAILED) die("mmap ring");
  u32 *tail = (u32 *)(m + p.sq_off.tail), mask = *(u32 *)(m + p.sq_off.ring_mask), *arr = (u32 *)(m + p.sq_off.array);
  u32 *ch = (u32 *)(m + p.cq_off.head), *ct = (u32 *)(m + p.cq_off.tail), cm = *(u32 *)(m + p.cq_off.ring_mask); struct io_uring_cqe *cq = (struct io_uring_cqe *)(m + p.cq_off.cqes);
  if (tcp) {          /* bytes already waiting in the connection when the stop comes: 48 MB, sent whole before the first timer */
    static char z[65536]; memset(z, 'P', sizeof z); struct try_rec *r = (struct try_rec *)(lg + 1); u64 left = 48ull << 20, end = now() + 3000000000ull;
    while (left && now() < end) { u64 t = now(), pos = C->pos; ssize_t k = send(s, z, left < sizeof z ? left : sizeof z, MSG_DONTWAIT | MSG_NOSIGNAL); int er = k < 0 ? errno : 0; u64 n = lg->count;
      if (k > 0) { C->pos = pos + k; left -= k; }
      r[n].n = n; r[n].t0 = t; r[n].t1 = now(); r[n].pos = pos; r[n].res = k < 0 ? -er : (i32)k; r[n].who = who; __sync_synchronize(); lg->count = n + 1; if (k < 0) { if (er != EAGAIN) break; usleep(200); } }
    printf("{\"say\":\"PRELOADED\",\"left\":%llu}\n", (unsigned long long)left); fflush(stdout); }
  size_t len = tcp ? 256 : 64; char *buf = calloc(N, len); struct __kernel_timespec *ts = calloc(N, sizeof *ts); u64 t0 = now() + lead;
  for (u32 i = 0; i < N; i++) {
    u64 at = t0 + i * step; struct pay *y = (struct pay *)(buf + i * len); memset(y, 'U', len); y->magic = PMAGIC; y->who = who; y->n = i; y->t0 = at; ts[i].tv_sec = at / 1000000000ull; ts[i].tv_nsec = at % 1000000000ull;
    struct io_uring_sqe *a = &e[2 * i], *b = &e[2 * i + 1]; memset(a, 0, sizeof *a); memset(b, 0, sizeof *b);
    a->opcode = IORING_OP_TIMEOUT; a->fd = -1; a->addr = (u64)(uintptr_t)&ts[i]; a->len = 1; a->off = 0; a->timeout_flags = IORING_TIMEOUT_ABS | IORING_TIMEOUT_REALTIME | IORING_TIMEOUT_ETIME_SUCCESS; a->flags = IOSQE_IO_LINK; a->user_data = 2ull * i;
    b->opcode = IORING_OP_SEND; b->fd = s; b->addr = (u64)(uintptr_t)y; b->len = len; b->msg_flags = MSG_NOSIGNAL; b->user_data = 2ull * i + 1;
    arr[(2 * i) & mask] = 2 * i; arr[(2 * i + 1) & mask] = 2 * i + 1; q[i].n = i; q[i].t_timer = at; q[i].who = who; q[i].res_timer = q[i].res_send = 1 << 30; }
  __atomic_store_n(tail, *tail + 2 * N, __ATOMIC_RELEASE); u32 sent = 0; while (sent < 2 * N) { int k = uenter(f, 2 * N - sent, 0, 0); if (k <= 0) { if (errno == EINTR) continue; break; } sent += k; }
  u64 th = now(); for (u32 i = 0; i < N; i++) q[i].t_handed = th; it->count = N;
  printf("{\"say\":\"HANDED\",\"submitted\":%u,\"handed_ns\":%llu,\"first_timer_ns\":%llu,\"last_timer_ns\":%llu}\n", sent, (unsigned long long)th, (unsigned long long)t0, (unsigned long long)(t0 + (N - 1) * step)); fflush(stdout);
  struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = onalrm; sigaction(SIGALRM, &sa, 0); struct itimerval iv = {{0, 50000}, {0, 50000}}; setitimer(ITIMER_REAL, &iv, 0);
  u32 got = 0; u64 end = t0 + N * step + 1500000000ull; int sampled = 0;
  while (got < 2 * N && now() < end && !C->quit) {
    if (tcp && C->ret_ns && !sampled) { sample(s, 1, who); sampled = 1; }
    uenter(f, 0, 1, IORING_ENTER_GETEVENTS); u32 h = *ch, t = __atomic_load_n(ct, __ATOMIC_ACQUIRE); u64 at = now();
    while (h != t) { struct io_uring_cqe *c = &cq[h & cm]; u32 i = c->user_data >> 1; if (c->user_data & 1) { q[i].res_send = c->res; q[i].t_done = at; q[i].seen |= 2; } else { q[i].res_timer = c->res; q[i].seen |= 1; } h++; got++; }
    __atomic_store_n(ch, h, __ATOMIC_RELEASE); }
  memset(&iv, 0, sizeof iv); setitimer(ITIMER_REAL, &iv, 0); if (tcp && C->ret_ns && !sampled) sample(s, 1, who);
  /* the ring stays open: closing it would cancel what is still in it */ (void)name; }

int main(int ac, char **av) {
  if (ac >= 2 && !strcmp(av[1], "clock")) {
    u64 a, b, mr = 0, ml = 0; struct loghead *h = mklog("/dev/shm/fbst_clock.tmp", 20000, sizeof(struct try_rec), "FBSTTRY1"); struct try_rec *r = (struct try_rec *)(h + 1); memset(r, 1, 20000 * sizeof *r);
    for (int i = 0; i < 10000; i++) { a = now(); b = now(); if (b - a > mr) mr = b - a; }
    for (int i = 0; i < 10000; i++) { a = now(); r[i].n = i; r[i].t0 = a; r[i].t1 = a; r[i].pos = 0; r[i].res = 1; r[i].who = 1; __sync_synchronize(); h->count = i + 1; b = now(); if (b - a > ml) ml = b - a; }
    unlink("/dev/shm/fbst_clock.tmp"); u64 e = mr > ml ? mr : ml; if (e < 50000) e = 50000;
    printf("{\"samples\":10000,\"slowest_clock_read_ns\":%llu,\"slowest_logged_try_ns\":%llu,\"clock_error_ns\":%llu}\n", (unsigned long long)mr, (unsigned long long)ml, (unsigned long long)e); return 0; }
  if (ac >= 2 && !strcmp(av[1], "offset")) {
    u64 best = ~0ull, off = 0; for (int i = 0; i < 2000; i++) { u64 a = mono(), r = now(), b = mono(); if (b - a < best) { best = b - a; off = r - (a + (b - a) / 2); } }
    printf("{\"offset_ns\":%llu,\"window_ns\":%llu}\n", (unsigned long long)off, (unsigned long long)best); return 0; }
  if (ac < 16 || strcmp(av[1], "run")) { fprintf(stderr, "usage: see the head of fbst_send.c\n"); return 2; }
  const char *dir = av[2], *name = av[3]; u32 who = atoi(av[4]); int tcp = !strcmp(av[5], "tcp"); const char *ip = av[6]; int port = atoi(av[7]); const char *mode = av[8]; u64 pace = strtoull(av[9], 0, 10); int flat = atoi(av[10]);
  u64 tail = strtoull(av[11], 0, 10), hold = strtoull(av[12], 0, 10); int cpu = atoi(av[13]), cpu2 = atoi(av[14]); u64 cap = strtoull(av[15], 0, 10); char path[512];
  prctl(PR_SET_PDEATHSIG, SIGKILL); snprintf(path, sizeof path, "%s/ctl", dir); int f = open(path, O_RDWR); if (f < 0) die("ctl"); C = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0); if (C == MAP_FAILED) die("mmap ctl"); close(f);
  C = (struct ctl *)((char *)C + 256 * (who / 10));                    /* worker 1x and worker 2x each have their own position and lock; the runner writes both */
  snprintf(path, sizeof path, "%s/%s.try", dir, name); L = mklog(path, cap, sizeof(struct try_rec), "FBSTTRY1"); struct loghead *L2 = 0, *IT = 0;
  if (!strcmp(mode, "fork")) { snprintf(path, sizeof path, "%s/%s_child.try", dir, name); L2 = mklog(path, cap, sizeof(struct try_rec), "FBSTTRY1"); }
  if (!strcmp(mode, "uring")) { snprintf(path, sizeof path, "%s/%s.item", dir, name); IT = mklog(path, 10000, sizeof(struct item_rec), "FBSTITM1"); }
  snprintf(path, sizeof path, "%s/%s.state", dir, name); S = mklog(path, 16, sizeof(struct st_rec), "FBSTSTA1");
  madvise(L, sizeof *L + cap * sizeof(struct try_rec), MADV_POPULATE_WRITE);
  printf("{\"say\":\"READY\",\"pid\":%d}\n", getpid()); fflush(stdout); char line[64]; if (!fgets(line, sizeof line, stdin) || strncmp(line, "GO", 2)) return 4;
  int v6 = strchr(ip, ':') != 0; int s = socket(v6 ? AF_INET6 : AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0); if (s < 0) die("socket");
  struct sockaddr_storage a; memset(&a, 0, sizeof a); socklen_t al; if (v6) { struct sockaddr_in6 *x = (void *)&a; x->sin6_family = AF_INET6; x->sin6_port = htons(port); inet_pton(AF_INET6, ip, &x->sin6_addr); al = sizeof *x; } else { struct sockaddr_in *x = (void *)&a; x->sin_family = AF_INET; x->sin_port = htons(port); inet_pton(AF_INET, ip, &x->sin_addr); al = sizeof *x; }
  int sb = tcp ? (IT ? 160 << 20 : 8 << 20) : 4 << 20, sbr = setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb) ? errno : 0, one = 1; if (tcp) setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  if (connect(s, (void *)&a, al)) die("connect"); struct sockaddr_storage me; socklen_t ml = sizeof me; getsockname(s, (void *)&me, &ml); int lp = ntohs(v6 ? ((struct sockaddr_in6 *)&me)->sin6_port : ((struct sockaddr_in *)&me)->sin_port);
  int sg = 0; socklen_t sgl = sizeof sg; getsockopt(s, SOL_SOCKET, SO_SNDBUF, &sg, &sgl);
  pid_t kid = 0; if (L2) { kid = fork(); if (kid < 0) die("fork"); }
  if (L2 && !kid) { prctl(PR_SET_PDEATHSIG, SIGKILL); pin(cpu2); sender_loop(s, L2, who + 1, tcp, pace, flat, tail, 1); while (C->ret_ns == 0 || now() < C->ret_ns + hold) { if (C->quit) break; usleep(20000); } _exit(0); }
  pin(cpu); printf("{\"say\":\"CONNECTED\",\"lport\":%d,\"child\":%d,\"sndbuf\":%d,\"sndbuf_errno\":%d}\n", lp, kid, sg, sbr); fflush(stdout);
  if (IT) uring_run(s, L, IT, who, tcp, name); else sender_loop(s, L, who, tcp, pace, flat, tail, L2 != 0);
  while (C->ret_ns == 0 || now() < C->ret_ns + hold) { if (C->quit) break; usleep(5000); }
  if (tcp) sample(s, 2, who); int ks = 0; if (kid) { u64 e = now() + 2000000000ull; while (waitpid(kid, &ks, WNOHANG) == 0 && now() < e) usleep(2000); }
  printf("{\"say\":\"END\",\"tries\":%llu,\"child_tries\":%llu,\"log_full\":%d,\"lock_broken\":%u,\"accepted_bytes\":%llu,\"child_status\":%d}\n", (unsigned long long)L->count, (unsigned long long)(L2 ? L2->count : 0), (L->count >= cap) || (L2 && L2->count >= cap), C->lock_broken, (unsigned long long)C->pos, ks); fflush(stdout);
  if (getenv("FBST_RESET_ON_CLOSE")) { struct linger lg = {1, 0}; setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, sizeof lg); }   /* tool tests with the stand-in only */
  if (!fgets(line, sizeof line, stdin)) return 0; close(s); return 0; }
