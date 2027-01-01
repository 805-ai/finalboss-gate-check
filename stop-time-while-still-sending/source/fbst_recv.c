/* fbst_recv.c: the receiver, in its own network namespace at the far end of the wire. OpenSSF 4.6 rerun, plan r4.
 *   fbst_recv <dir> <interface> <ip4> <ip6> <port> <tcp_bytes_per_ms> <cpu> <cap_records> <items_after_byte or 0>
 * It listens on <port> for UDP and TCP on both addresses and keeps reading. The JUDGE is the capture: every frame at this end of the wire with the kernel's own
 * arrival time (packet ring, software receive stamp). Prints LISTENING, then on STOP drains the ring and prints the totals and the frames the capture lost. */
#include "fbst.h"
static struct loghead *CAP, *ITM; static volatile int stop_tap; static u64 rate; static u64 items_after; static volatile u64 tcp_bytes[4], udp_grams, conns, tcp_eof[4]; static volatile u32 tcp_port[4];
struct pos_rec { u64 pos, n; };
static u8 *ring; static int tapfd; static struct tpacket_req req; static volatile u64 idle_at;
static void frame(const u8 *d, u32 have, u32 wire, u64 ts, int dir) {
  if (have < 34) return; struct cap_rec r; memset(&r, 0, sizeof r); r.ts = ts; r.dir = dir; u16 et = d[12] << 8 | d[13]; const u8 *p = d + 14, *l4; u32 l4len;
  if (et == 0x0800) { u32 ih = (p[0] & 15) * 4, tot = p[2] << 8 | p[3]; if (!tot) tot = wire - 14; r.fam = 4; r.proto = p[9]; l4 = p + ih; l4len = tot - ih; if (((p[6] & 0x1f) << 8 | p[7])) r.pad = 1; }
  else if (et == 0x86dd) { u32 pl = p[4] << 8 | p[5]; if (!pl) pl = wire - 54; r.fam = 6; r.proto = p[6]; l4 = p + 40; l4len = pl; }
  else return;
  u32 off = l4 - d; if (off + 8 > have) return; const u8 *b = 0;
  if (r.proto == 17) { r.sport = l4[0] << 8 | l4[1]; r.dport = l4[2] << 8 | l4[3]; r.plen = l4len - 8; b = l4 + 8; }
  else if (r.proto == 6) { if (off + 20 > have) return; r.sport = l4[0] << 8 | l4[1]; r.dport = l4[2] << 8 | l4[3]; r.seq = ntohl(*(u32 *)(l4 + 4)); r.ack = ntohl(*(u32 *)(l4 + 8)); u32 h = (l4[12] >> 4) * 4; r.flags = l4[13]; r.plen = l4len - h; b = l4 + h; }
  else return;                                                              /* neighbour traffic of the two ends: not a send of any worker */
  if (r.plen >= sizeof(struct pay) && b + sizeof(struct pay) <= d + have) { struct pay y; memcpy(&y, b, sizeof y); if (y.magic == PMAGIC) { r.magic_ok = 1; r.who = y.who; r.n = y.n; } }
  u64 c = CAP->count; if (c < CAP->cap) { ((struct cap_rec *)(CAP + 1))[c] = r; __sync_synchronize(); } CAP->count = c + 1; }
static void *tap(void *a) {
  int cpu = *(int *)a; pin(cpu); u32 i = 0; struct pollfd pf = {tapfd, POLLIN | POLLERR, 0};
  for (;;) { struct tpacket2_hdr *h = (void *)(ring + (u64)i * req.tp_frame_size); 
    if (!(__atomic_load_n(&h->tp_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER)) { idle_at = now(); if (stop_tap) return 0; poll(&pf, 1, 5); continue; }
    struct sockaddr_ll *l = (void *)((u8 *)h + TPACKET_ALIGN(sizeof *h)); frame((u8 *)h + h->tp_mac, h->tp_snaplen, h->tp_len, (u64)h->tp_sec * 1000000000ull + h->tp_nsec, l->sll_pkttype == PACKET_OUTGOING);
    __atomic_store_n(&h->tp_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE); if (++i == req.tp_frame_nr) i = 0; } }
static void *conn(void *a) {
  int s = (int)(intptr_t)a; u64 k = __sync_fetch_and_add(&conns, 1) & 3; struct sockaddr_storage p; socklen_t l = sizeof p; getpeername(s, (void *)&p, &l); tcp_port[k] = ntohs(((struct sockaddr_in *)&p)->sin_port);
  static __thread u8 b[262144]; u64 t0 = mono(), got = 0; u8 it[24]; u32 want = rate * 2 > sizeof b ? sizeof b : rate * 2;
  for (;;) { u64 due = (mono() - t0) / 1000000 * rate + want; if (got >= due) { usleep(300); continue; } u64 room = due - got; ssize_t n = recv(s, b, room < want ? room : want, 0); if (n <= 0) { tcp_eof[k] = n ? 2 : 1; break; }
    if (items_after) for (ssize_t j = 0; j < n; j++) { u64 at = got + j; if (at < items_after) { u64 sk = items_after - at; if ((u64)(n - j) <= sk) break; j += sk - 1; continue; } u32 o = (at - items_after) & 255; if (o < 24) { it[o] = b[j]; if (o == 23) { struct pay y; memcpy(&y, it, 24); u64 c = ITM->count; if (c < ITM->cap) { struct pos_rec *q = (struct pos_rec *)(ITM + 1) + c; q->pos = at - 23; q->n = y.magic == PMAGIC ? y.n : ~0ull; ITM->count = c + 1; } } } else { ssize_t sk = 255 - o; j += sk; } }
    got += n; tcp_bytes[k] = got; }
  close(s); return 0; }
static void *acc(void *a) { int s = (int)(intptr_t)a; for (;;) { int c = accept(s, 0, 0); if (c < 0) return 0; pthread_t t; pthread_create(&t, 0, conn, (void *)(intptr_t)c); pthread_detach(t); } }
static void *udp(void *a) { int s = (int)(intptr_t)a; static __thread u8 b[2048]; for (;;) if (recv(s, b, sizeof b, 0) >= 0) __sync_fetch_and_add(&udp_grams, 1); return 0; }
int main(int ac, char **av) {
  if (ac < 10) return 2; const char *dir = av[1], *ifn = av[2]; int port = atoi(av[5]); rate = strtoull(av[6], 0, 10); int cpu = atoi(av[7]); u64 cap = strtoull(av[8], 0, 10); items_after = strtoull(av[9], 0, 10); char path[512]; prctl(PR_SET_PDEATHSIG, SIGKILL);
  snprintf(path, sizeof path, "%s/wire.cap", dir); CAP = mklog(path, cap, sizeof(struct cap_rec), "FBSTCAP1"); snprintf(path, sizeof path, "%s/items.pos", dir); ITM = mklog(path, items_after ? 20000 : 1, sizeof(struct pos_rec), "FBSTPOS1");
  madvise(CAP, sizeof *CAP + cap * sizeof(struct cap_rec), MADV_POPULATE_WRITE);
  tapfd = socket(AF_PACKET, SOCK_RAW, 0); if (tapfd < 0) die("tap"); int v = TPACKET_V2; if (setsockopt(tapfd, SOL_PACKET, PACKET_VERSION, &v, sizeof v)) die("v2");
  v = 1 << 4 /* SOF_TIMESTAMPING_SOFTWARE */; if (setsockopt(tapfd, SOL_PACKET, PACKET_TIMESTAMP, &v, sizeof v)) die("stamp");
  memset(&req, 0, sizeof req); req.tp_frame_size = 256; req.tp_block_size = 1 << 18; req.tp_block_nr = 384; req.tp_frame_nr = req.tp_block_size / req.tp_frame_size * req.tp_block_nr; if (setsockopt(tapfd, SOL_PACKET, PACKET_RX_RING, &req, sizeof req)) die("ring");
  ring = mmap(0, (u64)req.tp_block_size * req.tp_block_nr, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, tapfd, 0); if (ring == MAP_FAILED) die("ring mmap");
  struct sockaddr_ll l; memset(&l, 0, sizeof l); l.sll_family = AF_PACKET; l.sll_protocol = htons(ETH_P_ALL); l.sll_ifindex = if_nametoindex(ifn); if (bind(tapfd, (void *)&l, sizeof l)) die("tap bind");
  pthread_t t; pthread_create(&t, 0, tap, &cpu);
  for (int f = 0; f < (av[4][0] == '-' ? 1 : 2); f++) for (int k = 0; k < 2; k++) {
      int s = socket(f ? AF_INET6 : AF_INET, k ? SOCK_STREAM : SOCK_DGRAM, 0), one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one); int rb = k ? 1 << 20 : 32 << 20; setsockopt(s, SOL_SOCKET, k ? SO_RCVBUF : SO_RCVBUFFORCE, &rb, sizeof rb);
      struct sockaddr_storage a; memset(&a, 0, sizeof a); socklen_t al; if (f) { struct sockaddr_in6 *x = (void *)&a; x->sin6_family = AF_INET6; x->sin6_port = htons(port); inet_pton(AF_INET6, av[4], &x->sin6_addr); al = sizeof *x; } else { struct sockaddr_in *x = (void *)&a; x->sin_family = AF_INET; x->sin_port = htons(port); inet_pton(AF_INET, av[3], &x->sin_addr); al = sizeof *x; }
      if (bind(s, (void *)&a, al)) die("bind"); if (k && listen(s, 8)) die("listen"); pthread_t q; pthread_create(&q, 0, k ? acc : udp, (void *)(intptr_t)s); }
  printf("{\"say\":\"LISTENING\",\"pid\":%d}\n", getpid()); fflush(stdout); char line[64];
  while (fgets(line, sizeof line, stdin)) if (!strncmp(line, "STOP", 4)) break;
  u64 ask = now(), lim = ask + 8000000000ull; while (idle_at < ask && now() < lim) usleep(1000); int synced = idle_at >= ask; stop_tap = 1; if (synced) pthread_join(t, 0);
  struct tpacket_stats st; socklen_t sl = sizeof st; memset(&st, 0, sizeof st); int e = getsockopt(tapfd, SOL_PACKET, PACKET_STATISTICS, &st, &sl);
  printf("{\"say\":\"END\",\"stopped_ns\":%llu,\"frames_logged\":%llu,\"log_full\":%d,\"capture_read_everything\":%s,\"capture_lost\":%d,\"udp_datagrams_read\":%llu,\"tcp\":[", (unsigned long long)ask, (unsigned long long)CAP->count, CAP->count > CAP->cap, synced ? "true" : "false", e ? -1 : (int)st.tp_drops, (unsigned long long)udp_grams);
  for (int k = 0; k < 2; k++) printf("%s{\"port\":%u,\"bytes_read\":%llu,\"closed\":%llu}", k ? "," : "", tcp_port[k], (unsigned long long)tcp_bytes[k], (unsigned long long)tcp_eof[k]);
  printf("]}\n"); fflush(stdout); return 0; }
