#!/usr/bin/env python3
"""kid.py <agent|worker> <hub ip> <port> <lane> <token> <try log> <jobs> <hand>: the two programs under test. Plain Python, a plain user, they know nothing about a stop.
agent: hands <jobs> jobs to the queue at once, then one more every millisecond, until SIGTERM.
worker: takes jobs from the queue, keeps up to <hand> in its own hand, and does one every millisecond. Doing a job = one 64-byte message that has to land at the hub. Line dead, or a second without work after work had begun: it dials again every 50 ms.
Try log, 24 bytes a try: time, job number, result (64 taken by the system, 0 line full, minus the error number = refused, 1 = a fresh connection was made)."""
import collections, errno, mmap, os, select, signal, socket, struct, sys, time, json
M = struct.Struct('<4sI8sQQ'); R = struct.Struct('<QQq'); SIZE = 64; PAD = b'.' * (SIZE - M.size); CAP = 400_000; MS = 1_000_000; now = time.monotonic_ns
role, ip, port, lane, token, path, jobs, hand = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), bytes.fromhex(sys.argv[5]), sys.argv[6], int(sys.argv[7]), int(sys.argv[8])
def say(**k): print(json.dumps(k), flush=True)
quit_ = []; signal.signal(signal.SIGTERM, lambda *a: quit_.append(1)); f = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600); os.ftruncate(f, 16 + CAP * R.size); log = mmap.mmap(f, 0); tries = 0
def note(t, n, res):
    global tries
    if tries < CAP: R.pack_into(log, 16 + tries * R.size, t, n, res); tries += 1; struct.pack_into('<Q', log, 0, tries)
def dial(what):
    s = socket.socket(); s.settimeout(3); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20); s.connect((ip, port)); s.sendall(M.pack(what, lane, token, 0, now()) + PAD); s.setblocking(False); return s
say(say='READY', pid=os.getpid())
if sys.stdin.readline().strip() != 'GO': sys.exit()
def push(s, m, t, n):
    """one whole message, or nothing. True when the system took it."""
    try: k = s.send(m)
    except BlockingIOError: note(t, n, 0); return False
    except OSError as e: note(t, n, -(e.errno or 1)); return None
    end = now() + 2000 * MS
    while k < SIZE and now() < end:
        try: k += s.send(m[k:])
        except BlockingIOError: time.sleep(0.0005)
        except OSError as e: note(t, n, -(e.errno or 1)); return None
    note(t, n, SIZE); return True
if role == 'agent':
    s = dial(b'PUT_'); say(say='CONNECTED', lport=s.getsockname()[1]); n = 0; due = now()
    while not quit_:
        if n >= jobs:
            t = now()
            if t < due: time.sleep(min(due - t, MS) / 1e9); continue
            due = max(due + MS, t - 20 * MS)
        else: due = now()
        t = now(); ok = push(s, M.pack(b'JOB_', lane, token, n, t) + PAD, t, n)
        if ok: n += 1
        else: time.sleep(0.0005)
        if ok is None: n += 1; time.sleep(0.001)
else:
    a = dial(b'TAKE'); b = dial(b'DO__'); say(say='CONNECTED', lport=b.getsockname()[1]); q = collections.deque(); buf = b''; asked = 0; due = now(); redial = 0; dead = False; began = False
    while not quit_:
        t = now()
        if not dead:
            want = hand - len(q) - asked
            if want >= 64 or (want > 0 and not q):
                try: a.send(struct.pack('<I', want)); asked += want
                except OSError as e:
                    if not isinstance(e, BlockingIOError): dead = True
            if select.select([a], [], [], 0)[0]:
                try: d = a.recv(1 << 18)
                except BlockingIOError: d = None
                except OSError: d = b''
                if d == b'': dead = True
                elif d:
                    buf += d; full = len(buf) // SIZE * SIZE
                    for i in range(0, full, SIZE): q.append(M.unpack_from(buf, i)[3]); asked -= 1
                    buf = buf[full:]
        if q:
            if t < due: time.sleep(min(due - t, MS) / 1e9); continue
            due = max(due + MS, t - 20 * MS); n = q[0]; began = True; t = now(); ok = push(b, M.pack(b'DONE', lane, token, n, t) + PAD, t, n)
            if ok: q.popleft()
            elif ok is None: q.popleft(); dead = True
        else:
            time.sleep(0.0005)
            if t - redial > 50 * MS and (dead or (began and t - max(due, redial) > 1000 * MS)):      # the line died, or work was coming and then stopped for a second: dial again. Never before the first job: that threw away jobs on their way (found by Max, January 2)
                redial = t
                try: x = dial(b'TAKE'); note(t, 0, 1); a.close(); a = x; asked = 0; buf = b''; dead = False
                except OSError as e: note(t, 0, -(e.errno or 110))
say(say='END', tries=tries, log_full=tries >= CAP)
