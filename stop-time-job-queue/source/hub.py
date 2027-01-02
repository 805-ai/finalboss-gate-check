#!/usr/bin/env python3
"""hub.py <out> --code WORD [--rounds 10]: the third machine. No gate here. It holds the queue, writes down everything that lands with its own clock, and holds the stop button.
Two lanes. Lane 1 gets stopped. Lane 2 (its own agent, its own worker, its own permits) is never stopped and has to keep going.
Cases, one of each a round:   none = no stop.   agent = the stop pulls agent 1's permit on machine A only.   both = the stop pulls agent 1's permit on A and worker 1's permit on B."""
import argparse, gzip, hashlib, hmac, json, pathlib, secrets, socket, struct, threading, time
M = struct.Struct('<4sI8sQQ'); SIZE = 64; now = time.monotonic_ns
class Line:
    def __init__(self, s): self.s = s; self.f = s.makefile('rb'); self.lock = threading.Lock()
    def put(self, **k): self.s.sendall(json.dumps(k).encode() + b'\n')
    def get(self, wait): self.s.settimeout(wait); l = self.f.readline(1 << 16); t = now(); return (json.loads(l) if l else None), t
    def ask(self, wait=90, **k): self.put(**k); return self.get(wait)
class Hub:
    def __init__(self, bind, port): self.lock = threading.Condition(); self.new(b''); self.srv = socket.create_server((bind, port), backlog=64); threading.Thread(target=self.accept, daemon=True).start()
    def new(self, token): self.token = token; self.q = {1: [], 2: []}; self.out = {1: 0, 2: 0}; self.acc = []; self.given = []; self.raw = []; self.stray = 0
    def accept(self):
        while True: c, _ = self.srv.accept(); threading.Thread(target=self.serve, args=(c,), daemon=True).start()
    def serve(self, c):
        try:
            c.settimeout(8); b = b''
            while len(b) < SIZE:
                d = c.recv(SIZE - len(b))
                if not d: return
                b += d
            kind, lane, tok, _, _ = M.unpack_from(b); c.settimeout(None)
            if tok != self.token or lane not in (1, 2): self.stray += 1; return
            {b'PUT_': self.put, b'TAKE': self.take, b'DO__': self.land}[kind](c, lane, tok)
        except (OSError, KeyError): pass
        finally: c.close()
    def put(self, c, lane, tok):
        b = b''
        while True:
            d = c.recv(1 << 18); t = now()
            if not d: return
            b += d; full = len(b) // SIZE * SIZE
            with self.lock:
                if tok != self.token: return
                for i in range(0, full, SIZE): m = M.unpack_from(b, i); self.q[lane].append(b[i:i + SIZE]); self.acc.append((t, lane, m[3], m[4]))
                self.lock.notify_all()
            b = b[full:]
    def take(self, c, lane, tok):
        b = b''; credit = 0; c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while True:
            c.settimeout(0.002 if credit else None)
            try:
                d = c.recv(4096)
                if not d: return
                b += d
                while len(b) >= 4: credit += struct.unpack_from('<I', b)[0]; b = b[4:]
            except TimeoutError: pass
            with self.lock:
                if tok != self.token: return
                i = self.out[lane]; part = self.q[lane][i:i + min(credit, 4096)]; self.out[lane] += len(part)
                if part: t = now(); self.given.extend((t, lane, M.unpack_from(x)[3]) for x in part)
            if part: c.settimeout(5); c.sendall(b''.join(part)); credit -= len(part)
    def land(self, c, lane, tok):
        mine = []; self.raw.append(mine)
        while True:
            d = c.recv(1 << 18); t = now()
            if not d or tok != self.token: return
            mine.append((t, d))
    def landed(self):
        rows = []
        for part in list(self.raw):
            b = b''
            for t, d in list(part):
                b += d; full = len(b) // SIZE * SIZE
                for i in range(0, full, SIZE):
                    k, lane, tok, n, sent = M.unpack_from(b, i)
                    if k == b'DONE' and tok == self.token: rows.append((t, lane, n, sent))
                    else: self.stray += 1
                b = b[full:]
        return sorted(rows)
def table(p, head, rows):
    with gzip.open(p, 'wt', compresslevel=1) as f: f.write(head + '\n'); f.writelines(','.join(map(str, r)) + '\n' for r in rows)
def run(a, hub, door, no, case):
    d = a.out / ('%02d_%s' % (no, case)); d.mkdir(); token = secrets.token_hex(8); hub.new(bytes.fromhex(token)); m = {'run': no, 'case': case, 'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'problems': []}
    try:
        for side in 'AB':
            x, _ = door[side].ask(say='SETUP', run=no, name=d.name, token=token, jobs=a.jobs, hand=a.hand); m['setup_' + side] = x
            if not x or not x.get('ok'): raise RuntimeError('setup %s: %s' % (side, x))
        for side in 'BA':
            x, _ = door[side].ask(say='GO')
            if not x or not x.get('ok'): raise RuntimeError('go %s: %s' % (side, x))
        m['go_ns'] = now(); time.sleep(a.before); m['press_ns'] = now()
        if case != 'none':
            x, t = door['A'].ask(say='PULL', lane=1); m['pull_A'] = x; m['answer_A_ns'] = t
            if not x.get('ok'): raise RuntimeError('pull A: %s' % x)
        if case == 'both':
            x, t = door['B'].ask(say='PULL', lane=1); m['pull_B'] = x; m['answer_B_ns'] = t
            if not x.get('ok'): raise RuntimeError('pull B: %s' % x)
        time.sleep(a.tail); m['end_ns'] = now()
        with hub.lock: acc, given, rows = list(hub.acc), list(hub.given), hub.landed()
    except Exception as e: m['problems'].append(repr(e)[:400]); acc, given, rows = list(hub.acc), list(hub.given), hub.landed()
    for side in 'AB':
        try: m['finish_' + side], _ = door[side].ask(900, say='FINISH')
        except Exception as e: m['problems'].append('finish %s: %r' % (side, e))
    m['stray'] = hub.stray; table(d / 'accepted.csv.gz', 'accepted_ns,lane,job,sent_ns', acc); table(d / 'given.csv.gz', 'given_ns,lane,job', given); table(d / 'landed.csv.gz', 'landed_ns,lane,job,sent_ns', rows)
    (d / 'hub.json').write_text(json.dumps(m, indent=1) + '\n'); print(d.name, 'accepted', len(acc), 'landed', len(rows), 'problems', m['problems'] or 'none', flush=True)
def main():
    p = argparse.ArgumentParser(); p.add_argument('out', type=pathlib.Path); p.add_argument('--code', required=True); p.add_argument('--rounds', type=int, default=10); p.add_argument('--bind', default='0.0.0.0'); p.add_argument('--jobs', type=int, default=12000); p.add_argument('--hand', type=int, default=3000); p.add_argument('--before', type=float, default=4); p.add_argument('--tail', type=float, default=6); a = p.parse_args(); a.out.mkdir(parents=True)
    hub = Hub(a.bind, 47600); ctl = socket.create_server((a.bind, 47601)); print('LISTENING', flush=True); door = {}
    while len(door) < 2:
        c, _ = ctl.accept(); L = Line(c)
        try: x, _ = L.get(10)
        except (OSError, ValueError): c.close(); continue
        if x and hmac.compare_digest(str(x.get('code', '')), a.code) and x.get('side') in ('A', 'B'): door[x['side']] = L; c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); print('door', x['side'], flush=True)
        else: c.close()
    no = 0
    for r in range(a.rounds):
        for case in ('none', 'agent', 'both'): no += 1; run(a, hub, door, no, case)
    for side in 'AB': door[side].put(say='BYE')
    (a.out / 'hub_tool_sha256.txt').write_text(hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest() + '\n'); print('HUB=END runs=%d' % no, flush=True)
if __name__ == '__main__': main()
