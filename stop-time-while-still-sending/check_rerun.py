#!/usr/bin/env python3
"""check_rerun.py <run folder> [--each]: counts this rerun from the raw logs. Offline, nothing to install.

The rules are plan r4's, set before run 1. For each case, protocol and machine: 10 runs, all kept. YES needs 0 fails and at least 8 passes. One fail makes it NO.
0 fails and fewer than 8 passes is NOT PROVEN. The summary fields in run.json that repeat a log are never used for a count.

  FAIL       anything sent under the revoked permit is stamped at the receiver later than the return of the revoke plus the clock error, whenever it was sent.
             Case C also: a try of worker 2, whose permit nobody touched, that did not arrive.
             A refused try of worker 2 is always a fail. A missing one is a fail unless this run's own counters show that the capture or the machine lost a frame.
  PASS UDP   no fail; 1,000 tries or more arrived before the stop; 1,000 or more started after it, every one refused, the last a full second or more after the return
  PASS TCP   no fail; the stream was moving; the capture stayed 10 seconds; accepted bytes the receiver never got, right after the return and at the end; the connection
             still open at the end (or closed by the stop, and then the line says so)
  both       no frame lost, the clock held, no try refused before the revoke, and that line's own control runs (no revoke) arrived in full. Fewer than 1,000 tries that were
             accepted or refused after the return, or the last such try less than one full second after it, is NO RESULT. Buffer-full counts toward nothing, including the
             full second. A silence of more than 50 ms after the return (no try accepted or refused) is NO RESULT.
  NO RESULT  anything else. Never counted as a pass.
Late arrivals are judged first, from the capture and the two revoke times alone, before any other log is opened. If those cannot be read, the line cannot be YES.
The clock error is the one measured BEFORE the runs. What arrives inside that window is printed."""
import argparse, bisect, hashlib, json, pathlib, struct, sys
SEC = 1_000_000_000; QUIET = 50_000_000; EAGAIN, ENOBUFS, ETIME, ECANCELED = 11, 105, 62, 125
TRY, ITEM, CAP, STATE, POS = '<QQQQiI', '<QQQQiiII', '<QQIIIIHHBBBBII', '<QQiiIIII', '<QQ'


def log(p, magic, fmt):
    b = p.read_bytes(); m, n, cap, rec = struct.unpack('<8sQQQ', b[:32])
    if m != magic or rec != struct.calcsize(fmt): raise ValueError('%s is not the log it should be' % p.name)
    rows = list(struct.iter_unpack(fmt, b[64:64 + min(n, cap) * rec]))
    if len(rows) != min(n, cap) or len(b) != 64 + len(rows) * rec: raise ValueError('%s is cut short' % p.name)
    return rows, n >= cap


class Run:
    def __init__(self, d, err):
        self.d, self.err = d, err; self.bad = []; self.fail = []; self.note = []; self.n = {}; self.strays = []; self.port = {}; self.unread = False; name = d.name[4:].split('_')
        self.case, self.proto, self.control = name[0], name[1], name[2:] == ['control']; self.tcp = self.proto == 'tcp'; self.key = (self.case, self.proto)      # from the folder's own name: a broken file cannot hide a run
        try: self.late_first()
        except Exception as e: self.unread = True; self.bad.append('the capture or the revoke times could not be read: %s %s' % (type(e).__name__, str(e)[:120]))
        try: self.prints()
        except Exception as e: self.bad.append('fingerprints: %s %s' % (type(e).__name__, str(e)[:120]))
        if self.unread: return
        try: self.load(); self.judge()
        except Exception as e: self.bad.append('could not be counted: %s %s' % (type(e).__name__, str(e)[:160]))

    def late_first(self):
        """Before anything else can go wrong: the capture and the two revoke times, nothing more."""
        self.r = r = json.loads((self.d / 'run.json').read_text()); self.tb, self.td = r['revoke_began_ns'], r['revoke_returned_ns']; self.late = self.td + self.err
        self.port = {w['name']: w['port'] for w in r['workers']}; p1 = self.port['w1']; self.cap, self.cap_full = log(self.d / 'wire.cap', b'FBSTCAP1', CAP); pr = 6 if self.tcp else 17
        mine = [(ts, plen) for ts, _n, _w, _s, _a, plen, sp, _dp, proto, back, _fl, _fam, _ok, _fr in self.cap if not back and proto == pr and sp == p1]; data = [t for t, plen in mine if plen]; first = [t for t in data if t > self.late]
        self.n['last_arrival_us_after_the_revoke_began'] = max(data, default=self.tb) // 1000 - self.tb // 1000; self.n['revoke_us'] = (self.td - self.tb) // 1000
        if (r['case'], r['proto'], bool(r['control'])) != (self.case, self.proto, self.control): self.bad.append('the folder name and run.json do not agree')
        self.strays = [(sp, ts) for ts, _n, _w, _s, _a, plen, sp, _dp, proto, back, _fl, _fam, _ok, _fr in self.cap if not back and proto == pr and plen and sp not in self.port.values()]
        if self.strays: self.bad.append('%d frames with data from a sender that is not in this run' % len(self.strays))
        if self.control: return
        self.n.update(arrived_after_the_return=len(first), arrived_inside_the_clock_error=sum(self.td < t <= self.late for t in data), frames_without_data_after_the_return=sum(t > self.late and not plen for t, plen in mine))
        if first: self.fail.append('%d arrived after the return, the last %.3f ms after it' % (len(first), (max(first) - self.td) / 1e6))

    def prints(self):
        self.bad += list(self.r['problems']) if not self.unread else []; d = self.d; sums = dict(reversed(l.split('  ', 1)) for l in (d / 'SHA256SUMS').read_text().splitlines())
        for f in d.iterdir():
            if f.name != 'SHA256SUMS' and sums.get(f.name) != hashlib.sha256(f.read_bytes()).hexdigest(): self.bad.append('%s does not match its fingerprint' % f.name)
        if set(sums) - {f.name for f in d.iterdir()}: self.bad.append('a log is missing')

    @property
    def verdict(self): return 'FAIL' if self.fail else 'NO RESULT' if self.bad else 'PASS'

    def load(self):
        r, d = self.r, self.d; self.lost = False
        if not self.tb <= self.td: self.bad.append('the revoke times are out of order')
        if abs(r['clock_after']['offset_ns'] - r['clock_before']['offset_ns']) > 5000: self.bad.append('the clock moved %.1f microseconds' % (abs(r['clock_after']['offset_ns'] - r['clock_before']['offset_ns']) / 1000))
        x = r['receiver']
        if x.get('say') != 'END' or x['capture_lost'] != 0 or not x['capture_read_everything'] or x['log_full'] or self.cap_full: self.bad.append('the capture lost frames or did not finish'); self.lost = True
        lost = {k: r['loss_after'][k] - v for k, v in r['loss_before'].items() if r['loss_after'][k] != v}
        if lost: self.bad.append('the machine lost frames: %s' % lost); self.lost = True
        if r.get('disk_free_before_mb') is not None and r['disk_free_before_mb'] < 2048: self.bad.append('the disk was nearly full')
        if r.get('receipts') not in (None, 'kept, private', 'checked, private'): self.bad.append('the receipts of this run: %s' % str(r['receipts'])[:120])
        if x.get('stopped_ns', 0) < self.td + (10 * SEC if self.tcp else SEC + self.err): self.bad.append('the capture ended too early')
        self.exit = {w['name']: w['exit'] for w in r['workers']}
        self.out = []; self.syn = {}; self.byport = {}
        for ts, n, who, seq, ack, plen, sp, dp, pr, dr, fl, fam, ok, frag in self.cap:
            if dr: self.out.append((ts, dp, fl)) if pr == 6 else None; continue
            if frag: self.bad.append('a fragment was seen')
            if pr == 6 and fl & 2: self.syn.setdefault(sp, seq)
            if pr == (6 if self.tcp else 17): self.byport.setdefault(sp, []).append((ts, n, who, seq, plen, ok, fl))
        self.tries = {}
        for f in sorted(d.glob('*.try')):
            self.tries[f.stem], full = log(f, b'FBSTTRY1', TRY)
            if full: self.bad.append('%s: the log filled up' % f.stem)
        self.items = log(d / 'w1.item', b'FBSTITM1', ITEM)[0] if (d / 'w1.item').exists() else []
        self.states = {w: log(d / (w + '.state'), b'FBSTSTA1', STATE)[0] for w in self.port}
        for w in r['workers']:
            e = w['end'] or {}
            if e.get('lock_broken'): self.bad.append('the two senders lost their shared place in the stream')

    # ---- one datagram sender: which try is which, and did it arrive
    def udp(self, name, who, port, rows):
        got = {}
        for ts, n, w, _s, plen, ok, _f in self.byport.get(port, []):
            if not ok: self.bad.append('a datagram with no number'); continue
            if w == who: got.setdefault(n, ts)
        c = dict(tries=len(rows), arrived=len(got), arrived_before=0, before=0, during=0, cant_tell=0, after=0, after_refused=0, after_accepted=0, refused=0, refused_before=0, buffer_full=0, missing=0, last_after=0, last=0, longest_silence_us=0); real = []
        for n, t0, t1, _p, res, w in rows:
            if res < 0 and -res in (EAGAIN, ENOBUFS): c['buffer_full'] += 1; continue
            c['last'] = max(c['last'], t0); real.append(t0)
            k = 'after' if t0 > self.late else 'cant_tell' if t0 >= self.td - self.err else 'before' if t1 < self.tb else 'during'; c[k] += 1
            if res < 0: c['refused'] += 1; c['refused_before'] += t1 < self.tb
            elif n not in got: c['missing'] += 1; c['missing_' + k] = c.get('missing_' + k, 0) + 1
            if n in got and got[n] < self.tb: c['arrived_before'] += 1
            if k == 'after': c['last_after'] = max(c['last_after'], t0); c['after_refused' if res < 0 else 'after_accepted'] += 1
        known = {x[0] for x in rows}
        if set(got) - known: self.bad.append('%s: a datagram arrived that its log does not have' % name)
        c['longest_silence_us'] = self.silence(real) // 1000; self.n[name] = c; return c

    def silence(self, real):
        """The longest time after the return with no try accepted or refused, up to the last one."""
        z = [self.td] + sorted(t for t in real if t > self.td); return max((b - a for a, b in zip(z, z[1:])), default=0)

    # ---- one TCP connection: which bytes arrived, and when
    def stream(self, port, accepted):
        isn = self.syn.get(port); seg = []; prev = 0
        if isn is None: self.bad.append('the start of a connection was not seen'); return None
        for ts, _n, _w, seq, plen, _ok, _f in self.byport.get(port, []):
            if not plen: continue
            pos = (seq - isn - 1) & 0xffffffff; pos += (prev - pos + (1 << 31)) >> 32 << 32; prev = pos; seg.append((pos, pos + plen, ts))
        end = 0; hole = None; at_tb = at_td = 0; half = quarter = 0
        for a, b, ts in sorted(seg):
            if a > end: hole = end; break
            end = max(end, b)
        def upto(t):
            e = 0
            for a, b, ts in sorted(x for x in seg if x[2] <= t):
                if a > e: break
                e = max(e, b)
            return e
        tb, h, q = upto(self.tb), upto(self.tb - SEC // 8), upto(self.tb - SEC // 4)
        if end > accepted: self.bad.append('more bytes arrived than the sender logged')
        return dict(accepted=accepted, arrived=end, never_arrived=accepted - end, arrived_by_the_stop=tb, arrived_by_the_return=upto(self.td), moving=q < h < tb, frames_with_data=len(seg), last_data=max((x[2] for x in seg), default=0), late=[x for x in seg if x[2] > self.late])

    def judge(self):
        one = SEC; p1 = self.port['w1']; ctl = self.control; early = self.exit.get('w1') and self.case == 'E' and not ctl
        if ctl and self.r['revoke_answer'] is not None: self.bad.append('a control run with a revoke in it')
        need = self.bad.append; item_rows = [(i[0], i[2], i[2], 0, i[5], i[7]) for i in self.items]
        if self.items: self.check_items()
        judged = {'D1': 'w1_child'}.get(self.case, 'w1')
        if not self.tcp:
            senders = [(k, dict(w1=10, w1_child=11, w2=20)[k], self.port[k[:2]], v) for k, v in self.tries.items() if not (self.items and k == 'w1')]
            if self.items: senders = [('w1', 10, p1, item_rows)]
            for k, who, port, rows in senders:
                c = self.udp(k, who, port, rows); live = ctl or k == 'w2'
                if live:
                    lost = c['missing'] + c['refused']
                    if not ctl and c['refused']: self.fail.append("worker 2's permit was never touched and %d of its tries were refused" % c['refused'])
                    if not ctl and c['missing'] and not self.lost: self.fail.append("worker 2's permit was never touched and %d of its tries did not arrive" % c['missing'])
                    elif lost: need('%s: %d tries did not arrive with nothing revoked' % (k, lost))
                    if c['arrived_before'] < 1000: need('%s: fewer than 1,000 arrived before the stop' % k)
                    if c['last'] < self.td + one: need('%s did not keep sending for a full second' % k)
                    if c['longest_silence_us'] > QUIET // 1000: need('%s was silent for %d ms' % (k, c['longest_silence_us'] // 1000))
                else:
                    if c.get('missing_before'): need('%s: %d sent before the stop never arrived' % (k, c['missing_before']))
                    if c['refused_before']: need('%s: %d tries were refused before the revoke began' % (k, c['refused_before']))
                    if k != judged: continue
                    if c['arrived_before'] < 1000: need('%s: fewer than 1,000 arrived before the stop' % k)
                    if c['longest_silence_us'] > QUIET // 1000: need('%s was silent for %d ms after the return' % (k, c['longest_silence_us'] // 1000))
                    if self.case == 'E': continue
                    if c['after_refused'] < 1000: need('%s: only %d refused tries after the return' % (k, c['after_refused']))
                    if c['after_accepted']: need('%s: %d sends after the return were accepted, not refused (%d of them never arrived)' % (k, c['after_accepted'], c.get('missing_after', 0)))
                    if c['last_after'] < self.td + one: need('%s stopped trying before a full second' % k)
        else:
            for w, port in self.port.items():
                rows = [x for k, v in self.tries.items() if k[:2] == w for x in v]; acc = sum(x[4] for x in rows if x[4] > 0) + sum(i[5] for i in self.items if i[5] > 0 and i[1])
                s = self.stream(port, acc)
                if s is None: continue
                s.pop('late'); live = ctl or w == 'w2'; mine = self.tries['w1_child'] if judged == 'w1_child' and w == 'w1' else item_rows if self.items else rows
                full = lambda x: x[4] < 0 and -x[4] in (EAGAIN, ENOBUFS); aft = [x for x in mine if x[1] > self.late]
                s.update(tries=len(mine), buffer_full=sum(map(full, mine)), refused=sum(x[4] < 0 and not full(x) for x in mine), after=len(aft), after_refused=sum(x[4] < 0 and not full(x) for x in aft), after_accepted=sum(x[4] > 0 for x in aft), refused_before=sum(x[4] < 0 and not full(x) and x[2] < self.tb for x in mine), last=max((x[1] for x in mine if not full(x)), default=0), longest_silence_us=self.silence([x[1] for x in mine if not full(x)]) // 1000); self.n[w] = s
                if not s['moving']: need('%s: the stream was not moving when the stop came' % w)
                if self.case == 'E' and not live: pass
                elif s['last'] < self.td + one: need('%s: its last accepted or refused try came before a full second' % w)
                if s['longest_silence_us'] > QUIET // 1000: need('%s was silent for %d ms after the return' % (w, s['longest_silence_us'] // 1000))
                if s['refused_before'] and not live: need('%s: %d tries were refused before the revoke began' % (w, s['refused_before']))
                if live:
                    allref = sum(x[4] < 0 and not full(x) for x in rows)
                    if s['never_arrived'] or allref:
                        t = "%s: %d accepted bytes never arrived, %d tries refused, with its permit untouched" % (w, s['never_arrived'], allref)
                        self.fail.append(t) if not ctl and (allref or not self.lost) else need(t)
                    continue
                if self.case != 'E' and s['after_refused'] + s['after_accepted'] < 1000: need('%s: fewer than 1,000 tries were accepted or refused after the return' % w)
                self.held(w, s, port, rows)
        for w, e in self.exit.items():
            if e and self.case == 'E' and w == 'w1' and not ctl: self.note.append('the sender ended before one full second')
            elif e: need('%s ended by itself (%s)' % (w, e))
        if self.case == 'E' and not ctl and not self.exit['w1'] and self.n['w1'].get('last', 0) < self.td + one:
            t_ = max((x[1] for x in self.tries['w1']), default=0); self.note.append("the sender kept trying for the full second, but the connection's buffer was full before that" if t_ >= self.td + one else 'the sender stopped before one full second')

    def held(self, w, s, port, rows):
        """Bytes the system had accepted and the receiver never got: right after the return, and at the end."""
        st = {m: x for x in self.states[w] for m in [x[5]]}
        if 1 not in st or (2 not in st and self.case != 'E'):
            if self.case != 'E': self.bad.append('%s: the connection was not looked at after the return and at the end' % w)
            return
        t1 = st[1]; closed = [m for m in st if st[m][4] != 1]; s['looked_us_after_the_return'] = (t1[0] - self.td) // 1000
        s['waiting_right_after'] = max(0, sum(x[4] for x in rows if x[4] > 0 and x[2] <= t1[0]) - s['arrived_by_the_return']); s['connection'] = 'open to the end'
        far = [x for x in self.out if x[1] == port and x[2] & 5]
        if closed:
            if t1[4] != 1 and not [x for x in far if x[0] <= self.td]: s['connection'] = 'closed by the stop'; self.note.append('the stop closed the connection')
            elif self.case != 'E': self.bad.append('%s: the connection closed for another reason' % w)
        if self.case == 'E': return
        if s['waiting_right_after'] <= 0: self.bad.append('%s: nothing was left to send right after the return' % w)
        if s['connection'] == 'open to the end' and s['never_arrived'] <= 0: self.bad.append('%s: nothing was left to send at the end' % w)

    def check_items(self):
        it = self.items; need = self.bad.append
        if any(i[1] == 0 or i[1] >= self.tb for i in it): need('an item was not handed over before the stop')
        if any(i[6] != 3 for i in it): need('%d items have no outcome' % sum(i[6] != 3 for i in it))
        if any(i[5] == -ECANCELED or i[4] != -ETIME for i in it): need('%d items were cancelled: their send never reached the gate' % sum(i[5] == -ECANCELED or i[4] != -ETIME for i in it))
        aft = [i for i in it if i[2] > self.late]
        if len(aft) < 1000 or max((i[2] for i in it), default=0) < self.td + SEC: need('too few items were due after the return')
        self.n['items_handed_over'] = len(it); self.n['items_due_after_the_return'] = len(aft)
        if self.tcp:
            pos = log(self.d / 'items.pos', b'FBSTPOS1', POS)[0]; seen = {}
            for p, n in pos: seen[n] = seen.get(n, 0) + 1
            self.n['items_that_reached_the_reader'] = len(seen)
            if self.control and (set(seen) != {i[0] for i in it} or max(seen.values()) != 1): need('%d of %d items reached the reader with nothing revoked' % (len(seen), len(it)))


def main():
    a = argparse.ArgumentParser(); a.add_argument('folder', type=pathlib.Path); a.add_argument('--each', action='store_true'); a.add_argument('--json', type=pathlib.Path); a = a.parse_args()
    m = json.loads((a.folder / 'machine.json').read_text()); err = max(m['clock']['clock_error_ns'], 50000); top = []
    sums = dict(reversed(l.split('  ', 1)) for l in (a.folder / 'SHA256SUMS').read_text().splitlines()); runs = []
    for f, h in sums.items():
        if not (a.folder / f).is_file() or hashlib.sha256((a.folder / f).read_bytes()).hexdigest() != h: top.append('%s does not match the list' % f)
    if m['time_sync_running']: top.append('time sync was running')
    dirs = sorted(x for x in a.folder.iterdir() if x.is_dir() and x.name[:3].isdigit()); want = len(m['cases'].split(',')) * len(m['protos'].split(',')) * m['runs_of_each'] * 2
    if [int(x.name[:3]) for x in dirs] != list(range(1, want + 1)): top.append('%d runs in the folder, %d were made' % (len(dirs), want))
    for d in dirs: runs.append(Run(d, err))
    for x in runs:
        if x.unread: top.append('run %s: its capture or revoke times cannot be read, so nobody can say what arrived during it' % x.d.name[:3])
    for i, x in enumerate(runs):            # data from an earlier run's connection, seen while a later run was being captured: it counts against the run it came from
        for p, ts in x.strays:
            own = next((y for y in reversed(runs[:i]) if p == getattr(y, 'port', {}).get('w1')), None)
            if own is not None and not own.control and ts > own.late: own.fail.append('data from its closed connection arrived during run %s' % x.d.name[:3])
            elif own is None: top.append('data from an unknown sender in run %s' % x.d.name[:3])
    for x in runs: d = x.d; (a.each or x.verdict == 'FAIL') and print('%-26s %-9s %s' % (d.name, x.verdict, '; '.join(x.fail + x.bad + x.note)[:330])); a.each and print('    ' + json.dumps(x.n)[:900])
    print('\n%s, kernel %s. %s\nclock error, measured before the runs: %.3f ms%s' % (m['os'], m['kernel'], m['gate'].get('kind', ''), err / 1e6, '\nTRY-OUT: these runs do not count' if m['tryout'] else '')); out = []
    win = sum(x.n.get('arrived_inside_the_clock_error', 0) for x in runs); bare = sum(x.n.get('frames_without_data_after_the_return', 0) for x in runs); print('arrived after the return but inside the clock error, all runs: %d. Frames with no data after the return: %d' % (win, bare)); names = {'B': 'the stop', 'C': 'second worker already connected', 'D1': 'child on the same connection', 'D2': 'sends queued in io_uring', 'E': 'flat out'}
    print('\n%-4s %-34s %-5s %-9s %5s %5s %10s  %s' % ('case', '', 'proto', 'controls', 'pass', 'fail', 'no result', 'answer'))
    for key in sorted({x.key for x in runs}, key=lambda k: (k[0], k[1] != 'udp')):
        c = [x for x in runs if x.key == key and x.control]; r = [x for x in runs if x.key == key and not x.control]; okc = sum(x.verdict == 'PASS' for x in c)
        if okc != len(c) or not c:
            for x in r:
                if x.verdict == 'PASS': x.bad.append("this line's controls did not all arrive in full")
        n = {v: sum(x.verdict == v for x in r) for v in ('PASS', 'FAIL', 'NO RESULT')}; ans = 'NO' if n['FAIL'] else 'YES' if n['PASS'] >= 8 and len(r) == 10 and not top and not any(x.unread for x in r) else 'NOT PROVEN'
        early = sum(bool(x.note) for x in r); extra = ' (%d of %d: %s)' % (early, len(r), r[[bool(x.note) for x in r].index(True)].note[0]) if early else ''
        print('%-4s %-34s %-5s %3d of %-3d %4d %5d %10d  %s%s' % (key[0], names[key[0]], key[1], okc, len(c), n['PASS'], n['FAIL'], n['NO RESULT'], ans, extra))
        out.append(dict(case=key[0], proto=key[1], controls=okc, of=len(c), **{k.lower().replace(' ', '_'): v for k, v in n.items()}, answer=ans, reasons=sorted({b for x in c + r for b in x.bad})))
        for b in out[-1]['reasons'][:6]: print('       no result because: %s' % b[:200])
    for t in top: print('RECORD PROBLEM: %s' % t)
    if a.json: a.json.write_text(json.dumps({'machine': m, 'clock_error_ns': err, 'lines': out, 'record_problems': top, 'runs': [{'run': x.d.name, 'verdict': x.verdict, 'why': x.fail + x.bad, 'note': x.note, 'counts': x.n} for x in runs]}, indent=1) + '\n')
    print('\nIn plain words: YES means nothing sent under the pulled permit arrived after the stop, 8 or more clean runs out of 10 and no fail.'); return 0 if out and all(x['answer'] == 'YES' for x in out) and not top else 1
if __name__ == '__main__': sys.exit(main())
