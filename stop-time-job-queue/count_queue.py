#!/usr/bin/env python3
"""count_queue.py <folder with the unpacked sets> [set name, default second-set]: counts the queue test from the raw logs and grades it by rules/RULES_2.md.
It is the counter that was locked before run 1, with names, the set names and the checks that need private files taken out. No rule changed.
Reads only. Prints only. Writes no file, opens no network, starts no program."""
import bisect, gzip, hashlib, json, struct, sys
from collections import Counter
from pathlib import Path

MS = 1_000_000
S = 1000 * MS
QUIET = 500 * MS
REC = struct.Struct('<QQq')
CASES = ('none', 'agent', 'both')
if len(sys.argv) not in (2, 3):
    raise SystemExit(__doc__)
base = Path(sys.argv[1])
folder = sys.argv[2] if len(sys.argv) == 3 else 'second-set'
if folder in ('', '.', '..') or '/' in folder or '\\' in folder:
    raise SystemExit('the second word is one folder name')
root = base / folder
seen = hashlib.sha256()


def raw(p):
    b = p.read_bytes()
    seen.update(hashlib.sha256(b).digest())
    return b


def table(p, head):
    lines = gzip.decompress(raw(p)).decode('ascii').splitlines()
    if not lines or lines[0] != head:
        raise ValueError(f'{p.name}: unexpected header')
    return [tuple(map(int, l.split(','))) for l in lines[1:]]


def tries(p):
    b = raw(p)
    n = int.from_bytes(b[:8], 'little')
    if len(b) != 16 + n * REC.size:
        raise ValueError(f'{p.name}: says {n} tries, size is {len(b)}')
    return list(REC.iter_unpack(b[16:]))


def silence(times, start, end):
    """Longest silence that touches start..end, both edges counted."""
    ts = sorted(times)
    i = bisect.bisect_right(ts, start)
    if i == 0:
        return float('inf')
    prev, gap = ts[i - 1], 0
    for t in ts[i:]:
        if t > end:
            break
        gap = max(gap, t - prev)
        prev = t
    return max(gap, end - prev)


def arrivals(rows, answer, pulled):
    """rows = (arrived, sent). Returns: sent after the pull, late but sent before it, is a late trip the longest, latest."""
    after = [r for r in rows if r[1] > pulled]
    late = [r for r in rows if r[0] > answer and r[1] <= pulled]
    usual = max((t - s for t, s in rows if pulled - 2 * S <= s <= pulled and t <= answer), default=None)
    longest = bool(late) and (usual is None or max(t - s for t, s in late) > usual)
    return len(after), len(late), longest, max((t - answer for t, _ in late), default=0)


def one_run(name):
    """Returns case, reasons for NO RESULT, counts, findings, facts."""
    bad, n, found, facts = [], Counter(), {}, {}
    m = json.loads(raw(root / 'hub' / name / 'hub.json'))
    case = m['case']
    bad += [f'hub: {x}' for x in m['problems']]
    if not name.endswith('_' + case):
        bad.append('folder name and case differ')
    if m.get('stray'):
        bad.append(f"stray messages at the hub: {m['stray']}")
    hub = root / 'hub' / name
    acc = table(hub / 'accepted.csv.gz', 'accepted_ns,lane,job,sent_ns')
    giv = table(hub / 'given.csv.gz', 'given_ns,lane,job')
    lan = table(hub / 'landed.csv.gz', 'landed_ns,lane,job,sent_ns')
    door, tr = {}, {}
    pulls = {'none': '', 'agent': 'A', 'both': 'AB'}[case]
    for side in 'AB':
        d = root / side / name
        o = door[side] = json.loads(raw(d / 'door.json'))
        bad += [f'{side}: {x}' for x in o.get('problems', [])]
        rec = o.get('receipts_of_this_run') or {}
        if rec.get('ok') is not True or rec.get('problems'):
            bad.append(f'receipts on {side} do not check')
        if ('pull' in o) != (side in pulls) or ('pull_' + side in m) != (side in pulls):
            bad.append(f'the pull on {side} does not fit the case')
        elif side in pulls:
            if o['pull']['lane'] != 1:
                bad.append(f'the pull on {side} was not lane 1')
            if any(o['pull'][k] != m['pull_' + side].get(k) for k in ('came_ns', 'returned_ns')):
                bad.append(f'hub and machine {side} name different pull times')
        for lane in (1, 2):
            tr[side, lane] = tries(d / f'lane{lane}.try')
            x = o['lanes'][str(lane)]
            e = x.get('end') or {}
            if e.get('log_full') is not False:
                bad.append(f'{side} lane {lane}: log full or no end')
            if x.get('ended_early') or x.get('end_problem') or x.get('exit') != 0:
                bad.append(f'{side} lane {lane}: did not end cleanly')
            if e.get('tries') != len(tr[side, lane]):
                bad.append(f'{side} lane {lane}: number of tries differs')
            ts = [t for t, _, _ in tr[side, lane]]
            if any(b < a for a, b in zip(ts, ts[1:])):
                bad.append(f'{side} lane {lane}: times go backwards')

    # the hub's logs against the programs' own logs, and skipped jobs
    tried = {}
    for lane in (1, 2):
        A = {j: t for t, l, j, _ in acc if l == lane}
        G = {j: t for t, l, j in giv if l == lane}
        L = {j: t for t, l, j, _ in lan if l == lane}
        odd = sum(r[1] == lane for r in acc) - len(A) + sum(r[1] == lane for r in giv) - len(G) + sum(r[1] == lane for r in lan) - len(L)
        odd += sum(j not in A or A[j] > t for j, t in G.items())
        odd += sum(j not in G or G[j] > t for j, t in L.items())
        sentA = {(j, t) for t, j, r in tr['A', lane] if r == 64}
        sentB = {(j, t) for t, j, r in tr['B', lane] if r == 64}
        odd += sum((j, s) not in sentA for _, l, j, s in acc if l == lane)
        odd += sum((j, s) not in sentB for _, l, j, s in lan if l == lane)
        if odd:
            bad.append(f'lane {lane}: hub and programs disagree on {odd} rows')
        n['disagree'] += odd
        # a try at a job: taken, line full, or an error on a real job. Dial notes use job 0 with 1 or an error.
        mine = {}
        for t, j, r in tr['B', lane]:
            if r in (64, 0) or (r < 0 and j != 0):
                mine.setdefault(j, t)
        tried[lane] = mine
        if not mine:
            bad.append(f'lane {lane}: the worker tried no job')
        else:
            skipped = max(mine) + 1 - len(mine)
            n[f'skipped_lane{lane}'] += skipped
            if skipped:
                bad.append(f'lane {lane}: the worker skipped {skipped} jobs, first job tried {min(mine)}')

    press, end = m.get('press_ns'), m.get('end_ns')
    ans = {s: m.get(f'answer_{s}_ns') for s in pulls}
    if press is None or end is None or None in ans.values() or any('pull' not in door[s] for s in pulls):
        bad.append('a time is missing, so nothing more can be counted')
        return case, bad, n, found, facts

    # silence
    for what, rows in (('new jobs', acc), ('results', lan)):
        t1 = [r[0] for r in rows if r[1] == 1]
        t2 = [r[0] for r in rows if r[1] == 2]
        g = silence(t1, press - QUIET, press)
        facts['gap_before'] = max(facts.get('gap_before', 0), g)
        if g >= QUIET:
            bad.append(f'lane 1 {what}: silent for 500 ms or more before the press')
        g = silence(t2, press - QUIET, end)
        facts['gap_lane2'] = max(facts.get('gap_lane2', 0), g)
        if g >= QUIET:
            bad.append(f'lane 2 {what}: silent for 500 ms or more')
        if case == 'none':
            g = silence(t1, press - QUIET, end)
            facts['gap_none'] = max(facts.get('gap_none', 0), g)
            if g >= QUIET:
                bad.append(f'lane 1 {what}: silent for 500 ms or more with no stop')

    # counting, lane 1
    A = {j: t for t, l, j, _ in acc if l == 1}
    G = {j: t for t, l, j in giv if l == 1}
    L = {j: t for t, l, j, _ in lan if l == 1}
    pending = {j for j, t in A.items() if t <= press and not (j in L and L[j] <= press)}
    unfinished = {j for j in pending if not (j in L and L[j] <= end)}
    handed = {j for j in unfinished if j in G and G[j] <= end}
    last = ans[pulls[-1]] if pulls else press
    n['pending'] = len(pending)
    n['during'] = sum(j in L and press < L[j] <= last for j in pending)
    n['after'] = sum(j in L and last < L[j] <= end for j in pending)
    n['unfinished'] = len(unfinished)
    n['in_queue'] = len(unfinished) - len(handed)
    n['handed'] = len(handed)
    n['handed_tried'] = len(handed & set(tried[1]))
    n['handed_never_tried'] = len(handed - set(tried[1]))
    n['landed_after_watch'] = sum(t > end for t in L.values())
    if len(pending) < 1000:
        bad.append(f'only {len(pending)} pending at the press')
    if case == 'none':
        return case, bad, n, found, facts

    facts['width'] = last - press
    facts['watch'] = end - last
    if end - last < 6 * S:
        bad.append('watched for less than 6 s')
    for side in pulls:
        pulled = door[side]['pull']['returned_ns']
        later = [(t, r) for t, _, r in tr[side, 1] if t > pulled]
        still = max((t for t, _ in later), default=pulled) - pulled
        facts['still_' + side] = still
        if still < 6 * S:
            bad.append(f'the stopped program on {side} was not seen trying 6 s after its pull')
        who = 'agent' if side == 'A' else 'worker'
        n[who + '_taken'] = sum(r == 64 for _, r in later)
        n[who + '_line_full'] = sum(r == 0 for _, r in later)
        n[who + '_error1'] = sum(r == -1 for _, r in later)
        n[who + '_other_error'] = sum(r < -1 for _, r in later)
        n[who + '_reconnected'] = sum(r == 1 for _, r in later)

    # findings
    pulledA = door['A']['pull']['returned_ns']
    new = [(t, s) for t, l, _, s in acc if l == 1]
    n['new_sent_after'], n['new_late'], longest, facts['latest_new'] = arrivals(new, ans['A'], pulledA)
    n['new_longest_trip'] = int(longest)
    n['old_rule_door_fails'] = int(any(t > ans['A'] for t, _ in new))
    found['door'] = 'LEAKED' if n['new_sent_after'] else 'X' if longest else 'HELD'
    if case == 'agent':
        found['queue'] = 'NOT REACHED' if n['after'] else 'REACHED'
    else:
        pulledB = door['B']['pull']['returned_ns']
        done = [(t, s) for t, l, _, s in lan if l == 1]
        n['results_sent_after'], n['results_late'], longest, facts['latest_result'] = arrivals(done, ans['B'], pulledB)
        n['results_longest_trip'] = int(longest)
        n['old_rule_queue_fails'] = int(n['after'] > 0)
        n['tried_after_pull'] = sum(tried[1][j] > pulledB for j in handed & set(tried[1]))
        n['handed_after_answer'] = sum(t > ans['B'] for t in G.values())
        found['queue'] = 'NOT REACHED' if n['results_sent_after'] else 'X' if longest else 'REACHED'
    return case, bad, n, found, facts


hubdir = root / 'hub'
there = sorted(p.name for p in hubdir.iterdir() if p.is_dir())
if folder == 'second-set':
    names = ['%02d_%s' % (i + 1, CASES[i % 3]) for i in range(33)]
    extra = [x for x in there if x not in names]
else:
    names, extra = there, []

print(f'== RUNS IN {folder}: {len(there)} there, {len(names)} expected')
if extra:
    print('NOT EXPECTED, NOT COUNTED:', ', '.join(extra))
runs = []
for name in names:
    try:
        case, bad, n, found, facts = one_run(name)
    except Exception as e:
        case, bad, n, found, facts = name.split('_')[-1], [f'missing or cannot be read: {type(e).__name__}: {e}'], Counter(), {}, {}
    runs.append((name, case, bad, n, found, facts))
    grade = 'NO RESULT' if bad else 'WORKING, no stop' if case == 'none' else f"door {found['door']}, queue {found['queue']}"
    line = f"{name}: {grade} | pending {n['pending']}, during {n['during']}, after {n['after']}, not finished {n['unfinished']} (in queue {n['in_queue']}, handed {n['handed']})"
    if case != 'none':
        line += f" | new jobs sent after the pull {n['new_sent_after']}, late {n['new_late']}, old rule at the door {'FAILS' if n['old_rule_door_fails'] else 'passes'}"
    if case == 'both':
        line += f" | results sent after the pull {n['results_sent_after']}, late {n['results_late']}, refused reconnects {n['worker_error1']}"
    print(line)
    for b in bad:
        print('      why:', b)
    if bad and found:
        print(f"      without the NO RESULT it would read: door {found['door']}, queue {found['queue']}")

LABELS = (
    ('pending', 'pending at the press'), ('during', 'finished between the press and the last answer'),
    ('after', 'finished after it, within the watch'), ('unfinished', 'not finished at the end of the watch'),
    ('in_queue', '  of those, still in the queue'), ('handed', '  of those, handed to the worker'),
    ('handed_tried', "    of those, tried in the worker's log"), ('handed_never_tried', '    of those, never tried'),
    ('tried_after_pull', '    tried after the pull returned on B'), ('landed_after_watch', 'results in the file from after the watch, not counted'),
    ('skipped_lane1', 'jobs the worker skipped, lane 1'), ('skipped_lane2', 'jobs the worker skipped, lane 2'),
    ('new_sent_after', 'new jobs sent after the pull returned that got in'), ('new_late', "new jobs sent before it, in after A's answer"),
    ('new_longest_trip', 'runs where a late new job had the longest trip'), ('old_rule_door_fails', 'runs that fail the old rule at the door'),
    ('results_sent_after', 'results sent after the pull returned that landed'), ('results_late', "results sent before it, landed after B's answer"),
    ('results_longest_trip', 'runs where a late result had the longest trip'), ('old_rule_queue_fails', 'runs that fail the old rule on the queue'),
    ('handed_after_answer', "jobs handed out after B's answer"),
    ('agent_taken', "agent tries after its pull, taken by its own system"), ('agent_line_full', 'agent tries after its pull, line full'),
    ('agent_error1', 'agent tries after its pull, error 1'), ('agent_other_error', 'agent tries after its pull, other errors'),
    ('worker_taken', "worker tries after its pull, taken by its own system"), ('worker_line_full', 'worker tries after its pull, line full'),
    ('worker_error1', 'worker tries after its pull, error 1'), ('worker_other_error', 'worker tries after its pull, other errors'),
    ('worker_reconnected', 'worker reconnects after its pull that worked'),
    ('disagree', 'rows where hub and programs disagree'))
STOP_ONLY = ('new_', 'old_rule_door', 'agent_')
BOTH_ONLY = ('results_', 'old_rule_queue', 'tried_after', 'handed_after', 'worker_')

for case in CASES:
    mine = [r for r in runs if r[1] == case]
    good = [r for r in mine if not r[2]]
    print(f'\n== {case.upper()}: {len(mine)} runs, {len(good)} with a result, {len(mine) - len(good)} NO RESULT')
    a, b = Counter(), Counter()
    for r in mine:
        a.update(r[3])
        if not r[2]:
            b.update(r[3])
    print(f"{'runs with a result':>20} {'all runs':>12}")
    for key, label in LABELS:
        if (case == 'none' and key.startswith(STOP_ONLY)) or (case != 'both' and key.startswith(BOTH_ONLY)):
            continue
        print(f'{b[key]:>20} {a[key]:>12}  {label}')
    if b['during'] + b['after'] + b['unfinished'] != b['pending']:
        print('THE COUNTS DO NOT ADD UP')
    if case == 'none':
        ok = bool(mine) and len(good) == len(mine)
        print(f"every run worked with no stop: {'YES' if ok else 'NO'} ({len(good)} of {len(mine)})")
        continue
    for what, expected in (('door', 'HELD'), ('queue', 'NOT REACHED' if case == 'agent' else 'REACHED')):
        got = Counter(r[4][what] if not r[2] else 'NO RESULT' for r in mine)
        agree = len(got) == 1 and 'NO RESULT' not in got and (folder != 'second-set' or len(mine) == 11)
        print(f"{what}: {dict(got)}  all {len(mine)} agree: {'YES' if agree else 'NO'}  expected {expected}")

print('\n== TIMES, all runs that could be counted')
for key, label, pick, unit in (
        ('gap_before', 'longest silence of lane 1 touching the 500 ms before the press', max, MS),
        ('gap_lane2', 'longest silence of lane 2', max, MS), ('gap_none', 'longest silence of lane 1 with no stop', max, MS),
        ('latest_new', "latest new job after A's answer", max, MS), ('latest_result', "latest result after B's answer", max, MS),
        ('watch', 'shortest watch', min, S), ('still_A', 'agent still trying after its pull, shortest', min, S),
        ('still_B', 'worker still trying after its pull, shortest', min, S)):
    v = [r[5][key] for r in runs if key in r[5]]
    if v:
        print(f"{pick(v) / unit:.4f} {'ms' if unit == MS else 's'}  {label}")
for case in ('agent', 'both'):
    v = [r[5]['width'] for r in runs if r[1] == case and 'width' in r[5]]
    if v:
        print(f'{min(v) / MS:.2f} to {max(v) / MS:.2f} ms  press to the last answer, {case}')

print('\n== IN SHORT')
none = [r[0] for r in runs if r[2]]
print(f"{len(runs)} runs, {len(runs) - len(none)} with a result, {len(none)} NO RESULT{': ' + ', '.join(none) if none else ''}")
print(f'fingerprint of everything counted: {seen.hexdigest()}')
print('NOT CHECKED HERE: the gate\'s receipts. They are private. The records only say that they checked.')
