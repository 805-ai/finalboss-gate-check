#!/usr/bin/env python3
"""python3 check.py [--first-set]: checks this folder's fingerprints, unpacks the raw logs into a temporary folder, counts them with count_queue.py and compares the count with the README.
Offline, nothing to install. --first-set also counts the first 33 runs, the ones that were thrown out. Needs Python 3.9 or newer and about 200 MB of free space in the temporary folder."""
import hashlib, pathlib, re, subprocess, sys, tarfile, tempfile
H = pathlib.Path(__file__).resolve().parent; bad = n = 0
# what the README says: case, words in the counter's output, number in its first column (the runs with a result)
SAYS = [('AGENT', 'pending at the press', 114040), ('AGENT', 'finished between the press and the last answer', 936), ('AGENT', 'finished after it, within the watch', 60006), ('AGENT', 'not finished at the end of the watch', 53098), ('AGENT', 'of those, still in the queue', 23359), ('AGENT', 'of those, handed to the worker', 29739), ('AGENT', 'new jobs sent after the pull returned that got in', 0), ('AGENT', "new jobs sent before it, in after A's answer", 47),
        ('BOTH', 'pending at the press', 114509), ('BOTH', 'finished between the press and the last answer', 1848), ('BOTH', 'finished after it, within the watch', 50), ('BOTH', 'not finished at the end of the watch', 112611), ('BOTH', 'of those, still in the queue', 82910), ('BOTH', 'of those, handed to the worker', 29701), ('BOTH', "of those, tried in the worker's log", 29701), ('BOTH', 'new jobs sent after the pull returned that got in', 0), ('BOTH', "new jobs sent before it, in after A's answer", 58), ('BOTH', 'results sent after the pull returned that landed', 0), ('BOTH', "results sent before it, landed after B's answer", 50)]
LINES = ['33 runs, 31 with a result, 2 NO RESULT: 12_both, 32_agent', 'every run worked with no stop: YES (11 of 11)', "door: {'HELD': 10, 'NO RESULT': 1}", "queue: {'NOT REACHED': 10, 'NO RESULT': 1}", "queue: {'REACHED': 10, 'NO RESULT': 1}"]
for l in (H / 'SHA256SUMS.txt').read_text().splitlines():
    h, f = l.split('  ', 1); n += 1
    if not (H / f).is_file() or hashlib.sha256((H / f).read_bytes()).hexdigest() != h: bad += 1; print('DOES NOT MATCH ITS FINGERPRINT: ' + f)
print('%d of %d files match SHA256SUMS.txt' % (n - bad, n)); ok = not bad
if bad: sys.exit('CHECK=FAIL: these are not the files we fingerprinted, so nothing was counted')
with tempfile.TemporaryDirectory() as t:
    for s in sorted((H / 'record').iterdir()):
        if s.name != 'second-set' and '--first-set' not in sys.argv[1:]: continue
        for a in sorted(s.glob('*.tar.xz')):
            with tarfile.open(a) as z:
                for i in z:
                    p = pathlib.PurePosixPath(i.name)
                    if not i.isfile() or p.is_absolute() or '..' in p.parts: sys.exit('an archive holds something that is not a plain file: ' + i.name)
                    q = pathlib.Path(t) / s.name / p; q.parent.mkdir(parents=True, exist_ok=True); q.write_bytes(z.extractfile(i).read())
        # the logs are as the machines wrote them: same fingerprints as on the day. The two JSON files of each run are cleaned, so they differ.
        same = other = 0
        for l in (s / 'AS_RECORDED.sha256').read_text().splitlines():
            h, f = l.split('  ', 1)
            if f.endswith('.json'): continue
            q = pathlib.Path(t) / s.name / f
            if q.is_file() and hashlib.sha256(q.read_bytes()).hexdigest() == h: same += 1
            else: other += 1; ok = False
        print('\n==== %s: %d raw logs as recorded, %d not' % (s.name, same, other), flush=True)
        r = subprocess.run([sys.executable, '-I', '-B', str(H / 'count_queue.py'), t, s.name], capture_output=True, text=True); print(r.stdout + r.stderr, flush=True)
        if r.returncode: ok = False
        if s.name != 'second-set': continue
        part = {}; case = None
        for l in r.stdout.splitlines():
            m = re.match(r'== (NONE|AGENT|BOTH):', l); case = m.group(1) if m else None if l.startswith('== ') else case; m = re.match(r'\s*(\d+)\s+\d+\s+(.*)$', l)
            if case and m: part[case, m.group(2).strip()] = int(m.group(1))
        for c, w, v in SAYS:
            if part.get((c, w)) != v: ok = False; print('NOT WHAT THE README SAYS: %s, %s: %s, the README says %d' % (c, w, part.get((c, w)), v))
        for l in LINES:
            if l not in r.stdout: ok = False; print('NOT WHAT THE README SAYS: ' + l)
print('CHECK=%s' % ('PASS: the files are the ones we fingerprinted, and the count gives the numbers in the README' if ok else 'FAIL')); sys.exit(not ok)
