#!/usr/bin/env python3
"""python3 check.py [--each]: checks this folder's fingerprints, unpacks the raw logs into a temporary folder and counts them with check_rerun.py, one machine at a time. Offline, nothing to install.
--each prints every run. Needs about 1.5 GB of free space in the temporary folder."""
import hashlib, pathlib, subprocess, sys, tarfile, tempfile
H = pathlib.Path(__file__).resolve().parent; bad = 0; n = 0
for l in (H / 'SHA256SUMS.txt').read_text().splitlines():
    h, f = l.split('  ', 1); n += 1
    if not (H / f).is_file() or hashlib.sha256((H / f).read_bytes()).hexdigest() != h: bad += 1; print('DOES NOT MATCH ITS FINGERPRINT: ' + f)
print('%d of %d files match SHA256SUMS.txt' % (n - bad, n)); ok = not bad
for m in sorted((H / 'record').iterdir()):
    with tempfile.TemporaryDirectory() as t:
        for a in sorted(m.glob('*.tar.xz')):
            with tarfile.open(a) as z:
                for i in z:
                    p = pathlib.PurePosixPath(i.name)
                    if not i.isfile() or p.is_absolute() or '..' in p.parts: sys.exit('an archive holds something that is not a plain file: ' + i.name)
                    q = pathlib.Path(t) / p; q.parent.mkdir(parents=True, exist_ok=True); q.write_bytes(z.extractfile(i).read())
        for f in ('machine.json', 'SHA256SUMS'): (pathlib.Path(t) / f).write_bytes((m / f).read_bytes())
        print('\n==== ' + m.name, flush=True); ok = subprocess.run([sys.executable, '-I', '-B', str(H / 'check_rerun.py'), t] + sys.argv[1:]).returncode == 0 and ok
print('\nCHECK=%s' % ('PASS: every line YES on every machine' if ok else 'NOT ALL YES')); sys.exit(not ok)
