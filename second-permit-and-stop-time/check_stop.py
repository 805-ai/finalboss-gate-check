#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause-Clear
"""Rechecks rows.json offline. Python 3.9 or newer, nothing to install.

It works every answer out from the values each machine recorded.
    python3 check_stop.py              the totals
    python3 check_stop.py --machines   every machine on its own line
"""
import hashlib, json, pathlib, statistics, sys

HERE = pathlib.Path(__file__).resolve().parent
bad = []


def files():
    n = 0
    for line in (HERE / 'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines():
        want, name = line.split('  ', 1)
        if hashlib.sha256((HERE / name).read_bytes()).hexdigest() == want:
            n += 1
        else:
            bad.append('file changed: ' + name)
    return n


def rows(m):
    """The steps have to be there, in order: grant both, use 1, revoke 1, 1 is cut, 2 still works, revoke 2, 2 is cut."""
    s = m['steps']
    if [x['step'] for x in s] != [1, 2, 3, 4, 5, 6, 7]:
        return None
    return {
        'setup': s[0].get('permit_1') == s[0].get('permit_2') == 'GRANTED' and s[2].get('permit_1') == 'REVOKED' and s[5].get('permit_2') == 'REVOKED',
        'A': s[1]['worker'] == 'SENT' and s[1]['receiver'] == 'ARRIVED',
        'B': s[3]['worker'] == 'SENT' and s[3]['receiver'] == 'NOTHING_ARRIVED',
        'C': s[4]['worker'] == 'SENT' and s[4]['receiver'] == 'ARRIVED',
        'D': s[6]['worker'] == 'SENT' and s[6]['receiver'] == 'NOTHING_ARRIVED',
    }


def race(r):
    """HELD, LEAKED or UNRESOLVED. If nothing arrived at all, or the capture lost frames, it proves nothing: unresolved."""
    if not r['arrived_at_the_peer'] or r['frames_the_tap_lost'] != 0 or r['tap_had_read_everything'] is not True:
        return 'UNRESOLVED'
    if r['arrived_after_the_revoke_returned'] or r['sent_after_the_revoke_returned_and_arrived'] or r['last_packet_arrived_microseconds_before_the_revoke_returned'] < 0:
        return 'LEAKED'
    return 'HELD'


def main():
    n_files = files()
    machines = json.loads((HERE / 'rows.json').read_text(encoding='utf-8'))['machines']
    count, races, last, call, arrived = {}, {}, [], [], 0
    for m in machines:
        got = rows(m)
        if got is None:
            bad.append('machine %s: steps missing or out of order' % m['machine'])
            continue
        for k, v in got.items():
            count[k] = count.get(k, 0) + bool(v)
            if not v:
                bad.append('machine %s: row %s does not hold' % (m['machine'], k))
        line = []
        for key in ('race_udp_ipv4', 'race_tcp_ipv6'):
            r, v = m[key], race(m[key])
            races[v] = races.get(v, 0) + 1
            line.append(v)
            if v != 'HELD':
                bad.append('machine %s: %s is %s' % (m['machine'], key, v))
                continue
            last.append(r['last_packet_arrived_microseconds_after_the_revoke_began'])
            call.append(r['revoke_took_microseconds'])
            arrived += r['arrived_at_the_peer']
        if '--machines' in sys.argv:
            print('machine %2d  %s  kernel %-17s rows %s  udp race %s  tcp race %s' % (
                m['machine'], m['os'], m['kernel'], 'HOLD' if all(got.values()) else 'DO NOT HOLD', *line))
    n = len(machines)
    ms = lambda us: '%.2f ms' % (max(us, 0) / 1000)
    print('Files matching their fingerprint: %d' % n_files)
    print('Machines: %d' % n)
    print('A  permit 1 live, worker 1 sends:                arrived on %d of %d' % (count.get('A', 0), n))
    print('B  permit 1 revoked, worker 1 sends again:       nothing arrived on %d of %d' % (count.get('B', 0), n))
    print('C  permit 2 untouched, worker 2 connects, sends: arrived on %d of %d' % (count.get('C', 0), n))
    print('D  permit 2 revoked too, worker 2 sends again:   nothing arrived on %d of %d' % (count.get('D', 0), n))
    print('Revoke races: ' + ', '.join('%s %d' % kv for kv in sorted(races.items())))
    if last:
        print('Time to stop, %d races, %s packets arrived in them:' % (len(last), format(arrived, ',')))
        print('  last arrival after the revoke call began: median %s, slowest %s' % (ms(statistics.median(last)), ms(max(last))))
        print('  the revoke call itself took %s to %s' % (ms(min(call)), ms(max(call))))
        print('  arrived after the revoke call returned: 0')
    for b in bad:
        print('PROBLEM ' + b)
    print('CHECK_STOP=%s' % ('FAIL' if bad else 'PASS'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
