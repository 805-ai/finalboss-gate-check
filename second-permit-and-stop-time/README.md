# A second permit that stays live, and the time to stop

The November 18 record in this repo used one permit per machine, and it didn't time the stop. This one covers both.

The run is December 1, 2026: 20 new cloud machines, 10 on Ubuntu 24.04 (kernel 6.8) and 10 on Ubuntu 26.04 (kernel 7.0).
All 20 are here. The gate is FinalBoss.

## Check it

```
python3 check_stop.py
```

Offline, nothing to install. Add `--machines` to see every machine.

## The rows

Two workers, each with its own permit. Both permits are granted before anything is revoked.

| Row | Rule in force | Input | What really happened | Expected |
|---|---|---|---|---|
| A | Permit 1, live | Worker 1 connects and sends | Arrived at the receiver, 20 of 20 machines | Allow |
| B | Permit 1, revoked while the connection is open | Worker 1 sends again on that connection | Nothing arrived, 20 of 20. The worker's send call reported success | Block |
| C | Permit 1 revoked, permit 2 never touched | Worker 2 connects and sends | Arrived at the receiver, 20 of 20 | Allow |
| D | Permit 2, revoked while the connection is open | Worker 2 sends again on that connection | Nothing arrived, 20 of 20. The worker's send call reported success | Block |

## Time to stop

A worker sends in a tight loop, and its permit is revoked while it's sending. A capture at the receiver's end of the link
has the kernel's own arrival time for every packet. The times right before and right after the revoke call come from the same clock.
Each machine ran it twice, once over UDP and once over TCP.

| What was measured, 40 races | Result |
|---|---|
| Last packet to arrive, counted from the start of the revoke call | Median 0.03 ms, slowest 0.19 ms |
| How long the revoke call took | 0.62 to 4.99 ms |
| Packets that arrived in all | 765,501 |
| Packets that arrived after the revoke call returned | 0 |

The clock starts at the revoke call on the machine. The time it takes a person or another system to ask for the revoke isn't in here.

The same race also ran on our own two test machines, November 22 to December 2, and 39 of those gave a reading. The slowest last arrival
there was 5.19 ms. Nothing arrived after the call returned there either. Those runs aren't in this record.

## Limits

- Scripted workers, no AI model.
- The rows are sent over loopback. The races go over a virtual link to a separate receiver on the same machine.
- Worker 1 is on IPv4 and worker 2 is on IPv6.
- Ordinary sends only. The io_uring send after a revoke is case A14e in the November 18 record.
- A newer build of the gate than the one in the November 18 record.
- We build the gate and we ran this.

## What's in `rows.json`

`worker` is what the worker's own send call said. `receiver` is what the test found at the listener. The races are judged at the receiver, so
the sender's own counts aren't in here. These rows are part of a longer kernel test of 78 cases, and all 20 machines passed all 78. The full
records aren't public. `full_record_sha256` and `machine_archive_sha256` are the fingerprints of what each machine's rows were copied from.
