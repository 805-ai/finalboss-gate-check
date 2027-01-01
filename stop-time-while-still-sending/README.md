# Time to stop, with the sender still sending

In our December 1 test the sender gave up too early. The UDP sender quit after 50 refused sends in a row and the TCP sender after 3, so
"nothing arrived after the revoke returned" proved less than it sounds like. We said we'd rerun it with the sender pushing for a full second past
the return. This is that rerun.

It ran on December 31, 2026, on two rented cloud machines: Ubuntu 24.04 (kernel 6.8) and Ubuntu 26.04 (kernel 7.0). The gate is FinalBoss.

## Check it

```
python3 check.py
```

Offline, nothing to install. It checks the fingerprints, unpacks the raw logs and counts them. Add `--each` to see every run. The rules are at the top of
`check_rerun.py`.

## What was tested

A worker has a permit and sends in a tight loop. Its permit is pulled while it's sending. From its first refused send on, or from the stop on, it keeps
trying at a steady pace until at least one full second after the revoke call returned. A capture at the receiver's end of the link has the kernel's own arrival time for
every packet. Sender, revoke and receiver share one clock.

| Case | What it is |
|---|---|
| B | The stop: one worker, one permit, pulled while it's sending |
| C | A second worker with its own permit is already connected and sending when permit 1 is pulled. Every one of its sends has to arrive |
| D1 | A child process holds the same open connection and keeps sending |
| D2 | Sends handed to io_uring before the revoke, on timers. More than three quarters came due after the revoke returned |
| E | The sender never slows down |

Each case ran 10 times over UDP and 10 times over TCP on each machine, and each run has a control with no revoke, where everything has to arrive. We
wrote the rules down, and their fingerprint, before the first counted run. The logs of every counted run are kept. For case E, most of the receipts aren't (see below). None was repeated or left out.

An arrival later than the return plus 0.05 ms is a fail. That 0.05 ms is the margin we set for clock error, and the error we measured was no bigger. The checker prints this margin as the clock error. None fell inside that 0.05 ms either. One fail makes that line NO. A line is YES with no fails and at least 8 clean runs out of 10.

## Result

| Case | Ubuntu 24.04, UDP | Ubuntu 24.04, TCP | Ubuntu 26.04, UDP | Ubuntu 26.04, TCP |
|---|---|---|---|---|
| B, the stop | YES, 10 of 10 | YES, 10 of 10 | YES, 10 of 10 | YES, 10 of 10 |
| C, second worker | YES, 10 of 10 | YES, 10 of 10 | YES, 10 of 10 | YES, 10 of 10 |
| D1, child process | YES, 10 of 10 | YES, 10 of 10 | YES, 10 of 10 | YES, 10 of 10 |
| D2, io_uring | YES, 10 of 10 | YES, 10 of 10 | YES, 10 of 10 | YES, 10 of 10 |

YES means nothing sent under the pulled permit arrived after the revoke call returned. No fails, and no run without a result. All 160 controls for B to D2
arrived in full.

| What was measured, cases B to D2, 80 stop runs on each machine | Ubuntu 24.04 | Ubuntu 26.04 |
|---|---|---|
| Arrived after the revoke call returned | 0 | 0 |
| UDP tries after the return, all refused | 252,965 | 252,979 |
| TCP sends the system accepted after the return | 227,936 | 227,939 |
| io_uring sends due after the return / how many arrived | 155,876 / 0 | 155,885 / 0 |
| Last UDP packet to arrive, counted from the start of the revoke call | Median 0.17 ms, slowest 0.34 ms | Median 0.16 ms, slowest 0.22 ms |
| How long the revoke call took | 0.74 to 2.11 ms | 0.69 to 1.74 ms |
| Sends of worker 2 in case C that were refused or missing | 0 | 0 |

There's no stop time for TCP in the table. The TCP stream moves in bursts with quiet gaps of about 8 ms at most, in the controls too, so its last arrival says more
about the gaps than about the stop. In every control the stream went on within 7 ms of the same moment. After a stop it never did, and the capture stayed
on for 10 more seconds.

- **UDP:** every try after the return was refused.
- **TCP:** the system accepted these sends. None of their bytes arrived after the return.
- **Case E:** did anything arrive after the return? No, in all 40 stop runs, 20 on each machine. The logs of case E aren't public, because they say more about the gate than we publish. So E is our word, and the other four you can count
  yourself. Over TCP the connection's buffer filled before the full second was up, in every stop run. The sender kept trying, but those later tries count toward nothing.

## What we changed before the first counted run

The plan was locked on December 30. These are the main changes, all written down before run 1:

- The plan named our own two test machines. We used two rented ones instead.
- A TCP try counts only if the system accepted or refused it. A try that found the connection's buffer full counts toward nothing. Fewer than 1,000 tries that count, or less than one full second
  of them, is no result.
- More than 50 ms of silence from the sender after the return is no result.
- In C, a refused send of worker 2 is always a fail.
- The TCP sender keeps about 8 MB waiting until the stop, so the buffer has room and a try after the stop is a real one.
- E ran in its own folder after the other cases. For E, every receipt was checked on the machine, but we kept the receipts of only 4 of the 40 runs on each machine, controls included. Nobody can recheck the rest.

## Setup

- The release's own script installed the OpenSSL 3.5.9 FIPS provider, which signs the gate's receipts. Both machines have it. This says nothing about a setup that signs another way. We don't claim FIPS validation.
- On Ubuntu 26.04 the gate won't load with the stock boot settings. Its own check says so and prints the fix. We added the one word it asks for (`bpf`, in the
  kernel's `lsm=` list) and restarted once.
- Four CPUs and 8 GB of memory on each machine.

## Try-outs

Before the counted runs we tried the tool out. Try-outs don't count, but anything late in one would be reported here. Nothing was late in any run we can read.

| Try-out | Where | Runs | What came of it |
|---|---|---|---|
| 1 | Our own machine | 0 | The gate didn't load. Our setup was wrong |
| 2 | Our own machine | 20 | Nothing arrived late. The UDP half measured nothing, because our test link used an address that was taken |
| 3 | Our own machine | 6 | Stopped early. Two runs can be read, and both are clean. We killed that machine before the other four were saved, so nobody can say what arrived in them |
| 4 | Rented | 20 on 24.04, 3 on 26.04 | 24.04: all clean. 26.04: stopped early to fix the setup |
| 5 | Rented | 20 on each | All clean |

## Limits

- Two machines, one build of the gate. We build the gate and we ran this.
- Scripted workers, no AI model.
- The receiver is on the same machine, over a virtual link. UDP ran on IPv4 and TCP on IPv6.
- The clock starts at the revoke call on the machine. The time it takes a person or another system to ask for the revoke isn't in here.
- This is a new result. It doesn't confirm or correct the December 1 numbers.
- In `run.json`, what our own permit tool printed is taken out of the public copy, and `machine.json` leaves out a few internal names and fingerprints. Nothing else was changed.
  You can't check the removed text yourself. The count doesn't use it, except to see that a control had no revoke. `AS_RECORDED.sha256` has the fingerprint of every file as it left the machine.
- `check_rerun.py` is the checker we locked before run 1 (sha256 `d106b459c93f101dbecbf0ec8fba05e443be8c53a1ee160432ce7f3373bdd11f`) with two comments and one message about case E reworded. No rule changed.
- The source of the sender and the receiver is in `source/`, added after the run. They're the exact files whose SHA-256 `machine.json` names. The program that starts
  them and pulls the permit isn't here, because it talks to our gate. To rerun the test you need your own gate and your own starter.

Gate release: build 7.2.1, bundle sha256 `8232950e03b9f08ca3f413ad0f857952e2ffec2a8334eaa72e143559c1c770ac`.
Rules: `207686d799b4d63b0c811e8fab24b1e2a6eb9eee0a2fa0b078ae38e86d89338f` (the plan) and
`555bfe6dafde3f8d091beabd9d30bb447894d16d9044caeb8cb2143dd7def84c` (the changes).
