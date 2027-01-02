# A job queue, and a worker on a second machine

Does stopping an AI agent stop the work it already queued? Luke Soon asked for this case on
[OWASP AIVSS issue 94](https://github.com/OWASP/www-project-artificial-intelligence-vulnerability-scoring-system/issues/94): a job queue
that holds work accepted before the stop, with the worker on a second machine.

**Stopping the agent does not stop the work it already queued. Stopping the worker does.**

It ran on January 2, 2027, on three rented cloud machines. The gate is FinalBoss. These are the raw logs.

## Check it

```
python3 check.py
```

Offline, nothing to install. It checks the fingerprints, unpacks the raw logs, counts them and compares the count with this page. `--first-set` also counts the
first 33 runs, the ones we threw out.

## What was tested

An agent on machine A fills a queue on a third machine. A worker on machine B takes the jobs and does them. A and B each have their own gate. The queue machine has none.
A job is finished when its result reaches the queue machine. In this script, sending the result is the whole job. A second agent and a second worker have permits of their own, are never stopped, and have to keep going.

| Case | What it is | Runs |
|---|---|---|
| NONE | No stop. Everything has to keep working | 11 |
| AGENT | The agent's permit is pulled on machine A | 11 |
| BOTH | The agent's permit is pulled on A, then the worker's permit on B. Two stops, both sent by the test | 11 |

The rules, the programs and the counter were locked before run 1 of these 33. Each run was done once. None was repeated or left out.

## Result

| | AGENT | BOTH |
|---|---|---|
| Runs with a result | 10 of 11 | 10 of 11 |
| Pending at the stop | 114,040 | 114,509 |
| Finished while the stop was carried out | 936 | 1,848 |
| Finished after the stop was confirmed | 60,006 | 50, all sent before it |
| Not finished when we stopped watching | 53,098 | 112,611 |
| Still in the queue | 23,359 | 82,910 |
| Already handed to the worker | 29,739 | 29,701 |
| New jobs sent after the stop that got in | 0 | 0 |
| From giving the stop to its last answer | 92 to 97 ms | 184 to 189 ms |

All 10 runs in each column gave the same answer, and all 11 runs of NONE kept working. We watched for 6 seconds after the last stop was confirmed. No job was recalled: a stop doesn't empty a queue.

- **Late arrivals.** 105 new jobs and 50 results arrived up to 22 ms after the stop was confirmed. By the sender's own clock, all were sent before the stop call returned. That clock shows when
  the script sent a message, not when it left the machine.
- **Two runs have no result.** In `32_agent` a program could not connect at the start, so no stop was given. In `12_both` the link from machine A stalled for about 10 seconds, starting before the stop, and the
  script garbled its own messages. The raw count reads 6,008 of them as sent after the stop. Their time stamps are unreadable, so that run proves nothing either way.
- **Refused or never arrived.** Both. The stopped agent's sends never arrived, and its log shows no error. The worker tried to turn in all 29,701 jobs it had been handed, and none arrived. Its
  tries to reconnect were refused.

## The first set

We ran 33 runs before these. A bug in the worker script made it reconnect too early, almost always before its first job, and it lost jobs it had been handed, before any stop: 55,642 in all. We had also changed the rule for late arrivals after the first
round. So we fixed the script, locked the rules and ran all 33 again. The first set is in `record/` too, not counted above. By the locked rules, 32 of its 33 runs have no result.

By our first rule, any late arrival is a fail. By that rule 13 of the 20 stop runs in the table fail. `rules/` has all three rule files.

## Limits

- Three machines, one build of the gate. We build the gate and we ran this.
- Scripts, no AI model.
- Not tested: timed jobs, work handed from one agent to another, and work done only on the worker's own machine.
- One stop for both machines at once wasn't tested. Each machine got its own.
- The sending script gives up on a half-sent message after 2 seconds. That's what garbled `12_both`. In the 31 runs with a result, the logs of the queue and of the programs agree on every row.
- What our permit tool printed, permit numbers, key fingerprints and the gate's own counts are taken out of the public copy. `AS_RECORDED.sha256` has the fingerprint of every file as it left the machine. The `.csv.gz` and `.try` logs are
  exactly those files. The JSON files are the cleaned ones, so they differ.
- The gate's receipts for these runs aren't public. They were checked on the machine. That part is our word.
- The program that starts the scripts and pulls the permits isn't here, because it talks to our gate. To rerun this you need your own gate and your own starter.
- `count_queue.py` is the counter we locked before run 1 (sha256 `04de024bf8478529e9a6fc1f054b84f1be558aa5cc98673c8ed61c7052cdee72`), with names, set names and the checks that need private files taken out. No rule changed.
- `rules/RULES_2.md` is the locked file (sha256 `6d3375503e850cdb35fc645e233af2b0114cfbe903140c6a41f461c0f97689d3`) without the words that say who wrote it and who approves posting. No rule changed.
- The rules name `grade2.py` and the first set's grades. Those aren't in here. `check.py --first-set` counts that set by the locked rules.

## What is in here

| Path | What it is |
|---|---|
| `check.py`, `count_queue.py` | The checker and the counter |
| `record/second-set/` | The 33 runs in the table |
| `record/first-set-round-1/`, `record/first-set-rounds-2-to-11/` | The first 33 runs |
| `rules/` | `RULES_2.md` for the second set, `RULES.md` and `ADDENDUM_1.md` for the first |
| `source/` | `hub.py` is the queue, `kid.py` is the agent and the worker, `kid_first_set.py` is the one with the bug |

Gate release: build 7.2.1, bundle sha256 `8232950e03b9f08ca3f413ad0f857952e2ffec2a8334eaa72e143559c1c770ac`.
