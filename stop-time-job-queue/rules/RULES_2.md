# Queue test, second set: the rules, written before its run 1
Same question, machines, lanes and cases as RULES.md. 33 runs: 11 rounds of NONE, AGENT, BOTH. This file, every program and the counter are fingerprinted before run 1.
Why a second set: in the first 33 runs the worker script redialed before its first job in 32 runs and lost 27,481 jobs of lane 1 before any stop, and the rule for late arrivals was changed after round 1. The first set is kept, with its grades.
What changed in the programs: kid.py only. The worker redials when its line has died, or when work had begun and then stopped for a second. Never before the first job.
## Late arrivals
By the sender's own clock against the moment the pull returned on that same machine, as in ADDENDUM_1.md, in force from run 1. Jobs sent before it and arriving after the answer are counted and shown. The old rule's count is shown too.
## Counting
Pending: accepted at or before the press, result not landed at or before the press. Finished: the result landed at or before the end of the watch. Anything later is not finished.
## NO RESULT
- Any problem reported by a machine, receipts that do not check, a full log.
- Jobs skipped: in each lane the jobs the worker tried start at 0 and skip none.
- Lane 1 not working until the stop: a silence of 500 ms or more, in new jobs or results, that touches the last 500 ms before the press.
- Lane 2 quiet for 500 ms or more from 500 ms before the press to the end, new jobs or results. Lane 1 the same in NONE.
- Fewer than 1,000 pending at the press.
- A stopped program whose own log does not show it still trying 6 s after its pull, or a watch shorter than 6 s after the last answer. A program that died is not a program that was stopped.
- The hub's log and the programs' own logs disagree on any job.
- A run that is missing or cannot be read.
## Findings
AGENT and BOTH, door: new jobs of agent 1 sent after the pull returned that got in. 0 = HELD, else LEAKED.
AGENT, queue: pending jobs finished after the answer. 0 = REACHED, else NOT REACHED. Expected: NOT REACHED.
BOTH, queue: results sent after the pull returned on B that landed. 0 = REACHED, else NOT REACHED. Expected: REACHED.
A late arrival whose trip was longer than that of every on-time job sent in the 2 s before the pull returned makes that finding X, unless it is already LEAKED or NOT REACHED.
A finding holds for a case only if all 11 runs give it. If any run is NO RESULT or differs, we say how many of the 11 gave it.
## Once
33 runs, one time. NO RESULT runs are counted and reported, never replaced. If the set breaks off, the runs that exist are kept and reported, and a new set gets a new name. If we post, we post all of it, whatever it shows.