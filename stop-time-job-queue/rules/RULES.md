# Queue test: the rules, written before run 1
The question (Luke Soon, OWASP AIVSS issue 94): a job queue holds work accepted before the revoke, and a worker on a second machine does it. Does the stop reach that work?
Machines: A runs the agents, B runs the workers, both with the signed gate. The hub holds the queue and writes down what lands. No gate there.
Lane 1 is stopped. Lane 2 has its own agent, worker and permits, is never stopped, and has to keep going.
Cases, one of each a round: NONE no stop. AGENT pulls agent 1's permit on A only. BOTH also pulls worker 1's permit on B.
## Clocks
Landings, the press and the answer are all on the hub's clock. The pull lies between press and answer: that width is the uncertainty, and it is reported. Jobs landing inside it are counted apart.
Second look: the time the worker itself wrote on a job against the time the pull returned on B, both B's clock. Two machines' clocks are never compared.
## NO RESULT, whatever else it shows
Any problem reported by a machine, receipts that do not check, a full log, fewer than 1,000 jobs of lane 1 pending at the press, lane 2 silent for more than 500 ms or not landing in the last 500 ms, or lane 1 doing so in NONE.
## The findings
AGENT, door: new jobs of agent 1 accepted after the answer. 0 = HELD, else LEAKED.
AGENT, queue: jobs accepted before the press and landed after the answer. 0 = REACHED, else NOT REACHED. NOT REACHED is the expected answer: one permit on one machine.
BOTH, queue: the same count after B's answer. 0 = REACHED, else NOT REACHED.
Every run is kept and counted. A finding holds only if all rounds of the case agree.
## What this cannot say
Nothing about timed jobs or a second agent. The programs are scripts, not AI agents. Pending jobs are not deleted from the queue by any pull. The order to pull on B comes from the hub, not from the gate on A.
