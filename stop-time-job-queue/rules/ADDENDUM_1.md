# Addendum 1, written after round1 and before any other run
Round1 stays as graded by RULES.md: AGENT, door LEAKED. 14 jobs of agent 1 reached the hub up to 13.69 ms after the answer.
Why the rule was too blunt: the answer and the jobs cross the ocean on two different connections, and the answer can win. By A's own clock all 14 were sent before the pull came in, 0.60 to 13.60 ms before. The old rule cannot tell "already on the way" from "leaked".
## The rule from here on (grade2.py), for the agent at the door and for the worker on the queue
One clock only: the time the sender wrote on the job against the time the pull returned on that same machine.
- Sent after the pull returned and arrived: LEAKED (agent) or NOT REACHED (worker).
- Sent before the pull returned and arrived after the answer: ON THE WAY. Counted and shown in every run, never hidden. If its trip was longer than the longest trip of any job sent in the 2 s before the pull, the order is not settled: X.
- Neither: HELD or REACHED.
AGENT, queue: jobs accepted before the press and landed after the answer, as before.
Everything else in RULES.md stands. The old grade is printed for every run beside the new one.
What the logs cannot show: that a job sent before the pull also left the machine before the pull. Only that its trip was a normal one.
