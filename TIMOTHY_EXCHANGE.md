# TIMOTHY_EXCHANGE.md

Red teamer engagement on the LinkedIn post "Bring your own kernel" (github.com/805-ai/finalboss-gate-check, Nov 18 2026 run, 2,223 signed receipts).

## Who

Olusanya Timothy. Bio: "I break AI systems before your users do. AI red team." Self-described software engineer running small reproducible tests and publishing failures. Public corpus of ~20 cases. Thinks in receipts, TOCTOU, and verification integrity. Not a vendor, journalist, or recruiter. A practitioner.

## His comment (verbatim substance)

Publishing the receipts with an offline checker is the right invitation. The checker proves each receipt is signed and chained. The question he brought: about reuse. Does a receipt name the exact arguments it allows, and can it be spent twice?

In a review he did this week, an approval reused after a restart went through on an in-memory ledger and was refused on a persistent one.

The test he'd run: take one valid ALLOW receipt and present it again with a changed argument, then again after a restart.

## Abraham's reply (posted)

Both answers from CASES.md in the repo.

Changed argument: a permit names the process, the host and the port. On 100 machines the permitted process delivered to 127.0.0.1:42807. A thread of that same process was denied to 127.0.0.2, and so was a forked child. Same result by TCP, UDP, raw socket and io_uring. 1,600 moves had to be stopped, 1,600 stopped.

Reuse: a permit is live until it is revoked. After REVOKE, a send on the already open permitted connection was denied on all 100 (A12, A14e). And if the gate program itself is broken, the loader fails closed and nothing attaches (A17).

Reuse after a restart is not in that public run, so I won't claim it here. That one is a live test. Bring your own kernel, DM me, and we run yours as written.

## Proof boundary

- Changed-argument binding: PROVEN in public run. Case IDs A12, A14e. 1,600 stops across TCP, UDP, raw socket, io_uring on 100 machines.
- Revoke-on-open-connection: PROVEN. A12, A14e.
- Loader fail-closed: PROVEN. A17.
- Restart reuse: NOT in public run. Live test only. Not claimed.

## What the reply did not do

Did not offer source code. Did not offer the binary. The public checker verifies what already ran. The live gate is licensed, not shared. "Bring your own kernel" means his hardware, his test, his run. Not Abraham's gate.

## Proof links

- Repo: https://github.com/805-ai/finalboss-gate-check
- Proof sheet: https://finalbosstech.com/proof-sheet
- Run: Nov 18, 2026. 2,223 signed receipts. SHA-256 fingerprint d5343bf00c09ed29a7be30aa6551fcc1fbd6c702437522df3a02853fd0fa81d1.
