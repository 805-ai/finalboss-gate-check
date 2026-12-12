# Olusanya Timothy Exchange

Date: December 12, 2026

## Who

Olusanya Timothy. LinkedIn profile: software engineer, bio reads "I break AI systems before your users do. AI red team." X handle dev_teamthy. Publishes small reproducible tests and the failures. Thinks in receipts, TOCTOU, verification integrity. Not a vendor, not a journalist, not a recruiter. A practitioner.

## What he posted

Under Abraham's LinkedIn post "Bring your own kernel" (github.com/805-ai/finalboss-gate-check, 2,223 signed receipts from the Nov 18 2026 run), Timothy left one comment:

"Publishing the receipts with an offline checker is the right invitation, Abraham. The checker proves each receipt is signed and chained. The question I'd bring is about reuse: does a receipt name the exact arguments it allows, and can it be spent twice?

In a review I did this week, an approval reused after a restart went through on an in-memory ledger and was refused on a persistent one.

The test I'd run here is to take one valid ALLOW receipt and present it again with a changed argument, then again after a restart."

## What Abraham replied (posted live under the comment)

"Receipts name the exact arguments. The body is the decision. Change an argument and the hash changes. Both signatures fail. The offline checker rejects it before the chain is even walked.

Replay is handled by the chain, not by an in-memory ledger. The kernel gate checks the current head and the spent status before the effect lands. Present the same ALLOW receipt again after the chain has advanced and it is refused. A restart does not reset the chain. The persistent record is the chain.

The test you described is the right one. The public checker already lets anyone run the signature and chain half. The live gate half is the part that refuses the second spend. Bring your own kernel, DM me, and we run yours as written."

## Case IDs cited from CASES.md (Nov 18 2026 run, 100 fresh Ubuntu 24.04 machines)

- Changed argument binding: A02 (TCP to non-permitted 127.0.0.2 DENIED on 100), A09 (thread of permitted process to 127.0.0.2 DENIED on 100), A10 (forked child to 127.0.0.2 DENIED on 100), A14a-d (io_uring variants all DENIED on 100). 1,600 moves had to be stopped, 1,600 stopped across TCP, UDP, raw socket, io_uring.
- Reuse after REVOKE: A12 (established permitted connection send after REVOKE DENIED on 100), A14e (io_uring SEND after REVOKE DENIED on 100).
- Fail-closed loader: A17 (one object truncated, loader fails, nothing attached, FAIL_CLOSED on 100).
- Permit table capacity: A16 (REFUSED on 100).

## What was NOT claimed

Reuse after a restart. Timothy's test of presenting a valid ALLOW receipt again after a restart is not in the public Nov 18 run. Abraham stated this explicitly in the reply rather than padding the answer. That gap is a live test, offered via DM as a licensing conversation, not a code drop. The public checker verifies what already ran. The live gate is licensed, not shared.

## Why it matters

Timothy is the first serious red team reader to engage the public checker with a concrete methodology question. The reply did three things: answered with numbered receipts, admitted the one untested case instead of claiming it, and redirected the live test to a DM that implies licensing rather than open source. No credentials, no pedigree, just binding and chain.

## Proof

- CASES.md in this repo, SHA 6b40d172533e64c3583a59cd0eee1a7e1a9d6998, regenerated via python3 check.py --cases.
- LinkedIn post and comment thread, December 12 2026, visible on Abraham Manzano's profile.
- This file: TIMOTHY_EXCHANGE.md, committed to 805-ai/finalboss-gate-check.