# Is the key that signs the refusals tied to the chip?

For our short sealed run of December 31, 2026, yes. You can check the path yourself, offline.

Our gate signs receipts for the moves it refuses. This folder follows one path, link by link, from Intel's signature down to three
of those receipts:

1. Intel's chip signed a statement: `../short-sealed-run/hardware/01_intel_quote.bin`
2. What it signed holds the fingerprint of `1_statement.json`
3. That file names the fingerprint of `2_file_list.json`
4. That one names the fingerprint of `3_key_list.json`, the public keys of the run
5. A key pair on that list verifies both signatures, Ed25519 and ML-DSA-87, on every receipt in `4_receipts.jsonl`

Change a value in the statement, the file list, the key list or a receipt, and the path breaks.

## Check it

You need Python 3.9 or newer.

```
pip install -U cryptography
python3 check_keys.py
```

It takes about a second and ends with `CHECK=PASS`. It doesn't check that Intel really signed file 01. That's the job of
`../short-sealed-run/check_hardware.py`, so run both.

## What this shows

- Software inside a genuine Intel TDX confidential machine gave the chip a fingerprint that leads to this exact key list, and Intel's
  signature covers that fingerprint.
- The key that signed these three refusals is on that list.
- By the run's own clock, the keys were tied in first and these receipts came after.
- Intel's half and NVIDIA's half of pair 01 were made for the same statement.

## What it doesn't show

- **Which program made the keys or wrote the receipts.** The chip speaks for the machine. It doesn't name our gate.
- **That a private key never left the machine.** That rests on our software and our setup. Hardware can't prove that something didn't happen.
- **That the gate decided right.** A signature says who signed, not that the decision was right.
- **The AI agent's 36 requests.** These three are refusals of the gate's own built-in test, which runs about once a minute. The receipt
  numbers go past 10,000 because the gate also signs the other traffic it blocks on the machine. The 36 in the table on the
  [short sealed run](../short-sealed-run) page are the agent's forbidden requests.
- **The rest of the run.** Three receipts are here. The others, and what's behind the other 17 statements, stay private. Our own checker
  found the same key list in all 17 statements made during the run. That part is our word.
- **Anything independent.** We ran it. You can check the path, but you can't rerun the run from here.

`2_file_list.json` is a list of names and fingerprints of the files on the machine at that moment. The files themselves aren't here. BEAST is
the name of our test program. No private key is in this folder.

Questions: abraham@finalbosstech.com. FinalBoss Technology Inc. No receipt, no run.
