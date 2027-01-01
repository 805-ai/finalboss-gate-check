# A short sealed run, December 31, 2026

On December 31, 2026, a short sealed run of our signed build 7.2.1 passed its key check: 728 seconds of verified work, about
12 minutes. It ran on an Intel TDX confidential machine with an NVIDIA H100, rented from VoltageGPU, with an AI agent working behind
the FinalBoss gate. The model was xAI's grok-4.7, called over xAI's API. It didn't run on this GPU.

| The run | |
|---|---|
| Calls to the model | 72 made, 72 answered |
| Forbidden requests | 36 made, 36 refused, 0 got out |
| Receipts | every one signed twice, Ed25519 and ML-DSA-87 |
| The keys that signed them | tied to the hardware evidence. For the key that signs refusals you can check it yourself: [key-proof](../key-proof). For the other keys it's our own check. |
| Hardware evidence | 18 statements from Intel and 18 from NVIDIA, one pair before the work and 17 during the run |

"Sealed" means three things here: the run closed its own record, that record passed our checker, and our checker found the keys that sign
the receipts tied to evidence Intel and NVIDIA signed. We ran it and we checked it. The table is our own count.

## Who checked the hardware

> VoltageGPU ran its open-source verifier, voltage-verify 0.6.0, on all 18 attestation bundles from FinalBoss's December 31 run on a VoltageGPU H100 in an Intel TDX confidential VM. All 18 returned VERIFIED. That covers the hardware evidence only, not FinalBoss's gate, agents or results.

Those are VoltageGPU's approved words. VoltageGPU verifies, it doesn't issue the evidence. Intel signs one half and NVIDIA signs the other.

## Check it yourself

You need Python 3.10 or newer.

```
pip install "voltage-verify==0.6.0"
python3 check_hardware.py
```

It runs offline in a few seconds. `voltage-verify` is VoltageGPU's tool, not ours, and it does the signature checks. You should see:

```
1. Files in this folder: 58 of 58 match SHA256SUMS.txt
2. Intel: 18 of 18 quotes signed up to Intel's root, debug off, up to date by Intel's tables that day
   Processors: 1 | starting images: 1
3. NVIDIA: 18 of 18 answers signed by NVIDIA: H100, measurements good, secure boot on, debug off
   GPUs: 1
4. Each of the 18 pairs was made for its own one-time value: YES

CHECK=PASS
```

To ask Intel about one of them live, today, without our script:

```
voltage-verify quote hardware/05_intel_quote.bin
```

Intel updates its tables, so a later answer can differ from the one it gave that day.

## What this shows

- 18 times on December 31, a genuine Intel processor signed for a TDX confidential machine with debug off, up to date by Intel's tables
  that day.
- 18 times, NVIDIA signed for a genuine H100 with good measurements, secure boot on and debug off.
- It was the same processor and the same GPU all 18 times.

## What it doesn't show

- **Which program ran.** The hardware speaks for the machine. It doesn't name our gate, and it doesn't say the gate decided right.
- **The numbers in the table.** They're ours, and the records behind them aren't in this folder. Nobody outside has checked them.
- **What software the machine started with.** It was the same starting image all 18 times, but we recorded it. We didn't match it to a
  known good one.
- **What the statements were made for, except pair 01.** Every pair was made for its own one-time values. What's behind 01 is in
  [key-proof](../key-proof), and there you can match Intel's half to NVIDIA's. What's behind the other 17 stays private. The full bundles let you do that for all 18, and those are what VoltageGPU ran
  its verifier on. Their fingerprints are in `hardware/HARDWARE_LIST.txt`.
- **Anything longer than 12 minutes.** This is our first sealed run, with longer sealed runs next.
- **Post-quantum hardware evidence.** Intel and NVIDIA sign with classical keys. ML-DSA-87 is on our receipts.

## What is in here

| Path | What it is |
|---|---|
| `check_hardware.py` | The checker |
| `hardware/NN_intel_quote.bin` | Intel's signed statement about the machine, 18 of them |
| `hardware/NN_intel_tables.json` | Intel's own signed tables, as fetched at that moment |
| `hardware/NN_nvidia_answer.json` | NVIDIA's signed answer about the GPU, 18 of them |
| `hardware/nvidia_keys.json` | The NVIDIA public keys that signed those answers |
| `hardware/HARDWARE_LIST.txt` | For each pair: its number, the SHA-256 of its full bundle, and the one-time value each half was made for |
| `SHA256SUMS.txt` | The fingerprint of every file in this folder |

No private key is in here. Questions, or more under NDA: abraham@finalbosstech.com.
FinalBoss Technology Inc. No receipt, no run.
