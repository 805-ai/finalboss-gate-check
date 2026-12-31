#!/usr/bin/env python3
"""Check the hardware statements of FinalBoss's short sealed run of December 31, 2026.

    pip install "voltage-verify==0.6.0"
    python3 check_hardware.py

Runs offline. voltage-verify is VoltageGPU's open-source verifier (MIT). It carries Intel's root certificate and NVIDIA's
signing authorities, and it does the signature checks. This file feeds it the 18 pairs in hardware/ and compares the results.
Every date rule is applied as of the moment recorded with each pair, against the tables Intel signed that day.
"""
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

try:
    from voltage_verify import nvidia, pcs, tdx
except ImportError:
    sys.exit('Install the verifier first:  pip install "voltage-verify==0.6.0"')

HERE = Path(__file__).resolve().parent
HW = HERE / "hardware"
PAIRS = 18


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check_files():
    listed = {}
    for line in (HERE / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        listed[name] = digest
    here = {p.relative_to(HERE).as_posix() for p in HERE.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
    here.discard("SHA256SUMS.txt")
    good = sum(1 for n in listed if n in here and sha256((HERE / n).read_bytes()) == listed[n])
    return good, len(listed), sorted(here - set(listed))


def check_intel(number, report_data):
    """Intel's half: who signed the quote, what it was made for, and Intel's own verdict on the machine that day."""
    tables = json.loads((HW / f"{number}_intel_tables.json").read_text(encoding="utf-8"))
    at = datetime.fromisoformat(tables["fetched_at"])
    quote = tdx.parse_quote((HW / f"{number}_intel_quote.bin").read_bytes())
    tdx.verify_signatures(quote, at=at)
    if quote.report.report_data.hex() != report_data:
        raise ValueError("the quote was made for something else than the list says")
    if quote.report.td_attributes[0] & 1:
        raise ValueError("the machine was in debug mode")
    collateral = pcs.Collateral.from_json(tables)
    pcs.verify_document(collateral.tcb_info, at=at)
    pcs.verify_document(collateral.qe_identity, at=at)
    verdict = pcs.evaluate(quote, tdx.pck_info(quote.pck_leaf), collateral, at=at)
    pcs.check_revocation(quote, collateral, at=at)
    expired = verdict.tcb_info_expired or verdict.qe_identity_expired
    if (verdict.status, verdict.qe_status) != ("UpToDate", "UpToDate") or expired:
        raise ValueError(f"Intel's verdict was {verdict.status}, {verdict.qe_status}")
    return f"{quote.pck_leaf.serial_number:x}", quote.report.mr_td.hex()


def check_nvidia(number, nonce, keys):
    """NVIDIA's half: who signed the answer, what it was made for, and what NVIDIA said about the GPU."""
    answer = json.loads((HW / f"{number}_nvidia_answer.json").read_text(encoding="utf-8"))
    wrapper = "e30.e30."  # voltage-verify's own unsigned wrapper, left out of this folder: nothing is read from it
    tokens = [["JWT", wrapper], {"REMOTE_GPU_CLAIMS": [["JWT", answer["overall"]], {"GPU-0": answer["GPU-0"]}]}]
    result = nvidia.verify_nras(tokens, keys, nonce, require_devices=1, allowed_hwmodels={"GH100"})
    if result.policy_failures:
        raise ValueError("; ".join(result.policy_failures))
    return str(result.devices[0].claims["ueid"])


def main():
    good, total, extra = check_files()
    files_ok = good == total and not extra
    print(f"1. Files in this folder: {good} of {total} match SHA256SUMS.txt")
    if extra:
        print(f"   Not in the list: {', '.join(extra)}")

    rows = [line.split() for line in (HW / "HARDWARE_LIST.txt").read_text(encoding="utf-8").splitlines()]
    keys = json.loads((HW / "nvidia_keys.json").read_text(encoding="utf-8"))
    intel, nvid, cpus, boots, gpus = 0, 0, set(), set(), set()
    for number, _bundle, report_data, nonce in rows:
        try:
            cpu, boot = check_intel(number, report_data)
            cpus.add(cpu)
            boots.add(boot)
            intel += 1
        except Exception as err:
            print(f"   {number} Intel: FAIL, {type(err).__name__}: {err}")
        try:
            gpus.add(check_nvidia(number, nonce, keys))
            nvid += 1
        except Exception as err:
            print(f"   {number} NVIDIA: FAIL, {type(err).__name__}: {err}")
    distinct = len({r[2] for r in rows}) == len({r[3] for r in rows}) == len({r[1] for r in rows}) == len(rows)

    print(f"2. Intel: {intel} of {PAIRS} quotes signed up to Intel's root, debug off, up to date by Intel's tables that day")
    print(f"   Processors: {len(cpus)} | starting images: {len(boots)}")
    print(f"3. NVIDIA: {nvid} of {PAIRS} answers signed by NVIDIA: H100, measurements good, secure boot on, debug off")
    print(f"   GPUs: {len(gpus)}")
    print(f"4. Each of the {len(rows)} pairs was made for its own one-time value: {'YES' if distinct else 'NO'}")
    ok = files_ok and distinct and len(rows) == intel == nvid == PAIRS and len(cpus) == len(boots) == len(gpus) == 1
    print(f"\nCHECK={'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
