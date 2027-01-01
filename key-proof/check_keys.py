#!/usr/bin/env python3
"""Check that the keys that signed the receipts of the short sealed run (December 31, 2026) are tied to Intel's signed statement.

    pip install -U cryptography
    python3 check_keys.py

Runs offline and sends nothing. It walks one path, link by link, and stops being a PASS if any link breaks:

  Intel's signed quote (../short-sealed-run/hardware/01_intel_quote.bin)
    holds 64 bytes that are the SHA-512 of        1_statement.json
    which names the SHA-256 of                    2_file_list.json
    which names the SHA-256 of                    3_key_list.json
    which holds the two public keys that verify   4_receipts.jsonl

That Intel really signed the quote is the job of ../short-sealed-run/check_hardware.py, which covers the same file. Run both.

How a receipt is signed: body = the receipt without "hash", "signature_ed25519" and "signature_pq"; canon = JSON with sorted
keys and no spaces; hash = SHA-256 of canon(body), in hex; both signatures are made over that hex text.
"""
import base64, hashlib, json, pathlib, sys
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
HW = HERE.parent / 'short-sealed-run' / 'hardware'
ROLE = 'refusal-signer'


def main():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
    except ImportError as e:
        sys.exit('This needs a cryptography library with ML-DSA: pip install -U cryptography  (%s)' % e)
    bad = []

    def step(text, ok):
        print('%s: %s' % (text, 'YES' if ok else 'NO'))
        if not ok: bad.append(text)

    quote = (HW / '01_intel_quote.bin').read_bytes(); raw = {n: (HERE / n).read_bytes() for n in ('1_statement.json', '2_file_list.json', '3_key_list.json', '4_receipts.jsonl')}
    statement, files, keys = (json.loads(raw[n]) for n in ('1_statement.json', '2_file_list.json', '3_key_list.json'))

    # a version 4 TDX quote: 48 bytes of header, then the machine report; its last 64 bytes are the data field Intel's signature covers
    step('1. It is a TDX quote, version 4', quote[:2] == b'\x04\x00' and quote[4:8] == b'\x81\x00\x00\x00')
    step('2. The quote was made for 1_statement.json', quote[568:632] == hashlib.sha512(raw['1_statement.json']).digest())
    named = [a['sha256'] for a in statement['workload']['artifacts'] if a['name'] == 'EVIDENCE_LISTING.json']
    step('3. The statement names 2_file_list.json', named == [hashlib.sha256(raw['2_file_list.json']).hexdigest()])
    named = [f['sha256'] for f in files['files'] if f['path'] == 'KEY_BINDING/roster_0001.json']
    step('4. The file list names 3_key_list.json', named == [hashlib.sha256(raw['3_key_list.json']).hexdigest()])
    pair = [p for p in keys['pairs'] if p['role'] == ROLE]
    step('5. The key list holds one pair for the key that signs refusals', len(pair) == 1)
    if len(pair) != 1: print('\nCHECK=FAIL'); return 1
    ed = Ed25519PublicKey.from_public_bytes(base64.b64decode(pair[0]['ed25519_pub_b64'], validate=True))
    pq = MLDSA87PublicKey.from_public_bytes(base64.b64decode(pair[0]['mldsa87_pub_b64'], validate=True))

    receipts = [json.loads(x) for x in raw['4_receipts.jsonl'].decode().splitlines() if x.strip()]; good = {'hash': 0, 'Ed25519': 0, 'ML-DSA-87': 0}
    for r in receipts:
        body = {k: v for k, v in r.items() if k not in ('hash', 'signature_ed25519', 'signature_pq')}
        good['hash'] += hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest() == r['hash']
        for name, key, field in (('Ed25519', ed, 'signature_ed25519'), ('ML-DSA-87', pq, 'signature_pq')):
            try: key.verify(base64.b64decode(r[field], validate=True), r['hash'].encode()); good[name] += 1
            except (InvalidSignature, ValueError): pass
    n = len(receipts)
    step('6. Receipts here: %d | hash good %d | Ed25519 good %d | ML-DSA-87 good %d' % (n, good['hash'], good['Ed25519'], good['ML-DSA-87']), n > 0 and all(v == n for v in good.values()))
    made = datetime.fromisoformat(statement['created_at']).timestamp(); first = min(r['read_at_unix_ns'] for r in receipts) / 1e9
    step('7. By the run\'s own clock the statement (%s UTC) is older than every receipt here (first %s UTC)' % tuple(datetime.fromtimestamp(t, timezone.utc).strftime('%H:%M:%S') for t in (made, first)), made < first)
    token = json.loads((HW / '01_nvidia_answer.json').read_bytes())['overall'].split('.')[1]; claims = json.loads(base64.urlsafe_b64decode(token + '=' * (-len(token) % 4)))
    step('8. NVIDIA\'s answer 01 was made for the same statement', claims.get('eat_nonce') == hashlib.sha256(raw['1_statement.json']).hexdigest())
    print('\nCHECK=%s' % ('FAIL' if bad else 'PASS'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
