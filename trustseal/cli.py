"""Offline tools: hash a file, or verify a receipt WITHOUT trusting the server.

  python -m trustseal.cli hash  certificate.pdf
  python -m trustseal.cli verify certificate.pdf receipt-bundle.json
  python -m trustseal.cli verify certificate.pdf receipt.json public-key.json

The bundle is the file the issuer console's "Receipt" button downloads.
"""
from __future__ import annotations

import hashlib
import json
import sys

from .merkle import leaf_hash, verify_proof
from .signing import signing_payload, verify_signature


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_receipt_offline(digest: str, receipt: dict, public: dict) -> dict:
    if receipt.get("sha256") != digest:
        return {"authentic": False, "reason": "file hash does not match receipt"}
    root = bytes.fromhex(receipt["root"])
    proof = [(bytes.fromhex(p["hash"]), p["side"]) for p in receipt["proof"]]
    merkle_ok = verify_proof(leaf_hash(bytes.fromhex(digest)), proof, root)
    payload = signing_payload(receipt["batch_id"], receipt["timestamp"], root)
    sig = verify_signature(payload, receipt["signature"], public)
    return {
        "authentic": merkle_ok and sig["valid"],
        "merkle_proof_ok": merkle_ok,
        "signature_check": sig,
        "note": "Revocation status needs the live service (GET /verify/<sha256>).",
    }


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] == "hash":
        print(sha256_file(argv[1]))
        return 0
    if len(argv) in (3, 4) and argv[0] == "verify":
        digest = sha256_file(argv[1])
        first = json.load(open(argv[2]))
        if len(argv) == 3:  # bundle: {"receipt": ..., "public_key": ...}
            receipt, public = first["receipt"], first["public_key"]
        else:
            receipt, public = first, json.load(open(argv[3]))
        result = verify_receipt_offline(digest, receipt, public)
        print(json.dumps(result, indent=2))
        return 0 if result["authentic"] else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
