"""Reproducible measurements. Nothing here is typed in by hand.

  python -m trustseal.evidence            # writes web/evidence.json and docs/EVIDENCE.md

Tamper tests go through the real HTTP API (in-process). Scaling numbers use the
real Merkle code. Everything is seeded, so counts are repeatable; timings vary by machine.
"""
from __future__ import annotations

import copy
import json
import platform
import random
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from .api import create_app
from .merkle import leaf_hash, merkle_proof, merkle_root, verify_proof
from .store import Store, _log_hash

SEED = 2026
ROOT = Path(__file__).resolve().parent.parent
KEY = "evidence-run"


def _mutate(rng: random.Random, data: bytes) -> tuple[str, bytes]:
    """Return a different file that differs from `data` by the smallest edit of a random kind."""
    kinds = ["bit flip", "byte replaced", "byte appended", "last byte removed", "two bytes swapped"]
    while True:
        kind = rng.choice(kinds)
        b = bytearray(data)
        if kind == "bit flip":
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        elif kind == "byte replaced":
            i = rng.randrange(len(b)); b[i] = (b[i] + rng.randrange(1, 256)) % 256
        elif kind == "byte appended":
            b.append(rng.randrange(256))
        elif kind == "last byte removed":
            b.pop()
        else:
            i = rng.randrange(len(b) - 1); b[i], b[i + 1] = b[i + 1], b[i]
        if bytes(b) != data:
            return kind, bytes(b)


def tamper_test(n_docs: int = 1000, batch: int = 100) -> dict:
    rng = random.Random(SEED)
    tmp = Path(tempfile.mkdtemp())
    client = TestClient(create_app(data_dir=tmp, api_key=KEY, rate_limit=10**9))
    auth = {"X-API-Key": KEY}
    import hashlib
    docs = [rng.randbytes(rng.randrange(64, 4096)) for _ in range(n_docs)]
    digests = [hashlib.sha256(d).hexdigest() for d in docs]
    assert len(set(digests)) == n_docs
    for i, d in enumerate(digests):
        client.post("/issue", headers=auth, json={"sha256": d, "issuer": "Evidence run", "title": f"doc {i}"})
        if (i + 1) % batch == 0:
            client.post("/seal", headers=auth)
    lat, genuine_ok = [], 0
    for d in digests:
        t = time.perf_counter()
        r = client.get(f"/verify/{d}").json()
        lat.append((time.perf_counter() - t) * 1000)
        genuine_ok += r["status"] == "authentic" and r["merkle_proof_ok"] and r["signature_check"]["valid"]
    by_kind: dict[str, dict] = {}
    caught = 0
    for data in docs:
        kind, bad = _mutate(rng, data)
        status = client.get(f"/verify/{hashlib.sha256(bad).hexdigest()}").json()["status"]
        k = by_kind.setdefault(kind, {"tried": 0, "caught": 0})
        k["tried"] += 1
        if status != "authentic":
            k["caught"] += 1; caught += 1
    lat.sort()
    return {
        "documents": n_docs, "batch_size": batch, "batches": n_docs // batch,
        "genuine_accepted": genuine_ok, "false_rejections": n_docs - genuine_ok,
        "edits_tried": n_docs, "edits_caught": caught, "by_kind": by_kind,
        "verify_ms_median": round(statistics.median(lat), 2), "verify_ms_p95": round(lat[int(len(lat) * 0.95) - 1], 2),
    }


def merkle_scaling(sizes=(1, 10, 100, 1000, 10000)) -> list[dict]:
    rng = random.Random(SEED)
    rows = []
    for n in sizes:
        leaves = [leaf_hash(rng.randbytes(32)) for _ in range(n)]
        t = time.perf_counter(); root = merkle_root(leaves); build_ms = (time.perf_counter() - t) * 1000
        picks = [rng.randrange(n) for _ in range(40 if n >= 1000 else 100)]
        gen, ver, plen = [], [], 0
        for i in picks:
            t = time.perf_counter(); proof = merkle_proof(leaves, i); gen.append((time.perf_counter() - t) * 1000)
            t = time.perf_counter(); ok = verify_proof(leaves[i], proof, root); ver.append((time.perf_counter() - t) * 1e6)
            assert ok
            plen = max(plen, len(proof))
        rows.append({"documents": n, "proof_hashes": plen, "proof_bytes": plen * 32,
                     "build_ms": round(build_ms, 2), "proof_gen_ms_median": round(statistics.median(gen), 3),
                     "verify_us_median": round(statistics.median(ver), 1)})
    return rows


def log_tamper(entries: int = 50, trials: int = 300) -> dict:
    from .signing import Signer
    rng = random.Random(SEED)
    tmp = Path(tempfile.mkdtemp())
    store = Store(tmp, Signer(tmp))
    for i in range(entries):
        store.issue(f"{i:064x}", "Evidence run", "x"); store.seal()
    original = copy.deepcopy(store.state["log"])
    assert store.verify_log()["valid"]
    fields = ["root", "timestamp", "batch_id", "prev", "hash"]
    edit_found = edit_exact = 0
    for _ in range(trials):
        store.state["log"] = copy.deepcopy(original)
        i, f = rng.randrange(entries), rng.choice(fields)
        e = store.state["log"][i]
        e[f] = ("f" * 64 if isinstance(e[f], str) else e[f] + 1) if e[f] != ("f" * 64) else "e" * 64
        res = store.verify_log()
        edit_found += not res["valid"]
        edit_exact += (not res["valid"]) and res["broken_at"] == i
    # A smarter attacker rewrites an entry AND recomputes its hash.
    rewrite_trials = rewrite_caught = last_trials = last_caught = 0
    for i in range(entries):
        store.state["log"] = copy.deepcopy(original)
        e = store.state["log"][i]
        e["root"] = "a" * 64; e["hash"] = _log_hash(e)
        res = store.verify_log()
        if i == entries - 1:
            last_trials += 1; last_caught += not res["valid"]
        else:
            rewrite_trials += 1; rewrite_caught += not res["valid"]
    store.state["log"] = original
    return {"entries": entries, "edit_trials": trials, "edit_detected": edit_found, "edit_located_exactly": edit_exact,
            "rewrite_with_rehash_trials": rewrite_trials, "rewrite_with_rehash_detected": rewrite_caught,
            "rewrite_last_entry_trials": last_trials, "rewrite_last_entry_detected": last_caught}


def run() -> dict:
    t0 = time.perf_counter()
    result = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "seed": SEED,
        "machine": f"Python {platform.python_version()} on {platform.system()} {platform.machine()}",
        "tamper": tamper_test(),
        "merkle": merkle_scaling(),
        "log": log_tamper(),
    }
    result["runtime_seconds"] = round(time.perf_counter() - t0, 1)
    return result


def to_markdown(r: dict) -> str:
    t, lg = r["tamper"], r["log"]
    lines = [
        "# Evidence", "",
        f"Generated {r['generated_at']} on {r['machine']} (seed {r['seed']}, {r['runtime_seconds']} s). Re-run with `python -m trustseal.evidence`. Counts are repeatable; timings depend on the machine.", "",
        "## 1. Does a tiny edit slip through?", "",
        f"{t['documents']} random documents ({t['batches']} signed batches of {t['batch_size']}) were registered through the real API.", "",
        f"- Genuine files accepted: **{t['genuine_accepted']} / {t['documents']}** (false rejections: {t['false_rejections']}).",
        f"- One-edit forgeries caught: **{t['edits_caught']} / {t['edits_tried']}**.", "",
        "| Kind of edit | Tried | Caught |", "|---|---|---|",
        *[f"| {k} | {v['tried']} | {v['caught']} |" for k, v in sorted(t["by_kind"].items())], "",
        f"Server-side check latency, in process, no network: median {t['verify_ms_median']} ms, 95th percentile {t['verify_ms_p95']} ms.", "",
        "## 2. Proof size and speed as batches grow", "",
        "| Documents in batch | Proof (hashes) | Proof (bytes) | Build tree (ms) | Make a proof (ms, median) | Check a proof (µs, median) |", "|---|---|---|---|---|---|",
        *[f"| {m['documents']:,} | {m['proof_hashes']} | {m['proof_bytes']} | {m['build_ms']} | {m['proof_gen_ms_median']} | {m['verify_us_median']} |" for m in r["merkle"]], "",
        "Checking a proof stays tiny because it grows with log2(n). Making a proof is slower than it should be: the current code recomputes sibling subtrees, so it grows roughly linearly with batch size. Caching the tree is on the to-do list.", "",
        "## 3. Can the log be quietly rewritten?", "",
        f"- Editing one field of one entry ({lg['edit_trials']} random trials over {lg['entries']} entries): detected **{lg['edit_detected']} / {lg['edit_trials']}**, pointed at the exact entry in {lg['edit_located_exactly']}.",
        f"- Rewriting an entry **and recomputing its hash**: detected {lg['rewrite_with_rehash_detected']} / {lg['rewrite_with_rehash_trials']} when it is not the newest entry (the next entry no longer links to it).",
        f"- Doing the same to the **newest** entry: detected {lg['rewrite_last_entry_detected']} / {lg['rewrite_last_entry_trials']}. The chain alone cannot see this. That is why the head hash must be copied somewhere public (planned: publish it automatically).", "",
        "## What this does not show", "",
        "- These are synthetic documents, not real certificates, and one machine.",
        "- It proves the checking logic works. It does not prove the issuer is honest, or that the signing key is safe.",
        "- No independent security audit has been done.", "",
    ]
    return "\n".join(lines)


def main() -> int:
    r = run()
    (ROOT / "web" / "evidence.json").write_text(json.dumps(r, indent=2))
    (ROOT / "docs" / "EVIDENCE.md").write_text(to_markdown(r))
    t = r["tamper"]
    print(f"genuine accepted {t['genuine_accepted']}/{t['documents']}; edits caught {t['edits_caught']}/{t['edits_tried']}; "
          f"log edits detected {r['log']['edit_detected']}/{r['log']['edit_trials']}; {r['runtime_seconds']} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
