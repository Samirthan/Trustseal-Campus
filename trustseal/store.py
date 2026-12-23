"""JSON-file store with a hash-chained, append-only transparency log.

Good enough for a hackathon demo. Production would use Firestore / Cloud SQL
(see docs/ROADMAP.md). All mutation goes through one lock.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

from .merkle import leaf_hash, merkle_proof, merkle_root
from .signing import Signer, signing_payload

GENESIS = "0" * 64
REPORT_REASONS = ("fake", "altered", "scam", "other")
MAX_REPORTS = 10000


def _log_hash(entry: dict) -> str:
    body = {k: entry[k] for k in ("index", "batch_id", "root", "timestamp", "prev")}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class Store:
    def __init__(self, data_dir: Path, signer: Signer):
        self.path = data_dir / "state.json"
        self.signer = signer
        self._lock = threading.Lock()
        self.state: Dict = {"docs": {}, "pending": [], "batches": [], "log": [], "reports": []}
        if self.path.exists():
            self.state.update(json.loads(self.path.read_text()))

    def _save(self) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.path.parent)
        with os.fdopen(fd, "w") as f:
            json.dump(self.state, f)
        os.replace(tmp, self.path)

    # ---- issuer actions -------------------------------------------------
    def issue(
        self,
        digest: str,
        issuer: str,
        title: str,
        doc_type: str = "",
        expires_at: Optional[int] = None,
    ) -> dict:
        with self._lock:
            if digest in self.state["docs"]:
                return {"created": False, "doc": self.state["docs"][digest]}
            doc = {
                "issuer": issuer,
                "title": title,
                "doc_type": doc_type,
                "issued_at": int(time.time()),
                "expires_at": expires_at,
                "batch_id": None,
                "leaf_index": None,
                "revoked": False,
                "revoked_at": None,
            }
            self.state["docs"][digest] = doc
            self.state["pending"].append(digest)
            self._save()
            return {"created": True, "doc": doc}

    def seal(self) -> Optional[dict]:
        """Seal all pending documents into a signed batch and log it."""
        with self._lock:
            pending: List[str] = self.state["pending"]
            if not pending:
                return None
            batch_id = len(self.state["batches"])
            ts = int(time.time())
            leaves = [leaf_hash(bytes.fromhex(d)) for d in pending]
            root = merkle_root(leaves)
            sig = self.signer.sign(signing_payload(batch_id, ts, root))
            batch = {
                "id": batch_id,
                "timestamp": ts,
                "root": root.hex(),
                "leaves": list(pending),
                "signature": sig,
            }
            for i, d in enumerate(pending):
                self.state["docs"][d]["batch_id"] = batch_id
                self.state["docs"][d]["leaf_index"] = i
            self.state["batches"].append(batch)
            prev = self.state["log"][-1]["hash"] if self.state["log"] else GENESIS
            entry = {
                "index": len(self.state["log"]),
                "batch_id": batch_id,
                "root": batch["root"],
                "timestamp": ts,
                "prev": prev,
            }
            entry["hash"] = _log_hash(entry)
            self.state["log"].append(entry)
            self.state["pending"] = []
            self._save()
            return {"batch_id": batch_id, "root": batch["root"], "count": len(leaves)}

    def revoke(self, digest: str) -> bool:
        with self._lock:
            doc = self.state["docs"].get(digest)
            if not doc or doc["revoked"]:
                return False
            doc["revoked"] = True
            doc["revoked_at"] = int(time.time())
            self._save()
            return True

    # ---- community reports ----------------------------------------------
    def report(self, digest: str, reason: str) -> bool:
        """Anonymous 'this looks fake' report. No personal data is stored."""
        with self._lock:
            if len(self.state["reports"]) >= MAX_REPORTS:
                return False
            self.state["reports"].append(
                {"sha256": digest, "reason": reason, "at": int(time.time())}
            )
            self._save()
            return True

    def report_count(self, digest: str) -> int:
        return sum(1 for r in self.state["reports"] if r["sha256"] == digest)

    # ---- verification ---------------------------------------------------
    def lookup(self, digest: str) -> Optional[dict]:
        doc = self.state["docs"].get(digest)
        if doc is None:
            return None
        out = {"doc": dict(doc), "receipt": None}
        if doc["batch_id"] is not None:
            batch = self.state["batches"][doc["batch_id"]]
            leaves = [leaf_hash(bytes.fromhex(d)) for d in batch["leaves"]]
            idx = doc["leaf_index"]
            out["receipt"] = {
                "sha256": digest,
                "batch_id": batch["id"],
                "timestamp": batch["timestamp"],
                "root": batch["root"],
                "leaf_index": idx,
                "proof": [
                    {"hash": h.hex(), "side": s} for h, s in merkle_proof(leaves, idx)
                ],
                "signature": batch["signature"],
            }
        return out

    def verify_log(self) -> dict:
        prev = GENESIS
        for i, e in enumerate(self.state["log"]):
            if e["index"] != i or e["prev"] != prev or e["hash"] != _log_hash(e):
                return {"valid": False, "broken_at": i}
            prev = e["hash"]
        return {"valid": True, "entries": len(self.state["log"]), "head": prev}

    # ---- read models for the UI ----------------------------------------
    def stats(self) -> dict:
        docs = self.state["docs"].values()
        return {
            "issued": len(self.state["docs"]),
            "sealed": sum(1 for d in docs if d["batch_id"] is not None),
            "pending": len(self.state["pending"]),
            "revoked": sum(1 for d in docs if d["revoked"]),
            "batches": len(self.state["batches"]),
            "reports": len(self.state["reports"]),
            "log": self.verify_log(),
        }

    def batches_public(self) -> List[dict]:
        return [
            {"id": b["id"], "timestamp": b["timestamp"], "root": b["root"], "count": len(b["leaves"])}
            for b in self.state["batches"]
        ]

    def list_docs(self, limit: int = 500) -> List[dict]:
        rows = [
            {
                "sha256": d,
                "title": v["title"],
                "doc_type": v.get("doc_type", ""),
                "issuer": v["issuer"],
                "issued_at": v["issued_at"],
                "expires_at": v.get("expires_at"),
                "batch_id": v["batch_id"],
                "revoked": v["revoked"],
                "reports": self.report_count(d),
            }
            for d, v in self.state["docs"].items()
        ]
        rows.sort(key=lambda r: r["issued_at"], reverse=True)
        return rows[:limit]
